"""Independent position, signed delivery and recovery report checks."""
from dataclasses import replace
import json
from pathlib import Path
import secrets
from types import SimpleNamespace
import unittest

from cyberengine.bridge import receipt, seal
from cyberengine.inbox import Stream, decode, validate_prefix
from cyberengine.store import digest
from scripts.preflight import check_resilience


class SignedPositions(unittest.TestCase):
    def setUp(self):
        self.route=Stream('harbor','c'*21+'A','g'*22)
        self.key=secrets.token_bytes(32)
        self.items=[receipt('harbor',dict(id=digest(n),p=1,created=20+n)) for n in range(3)]
        self.manifest=tuple(map(digest,self.items))
        self.rows=[('harbor',self.route.pin,i,x['ref'],x['priority'],x['created'])
                   for i,x in enumerate(self.items)]

    def read(self,n=0,**changes):
        item=self.items[n]
        parts=dict(topic=self.route.topic,partition=0,offset=n,error=None,
                   key=item['ref'].encode(),value=seal(item,self.key))
        message=SimpleNamespace(**{k:lambda v=v:v for k,v in (parts|changes).items()})
        return decode(self.route,self.manifest,self.key,message)

    def test_topic_uuid_uses_signed_bits_and_urlsafe_alphabet(self):
        from cyberengine.inbox import topic_generation
        self.assertEqual(topic_generation(-1,-1),'_'*21+'w')
        self.assertEqual(topic_generation(1,2),'AAAAAAAAAAEAAAAAAAAAAg')
        self.assertNotEqual(topic_generation(1,2),topic_generation(2,1))
        for pair in ((0,0),(False,1),(-2**63-1,0),(2**63,3)):
            with self.assertRaises(ValueError):
                topic_generation(*pair)

    def test_signed_records_match_exact_sender_order(self):
        for i,item in enumerate(self.items):
            self.assertEqual(self.read(i),(i,item))
        for n in range(4):
            self.assertEqual(validate_prefix(self.route,self.rows[:n],self.manifest),n)

    def test_known_signature_at_wrong_position_or_key_is_rejected(self):
        for changes in (dict(topic='receipts.summit'),dict(key=self.items[1]['ref'].encode()),
                        dict(offset=1),dict(offset=-1),dict(offset=3),dict(offset=False),
                        dict(partition=1),dict(partition=False),dict(error='unavailable'),
                        dict(value=seal(self.items[0]|dict(priority=2),self.key)),
                        dict(value=seal(self.items[0],secrets.token_bytes(32)))):
            with self.subTest(fields=list(changes)),self.assertRaises(ValueError):
                self.read(**changes)

    def test_saved_history_is_bound_to_topic_generation_cluster_and_tenant(self):
        for change in (dict(tenant='summit'),dict(cluster='D'*21+'Q'),dict(generation='E'*21+'g')):
            with self.subTest(change=change),self.assertRaises(ValueError):
                validate_prefix(replace(self.route,**change),self.rows,self.manifest)
        for change in (dict(tenant='other'),dict(cluster=''),dict(generation=None),
                       dict(generation='A'*22),dict(cluster='*'*22)):
            with self.assertRaises(ValueError):
                replace(self.route,**change)

    def test_damaged_prefix_or_missing_reference_blocks_resume(self):
        for field,value in enumerate(('summit','0'*64,False,'a'*64,2,None)):
            rows=[list(row) for row in self.rows]
            rows[0][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):
                validate_prefix(self.route,rows,self.manifest)
        for rows in (self.rows[1:],self.rows[::-1],self.rows[:1]*2,self.rows+self.rows):
            with self.assertRaises(ValueError):
                validate_prefix(self.route,rows,self.manifest)

    def test_mutable_or_unbounded_sender_history_is_rejected(self):
        for manifest in (list(self.manifest),self.manifest*1400):
            with self.assertRaises(ValueError):
                validate_prefix(self.route,[],manifest)

    def test_preflight_rejects_partial_recovery_and_swapped_positions(self):
        for tenant in ('harbor','summit'):
            for key,value in dict(start_positions=[0,24],committed=36.0,redeliveries=1,
                                  peer_denied=1,concurrent_first_delivery=False,gap_denied=False,
                                  rollback_verified=False,changed_generation_denied=False).items():
                report=json.loads(Path('evidence/resilience.json').read_bytes())
                report['kafka']['inbox'][tenant][key]=value
                with self.subTest(tenant=tenant,key=key),self.assertRaises(ValueError):
                    check_resilience(report)
        report=json.loads(Path('evidence/resilience.json').read_bytes())
        inbox=report['kafka']['inbox']
        inbox['harbor'],inbox['summit']=inbox['summit'],inbox['harbor']
        with self.assertRaises(ValueError):
            check_resilience(report)


class PrefixRecovery(unittest.TestCase):
    """Offline replay ordering and failure boundaries, independent of native brokers."""

    def test_leader_change_cannot_renew_the_watermark_retry_budget(self):
        from scripts.quorum import replay_histories, WatermarkLeaderChanged, WatermarkHandleLost
        for first,last in [(WatermarkHandleLost,WatermarkLeaderChanged),
                           (WatermarkLeaderChanged,WatermarkHandleLost),
                           (WatermarkLeaderChanged,WatermarkLeaderChanged)]:
            errors=iter([first,last])
            calls=[]
            def fail(tenant,deadline):
                calls.append(tenant)
                raise next(errors)()
            with self.assertRaises(last):
                replay_histories(lambda:None,fail)
            self.assertEqual(calls,['harbor','harbor'])

    def test_leader_change_requires_transfer_and_a_complete_new_pair(self):
        from scripts.preflight import check_history_readers
        def result(tenant,verified,ranges=2,outcome='complete'):
            return dict(tenant=tenant,verified=verified,ranges=ranges,outcome=outcome)
        complete=[result('harbor',12),result('summit',12)]
        opening=result('harbor',0,0,'leader_changed')
        closing=result('summit',12,1,'leader_changed')
        check_history_readers([opening,*complete],1)
        check_history_readers([complete[0],closing,*complete],1)
        for rows in ([opening,opening,*complete],[opening,complete[1]],
                     [complete[0],closing,complete[1]],
                     [opening,result('harbor',0,0,'watermark_lost'),*complete],
                     [opening|dict(verified=1),*complete],
                     [opening|dict(ranges=1,verified=11),*complete]):
            with self.assertRaises(ValueError):
                check_history_readers(rows,1)
        for phase in (0,2):
            rows=[result('harbor',phase*12),result('summit',phase*12)]
            if phase==2:
                rows=[rows[0],result('summit',12,1,'retired'),*rows]
            check_history_readers(rows,phase)
            with self.assertRaises(ValueError):
                check_history_readers([opening,*rows],phase)

    def test_lost_second_range_discards_first_result_and_rechecks_both_topics(self):
        from scripts.quorum import replay_histories, WatermarkHandleLost, WatermarkLeaderChanged
        for loss in (WatermarkHandleLost, WatermarkLeaderChanged):
            with self.subTest(error=loss):
                calls=[]
                def read(tenant,deadline):
                    calls.append((tenant,deadline))
                    if len(calls)==3:
                        raise loss()
                    return len(calls)
                result=replay_histories(lambda:calls.append('topics'),read,clock=lambda:len(calls))
                self.assertEqual(result,dict(harbor=5,summit=6))
                self.assertEqual(calls,['topics',('harbor',31),('summit',32),'topics',
                                        ('harbor',31),('summit',32),'topics'])

    def test_changed_topic_blocks_reader_reopen(self):
        from scripts.quorum import replay_histories, WatermarkHandleLost
        checks=[]
        def topics():
            checks.append('topics')
            if len(checks)>1:
                raise RuntimeError('generation changed')
        def lost(tenant,deadline):
            checks.append(tenant)
            raise WatermarkHandleLost()
        with self.assertRaisesRegex(RuntimeError,'generation changed'):
            replay_histories(topics,lost)
        self.assertEqual(checks,['topics','harbor','topics'])

    def test_single_retry_only_for_watermark_handle_loss(self):
        from scripts.quorum import replay_histories, WatermarkHandleLost, BrokerLost
        for error,expected in [(WatermarkHandleLost,2),(BrokerLost,1),(ValueError,1),
                               (PermissionError,1),(TimeoutError,1)]:
            calls=[]
            def failed(tenant,deadline):
                calls.append(tenant)
                raise error()
            with self.subTest(error=error),self.assertRaises(error):
                replay_histories(lambda:None,failed)
            self.assertEqual(calls,['harbor']*expected)

    def test_original_deadline_applies_on_reopen_and_after_last_read(self):
        from scripts.quorum import replay_histories, WatermarkHandleLost
        for lost in (False,True):
            ticks=[0]
            calls=[]
            def read(tenant,deadline):
                calls.append(tenant)
                ticks[0]=30
                if lost:
                    raise WatermarkHandleLost()
                return 12
            with self.assertRaisesRegex(RuntimeError,'publisher history deadline'):
                replay_histories(lambda:None,read,clock=lambda:ticks[0])
            self.assertEqual(calls,['harbor'])


    def test_planned_close_and_handle_loss_share_the_original_deadlines(self):
        from scripts.quorum import replay_histories, ReaderRetired, WatermarkHandleLost
        for failures in ((ReaderRetired,WatermarkHandleLost),(WatermarkHandleLost,ReaderRetired)):
            reads=[]
            checks=[]
            def read(tenant,deadline):
                reads.append((tenant,deadline))
                if tenant=='summit' and len(reads)<=4:
                    raise failures[len(reads)//2-1]()
                return 24
            result=replay_histories(lambda:checks.append(len(reads)),read,clock=lambda:len(reads),
                                    retirement=True)
            self.assertEqual(result,dict(harbor=24,summit=24))
            self.assertEqual(reads,[('harbor',30),('summit',31)]*3)
            self.assertEqual(checks,[0,2,4,6])

    def test_retirement_cannot_hide_a_second_lost_handle(self):
        from scripts.quorum import replay_histories, ReaderRetired, WatermarkHandleLost
        failures=iter((WatermarkHandleLost,ReaderRetired,WatermarkHandleLost))
        def read(tenant,deadline):
            if tenant=='summit':
                raise next(failures)()
            return 24
        with self.assertRaises(WatermarkHandleLost):
            replay_histories(lambda:None,read,retirement=True)
        self.assertEqual(list(failures),[])

    def test_wrong_missing_or_repeated_reader_retirement_stops_the_pair(self):
        from scripts.quorum import replay_histories, ReaderRetired
        for role,count,planned in [('harbor',24,True),('summit',12,True),('summit',24,False),
                                   ('summit',24,True),(None,24,True)]:
            def read(tenant,deadline):
                if tenant==role:
                    raise ReaderRetired()
                return count
            with self.subTest(role=role,count=count,planned=planned),self.assertRaisesRegex(
                    RuntimeError,'reader retirement'):
                replay_histories(lambda:None,read,retirement=planned)


class ReaderEvidence(unittest.TestCase):
    def test_loss_may_only_interrupt_opening_or_closing_ranges(self):
        from scripts.preflight import check_history_readers
        def entry(t,n,r,status):
            return dict(tenant=t,verified=n,ranges=r,outcome=status)
        h=entry('harbor',24,2,'complete')
        s=entry('summit',24,2,'complete')
        pause=[h,entry('summit',12,1,'retired')]
        for n,r in ((0,0),(24,1)):
            for loss in ([entry('harbor',n,r,'watermark_lost')],
                         [h,entry('summit',n,r,'watermark_lost')]):
                check_history_readers(loss+pause+[h,s],2)
                check_history_readers(pause+loss+[h,s],2)
                for bad in (loss+loss+pause+[h,s],pause+loss+[s],loss+pause+[h],pause+[h,s]+loss):
                    with self.assertRaises(ValueError):
                        check_history_readers(bad,2)
        for n,r in ((1,0),(12,1),(0,1),(24,2),(24,True),(24.0,1)):
            with self.assertRaises(ValueError):
                check_history_readers([entry('harbor',n,r,'watermark_lost')]+pause+[h,s],2)

    def test_initial_empty_history_still_requires_both_bounds(self):
        from scripts.preflight import check_history_readers
        pair=[dict(tenant=t,verified=0,ranges=2,outcome='complete') for t in ('harbor','summit')]
        check_history_readers(pair,0)
        for bad in (pair[::-1],pair[:1],pair*2,[pair[0]|dict(ranges=1),pair[1]]):
            with self.assertRaises(ValueError):
                check_history_readers(bad,0)


class ProducerProofs(unittest.TestCase):
    """Offline signed records for the publisher checks. No broker runs here."""

    def setUp(self):
        self.stream = Stream('harbor', 'c'*21+'A', 'g'*22)
        self.key = secrets.token_bytes(32)
        self.items = [receipt('harbor', dict(id=digest(i), p=1, created=100+i))
                      for i in range(36)]
        self.manifest = tuple(map(digest, self.items))

    def message(self, index, **changes):
        item = self.items[index]
        data = dict(offset=index, partition=0, topic=self.stream.topic, error=None,
                    key=item['ref'].encode(), value=seal(item, self.key))
        return SimpleNamespace(**{k:lambda v=v:v for k,v in (data|changes).items()})

    def test_reader_progress_excludes_unverified_or_out_of_order_receipts(self):
        from scripts.quorum import confirm_prefix
        for bad in (self.message(11,key=b'wrong'),self.message(12)):
            progress=[]
            stream=iter([self.message(i) for i in range(11)]+[bad])
            with self.assertRaises((ValueError,RuntimeError)):
                confirm_prefix(self.stream,self.manifest[:24],self.key,lambda:(0,24),
                               stream.__next__,verified=progress.append)
            self.assertEqual(progress,list(range(1,12)))

    def test_prior_receipts_checked_from_zero_on_each_resume(self):
        from scripts.quorum import confirm_prefix
        for size in (0,12,24):
            bounds = iter([(0,size)]*2)
            history = iter(self.message(i) for i in range(size))
            self.assertEqual(confirm_prefix(self.stream, self.manifest[:size], self.key,
                                             bounds.__next__, history.__next__), size)
            self.assertEqual(list(history), [])
            self.assertEqual(list(bounds), [])

    def test_range_loss_or_new_tail_stops_the_next_write(self):
        from scripts.quorum import confirm_prefix
        for bad in [(1,12),(0,13),(0,11),(False,12),(0,12.0),None]:
            for order in [(bad,(0,12)), ((0,12),bad)]:
                with self.subTest(order=order), self.assertRaises(RuntimeError):
                    confirm_prefix(self.stream, self.manifest[:12], self.key,
                                   iter(order).__next__, iter(map(self.message,range(12))).__next__)

    def test_missing_changed_and_reordered_interior_records_stop_resume(self):
        from scripts.quorum import confirm_prefix
        for bad in [None, self.message(5), self.message(7), self.message(6,error='failed'),
                    self.message(6,topic='receipts.summit'), self.message(6,key=b'changed'),
                    self.message(6,value=seal(self.items[5],self.key))]:
            history = [self.message(i) for i in range(12)]
            history[6] = bad
            with self.assertRaises((RuntimeError,ValueError)):
                confirm_prefix(self.stream, self.manifest[:12], self.key, lambda:(0,12),
                               iter(history).__next__)

    def test_reports_may_arrive_in_any_order_but_each_must_match_its_submission(self):
        from scripts.quorum import confirm_acks
        for end in (12,24,36):
            rows = [(i,None,self.message(i)) for i in reversed(range(end-12,end))]
            self.assertEqual(confirm_acks(self.stream,self.manifest[:end],self.key,rows),12)
            shifted = [(rows[i-1][0],err,msg) for i,(_,err,msg) in enumerate(rows)]
            for changed in [shifted, rows[1:], rows+[rows[0]], rows[1:]+[rows[1]]]:
                with self.assertRaises(RuntimeError):
                    confirm_acks(self.stream,self.manifest[:end],self.key,changed)

    def test_wrong_ack_binding_fails_even_with_all_offsets(self):
        from scripts.quorum import confirm_acks
        rest = [(i,None,self.message(i)) for i in range(1,12)]
        for first in [(False,None,self.message(0)),(0,'failed',self.message(0)),(0,None,None),
                      (0,None,self.message(0,topic='receipts.summit')),
                      (0,None,self.message(0,partition=1)),(0,None,self.message(0,offset=False)),
                      (0,None,self.message(0,key=b'other')),
                      (0,None,self.message(0,value=seal(self.items[1],self.key)))]:
            with self.assertRaises((RuntimeError,ValueError)):
                confirm_acks(self.stream,self.manifest[:12],self.key,[first]+rest)
