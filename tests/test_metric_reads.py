"""Tenant read isolation and atomic per-caller audit receipts."""
from concurrent.futures import ThreadPoolExecutor
from threading import Event
import time
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from cyberengine.metric_reads import MetricReads
from cyberengine.store import audit, digest, now, txn, verify
from tests import test_service as base


class MetricReadTests(unittest.TestCase):
    setUpClass=classmethod(base.Platform.setUpClass.__func__)
    tearDownClass=classmethod(base.Platform.tearDownClass.__func__)
    setUp=base.Platform.setUp
    token=base.Platform.token
    request=base.Platform.request
    emit=base.Platform.emit

    def entries(self):
        with txn(self.cfg,'harbor',False) as db:
            verify(db,self.cfg,'harbor')
            return list(map(tuple,db.execute(
                "SELECT actor,ref,tag FROM audit WHERE verb='metrics' ORDER BY seq")))

    def overlap(self,readers,before_release=lambda:None):
        # Hold the first caller before opening its transaction so all followers
        # are present for the next group. No time-based grouping assumption.
        queued=MetricReads(self.cfg,'harbor')
        original=queued._read
        entered,release=Event(),Event()
        sizes=[]
        def counted(group):
            sizes.append(len(group))
            if len(sizes)==1:
                entered.set()
                if not release.wait(10):
                    raise TimeoutError()
            return original(group)
        queued._read=counted
        def submit(n,fields):
            fields=fields.copy()
            role=fields.pop('role','analyst')
            token=dict(tenant='harbor',exp=now()+60,jti=str(n))|fields
            token.setdefault('_deadline',token['exp'])
            try:
                return queued.read('harbor-'+role,role,token,dict(offset=str(n)))
            except HTTPException as exc:
                return exc.status_code
        with ThreadPoolExecutor(max_workers=len(readers)+1) as pool:
            first=pool.submit(submit,0,{})
            try:
                self.assertTrue(entered.wait(5))
                rest=[pool.submit(submit,n,r) for n,r in enumerate(readers,1)]
                until=time.monotonic()+5
                while True:
                    with queued.ready:
                        if len(queued.waiting)==len(readers)+1:
                            break
                    self.assertLess(time.monotonic(),until)
                    time.sleep(.005)
                before_release()
            finally:
                release.set()
            answers=[f.result(timeout=10) for f in [first,*rest]]
        self.assertFalse(queued.waiting)
        return answers,sizes

    def test_overlapping_reads_are_bounded_and_individually_witnessed(self):
        with patch('cyberengine.metric_reads.verify',wraps=verify) as checked:
            replies,sizes=self.overlap([{}]*19)
            self.assertEqual(checked.call_count,3)
        self.assertEqual(sizes,[1,16,3])
        entries=self.entries()
        self.assertEqual(len(entries),20)
        self.assertEqual(len({r['audit_tag'] for r in replies}),20)
        for n,result in enumerate(replies):
            self.assertEqual(result['tenant'],'harbor')
            ref=digest([dict(offset=str(n)),None,result['data']])
            self.assertIn(('harbor-analyst',ref,result['audit_tag']),entries)

    def test_mixed_roles_receive_only_their_own_receipt(self):
        roles=['analyst','owner','reviewer','custodian','admin']
        results,sizes=self.overlap([dict(role=r) for r in roles[1:]])
        self.assertEqual(sizes,[1,4])
        expected=[]
        for n,(role,answer) in enumerate(zip(roles,results,strict=True)):
            ref=digest([dict(offset=str(n)),None,answer['data']])
            expected.append(('harbor-'+role,ref,answer['audit_tag']))
        self.assertCountEqual(self.entries(),expected)
        self.assertEqual(len({r[2] for r in expected}),5)

    def test_logout_expiry_and_wrong_tenant_deny_only_the_affected_callers(self):
        def logout():
            with txn(self.cfg,'harbor') as db:
                db.execute("INSERT INTO revoked VALUES('withdrawn',?)",(now()+60,))
        replies,sizes=self.overlap([dict(jti='withdrawn'),dict(exp=now()-1),dict(tenant='summit'),{}],logout)
        self.assertEqual(sizes,[1,4])
        self.assertEqual(replies[1:4],[401,401,401])
        self.assertEqual({r[2] for r in self.entries()},{replies[0]['audit_tag'],replies[-1]['audit_tag']})

    def test_changed_role_in_queue_is_not_grandfathered(self):
        def change():
            self.scope['access']['harbor-analyst']['role']='collector'
        replies,_=self.overlap([{},{}],change)
        self.assertEqual(replies,[403]*3)
        self.assertEqual(self.entries(),[])

    def test_signed_api_read_expiring_after_write_returns_no_data_or_receipt(self):
        stamp=now()
        token=base.issue(self.path,'harbor','analyst',exp=stamp+30)
        self.request('owner','metrics')
        before=self.entries()
        with patch('cyberengine.metric_reads.now',return_value=stamp) as clock:
            def delay(*args):
                tag=audit(*args)
                clock.return_value=stamp+30
                return tag
            with patch('cyberengine.metric_reads.audit',side_effect=delay) as recorded:
                denied=self.request('analyst','metrics',code=401,token=token)
                recorded.assert_called_once()
        self.assertNotIn('audit_tag',denied)
        self.assertNotIn('"data"',denied)
        self.assertEqual(self.entries(),before)
        self.request('analyst','metrics')
        self.assertEqual(len(self.entries()),len(before)+1)

    def test_two_successive_deadlines_rebuild_only_surviving_receipts(self):
        stamp=now()
        writes=[]
        with patch('cyberengine.metric_reads.now',return_value=stamp) as clock:
            def advance(*args):
                tag=audit(*args)
                writes.append(tag)
                # First receipt precedes the group. Expire one caller
                # after the next three writes, then one during the retry.
                if len(writes) in (4,6):
                    clock.return_value+=5
                return tag
            with patch('cyberengine.metric_reads.audit',side_effect=advance):
                replies,sizes=self.overlap([dict(_deadline=stamp+5),
                                           dict(exp=stamp+10,_deadline=stamp+60),{}])
        self.assertEqual(sizes,[1,3])
        self.assertEqual(replies[1:3],[401,401])
        self.assertEqual(len(writes),7)
        self.assertEqual([r[2] for r in self.entries()],[writes[0],writes[-1]])
        self.assertEqual(replies[-1]['audit_tag'],writes[-1])
        self.assertEqual(self.entries()[-1][1],digest([{'offset':'3'},None,replies[-1]['data']]))

    def test_scope_changes_during_receipts_drop_entire_affected_group(self):
        def change(*args):
            tag=audit(*args)
            if args[3]=='harbor-reviewer':
                self.scope['access']['harbor-reviewer']['source']='changed'
                self.scope['access']['harbor-owner']['until']=now()
                self.scope['access']['harbor-admin']['role']='collector'
            return tag
        with patch('cyberengine.metric_reads.audit',side_effect=change):
            replies,sizes=self.overlap([dict(role=r) for r in ('owner','admin','reviewer')])
        self.assertEqual(sizes,[1,3])
        self.assertEqual(replies[1:],[403]*3)
        self.assertEqual([r[2] for r in self.entries()],[replies[0]['audit_tag']])
        self.request('analyst','metrics')
        self.assertEqual(len(self.entries()),2)

    def test_interrupted_receipt_rebuild_returns_no_partial_success(self):
        writes=[]
        def interrupt(*args):
            tag=audit(*args)
            writes.append(tag)
            if len(writes)==3:
                self.scope['access']['harbor-owner']['until']=now()
            if len(writes)==4:
                raise RuntimeError('retry interrupted')
            return tag
        with patch('cyberengine.metric_reads.audit',side_effect=interrupt):
            replies,_=self.overlap([dict(role='owner'),{}])
        self.assertEqual(len(writes),4)
        self.assertEqual(replies[1:],[503,503])
        self.assertEqual([r[2] for r in self.entries()],[replies[0]['audit_tag']])

    def test_commit_failure_never_returns_an_unwitnessed_read(self):
        count=0
        def interrupt(*args):
            nonlocal count
            count+=1
            if count==3:
                raise RuntimeError('interrupted')
            return audit(*args)
        with patch('cyberengine.metric_reads.audit',side_effect=interrupt):
            replies,sizes=self.overlap([{}]*4)
        self.assertEqual(sizes,[1,4])
        self.assertEqual(replies[1:],[503]*4)
        self.assertEqual([e[2] for e in self.entries()],[replies[0]['audit_tag']])
        self.request('analyst','metrics')
        self.assertEqual(len(self.entries()),2)

    def test_new_transaction_detects_interior_audit_edit_without_head_change(self):
        self.emit(base.ev('inventory'))
        self.assertEqual(self.request('analyst','metrics')['events'],1)
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE audit SET actor='edited' WHERE seq=1")
        self.request('analyst','metrics',code=503)
        self.assertEqual(self.request('analyst','metrics',t='summit')['events'],0)

    def test_nearest_rank_matches_independent_sort_at_boundaries(self):
        from cyberengine.engine import metrics
        from math import ceil
        with txn(self.cfg,'harbor') as db:
            lags=[]
            size=0
            for n in range(102):
                if n in (0,1,2,18,19,20,21,39,40,41,99,100,101):
                    result=metrics(db)
                    self.assertEqual(result['events'],n)
                    self.assertEqual(result['event_bytes'],size)
                    self.assertEqual(result['p95_seconds'],sorted(lags)[ceil(n*.95)-1] if n else None)
                lag=(n*29)%43-7
                body='x'*(1+n%13)
                db.execute('INSERT INTO event(uid,at,received,body) VALUES(?,?,?,?)',
                           (str(n),100,100+lag,body))
                size+=len(body)
                lags.append(max(0,lag))

    def test_event_hash_and_canonical_form_remain_mandatory(self):
        import hashlib,json
        self.emit(base.ev('inventory'))
        with txn(self.cfg,'harbor') as db:
            body,tag=db.execute('SELECT body,hash FROM event').fetchone()
            self.assertEqual(tag,hashlib.sha256(body.encode()).hexdigest())
            pretty=json.dumps(json.loads(body),indent=1)
            for raw,signature in [(body,'0'*64),(pretty,tag),
                                  (pretty,hashlib.sha256(pretty.encode()).hexdigest())]:
                db.execute('UPDATE event SET body=?,hash=?',(raw,signature))
                with self.assertRaisesRegex(ValueError,'event integrity'):
                    verify(db,self.cfg,'harbor')
            db.execute('UPDATE event SET body=?,hash=?',(body,tag))
            verify(db,self.cfg,'harbor')

    def paired_samples(self):
        from scripts.metric_evidence import TENANTS,position,measure
        positions={t:position(self.cfg,t) for t in TENANTS}
        samples=[]
        for t in TENANTS:
            for _ in range(2):
                # TestClient executes in process and ignores the network timeout.
                import warnings
                with warnings.catch_warnings():
                    warnings.filterwarnings('ignore',message="You should not use the 'timeout' argument with the TestClient.*")
                    data,row=measure(self.c,'',t,self.token('analyst',t))
                self.assertEqual(data['events'],0)
                samples.append(row)
        return positions,samples

    def test_identical_responses_have_separate_request_receipts(self):
        from scripts.metric_evidence import reconcile
        positions,samples=self.paired_samples()
        self.assertEqual(reconcile(self.cfg,positions,samples[::-1],2),dict(harbor=2,summit=2))
        self.assertEqual(len(set(r[2] for r in samples)),4)
        for a,b in [(0,1),(0,2)]:
            changed=samples.copy()
            for i,j in ((a,b),(b,a)):
                t,tag,ref,ms=samples[i]
                changed[i]=(t,samples[j][1],ref,ms)
            with self.assertRaises(RuntimeError):
                reconcile(self.cfg,positions,changed,2)

    def test_sample_verification_rejects_reuse_gaps_and_extra_reads(self):
        from scripts.metric_evidence import reconcile
        positions,samples=self.paired_samples()
        for rows in [samples[1:],samples[1:]+[samples[1]]]:
            with self.assertRaises(RuntimeError):
                reconcile(self.cfg,positions,rows,2)
        self.request('analyst','metrics')
        with self.assertRaises(RuntimeError):
            reconcile(self.cfg,positions,samples,2)

    def test_metrics_compare_the_exact_verified_prefix(self):
        from scripts.metric_evidence import reconcile
        self.request('analyst','metrics')
        positions,samples=self.paired_samples()
        count,_=positions['harbor']
        positions['harbor']=(count,'0'*64)
        with self.assertRaisesRegex(RuntimeError,'prefix changed'):
            reconcile(self.cfg,positions,samples,2)

    def test_latency_tail_reconstructs_pooled_and_tenant_percentiles(self):
        from scripts.metric_evidence import summarize
        checked=dict(harbor=40,summit=40)
        samples=[('harbor' if i<=40 else 'summit',None,None,float(i)) for i in range(1,81)]
        stats=summarize(samples,checked)
        self.assertEqual(stats['p95_ms'],76.0)
        self.assertEqual(stats['tenants']['harbor']['p95_ms'],38.0)
        self.assertEqual(stats['tenants']['summit']['p95_ms'],78.0)
        for invalid in [float('nan'),float('inf'),-1.,True]:
            samples[0]=('harbor',None,None,invalid)
            with self.assertRaises(RuntimeError):
                summarize(samples,checked)
