"""Assessment contract and scheduling acceptance tests with disposable synthetic tenants."""
import asyncio
import concurrent.futures
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.assessment_review import review,replay
from cyberengine.api import create
from cyberengine.assessment import cycle, scheduler
from cyberengine.reports import POLICIES, project
from cyberengine.store import digest, now, txn, verify
from tests import test_service as base

def fixtures(at):
    return {
        'access-policy': ('app', {'result':False, 'message':'DROP_THIS'}),
        'workload-policy': ('node', {'kind':'PolicyReport', 'results':[{'result':'warn'}]}),
        'sbom-inventory': ('repo',json.loads(Path('ops/sbom.json').read_text())),
        'host-configuration': ('app',{'timestamp':at,'data':{'sca':{'type':'check','policy_id':'local_baseline','check':{'id':'1001','result':'passed'}}}}),
        'endpoint-baseline': ('branch',{'unixTime':at,'action':'snapshot','name':'approved_endpoint_baseline',
                                       'snapshot':[{'compliant':'1', 'user':'DROP_THIS'}]}),
        'backup-current': ('backup',[{'time':at-86410}]),
        'cloud-compliance': ('web',{'RecordState':'ACTIVE','UpdatedAt':at,'Compliance':{'Status':'PASSED'}}),
        'build-policy': ('repo',{'version':'2.1.0','runs':[{'invocations':[{'executionSuccessful':True}],
                      'results':[{'message':{'text':'DROP_THIS'}}]}]})
    }

class ScanSuite(unittest.TestCase):
    setUpClass = classmethod(base.Platform.setUpClass.__func__)
    tearDownClass = classmethod(base.Platform.tearDownClass.__func__)
    setUp = base.Platform.setUp
    token = base.Platform.token
    request = base.Platform.request
    cases = base.Platform.cases
    emit = base.Platform.emit

    def enroll(self, pairs=None, tenant='harbor', actor='owner', code=200):
        pairs=pairs or [('access-policy','app')]
        plan={'bindings':[dict(control=c,asset=a) for c,a in pairs],
              'interval_seconds':60,'expires':now()+1200}
        ans=self.request(actor,'assessment-plan',plan,code=code,t=tenant)
        if code==200:
            return ans['enrollment']

    def act(self, enrollment, command, code=200):
        return self.request('owner','assessment-command',{'enrollment':enrollment,'command':command},code)

    def run_due(self, enrollment):
        self.act(enrollment,'run')
        return cycle(self.cfg,'harbor')

    def report(self, enrollment, result='fail', at=None, **kwargs):
        return self.request('identity','assessment-report',
            dict(enrollment=enrollment,control='access-policy',asset='app',result=result,
                 observed_at=at or now()), **kwargs)

    def status(self, tenant='harbor'):
        return self.request('analyst','assessment-status',t=tenant)

    def test_replay_shortened_windows_across_restart_and_expiry(self):
        from scripts.passive_review import replay as history
        report=('access-policy','app')
        signal=('network-reporting','app')
        plan=self.enroll([report,signal])
        self.report(plan,'fail')
        at=now()
        self.request('admin','maintenance',dict(source='identity',expires=at+300))
        self.run_due(plan)
        self.request('admin','maintenance',dict(source='identity',expires=at+90))
        self.request('admin','maintenance',dict(source='network',expires=at+180))
        self.run_due(plan)
        cfg=create(self.path).state.cfg
        cycle(cfg,'harbor',lambda:at+90)
        cycle(cfg,'harbor',lambda:at+180)
        self.act(plan,'revoke')
        head=self.passive_head()
        summary=review(cfg,('harbor',plan,*report),head,quality=True)
        self.assertEqual(summary['quality']['outcomes'],{'deferred':2,'fail':2,'unknown':0,'pass':0})
        self.assertEqual((summary['failures'],summary['outstanding_adverse']),(1,0))
        self.assertEqual(history(cfg,('harbor',plan,*signal),head),
                         dict(evaluations=4,unknown=2,deferred=2,confirmed=0,tied_evaluations=0))

    def test_independent_reviews_reject_signed_but_incorrect_deferrals(self):
        from scripts.passive_review import replay as history
        from cyberengine import assessment
        report=('access-policy','app')
        signal=('network-reporting','app')
        plan=self.enroll([report,signal])
        original=assessment.record
        def incorrect(*args):
            return original(*args) | dict(result='deferred',reason='maintenance')
        # Simulate a scheduler defect before the ordinary receipt is signed.
        with patch.object(assessment,'record',incorrect),patch.object(assessment,'signal_deadline',return_value=None):
            self.run_due(plan)
        for source in ('identity','network'):
            self.request('admin','maintenance',dict(source=source,expires=now()+90))
        head=self.passive_head()
        with self.assertRaises(ValueError):
            review(self.cfg,('harbor',plan,*report),head)
        with self.assertRaisesRegex(RuntimeError,'window'):
            history(self.cfg,('harbor',plan,*signal),head)

    def test_independent_reviews_reject_evaluation_during_authorized_window(self):
        from scripts.passive_review import replay as history
        plan=self.enroll([('access-policy','app'),('network-reporting','app')])
        for source in ('network','identity'):
            self.request('admin','maintenance',dict(source=source,expires=now()+90))
        with patch('cyberengine.assessment.read_signal',return_value=('unknown',None,'missing')):
            self.run_due(plan)
        head=self.passive_head()
        with self.assertRaises(ValueError):
            review(self.cfg,('harbor',plan,'access-policy','app'),head)
        with self.assertRaisesRegex(RuntimeError,'window'):
            history(self.cfg,('harbor',plan,'network-reporting','app'),head)

    def test_replay_requires_exact_report_summary_even_when_stale(self):
        summary=dict(findings=1,urgent=0)
        report=dict(result='fail',observed_at=1,summary=summary)
        for at,result,reason in [(2,'fail','reported'),(12,'unknown','stale')]:
            item=dict(observed_at=1,result=result,reason=reason,report_ref=digest(report))
            def evaluate(record):
                return replay([('report',report),('evaluation',(at,record))],10)
            self.assertEqual(evaluate(item|dict(summary=summary))['failures'],1)
            for change in ({},dict(summary=summary|dict(urgent=False)),dict(summary=None),
                           dict(summary=summary,signal_ref=digest('extra')),dict(summary=summary,observed_at=True)):
                with self.subTest(at=at,change=change),self.assertRaises(ValueError):
                    evaluate(item|change)

    def test_offline_replay_pins_binding_and_preserves_revoked_backlog(self):
        plan=self.enroll([('access-policy','app'),('host-configuration','app')])
        binding=('harbor',plan,'access-policy','app')
        def head():
            with txn(self.cfg,'harbor',False) as db:
                return verify(db,self.cfg,'harbor')
        start=head()
        self.assertFalse(review(self.cfg,binding,start)['latest_referenced'])
        at=now()-15
        for n,value in enumerate(['pass','unknown','fail','pass']):
            self.report(plan,value,at=at+n)
        self.run_due(plan)
        self.act(plan,'revoke')
        anchor=head()
        self.assertEqual(review(self.cfg,binding,anchor),dict(reports=4,failures=0,unknowns=1,
                         outstanding_adverse=1,latest_referenced=False))
        self.assertEqual(review(self.cfg,('harbor',plan,'host-configuration','app'),anchor)['reports'],0)
        self.assertEqual(head(),anchor)
        for scope,pin in [(binding,start),(('summit',*binding[1:]),anchor),
                          (('harbor',plan,'access-policy','web'),anchor)]:
            with self.subTest(scope=scope),self.assertRaises(ValueError):
                review(self.cfg,scope,pin)
        replacement=self.enroll()
        self.assertEqual(review(self.cfg,('harbor',replacement,*binding[2:]),head())['reports'],0)
        self.assertEqual(review(self.cfg,binding,head())['outstanding_adverse'],1)

    def test_paused_queue_tracks_only_unconsumed_source_verdicts(self):
        plan=self.enroll()
        binding=('harbor',plan,'access-policy','app')
        def head():
            with txn(self.cfg,'harbor',False) as db:
                return verify(db,self.cfg,'harbor')
        stamp=now()-20
        for n,verdict in enumerate(('fail','unknown','pass','fail','pass')):
            self.report(plan,verdict,stamp+n)
        self.run_due(plan)
        with self.assertRaises(ValueError):
            review(self.cfg,binding,head(),paused=True)
        self.act(plan,'pause')
        paused=head()
        history=review(self.cfg,binding,paused,paused=True,quality=True)
        self.assertEqual(history['paused_queue'],dict(failures=1,unknowns=1,
                         latest_pass_pending=True,next_report='unknown'))
        self.assertEqual(history['quality']['superseded_passes'],1)
        self.assertEqual(history['failures'],1)
        self.assertEqual(head(),paused)
        with patch('scripts.assessment_review.now',return_value=stamp+2000), self.assertRaises(ValueError):
            review(self.cfg,binding,paused,paused=True)
        self.act(plan,'resume')
        with self.assertRaises(ValueError):
            review(self.cfg,binding,paused,paused=True)
        for next_report in ('fail','pass',None):
            cycle(self.cfg,'harbor')
            self.act(plan,'pause')
            queued=review(self.cfg,binding,head(),paused=True)['paused_queue']
            self.assertEqual(queued,dict(failures=int(next_report=='fail'),unknowns=0,
                             latest_pass_pending=next_report is not None,next_report=next_report))
            self.act(plan,'resume')
        self.act(plan,'revoke')
        with self.assertRaises(ValueError):
            review(self.cfg,binding,head(),paused=True)
        self.assertNotIn('paused_queue',review(self.cfg,binding,head()))

    def test_paused_review_preserves_outstanding_gaps_for_each_binding(self):
        plan=self.enroll([('access-policy','app'),('host-configuration','app')])
        self.report(plan,'unknown')
        self.act(plan,'pause')
        with txn(self.cfg,'harbor',False) as db:
            head=verify(db,self.cfg,'harbor')
        for name,expected in [('access-policy',1),('host-configuration',0)]:
            binding=('harbor',plan,name,'app')
            self.assertEqual(review(self.cfg,binding,head,paused=True)['paused_queue'],
                    dict(failures=0,unknowns=expected,latest_pass_pending=False,
                         next_report='unknown' if expected else None))
        for binding in [('summit',plan,'access-policy','app'),('harbor',plan,'access-policy','web')]:
            with self.assertRaises(ValueError):
                review(self.cfg,binding,head,paused=True)

    def test_offline_replay_distinguishes_stale_repeat_and_skipped_gap(self):
        fail=dict(observed_at=1,result='fail')
        gap=dict(observed_at=8,result='unknown')
        passed=dict(observed_at=10,result='pass')
        def run(body,at=10,stale=False):
            return 'evaluation',(at,dict(observed_at=body['observed_at'],report_ref=digest(body),
                    result='unknown' if stale else body['result'],reason='stale' if stale else 'reported'))
        events=[('report',fail),('report',gap),('report',passed)]
        stale=run(fail,stale=True)
        for invalid in [[run(fail)],[stale,run(passed)],[stale,stale],[run(gap)],
                        [stale,run(gap),run(passed,at=20)]]:
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):
                replay(events+invalid,5)
        complete=events+[stale,run(gap),run(passed),run(passed,at=20,stale=True)]
        self.assertEqual(replay(complete,5),dict(reports=3,failures=1,unknowns=1,
                         outstanding_adverse=0,latest_referenced=True))

    def test_replay_quality_against_all_four_report_sequences_and_poll_counts(self):
        from itertools import product
        # Independent reference model. Record evaluated positions in a set
        # and pick the smallest outstanding adverse position at each poll.
        for outcomes in product(('fail','pass','unknown'),repeat=4):
            reports=[dict(result=result,observed_at=i) for i,result in enumerate(outcomes)]
            refs=[digest(row) for row in reports]
            for polls in product(range(3),repeat=4):
                timeline=[]
                adverse=set()
                seen=set()
                for i,count in enumerate(polls):
                    timeline.append(('report',reports[i]))
                    if outcomes[i]!='pass':
                        adverse.add(i)
                    for _ in range(count):
                        j=min(adverse-seen,default=i)
                        seen.add(j)
                        item=dict(result=outcomes[j],report_ref=refs[j],observed_at=j,reason='reported')
                        timeline.append(('evaluation',(i,item)))
                summary=replay(timeline,10,quality=True)
                sample=summary['quality']
                actual=(sample['distinct_references'],sample['repeat_references'],
                        sample['superseded_passes'],sample['pending_latest_pass'],
                        summary['outstanding_adverse'])
                expected=(len(seen),sum(polls)-len(seen),len(set(range(3))-seen-adverse),
                          3 not in seen|adverse,len(adverse-seen))
                self.assertEqual(actual,expected,(outcomes,polls))

    def test_replay_quality_separates_report_outcomes_from_evaluations(self):
        fail=dict(observed_at=1,result='fail')
        skipped=dict(observed_at=2,result='pass')
        current=dict(observed_at=9,result='pass')
        def scheduled(at,reason,result,report=None):
            item=dict(result=result,reason=reason,observed_at=None)
            if report:
                item.update(observed_at=report['observed_at'],report_ref=digest(report))
            return 'evaluation',(at,item)
        events=[scheduled(1,'missing','unknown'),('report',fail),('report',skipped),
                ('report',current),scheduled(10,'stale','unknown',fail),
                scheduled(11,'reported','pass',current),scheduled(13,'maintenance','deferred'),
                scheduled(15,'stale','unknown',current)]
        summary=replay(events,5,quality=True)
        self.assertEqual(summary['failures'],1)
        self.assertTrue(summary['latest_referenced'])
        self.assertEqual(summary['quality'],dict(
            distinct_references=2,repeat_references=1,superseded_passes=1,pending_latest_pass=False,
            outcomes={'unknown':3,'pass':1,'fail':0,'deferred':1},
            reasons=dict(missing=1,reported=1,stale=2,maintenance=1),
            last_evaluation=dict(result='unknown',reason='stale')))
        with self.assertRaises(ValueError):
            replay(events[:-1]+[scheduled(15,'reported','pass',current)],5,quality=True)

    def test_quality_distinguishes_unprocessed_pass_from_skipped_pass_after_revocation(self):
        plan=self.enroll()
        stamp=now()-10
        for index,result in enumerate(('pass','unknown','fail','pass')):
            self.report(plan,result,at=stamp+index)
        self.run_due(plan)
        self.act(plan,'revoke')
        with txn(self.cfg,'harbor',False) as db:
            head=verify(db,self.cfg,'harbor')
        binding=('harbor',plan,'access-policy','app')
        summary=review(self.cfg,binding,head,quality=True)
        self.assertEqual(summary['outstanding_adverse'],1)
        sample=summary['quality']
        self.assertIs(sample['pending_latest_pass'],True)
        self.assertEqual(sample['superseded_passes'],1)
        self.assertEqual(sample['distinct_references'],1)
        self.assertEqual(sample['last_evaluation'],dict(result='unknown',reason='reported'))
        self.assertEqual(review(self.cfg,binding,head,quality=True),summary)

    def misattributed_observation(self,plan,actor):
        from cyberengine.store import audit
        def record(db,cfg,tenant,who,verb,ref):
            # Simulate incorrect source attribution before the ledger signs it.
            return audit(db,cfg,tenant,actor if verb=='observation' else who,verb,ref)
        with patch('cyberengine.assessment.audit',record):
            self.report(plan,'pass')

    def test_report_provenance_rejects_another_collector_after_withdrawal(self):
        plan=self.enroll()
        self.misattributed_observation(plan,'harbor-network')
        self.run_due(plan)
        self.act(plan,'revoke')
        head=self.audit_position()
        with self.assertRaises(ValueError):
            review(self.cfg,('harbor',plan,'access-policy','app'),head,quality=True)
        self.assertEqual(self.audit_position(),head)

    def test_report_provenance_requires_collector_for_pending_reports(self):
        plan=self.enroll()
        self.misattributed_observation(plan,'harbor-owner')
        self.act(plan,'pause')
        with self.assertRaises(ValueError):
            review(self.cfg,('harbor',plan,'access-policy','app'),self.audit_position(),paused=True)

    def test_report_provenance_checks_receipt_clock_not_review_clock(self):
        plan=self.enroll()
        stamp=now()
        self.report(plan,'unknown',at=stamp-300)
        binding=('harbor',plan,'access-policy','app')
        head=self.audit_position()
        with patch('scripts.assessment_review.now',return_value=stamp+86401):
            self.assertEqual(review(self.cfg,binding,head)['outstanding_adverse'],1)
        with patch('cyberengine.store.now',return_value=stamp+1201):
            self.report(plan,'pass',at=stamp)
        with self.assertRaises(ValueError):
            review(self.cfg,binding,self.audit_position())

    def test_offline_replay_requires_original_policy_and_report_control(self):
        from copy import deepcopy
        plan=self.enroll()
        binding=('harbor',plan,'access-policy','app')
        with txn(self.cfg,'harbor',False) as db:
            anchor=verify(db,self.cfg,'harbor')
        changed=deepcopy(self.cfg)
        changed['tenants']['harbor']['assets'].pop('app')
        with self.assertRaises(ValueError):
            review(changed,binding,anchor)
        with patch.dict(POLICIES['access-policy'],max_age=1),self.assertRaises(ValueError):
            review(self.cfg,binding,anchor)
        with self.assertRaises(ValueError):
            review(dict(self.cfg,mode='disabled'),binding,anchor)

    def test_offline_replay_does_not_consume_during_maintenance(self):
        gap=dict(observed_at=12,result='unknown')
        deferred=dict(reason='maintenance',observed_at=None,result='deferred')
        events=[('report',gap),('evaluation',(13,deferred))]
        self.assertEqual(replay(events,10)['outstanding_adverse'],1)
        deferred['report_ref']=digest(gap)
        with self.assertRaises(ValueError):
            replay(events,10)
        missing=dict(reason='missing',observed_at=None,result='unknown')
        with self.assertRaises(ValueError):
            replay([('report',gap),('evaluation',(14,missing))],10)
        self.assertFalse(replay([('evaluation',(14,missing))],10)['latest_referenced'])

    def test_signed_backlog_command_requires_exact_checkpoint_and_returns_counts_only(self):
        import subprocess
        import sys
        from tempfile import TemporaryDirectory
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cyberengine.stage import write_private
        from scripts.anchor import seal

        plan=self.enroll()
        self.report(plan,'unknown')
        signer=Ed25519PrivateKey.generate()
        receipt=seal(self.cfg,'harbor',signer)
        with TemporaryDirectory() as tmp:
            folder=Path(tmp)
            write_private(folder/'receipt',json.dumps(receipt).encode())
            write_private(folder/'key',signer.public_key().public_bytes_raw())
            write_private(folder/'wrong',Ed25519PrivateKey.generate().public_key().public_bytes_raw())
            def run(code,tenant='harbor',key='key',expected=digest(receipt),quality=False,paused=False):
                result=subprocess.run([sys.executable,'-m','scripts.review_backlog',self.path,
                    tenant,plan,'access-policy','app',folder/key,folder/'receipt','--expected',expected]
                    +(['--quality'] if quality else [])+(['--paused'] if paused else []),
                    capture_output=True,text=True,timeout=30)
                self.assertEqual(result.returncode,code,result.stderr)
                self.assertNotIn(plan,result.stdout+result.stderr)
                if code:
                    self.assertEqual(result.stdout,'')
                    self.assertNotIn(str(folder),result.stderr)
                else:
                    return json.loads(result.stdout)
            self.assertEqual(run(0),dict(history=dict(reports=1,failures=0,unknowns=0,
                outstanding_adverse=1,latest_referenced=False),release='held',customer_acceptance='pending'))
            detail=run(0,quality=True)['history']['quality']
            self.assertIsNone(detail['last_evaluation'])
            self.assertEqual(sum(detail['outcomes'].values()),0)
            run(2,key='wrong',quality=True)
            run(2,key='wrong')
            run(2,tenant='summit')
            run(2,expected='0'*64)
            run(2,paused=True)
            self.act(plan,'pause')
            run(2,paused=True)
            fresh=seal(self.cfg,'harbor',signer)
            (folder/'receipt').write_bytes(json.dumps(fresh).encode())
            opts=dict(expected=digest(fresh),paused=True,quality=True)
            run(2,key='wrong',**opts)
            result=run(0,**opts)
            self.assertEqual(result['history']['paused_queue'],dict(failures=0,unknowns=1,
                             latest_pass_pending=False,next_report='unknown'))
            self.assertEqual(result['release'],'held')
            self.assertEqual(result['customer_acceptance'],'pending')
            self.act(plan,'revoke')
            run(2,**opts)
            (folder/'receipt').write_bytes(json.dumps(receipt).encode())
            run(2)  # Valid signature on an earlier prefix.

    def test_disabled_and_scope_bounds(self):
        self.assertEqual(self.status()['state'],'disabled')
        self.assertIsNone(cycle(self.cfg,'harbor'))
        self.enroll(actor='analyst',code=403)
        self.enroll([('access-policy','db')],code=403)
        self.enroll([('unknown','app')],code=403)
        self.enroll([('access-policy','app')]*2,code=422)
        self.enroll()
        self.enroll(code=409)

    def test_tenant_binding(self):
        a=self.enroll()
        b=self.enroll(tenant='summit')
        self.assertNotEqual(a,b)
        self.report(a,t='summit',code=404)
        self.report(a)
        self.run_due(a)
        self.assertEqual(self.status('summit')['generation'],0)
        self.assertEqual(self.cases('summit'),[])
        self.assertEqual(self.request('reviewer','assessment-history',t='summit'),[])
        self.request('identity','assessment-status',code=403)

    def test_replay_and_bad_source(self):
        a=self.enroll()
        for token in ['backup','gateway']:
            self.report(a,token=self.token(token),code=403)
        t=now()-5
        self.report(a,at=t)
        self.assertTrue(self.report(a,at=t)['duplicate'])
        self.report(a,'pass',at=t,code=409)
        self.report(a,at=t-1,code=409)
        self.report(a,at=now()+60,code=422)
        self.request('identity','events',dict(events=[base.ev('assessment_passed')]),403)
        self.assertFalse(self.cases())

    def test_transient_failure_retained(self):
        a=self.enroll()
        self.report(a,'fail',now()-4)
        self.report(a,'pass',now()-1)
        self.assertEqual(self.run_due(a)[0]['result'],'fail')
        self.assertEqual(self.run_due(a)[0]['result'],'pass')
        self.assertEqual(len(self.cases()),1)

    def test_stale_and_missing_are_unknown(self):
        a=self.enroll()
        self.assertEqual(self.run_due(a)[0]['reason'],'missing')
        self.report(a,'pass',now()-960)
        row=self.run_due(a)[0]
        self.assertEqual((row['reason'],row['result']),('stale','unknown'))
        self.assertEqual(len(self.cases()),1)

    def test_pause_resume_revoke_expiry(self):
        a=self.enroll()
        self.act(a,'pause')
        self.assertIsNone(cycle(self.cfg,'harbor',lambda:now()+500))
        self.report(a,code=409)
        self.act(a,'resume')
        self.report(a)
        cycle(self.cfg,'harbor',lambda:now()+5)
        self.act(a,'revoke')
        self.report(a,code=404)
        b=self.enroll()
        self.assertNotEqual(a,b)
        self.report(a,code=404)
        cycle(self.cfg,'harbor',lambda:now()+1201)
        self.assertEqual(self.status()['state'],'expired')

    def test_config_drift_freezes_plan(self):
        a=self.enroll()
        self.scope['public_routes']=[]
        self.report(a,code=409)
        cycle(self.cfg,'harbor')
        self.assertEqual(self.status()['state'],'scope_changed')
        self.assertEqual(self.cases(),[])

    def test_maintenance_suppression(self):
        a=self.enroll()
        self.request('admin','maintenance',dict(source='identity',expires=now()+100))
        self.report(a)
        self.assertEqual(self.run_due(a)[0]['result'],'deferred')
        self.assertEqual(self.cases(),[])
        self.assertEqual(cycle(self.cfg,'harbor',lambda:now()+110)[0]['result'],'fail')

    def test_source_freshness(self):
        a=self.enroll([('network-reporting','app')])
        self.emit(base.ev('flow_ok',asset='web',peer='app'))
        self.assertEqual(self.run_due(a)[0]['result'],'unknown')
        self.emit(base.ev('flow_ok','two',asset='app',peer='db'))
        self.assertEqual(self.run_due(a)[0]['result'],'pass')
        self.assertEqual(cycle(self.cfg,'harbor',lambda:now()+610)[0]['result'],'unknown')

    def due_pair(self):
        plan=self.enroll()
        self.report(plan)
        self.act(plan,'run')
        peer=self.enroll(tenant='summit')
        self.report(peer,'unknown',t='summit')
        self.request('owner','assessment-command',dict(enrollment=peer,command='run'),t='summit')
        return plan

    async def wait_until(self,condition):
        async with asyncio.timeout(3):
            while not condition():
                await asyncio.sleep(.01)

    def contended_stop(self,expire=False):
        self.due_pair()

        async def exercise():
            stop=asyncio.Event()
            status={}
            with txn(self.cfg,'harbor') as db:
                task=asyncio.create_task(scheduler(self.cfg,status,stop))
                try:
                    await self.wait_until(lambda:'summit' in status)
                    self.assertIsNone(status['summit']['retry_after'])
                    self.assertEqual(self.status('summit')['generation'],1)
                    self.assertNotIn('harbor',status)
                    self.assertEqual(db.execute('SELECT generation FROM plan').fetchone()[0],0)
                    if expire:
                        self.scope['access']['harbor-owner']['until']=now()-1
                finally:
                    stop.set()
                await asyncio.sleep(.05)
                self.assertFalse(task.done())
            await asyncio.wait_for(task,3)
            self.assertIsNone(status['harbor']['retry_after'])
        asyncio.run(exercise())
        self.assertEqual(len(self.cases('summit')),1)
        self.assertEqual(self.status('summit')['generation'],1)

    def test_peer_progress_and_shutdown_drains_writer(self):
        self.contended_stop()
        self.assertEqual(self.status()['generation'],1)
        self.assertEqual(len(self.cases()),1)

    def test_waiting_writer_rechecks_owner_before_assessment(self):
        self.contended_stop(expire=True)
        self.assertEqual(self.status()['state'],'authorization_lost')
        self.assertEqual(self.cases(),[])
        with txn(self.cfg,'harbor',False) as db:
            self.assertFalse(db.execute('SELECT 1 FROM assessment').fetchone())

    def test_offline_store_retry_honors_withdrawal_and_peer_continues(self):
        plan=self.due_pair()

        async def exercise():
            stop=asyncio.Event()
            status={}
            folder=self.cfg['_root']/'harbor'
            offline=folder.rename(folder.with_name('offline'))
            task=asyncio.create_task(scheduler(self.cfg,status,stop))
            try:
                try:
                    await self.wait_until(lambda:len(status)==2)
                    failed=status['harbor']
                    self.assertEqual(failed['retry_after']-failed['checked'],2)
                    self.assertIsNone(status['summit']['retry_after'])
                    self.assertEqual(self.status('summit')['generation'],1)
                    peer=status['summit']
                finally:
                    offline.rename(folder)
                self.act(plan,'revoke')
                await self.wait_until(lambda:status['harbor'] is not failed)
                self.assertIsNone(status['harbor']['retry_after'])
                self.assertIsNot(status['summit'],peer)
            finally:
                stop.set()
                await asyncio.wait_for(task,1)
        with self.assertLogs('cyberengine.assessment',level='WARNING') as warnings:
            asyncio.run(exercise())
        self.assertEqual(len(warnings.records),1)
        self.assertEqual(self.status()['state'],'revoked')
        self.assertFalse(self.cases())
        self.assertEqual(self.status('summit')['generation'],1)

    def test_stopped_scheduler_never_polls(self):
        self.due_pair()
        stop=asyncio.Event()
        stop.set()
        status={}
        asyncio.run(scheduler(self.cfg,status,stop))
        self.assertEqual(status,{})
        for tenant in ('harbor','summit'):
            self.assertEqual(self.status(tenant)['generation'],0)

    def test_concurrent_ticks_and_restart(self):
        a=self.enroll()
        self.report(a)
        self.act(a,'run')
        cfg=create(self.path).state.cfg
        with concurrent.futures.ThreadPoolExecutor(8) as executor:
            answers=list(executor.map(lambda _:cycle(cfg,'harbor'),range(12)))
        self.assertEqual(sum(x is not None for x in answers),1)
        self.assertEqual(self.status()['generation'],1)
        self.assertEqual(len(self.cases()),1)
        self.run_due(a)
        self.assertEqual(len(self.cases()),1)

    def test_transaction_recovery(self):
        a=self.enroll()
        self.report(a)
        self.act(a,'run')
        with patch('cyberengine.assessment.open_case',side_effect=RuntimeError('interruption')):
            with self.assertRaises(RuntimeError):
                cycle(self.cfg,'harbor')
        self.assertEqual(self.status()['generation'],0)
        self.assertFalse(self.request('analyst','timeline'))
        self.assertEqual(cycle(self.cfg,'harbor')[0]['result'],'fail')
        with txn(self.cfg,'harbor') as db:
            verify(db,self.cfg,'harbor')

    def test_pass_requires_verifier_and_owner(self):
        a=self.enroll()
        self.report(a,'fail',now()-8)
        result=self.run_due(a)[0]
        c=result['incident']
        def step(role,action,proof,code=200):
            return self.request(role,'decision',dict(case=c,evidence=proof,action=action,basis='policy'),code)
        step('analyst','ack',result['evidence'])
        self.emit(base.ev('identity_ok','unrelated',principal='operator'))
        step('reviewer','verify',digest('unrelated'),409)
        self.report(a,'pass',now()-6)
        proof=self.run_due(a)[0]['evidence']
        self.assertEqual(self.cases()[0]['state'],'acknowledged')
        step('reviewer','verify',proof)
        self.report(a,'fail',now()-5)
        step('owner','close',proof,409)
        self.run_due(a)
        self.assertEqual(self.cases()[0]['state'],'acknowledged')
        self.report(a,'pass',now()-2)
        proof=self.run_due(a)[0]['evidence']
        step('reviewer','verify',proof)
        self.assertEqual(step('owner','close',proof)['state'],'closed')

    def test_profiles_and_metrics(self):
        stamp=now()
        fake=fixtures(stamp)
        a=self.enroll([(k,v[0]) for k,v in fake.items()])
        for control,(asset,raw) in fake.items():
            record=project(control,asset,raw,stamp,a)
            self.request(POLICIES[control]['source'],'assessment-report',record)
        result=self.run_due(a)
        self.assertEqual(len(result),8)
        self.assertEqual(sum(i['result']=='fail' for i in result),2)
        self.assertEqual(sum(i['result']=='unknown' for i in result),2)
        self.assertEqual(sum(i['result']=='pass' for i in result),4)
        metrics=self.request('reviewer','assessment-metrics')
        self.assertIn('result="pass"} 4',metrics)
        self.assertNotIn('harbor',metrics)
        self.assertNotIn(b'DROP_THIS',(self.path.parent/'harbor'/'state.db').read_bytes())

    def test_incomplete_never_passes(self):
        for profile,asset,data in [('build-policy','repo',{'version':'2.1.0','runs':[{'results':[]}]}),
                ('workload-policy','node',{'kind':'PolicyReport','results':[]}),
                ('cloud-compliance','web',{'RecordState':'ARCHIVED','UpdatedAt':now()}),
                ('access-policy','app',{'result':'yes'})]:
            self.assertEqual(project(profile,asset,data,now(),digest('fixture'))['result'],'unknown')

    def test_metrics_content_negotiation(self):
        self.enroll()
        resp=self.c.get('/v1/harbor/assessment-metrics',
                        headers={'Authorization':'Bearer '+self.token('reviewer'),'Accept':'text/plain'})
        self.assertTrue(resp.headers['content-type'].startswith('text/plain'))
        self.assertIn('cyberengine_assessment_current 0',resp.text)
        self.assertEqual(len(resp.headers['X-Audit-Tag']),64)
        self.assertEqual(self.c.get('/v1/harbor/assessment-metrics').status_code,401)

    def test_audit_rejects_edited_history(self):
        self.run_due(self.enroll())
        with txn(self.cfg,'harbor') as db:
            verify(db,self.cfg,'harbor')
            db.execute("UPDATE assessment SET results='[]'")
        self.request('custodian','audit',code=503)

    def test_plan_change_disables_collection(self):
        self.enroll()
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE plan SET cadence=5")
        self.request('identity','assessment-grant',code=503)
        with self.assertRaisesRegex(ValueError,'assessment plan integrity'):
            cycle(self.cfg,'harbor')
        self.request('analyst','assessment-status',code=503)

    def test_grants_stop_before_file_access(self):
        import httpx
        from cyberengine.relay import relay
        a=self.enroll()
        secret=self.root/'grant.token'
        secret.write_text(self.token('identity'))
        secret.chmod(0o600)
        with httpx.Client(base_url='https://127.0.0.1',transport=httpx.MockTransport(
            lambda r:httpx.Response(403))) as client:
            with self.assertRaises(PermissionError):
                relay(client,'harbor',a,'access-policy','app',secret,self.root/'not-present')
        self.request('backup','assessment-grant',code=403)
        self.act(a,'revoke')
        self.request('identity','assessment-grant',code=403)

    def test_relay_rejects_mixed_scope_and_links(self):
        import httpx
        from cyberengine.relay import relay, read_file
        a=self.enroll()
        d=self.root/'conflict'
        d.mkdir()
        f=d/'input'
        f.write_text(json.dumps(dict(tenant='summit',enrollment=a,control='access-policy',asset='app',
                                     observed_at=now(),report=dict(result=True))))
        f.chmod(0o600)
        sym=d/'link'
        sym.symlink_to(f)
        with self.assertRaises(OSError):
            read_file(sym,4096)
        secret=d/'grant.token'
        secret.write_text(self.token('identity'))
        secret.chmod(0o600)
        def get_only(request):
            self.assertEqual(request.method,'GET')
            return httpx.Response(200,json={'tenant':'harbor','audit_tag':'a'*64,'data':{
                'enrollment':a,'expires':now()+120,'bindings':[['access-policy','app']]}})
        with httpx.Client(base_url='https://127.0.0.1',transport=httpx.MockTransport(get_only)) as client:
            with self.assertRaises(ValueError):
                relay(client,'harbor',a,'access-policy','app',secret,f)

    def test_completed_restore_with_partial_evidence_stays_under_review(self):
        from tests.test_exports import utc
        plan=self.enroll([('restore-report','backup')])
        stamp=now()
        for offset,done,expected in [(3,1,'unknown'),(2,2,'pass')]:
            status=dict(phase='Completed',completionTimestamp=utc(stamp-offset),errors=0,warnings=0,
                        restoreItemOperationsAttempted=2,restoreItemOperationsCompleted=done,
                        restoreItemOperationsFailed=0)
            raw=dict(kind='Restore',apiVersion='velero.io/v1',status=status)
            record=project('restore-report','backup',raw,stamp,plan)
            self.request('backup','assessment-report',record)
            result,=self.run_due(plan)
            self.assertEqual(result['result'],expected)
            self.assertEqual(len(self.cases()),1)
        self.assertEqual(self.cases('summit'),[])
        self.act(plan,'revoke')
        self.request('backup','assessment-report',record,404)

    def test_unknown_before_pass_survives_maintenance_and_restart(self):
        plan=self.enroll()
        at=now()
        self.report(plan,'unknown',at-4)
        self.report(plan,'pass',at-2)
        self.request('admin','maintenance',dict(source='identity',expires=at+70))
        self.assertEqual(self.run_due(plan)[0]['result'],'deferred')
        cfg=create(self.path).state.cfg
        gap,=cycle(cfg,'harbor',lambda:at+80)
        self.assertEqual((gap['result'],gap['observed_at']),('unknown',at-4))
        self.assertIsNone(cycle(cfg,'harbor',lambda:at+81))
        fresh,=cycle(cfg,'harbor',lambda:at+82)
        self.assertEqual((fresh['result'],fresh['observed_at']),('pass',at-2))
        self.assertEqual(gap['incident'],fresh['incident'])
        self.assertNotEqual(gap['evidence'],fresh['evidence'])
        self.assertEqual(len(self.cases()),1)
        self.assertEqual(self.cases('summit'),[])

    def test_stale_source_pass_remains_an_open_gap_after_restore_review(self):
        plan=self.enroll()
        self.report(plan,'pass',now()-950)
        first,=self.run_due(plan)
        self.assertEqual((first['result'],first['reason']),('unknown','stale'))
        self.assertEqual(self.run_due(plan),[first])
        self.act(plan,'revoke')
        self.assertEqual(self.case_links(plan),dict(report_events=0,gap_events=0,reused_reports=1,
            passes_before_case=0,scheduler_updates=0,stale_events=1,stale_evaluations=2,
            deferred_evaluations=0))

    def test_same_unknown_report_gets_one_new_event_when_it_ages(self):
        plan=self.enroll()
        stamp=now()-800
        self.report(plan,'unknown',stamp)
        first,=self.run_due(plan)
        at=stamp+900
        current,=cycle(self.cfg,'harbor',lambda:at)
        self.assertEqual(current,first)
        stale,=cycle(self.cfg,'harbor',lambda:at+60)
        self.assertEqual(stale['report_ref'],first['report_ref'])
        self.assertNotEqual(stale['evidence'],first['evidence'])
        self.assertEqual(cycle(self.cfg,'harbor',lambda:at+120),[stale])
        self.act(plan,'revoke')
        self.assertEqual(self.case_links(plan),dict(report_events=1,gap_events=0,reused_reports=2,
            passes_before_case=0,scheduler_updates=1,stale_events=1,stale_evaluations=2,
            deferred_evaluations=0))

    def test_shortened_maintenance_preserves_cursor_until_exact_end(self):
        plan=self.enroll()
        stamp=now()
        self.report(plan,'fail',stamp-1000)
        self.report(plan,'pass',stamp-1)
        for duration in (300,90):
            self.request('admin','maintenance',dict(source='identity',expires=stamp+duration))
            item,=self.run_due(plan)
            self.assertEqual((item['reason'],item['evidence']),('maintenance',None))
        self.request('admin','maintenance',dict(source='network',expires=stamp+300))
        cfg=create(self.path).state.cfg
        stale,=cycle(cfg,'harbor',lambda:stamp+90)
        passed,=cycle(cfg,'harbor',lambda:stamp+92)
        self.assertEqual((stale['reason'],passed['result']),('stale','pass'))
        self.assertEqual(stale['incident'],passed['incident'])
        self.act(plan,'revoke')
        self.assertEqual(self.case_links(plan),dict(report_events=1,gap_events=0,reused_reports=0,
            passes_before_case=0,scheduler_updates=1,stale_events=1,stale_evaluations=1,
            deferred_evaluations=2))

    def test_maintenance_preserves_last_evidence_across_repeated_read(self):
        plan=self.enroll()
        stamp=now()
        self.report(plan,'fail',stamp-3)
        first,=self.run_due(plan)
        self.request('admin','maintenance',dict(source='identity',expires=stamp+90))
        paused,=self.run_due(plan)
        self.assertEqual(paused['evidence'],first['evidence'])
        self.assertEqual(cycle(self.cfg,'harbor',lambda:stamp+90),[first])
        self.act(plan,'revoke')
        self.assertEqual(self.case_links(plan),dict(report_events=1,gap_events=0,reused_reports=1,
            passes_before_case=0,scheduler_updates=0,stale_events=0,stale_evaluations=0,
            deferred_evaluations=1))

    def test_case_replay_rejects_later_maintenance_as_authority(self):
        plan=self.enroll()
        self.run_due(plan)
        with patch('cyberengine.assessment.read_signal',return_value=('deferred',None,'maintenance')), \
                patch('cyberengine.assessment.signal_deadline',return_value=None):
            self.run_due(plan)
        self.request('admin','maintenance',dict(source='identity',expires=now()+90))
        self.act(plan,'revoke')
        with self.assertRaises(ValueError):
            self.case_links(plan)

    def test_case_replay_rejects_early_staleness_even_with_signed_gap(self):
        plan=self.enroll()
        stamp=now()
        self.report(plan,'pass',stamp)
        with patch('cyberengine.assessment.read_signal',return_value=('unknown',stamp,'stale')):
            self.run_due(plan)
        self.act(plan,'revoke')
        with self.assertRaises(ValueError):
            self.case_links(plan)

    def test_case_replay_rejects_evaluation_inside_maintenance(self):
        plan=self.enroll()
        self.request('admin','maintenance',dict(source='identity',expires=now()+90))
        with patch('cyberengine.assessment.read_signal',return_value=('unknown',None,'missing')):
            self.run_due(plan)
        self.act(plan,'revoke')
        with self.assertRaises(ValueError):
            self.case_links(plan)

    def test_case_replay_rejects_a_changed_pointer_during_deferral(self):
        from cyberengine import assessment
        plan=self.enroll()
        self.report(plan,'unknown',now()-1000)
        self.run_due(plan)
        self.request('admin','maintenance',dict(source='identity',expires=now()+90))
        original=assessment.record
        def lose_pointer(*args):
            return original(*args) | dict(evidence=None)
        with patch.object(assessment,'record',lose_pointer):
            self.run_due(plan)
        self.act(plan,'revoke')
        with self.assertRaises(ValueError):
            self.case_links(plan)

    def test_case_replay_rejects_skipping_queued_unknown_after_deferral(self):
        plan=self.enroll()
        first,=self.run_due(plan)
        stamp=now()
        self.report(plan,'unknown',stamp-4)
        self.report(plan,'pass',stamp-2)
        self.request('admin','maintenance',dict(source='identity',expires=stamp+90))
        self.assertEqual(self.run_due(plan)[0]['evidence'],first['evidence'])
        with patch('cyberengine.assessment.pending_adverse',return_value=None):
            selected,=cycle(self.cfg,'harbor',lambda:stamp+90)
        self.assertEqual(selected['result'],'pass')
        self.act(plan,'revoke')
        with self.assertRaisesRegex(ValueError,'inconsistent assessment history'):
            self.case_links(plan)

    def case_links(self,plan):
        from scripts.case_history import open_case_history
        with txn(self.cfg,'harbor',False) as db:
            db.execute('PRAGMA query_only=ON')
            verify(db,self.cfg,'harbor')
            return open_case_history(db,('harbor',plan,'access-policy','app'))

    def test_unknown_report_replaces_missing_proof_without_granting_a_pass(self):
        plan=self.enroll()
        gap,=self.run_due(plan)
        self.assertEqual(self.run_due(plan),[gap])
        self.report(plan,'unknown',now()-1)
        reported,=self.run_due(plan)
        self.assertEqual((reported['result'],reported['reason']),('unknown','reported'))
        self.assertEqual(gap['incident'],reported['incident'])
        self.assertNotEqual(gap['evidence'],reported['evidence'])
        self.request('analyst','decision',dict(case=gap['incident'],action='ack',
                     evidence=gap['evidence'],basis='telemetry'),409)
        self.assertEqual(self.run_due(plan),[reported])
        self.act(plan,'revoke')
        self.assertEqual(self.case_links(plan),dict(report_events=1,gap_events=1,reused_reports=1,
                         passes_before_case=0,scheduler_updates=1))

    def test_each_adverse_proof_survives_reopen_and_event_retirement(self):
        plan=self.enroll()
        start=now()-8
        items=[]
        for n,state in enumerate(('fail','fail','unknown','unknown','pass')):
            self.report(plan,state,start+n)
            self.act(plan,'run')
            item,=cycle(create(self.path).state.cfg,'harbor')
            items.append(item)
            self.assertEqual(self.run_due(plan),[item])
        self.assertEqual(len({i['evidence'] for i in items}),5)
        self.assertEqual(len({i['incident'] for i in items}),1)
        self.act(plan,'revoke')
        with patch('cyberengine.api.retention_cutoff',return_value=now()+1):
            self.assertEqual(self.request('custodian','expire',dict(enabled=True))['pruned'],0)
        self.assertEqual(self.case_links(plan),dict(report_events=5,gap_events=0,reused_reports=5,
                         passes_before_case=0,scheduler_updates=4))
        with txn(self.cfg,'harbor',False) as db:
            self.assertLessEqual(db.execute('SELECT count(*) FROM notice').fetchone()[0],1)
            self.assertEqual(db.execute('SELECT count(*) FROM event').fetchone()[0],5)

    def test_passive_staleness_replaces_missing_evidence_once(self):
        from scripts.passive_review import replay
        plan=self.enroll([('network-reporting','app')])
        gap,=self.run_due(plan)
        self.emit(base.ev('flow_ok','old',at=now()-601,peer='db'))
        stale,=self.run_due(plan)
        self.assertEqual((gap['reason'],stale['reason']),('missing','stale'))
        self.assertEqual(stale['incident'],gap['incident'])
        self.assertNotEqual(stale['evidence'],gap['evidence'])
        self.assertNotIn('signal_ref',stale)
        self.assertEqual(self.run_due(plan),[stale])
        self.act(plan,'revoke')
        history=replay(self.cfg,('harbor',plan,'network-reporting','app'),self.passive_head())
        self.assertEqual((history['unknown'],history['confirmed']),(3,0))

    def test_new_enrollment_cannot_inherit_missing_evidence(self):
        first=self.enroll()
        gap,=self.run_due(first)
        self.act(first,'revoke')
        second=self.enroll()
        newer,=self.run_due(second)
        self.assertEqual(newer['incident'],gap['incident'])
        self.assertNotEqual(newer['evidence'],gap['evidence'])
        self.assertEqual(self.run_due(second),[newer])

    def test_pass_before_case_and_repeated_reads_are_not_new_attachments(self):
        plan=self.enroll()
        at=now()-5
        for i,state in enumerate(('pass','fail','pass')):
            self.report(plan,state,at+i)
            latest=self.run_due(plan)
            self.assertEqual(self.run_due(plan),latest)
        with self.assertRaises(ValueError):
            self.case_links(plan)
        self.act(plan,'revoke')
        self.assertEqual(self.case_links(plan),dict(report_events=2,gap_events=0,reused_reports=3,
                         passes_before_case=1,scheduler_updates=1))

    def test_independent_case_replay_rejects_signed_wrong_evidence(self):
        from cyberengine import assessment
        plan=self.enroll()
        first,=self.run_due(plan)
        self.report(plan,'unknown')
        original=assessment.record
        def wrong(*args):
            result=original(*args)
            return result | dict(evidence=first['evidence'])
        with patch.object(assessment,'record',wrong):
            self.run_due(plan)
        self.act(plan,'revoke')
        with self.assertRaisesRegex(ValueError,'scheduled case history'):
            self.case_links(plan)

    def test_signed_projection_cannot_substitute_for_the_scheduler_attachment(self):
        from cyberengine.store import record_case_state
        plan=self.enroll()
        self.run_due(plan)
        self.report(plan,'fail')
        self.run_due(plan)
        self.act(plan,'revoke')
        self.assertEqual(self.case_links(plan)['scheduler_updates'],1)
        for sql in ("UPDATE review SET at=at+1","UPDATE review SET actor='harbor-owner'",
                    "DELETE FROM review","UPDATE control_case SET verdict='pass'",
                    "UPDATE control_case SET last_evidence='changed'"):
            with self.subTest(sql=sql), self.assertRaisesRegex(ValueError,'scheduled case history'):
                from scripts.case_history import open_case_history
                with txn(self.cfg,'harbor') as db:
                    self.assertEqual(db.execute(sql).rowcount,1)
                    record_case_state(db,self.cfg,'harbor','scheduler')
                    verify(db,self.cfg,'harbor')
                    open_case_history(db,('harbor',plan,'access-policy','app'))

    def test_failure_then_gap_then_correction(self):
        plan=self.enroll()
        at=now()
        for i,state in enumerate(('fail','unknown','pass')):
            self.report(plan,state,at-5+i)
        results=[self.run_due(plan)[0] for _ in range(3)]
        self.assertEqual([row['result'] for row in results],['fail','unknown','pass'])
        self.assertEqual(len({row['incident'] for row in results}),1)
        self.assertEqual(len({row['report_ref'] for row in results}),3)
        self.assertEqual(self.run_due(plan)[0]['evidence'],results[-1]['evidence'])

    def test_each_adverse_report_before_correction_has_its_own_generation(self):
        plan=self.enroll()
        at=now()-20
        states=['unknown','fail','pass','fail','fail','unknown','unknown','pass','pass']
        for n,result in enumerate(states):
            self.report(plan,result,at+n)
        for index in (0,1,3,4,5,6,8):
            row,=self.run_due(plan)
            report=dict(enrollment=plan,control='access-policy',asset='app',
                        result=states[index],observed_at=at+index)
            self.assertEqual((row['result'],row['observed_at'],row['report_ref']),
                             (states[index],at+index,digest(report)))
            with txn(self.cfg,'harbor',False) as db:
                verify(db,self.cfg,'harbor')
                pending,=db.execute('SELECT pending_failure FROM report').fetchone()
                self.assertEqual(pending,at+4 if index<4 else None)
        self.assertEqual(len(self.cases()),1)
        self.assertEqual(self.status()['generation'],7)

    def test_interrupted_cursor_and_maintenance_preserve_unread_failures(self):
        plan=self.enroll()
        at=now()
        for n,result in enumerate(['fail','unknown','fail','pass']):
            self.report(plan,result,at-10+n)
        self.assertEqual(self.run_due(plan)[0]['observed_at'],at-10)
        self.request('admin','maintenance',dict(source='identity',expires=at+70))
        self.assertEqual(self.run_due(plan)[0]['result'],'deferred')
        self.assertEqual(cycle(self.cfg,'harbor',lambda:at+80)[0]['observed_at'],at-9)
        with patch('cyberengine.assessment.record_plans',side_effect=RuntimeError('before commit')):
            with self.assertRaises(RuntimeError):
                cycle(self.cfg,'harbor',lambda:at+82)
        cfg=create(self.path).state.cfg
        with txn(cfg,'harbor',False) as db:
            verify(db,cfg,'harbor')
            self.assertEqual(db.execute('SELECT pending_failure FROM report').fetchone()[0],at-8)
        self.assertEqual(cycle(cfg,'harbor',lambda:at+82)[0]['observed_at'],at-8)
        self.assertEqual(cycle(cfg,'harbor',lambda:at+84)[0]['observed_at'],at-7)
        self.assertEqual(self.status()['generation'],5)

    def test_stale_failure_does_not_consume_newer_adverse_reports(self):
        plan=self.enroll()
        at=now()
        for stamp,result in [(at-960,'fail'),(at-5,'unknown'),(at-4,'fail'),(at-3,'pass')]:
            self.report(plan,result,stamp)
        rows=[self.run_due(plan)[0] for _ in range(4)]
        self.assertEqual([(row['result'],row['reason']) for row in rows],
            [('unknown','stale'),('unknown','reported'),('fail','reported'),('pass','reported')])

    def test_shared_host_control_keeps_independent_asset_cursors(self):
        plan=self.enroll([('host-configuration','app'),('host-configuration','db')])
        at=now()-12
        for asset,states in [('app',['unknown','fail','pass']),('db',['fail','pass','pass'])]:
            for n,state in enumerate(states):
                self.request('runtime','assessment-report',dict(enrollment=plan,
                    asset=asset,control='host-configuration',observed_at=at+n,result=state))
        for expected in [dict(app=('unknown',0),db=('fail',0)),
                         dict(app=('fail',1),db=('pass',2)),
                         dict(app=('pass',2),db=('pass',2))]:
            results=self.run_due(plan)
            self.assertEqual({row['asset']:(row['result'],row['observed_at']-at)
                              for row in results},expected)
        self.assertEqual(len({row['incident'] for row in results}),2)

    def test_revoke_mid_backlog_keeps_new_plan_separate(self):
        old=self.enroll()
        at=now()-6
        for n,result in enumerate(['unknown','fail','pass']):
            self.report(old,result,at+n)
        self.assertEqual(self.run_due(old)[0]['result'],'unknown')
        self.act(old,'revoke')
        new=self.enroll()
        self.report(new,'pass',at+2)
        self.assertEqual(self.run_due(new)[0]['result'],'pass')
        self.report(old,'pass',at+3,code=404)
        with txn(self.cfg,'harbor',False) as db:
            verify(db,self.cfg,'harbor')
            self.assertEqual(dict(db.execute('SELECT plan,pending_failure FROM report')),
                             {old:at+1,new:None})

    def test_signed_result_must_reference_its_actual_observation(self):
        from cyberengine.assessment import record
        plan=self.enroll()
        self.report(plan,'pass',now()-2)
        def mismatch(*args):
            return record(*args)|{'report_ref':digest('different report')}
        with patch('cyberengine.assessment.record',side_effect=mismatch):
            self.run_due(plan)
        with self.assertRaisesRegex(ValueError,'unbound assessment report'):
            with txn(self.cfg,'harbor',False) as db:
                verify(db,self.cfg,'harbor')
        self.request('identity','assessment-grant',code=503)

    def test_backlog_and_read_only_views_cannot_authorize_old_closure(self):
        plan,at,prior,decide=self.verified_report()
        for n,result in enumerate(['unknown','fail','unknown','pass'],2):
            self.report(plan,result,at+n)
        for n in range(2,6):
            for _ in range(2):
                view=self.request('reviewer','assessment-overview')
                self.assertEqual(view['counts']['pass'],0)
                decide('owner','close',prior,409)
            row,=self.run_due(plan)
            self.assertEqual(row['observed_at'],at+n)
        decide('owner','close',row,403)
        decide('reviewer','verify',row)
        self.assertEqual(decide('owner','close',row)['state'],'closed')

    def verified_report(self):
        plan=self.enroll()
        at=now()-10
        self.report(plan,'fail',at)
        first=self.run_due(plan)[0]
        def decide(who,action,row,code=200):
            return self.request(who,'decision',dict(case=first['incident'],action=action,
                                basis='policy',evidence=row['evidence']),code)
        decide('analyst','ack',first)
        self.report(plan,'pass',at+1)
        row=self.run_due(plan)[0]
        decide('reviewer','verify',row)
        return plan,at,row,decide

    def test_new_pass_supersedes_proof_immediately_and_requires_reverification(self):
        plan,at,prior,decide=self.verified_report()
        self.assertTrue(self.report(plan,'pass',at+1)['duplicate'])
        self.assertEqual(self.run_due(plan)[0]['evidence'],prior['evidence'])
        self.assertEqual(self.cases()[0]['state'],'verified')
        self.report(plan,'pass',at+2)
        decide('owner','close',prior,409)
        current=self.run_due(plan)[0]
        self.assertNotEqual(current['evidence'],prior['evidence'])
        self.assertEqual(self.cases()[0]['state'],'acknowledged')
        decide('reviewer','verify',prior,409)
        decide('owner','close',current,403)
        decide('reviewer','verify',current)
        self.assertEqual(decide('owner','close',current)['state'],'closed')

    def test_edited_review_cannot_support_closure(self):
        _,_,row,decide=self.verified_report()
        with txn(self.cfg,'harbor') as db:
            db.execute("""UPDATE review SET body=json_set(body,'$.basis','telemetry')
                          WHERE incident=? AND json_extract(body,'$.action')='verify'""",(row['incident'],))
        decide('owner','close',row,503)

    def test_missing_review_cannot_support_closure(self):
        _,_,row,decide=self.verified_report()
        with txn(self.cfg,'harbor') as db:
            removed=db.execute("DELETE FROM review WHERE incident=? AND json_extract(body,'$.action')='verify'",
                               (row['incident'],))
            self.assertEqual(removed.rowcount,1)
        decide('owner','close',row,503)

    def test_competing_workers_keep_tenant_gap_cursors_separate(self):
        a=self.enroll()
        b=self.enroll(tenant='summit')
        at=now()
        self.report(a,'unknown',at-3)
        self.report(a,'pass',at-2)
        self.report(b,'pass',at-2,t='summit')
        fresh_cfg=create(self.path).state.cfg

        def tick(tenant):
            return cycle(fresh_cfg,tenant,lambda: at+10)

        with concurrent.futures.ThreadPoolExecutor(3) as pool:
            left,right,other=pool.map(tick,['harbor','harbor','summit'])
        self.assertEqual(sum(r is not None for r in (left,right)),1)
        gap,=left or right
        self.assertEqual(gap['result'],'unknown')
        self.assertEqual(other[0]['result'],'pass')
        self.assertIsNone(other[0]['incident'])
        recovered,=cycle(fresh_cfg,'harbor',lambda:at+12)
        self.assertEqual((recovered['result'],recovered['incident']),('pass',gap['incident']))
        self.assertNotEqual(recovered['report_ref'],other[0]['report_ref'])
        self.assertIsNone(cycle(fresh_cfg,'summit',lambda:at+12))
        self.assertEqual(self.cases('summit'),[])

    def test_verification_rejects_unbound_query_fields(self):
        plan=self.enroll()
        at=now()
        self.report(plan,'fail',at-3)
        first=self.run_due(plan)[0]
        self.request('analyst','decision',dict(case=first['incident'],action='ack',
                    evidence=first['evidence'],basis='policy'))
        self.report(plan,'pass',at-2)
        row=self.run_due(plan)[0]
        body=dict(case=row['incident'],action='verify',basis='policy',evidence=row['evidence'])
        self.request('reviewer','decision?asset=app',body,422)
        self.assertEqual(self.cases()[0]['state'],'acknowledged')
        self.assertEqual(self.request('reviewer','decision',body)['state'],'verified')

    def test_backlog_metrics_before_first_cycle_and_after_restart(self):
        plan = self.enroll()
        at = now()-12
        for i, result in enumerate(('pass','unknown','fail','pass','pass')):
            self.report(plan,result,at+i)
        self.assertTrue(self.report(plan,'pass',at+4)['duplicate'])
        self.assertEqual(self.status('summit')['pending_bindings'],0)
        for remaining, expected in [(2,'unknown'),(1,'fail'),(0,'pass')]:
            fresh = create(self.path).state.cfg
            with txn(fresh,'harbor',False) as db:
                anchor = verify(db,fresh,'harbor')
            replayed = review(fresh,('harbor',plan,'access-policy','app'),anchor)
            self.assertEqual(replayed['outstanding_adverse'],remaining)
            for _ in range(2):
                state = self.status()
                self.assertEqual((state['pending_bindings'],state['pending_adverse']),(1,remaining))
                metrics = self.request('analyst','assessment-metrics')
                self.assertIn('cyberengine_assessment_pending_bindings 1',metrics)
                self.assertIn('cyberengine_assessment_pending_adverse '+str(remaining),metrics)
                self.assertNotIn(plan,metrics)
            self.act(plan,'run')
            row, = cycle(fresh,'harbor')
            self.assertEqual(row['result'],expected)
        self.assertEqual(self.status()['pending_bindings'],0)
        self.assertEqual(self.status()['generation'],3)

    def test_replacement_suppresses_pass_until_evaluated_without_erasing_history(self):
        plan, at, old, decide = self.verified_report()
        self.cfg['_scheduler']['harbor'] = dict(checked=now(),retry_after=None)
        metrics = lambda: self.request('analyst','assessment-metrics')
        self.assertIn('cyberengine_assessment_current 1',metrics())
        self.report(plan,'pass',at+2)
        row, = self.status()['results']
        self.assertEqual((row['result'],row['reason'],row['evidence']),
                         ('unknown','awaiting_evaluation',None))
        self.assertNotIn('report_ref',row)
        self.assertIn('cyberengine_assessment_current 0',metrics())
        self.assertIn('result="pass"} 0',metrics())
        self.assertEqual(self.request('reviewer','assessment-history')[0]['results'],[old])
        decide('owner','close',old,409)
        updated, = self.run_due(plan)
        self.assertIn('cyberengine_assessment_current 1',metrics())
        self.assertEqual(self.status()['results'],[updated])

    def test_pending_controls_are_bound_to_asset_and_active_plan(self):
        plan = self.enroll([('host-configuration','app'),('host-configuration','db')])
        at = now()-10
        def send(asset, stamp, result):
            self.request('runtime','assessment-report',dict(enrollment=plan,
                control='host-configuration',asset=asset,observed_at=stamp,result=result))
        for asset in ('app','db'):
            send(asset,at,'pass')
        self.run_due(plan)
        send('app',at+1,'fail')
        send('app',at+2,'unknown')
        state = self.status()
        self.assertEqual((state['pending_bindings'],state['pending_adverse']),(1,2))
        self.assertEqual({r['asset']:r['result'] for r in state['results']},
                         {'app':'unknown','db':'pass'})
        send('db',at+1,'fail')
        self.assertEqual(self.status()['pending_bindings'],2)
        self.act(plan,'pause')
        self.assertEqual(self.status()['pending_bindings'],0)
        self.act(plan,'resume')
        self.assertEqual(self.status()['pending_adverse'],3)
        self.act(plan,'revoke')
        self.assertTrue(all(r['result']=='unknown' for r in self.status()['results']))
        self.enroll()
        self.assertEqual(self.status()['pending_adverse'],0)

    def test_maintenance_keeps_cursor_and_requires_completed_reassessment(self):
        plan, at, old, decide = self.verified_report()
        end = now()+30
        self.request('admin','maintenance',dict(source='identity',expires=end))
        self.assertEqual(self.status()['results'][0]['result'],'deferred')
        self.assertEqual(self.run_due(plan)[0]['result'],'deferred')
        self.assertEqual(self.status()['pending_bindings'],0)
        with patch('cyberengine.engine.now',return_value=end+1):
            decide('owner','close',old,409)
        self.report(plan,'unknown',at+2)
        self.report(plan,'pass',at+3)
        self.run_due(plan)
        self.assertEqual(self.status()['pending_adverse'],1)
        self.assertEqual(cycle(self.cfg,'harbor',lambda:end+50)[0]['result'],'unknown')
        self.assertEqual(self.status()['pending_adverse'],0)
        self.assertEqual(self.status()['pending_bindings'],1)

    def test_overdue_generation_cannot_clear_verified_case_by_requesting_a_run(self):
        plan, _, old, decide = self.verified_report()
        stamp = self.status()['due']+1
        with patch('cyberengine.api.now',return_value=stamp), patch('cyberengine.engine.now',return_value=stamp):
            for _ in range(2):
                self.assertEqual(self.status()['results'][0]['reason'],'overdue_evaluation')
                overview = self.request('analyst','assessment-overview')
                self.assertEqual(overview['checks'][0]['reason'],'overdue_evaluation')
                decide('owner','close',old,409)
                self.act(plan,'run')
            self.assertEqual(cycle(self.cfg,'harbor',lambda:stamp)[0]['result'],'pass')
            self.assertEqual(decide('owner','close',old)['state'],'closed')

    def prepare_signal_review(self):
        plan = self.enroll([('network-reporting','app')])
        missing = self.run_due(plan)[0]
        self.signal_step('analyst','ack',missing)
        at = now()-10
        self.emit(base.ev('flow_ok','first',at=at,peer='db'))
        proof = self.run_due(plan)[0]
        self.signal_step('reviewer','verify',proof)
        return plan, at, proof

    def signal_step(self, role, action, proof, code=200):
        return self.request(role,'decision',dict(case=proof['incident'],action=action,
                            evidence=proof['evidence'],basis='telemetry'),code)

    def test_equal_time_signal_invalidates_pass_before_reassessment(self):
        plan, at, proof = self.prepare_signal_review()
        self.emit(base.ev('flow_ok','second',at=at,peer='db'))
        status = self.status()
        row, = status['results']
        self.assertEqual((row['result'],row['reason']),('unknown','awaiting_evaluation'))
        self.assertNotIn('signal_ref',row)
        self.assertIsNone(row['evidence'])
        self.assertEqual((status['pending_bindings'],status['pending_adverse']),(0,0))
        self.assertEqual(self.request('analyst','assessment-overview')['coverage_percent'],0)
        self.signal_step('owner','close',proof,409)
        self.assertEqual(self.request('analyst','assessment-history')[0]['results'][0],proof)

    def test_newer_signal_needs_new_verification_after_reassessment(self):
        plan, at, proof = self.prepare_signal_review()
        self.emit(base.ev('flow_ok','next',at=at+1,peer='db'))
        fresh = self.run_due(plan)[0]
        self.assertNotEqual(fresh['evidence'],proof['evidence'])
        self.assertNotEqual(fresh['signal_ref'],proof['signal_ref'])
        self.assertEqual(self.cases()[0]['state'],'acknowledged')
        self.signal_step('owner','close',proof,409)
        self.signal_step('owner','close',fresh,403)
        self.signal_step('reviewer','verify',fresh)
        self.assertEqual(self.signal_step('owner','close',fresh)['state'],'closed')

    def test_unchanged_signal_keeps_review_across_restart(self):
        plan, at, proof = self.prepare_signal_review()
        self.emit(base.ev('flow_ok','older',at=at-1,peer='db'))
        self.emit(base.ev('flow_ok','elsewhere',asset='web',at=at,peer='app'))
        self.emit(base.ev('flow_ok','second-tenant',at=at,peer='db'),t='summit')
        self.emit(base.ev('inventory','other-source',at=at))
        self.act(plan,'run')
        self.assertEqual(cycle(create(self.path).state.cfg,'harbor'),[proof])
        self.assertEqual(self.signal_step('owner','close',proof)['state'],'closed')

    def test_tied_events_use_all_witnesses_in_stable_order(self):
        import hashlib
        from cyberengine.store import canonical
        plan = self.enroll([('network-reporting','app')])
        at = now()-2
        events = [base.ev('flow_ok',str(i),at=at,peer='db') for i in range(12)]
        events.sort(key=lambda e:e['uid'],reverse=True)
        self.request('network','events',dict(events=events))
        row, = self.run_due(plan)
        header = ['passive-signal-v1',plan,'network-reporting','network','app',at]
        with txn(self.cfg,'harbor',False) as db:
            values = [list(r) for r in db.execute(
                'SELECT uid,hash,kind,received FROM event ORDER BY uid')]
        self.assertEqual(len(values),12)
        encoded = ''.join(canonical(part)+'\n' for part in [header,*values])
        self.assertEqual(row['signal_ref'],hashlib.sha256(encoded.encode()).hexdigest())
        self.assertNotIn('report_ref',row)
        self.assertNotIn(events[0]['uid'],json.dumps(row))
        self.assertEqual(self.run_due(plan),[row])

    def test_reenrollment_has_distinct_signal_reference(self):
        plan, at, prior = self.prepare_signal_review()
        self.act(plan,'revoke')
        self.assertNotIn('signal_ref',self.status()['results'][0])
        next_plan = self.enroll([('network-reporting','app')])
        fresh, = self.run_due(next_plan)
        self.assertEqual(fresh['observed_at'],at)
        self.assertNotEqual(fresh['signal_ref'],prior['signal_ref'])
        self.signal_step('owner','close',prior,409)

    def test_all_passive_controls_withhold_tied_replacements(self):
        at = now()-2
        sources = [('flow_ok','app',dict(peer='db')),('export_ok','db',dict(count=1)),
                   ('edge_alert','web',{}),('share_change','backup',{})]
        pairs = [(key,r['assets'][0]) for key,r in POLICIES.items() if r['profile']=='heartbeat']
        plan = self.enroll(pairs)
        def deliver(n):
            for kind,asset,fields in sources:
                self.emit(base.ev(kind,kind+str(n),asset=asset,at=at,**fields))
        deliver(1)
        first = self.run_due(plan)
        self.assertEqual([r['result'] for r in first],['pass']*4)
        deliver(2)
        self.assertEqual([r['reason'] for r in self.status()['results']],['awaiting_evaluation']*4)
        second = self.run_due(plan)
        self.assertEqual(len({r['signal_ref'] for r in first+second}),8)

    def test_maintenance_and_staleness_withhold_signal_reference(self):
        plan, at, proof = self.prepare_signal_review()
        self.request('admin','maintenance',dict(source='network',expires=now()+60))
        self.assertNotIn('signal_ref',self.status()['results'][0])
        self.assertNotIn('signal_ref',self.run_due(plan)[0])
        stale, = cycle(self.cfg,'harbor',lambda:at+601)
        self.assertEqual((stale['result'],stale['reason']),('unknown','stale'))
        self.assertNotIn('signal_ref',stale)
        self.signal_step('owner','close',proof,409)

    def test_new_heartbeat_waits_for_evaluation_without_creating_report_backlog(self):
        plan = self.enroll([('network-reporting','app')])
        self.emit(base.ev('flow_ok','first',at=now()-3,asset='app',peer='db'))
        self.assertEqual(self.run_due(plan)[0]['result'],'pass')
        self.emit(base.ev('flow_ok','second',asset='app',peer='db'))
        state = self.status()
        self.assertEqual(state['results'][0]['reason'],'awaiting_evaluation')
        self.assertEqual(state['pending_bindings'],0)
        self.assertEqual(self.run_due(plan)[0]['result'],'pass')

    def test_four_export_profiles_replace_passes_without_crossing_tenants(self):
        # Synthetic projections only. No native provider runs in this test.
        from tests.test_exports import exports
        def reports(stamp, clean):
            batch = exports(stamp)
            batch['host-configuration'] = fixtures(stamp)['host-configuration']
            if clean:
                batch['restore-report'][1]['status'].update(phase='Completed',errors=0)
                batch['misp-attribute'][1]['Attribute']['deleted'] = False
            else:
                batch['indicator-lifetime'][1]['revoked'] = True
                batch['host-configuration'][1]['data']['sca']['check']['result'] = 'failed'
            return batch

        at = now()-15
        plan = self.enroll([(key, value[0]) for key, value in reports(at,True).items()])
        def submit(stamp, clean):
            for control, (asset, raw) in reports(stamp,clean).items():
                row = project(control,asset,raw,stamp,plan)
                self.request(POLICIES[control]['source'],'assessment-report',row)
        submit(at,True)
        self.assertEqual([r['result'] for r in self.run_due(plan)],['pass']*4)
        submit(at+1,False)
        submit(at+2,True)
        status = self.status()
        self.assertEqual((status['pending_bindings'], status['pending_adverse']),(4,4))
        self.assertEqual([r['result'] for r in status['results']],['unknown']*4)
        self.assertFalse(any(r.get('report_ref') for r in status['results']))
        self.assertEqual(self.status('summit')['pending_adverse'],0)
        self.assertEqual(sorted(r['result'] for r in self.run_due(plan)),['fail']*3+['unknown'])
        state = self.status()
        self.assertEqual((state['pending_bindings'],state['pending_adverse']),(4,0))
        self.assertEqual([r['result'] for r in self.run_due(plan)],['pass']*4)
        self.assertEqual(self.status()['pending_bindings'],0)
        self.assertEqual(self.request('reviewer','assessment-overview')['awaiting_review'],4)
        self.assertEqual(self.cases('summit'),[])

    def passive_head(self):
        with txn(self.cfg,'harbor',False) as db:
            return verify(db,self.cfg,'harbor')

    def test_passive_replay_uses_commit_order_through_withdrawal(self):
        from scripts.passive_review import replay as history
        plan,stamp,_=self.prepare_signal_review()
        binding=('harbor',plan,'network-reporting','app')
        prior=self.passive_head()
        self.emit(base.ev('flow_ok','tied',at=stamp,peer='db'))
        self.emit(base.ev('flow_ok','other',at=stamp,asset='web',peer='app'))
        self.emit(base.ev('flow_ok','late',at=stamp-1,peer='db'))
        self.run_due(plan)
        self.run_due(plan)
        self.act(plan,'revoke')
        self.emit(base.ev('flow_ok','after',at=stamp,peer='db'))
        head=self.passive_head()
        self.assertEqual(history(self.cfg,binding,head),
            dict(evaluations=4,confirmed=3,unknown=1,deferred=0,tied_evaluations=2))
        self.assertEqual(head,self.passive_head())
        for key,anchor in [(binding,prior),(('summit',*binding[1:]),head),
                           (binding[:-1]+('web',),head),(('harbor','wrong',*binding[2:]),head)]:
            with self.subTest(key=key),self.assertRaises(RuntimeError):
                history(self.cfg,key,anchor)

    def test_passive_replay_separates_maintenance_and_stale(self):
        from scripts.passive_review import replay as history
        plan,stamp,_=self.prepare_signal_review()
        self.request('admin','maintenance',dict(source='network',expires=now()+60))
        self.run_due(plan)
        cycle(self.cfg,'harbor',lambda:stamp+601)
        self.assertEqual(history(self.cfg,('harbor',plan,'network-reporting','app'),self.passive_head()),
            dict(evaluations=4,confirmed=1,unknown=2,deferred=1,tied_evaluations=0))

    def passive_receipt(self):
        from scripts.anchor import seal,Ed25519PrivateKey
        signer=Ed25519PrivateKey.generate()
        receipt=seal(self.cfg,'harbor',signer)
        return receipt,signer.public_key(),digest(receipt)

    def retire_fixture(self,count):
        # Advance only the retention cutoff in the disposable store.
        with patch('cyberengine.api.retention_cutoff',return_value=now()+10):
            self.assertEqual(self.request('custodian','expire',dict(enabled=True))['pruned'],count)

    def test_retirement_distinguishes_missing_unknown_and_new_evidence(self):
        from scripts.passive_review import retention_review,replay as strict
        plan=self.enroll([('network-reporting','app')])
        binding=('harbor',plan,'network-reporting','app')
        self.run_due(plan)
        self.emit(base.ev('flow_ok','old',at=now()-4,peer='db'))
        self.run_due(plan)
        self.run_due(plan)
        self.retire_fixture(1)
        self.run_due(plan)
        stamp=now()-1
        for label in ('fresh','tied'):
            self.emit(base.ev('flow_ok',label,at=stamp,peer='db'))
        self.run_due(plan)
        self.act(plan,'revoke')
        cfg=create(self.path).state.cfg
        head=self.passive_head()
        with self.assertRaisesRegex(RuntimeError,'incomplete passive source retention'):
            strict(cfg,binding,head)
        self.assertEqual(retention_review(cfg,binding,*self.passive_receipt()),
            dict(evaluations=5,unknown=2,deferred=0,confirmed=1,tied_evaluations=1,
                 unverified=2,unverified_ranges=[[2,3]],customer_acceptance='pending'))
        self.assertEqual(head,self.passive_head())
        self.assertEqual(self.status()['state'],'revoked')

    def test_retirement_ledger_occurrences_are_distinct_even_for_identical_digest(self):
        from scripts.passive_review import retention_review
        plan=self.enroll([('network-reporting','app')])
        binding=('harbor',plan,'network-reporting','app')
        stamp=now()-2
        event=base.ev('flow_ok','reused',at=stamp,peer='db')
        for i in range(3):
            with patch('cyberengine.engine.now',return_value=stamp):
                self.emit(event)
            self.run_due(plan)
            if i<2:
                self.retire_fixture(1)
                self.run_due(plan)
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(tuple(db.execute("""SELECT count(*),count(DISTINCT ref)
                FROM audit WHERE verb='retire_event'""").fetchone()),(2,1))
        result=retention_review(self.cfg,binding,*self.passive_receipt())
        self.assertEqual((result['unverified_ranges'],result['unknown'],result['confirmed']),
                         ([[1,1],[3,3]],2,1))

    def test_retirement_does_not_credit_unseen_asset_or_hide_maintenance(self):
        from scripts.passive_review import retention_review
        plan=self.enroll([('network-reporting','app')])
        binding=('harbor',plan,'network-reporting','app')
        self.emit(base.ev('flow_ok','peer',asset='web',at=now()-2,peer='app'))
        self.run_due(plan)
        self.request('admin','maintenance',dict(source='network',expires=now()+90))
        self.run_due(plan)
        self.retire_fixture(1)
        cycle(self.cfg,'harbor',lambda:now()+120)
        result=retention_review(self.cfg,binding,*self.passive_receipt())
        self.assertEqual(result,dict(evaluations=3,unknown=1,deferred=1,confirmed=0,
            tied_evaluations=0,unverified=1,unverified_ranges=[[1,1]],customer_acceptance='pending'))

    def test_retirement_review_requires_current_checkpoint_and_correct_binding(self):
        from scripts.passive_review import retention_review
        from cryptography.exceptions import InvalidSignature
        plan=self.enroll([('network-reporting','app')])
        binding=('harbor',plan,'network-reporting','app')
        prior=self.passive_receipt()
        self.run_due(plan)
        receipt,key,pin=self.passive_receipt()
        with self.assertRaisesRegex(RuntimeError,'behind ledger'):
            retention_review(self.cfg,binding,*prior)
        with self.assertRaises(InvalidSignature):
            retention_review(self.cfg,binding,receipt,prior[1],pin)
        with self.assertRaises(ValueError):
            retention_review(self.cfg,binding,receipt,key,prior[2])
        for wrong in [('summit',*binding[1:]),(*binding[:3],'web'),('harbor','other',*binding[2:])]:
            with self.subTest(wrong=wrong),self.assertRaises((RuntimeError,ValueError)):
                retention_review(self.cfg,wrong,receipt,key,pin)
        self.assertEqual(retention_review(self.cfg,binding,receipt,key,pin)['unverified'],0)

    def test_retirement_waits_for_last_overlapping_record(self):
        from scripts.passive_review import retention_review
        plan=self.enroll([('network-reporting','app')])
        binding=('harbor',plan,'network-reporting','app')
        stamp=now()-10
        for offset in (0,1):
            with patch('cyberengine.engine.now',return_value=stamp+offset):
                self.emit(base.ev('flow_ok',str(offset),at=stamp,peer='db'))
            self.run_due(plan)
        with patch('cyberengine.api.retention_cutoff',return_value=stamp+1):
            self.assertEqual(self.request('custodian','expire',dict(enabled=True))['pruned'],1)
        self.run_due(plan)
        self.retire_fixture(1)
        self.run_due(plan)
        result=retention_review(self.cfg,binding,*self.passive_receipt())
        self.assertEqual(result,dict(evaluations=4,unknown=1,deferred=0,confirmed=0,
            tied_evaluations=0,unverified=3,unverified_ranges=[[1,3]],customer_acceptance='pending'))

    def test_retirement_refuses_new_commit_between_checkpoint_and_replay(self):
        from scripts import passive_review
        plan=self.enroll([('network-reporting','app')])
        binding=('harbor',plan,'network-reporting','app')
        original=passive_review.anchor.review
        def interleave(*args):
            position=original(*args)
            self.act(plan,'revoke')
            return position
        with patch.object(passive_review.anchor,'review',interleave):
            with self.assertRaisesRegex(RuntimeError,'unconfirmed passive history'):
                passive_review.retention_review(self.cfg,binding,*self.passive_receipt())
        self.assertEqual(self.status()['state'],'revoked')

    def test_retirement_cli_reports_incomplete_without_event_content(self):
        from scripts import passive_review
        from io import StringIO
        import tempfile
        plan=self.enroll([('network-reporting','app')])
        self.emit(base.ev('flow_ok','private',at=now()-1,peer='db'))
        self.run_due(plan)
        for code in (0,2):
            if code:
                self.retire_fixture(1)
            receipt,key,pin=self.passive_receipt()
            with tempfile.TemporaryDirectory() as root:
                pub=Path(root)/'public'
                packet=Path(root)/'receipt'
                pub.write_bytes(key.public_bytes_raw())
                pub.chmod(0o600)
                passive_review.anchor.save(packet,receipt)
                args=['review',str(self.path),'harbor',plan,'network-reporting','app',
                      str(pub),str(packet),'--expected',pin]
                with patch('sys.argv',args),patch('sys.stdout',new_callable=StringIO) as out:
                    self.assertEqual(passive_review.main(),code)
                result=json.loads(out.getvalue())
                self.assertEqual(result['unverified'],int(code!=0))
                self.assertEqual(result['confirmed'],int(code==0))
                for private in (plan,pin,'harbor',digest('private')):
                    self.assertNotIn(private,out.getvalue())

    def test_passive_replay_requires_complete_retention(self):
        from scripts.passive_review import replay as history
        plan=self.enroll([('network-reporting','app')])
        self.emit(base.ev('flow_ok','prune',at=now()-1,peer='db'))
        self.run_due(plan)
        with patch('cyberengine.api.retention_cutoff',return_value=now()+1):
            self.assertEqual(self.request('custodian','expire',dict(enabled=True))['pruned'],1)
        with self.assertRaisesRegex(RuntimeError,'incomplete passive source retention'):
            history(self.cfg,('harbor',plan,'network-reporting','app'),self.passive_head())

    def test_passive_replay_rejects_completed_report_binding(self):
        from scripts.passive_review import replay as history
        plan=self.enroll()
        with self.assertRaisesRegex(RuntimeError,'passive control required'):
            history(self.cfg,('harbor',plan,'access-policy','app'),self.passive_head())

    def test_provider_first_pass_updates_the_original_missing_case(self):
        from scripts.providers import check_gap
        plan=self.enroll()
        gap,=self.run_due(plan)
        self.report(plan,'pass')
        corrected,=self.run_due(plan)
        check_gap(gap,corrected)
        case,=self.cases()
        self.assertEqual((case['id'],case['state']),(gap['incident'],'open'))
        for change in [dict(incident=digest('other')),dict(asset='web'),dict(control='other'),
                       dict(evidence=None),dict(evidence=gap['evidence']),dict(report_ref=None),
                       dict(result='unknown'),dict(reason='stale')]:
            with self.subTest(change=change),self.assertRaises(RuntimeError):
                check_gap(gap,corrected|change)
        for change in [dict(reason='stale'),dict(result='pass'),dict(observed_at=now()),
                       dict(report_ref=digest('prior')),dict(evidence=None)]:
            with self.subTest(change=change),self.assertRaises(RuntimeError):
                check_gap(gap|change,corrected)

    def audit_position(self):
        with txn(self.cfg, 'harbor', False) as db:
            return verify(db, self.cfg, 'harbor')

    def late_generation(self, start, end):
        from cyberengine import assessment
        from fastapi import HTTPException
        write = assessment.record_plans
        clock = start
        before = self.audit_position()

        def delay(*args):
            nonlocal clock
            write(*args)
            clock = end

        with patch.object(assessment, 'record_plans', side_effect=delay) as hook:
            with self.assertRaises(HTTPException) as rejected:
                cycle(self.cfg, 'harbor', lambda: clock)
            self.assertEqual(rejected.exception.status_code, 409)
            hook.assert_called_once()
        self.assertEqual(self.audit_position(), before)
        self.assertEqual(self.request('analyst', 'assessment-history'), [])
        self.assertEqual(self.cases(), [])
        return cycle(self.cfg, 'harbor', lambda: end)

    def test_aging_queued_failure_retries_as_stale_before_newer_pass(self):
        plan = self.enroll()
        seen = now() - 890
        self.report(plan, 'fail', seen)
        self.report(plan, 'pass', seen + 100)
        self.act(plan, 'run')
        item, = self.late_generation(seen + 900, seen + 901)
        self.assertEqual((item['result'], item['reason'], item['observed_at']),
                         ('unknown', 'stale', seen))
        self.assertIn('report_ref', item)
        self.assertEqual(self.status()['pending_bindings'], 1)
        newer, = cycle(self.cfg, 'harbor', lambda: seen + 903)
        self.assertEqual((newer['result'], newer['observed_at']), ('pass', seen + 100))
        self.assertEqual(newer['incident'], item['incident'])
        self.assertEqual(self.status()['generation'], 2)

    def test_pass_at_exact_freshness_limit_and_stale_next_tick(self):
        plan = self.enroll()
        seen = now() - 890
        self.report(plan, 'pass', seen)
        self.act(plan, 'run')
        self.assertEqual(cycle(self.cfg, 'harbor', lambda: seen+900)[0]['result'], 'pass')
        self.act(plan, 'run')
        item, = cycle(self.cfg, 'harbor', lambda: seen+901)
        self.assertEqual((item['result'], item['reason']), ('unknown', 'stale'))

    def test_heartbeat_expiry_rolls_back_all_bindings_and_case_effects(self):
        plan = self.enroll([('access-policy', 'app'), ('network-reporting', 'app')])
        self.report(plan)
        seen = now() - 590
        self.emit(base.ev('flow_ok', at=seen, peer='db'))
        self.act(plan, 'run')
        failed, signal = self.late_generation(seen + 600, seen + 601)
        self.assertEqual(failed['result'], 'fail')
        self.assertEqual((signal['result'], signal['reason']), ('unknown', 'stale'))
        self.assertNotIn('signal_ref', signal)
        self.assertEqual(len(self.cases()), 2)

    def test_future_heartbeat_is_bound_only_after_eligibility(self):
        plan = self.enroll([('network-reporting','app')])
        seen = now()+12
        self.emit(base.ev('flow_ok', at=seen, peer='db'))
        self.act(plan, 'run')
        item, = self.late_generation(seen-1, seen)
        self.assertEqual((item['result'], item['observed_at']), ('pass', seen))
        self.assertIn('signal_ref', item)
        self.assertEqual(self.cases(), [])

    def test_maintenance_end_during_receipt_retries_pending_failure(self):
        plan = self.enroll()
        self.report(plan)
        end = now()+30
        self.request('admin', 'maintenance', dict(source='identity', expires=end))
        self.act(plan, 'run')
        item, = self.late_generation(end-1, end)
        self.assertEqual((item['result'], item['reason']), ('fail', 'reported'))
        self.assertEqual(self.status()['generation'], 1)

    def test_owner_close_rolls_back_when_review_becomes_overdue_during_audit(self):
        from cyberengine import api
        _, _, proof, decide = self.verified_report()
        due = self.status()['due']
        before = self.audit_position()
        write = api.audit
        with patch.object(api, 'now', return_value=now()) as clock:
            def delay(*args):
                tag = write(*args)
                clock.return_value = due+1
                return tag
            with patch.object(api, 'audit', side_effect=delay):
                decide('owner', 'close', proof, 409)
        self.assertEqual(self.audit_position(), before)
        self.assertEqual(self.cases()[0]['state'], 'verified')
        self.assertEqual(decide('owner', 'close', proof)['state'], 'closed')
