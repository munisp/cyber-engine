"""Assessment contract and scheduling acceptance tests with disposable synthetic tenants."""
import concurrent.futures
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from cyberengine.api import create
from cyberengine.assessment import cycle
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
        self.request('identity','assessment-grant',code=403)
        cycle(self.cfg,'harbor')
        self.assertEqual(self.status()['state'],'scope_changed')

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
        f.write_text(json.dumps(dict(tenant='summit',control='access-policy',asset='app',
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
            return httpx.Response(200,json={'tenant':'harbor','data':{
                'enrollment':a,'bindings':[['access-policy','app']]}})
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
