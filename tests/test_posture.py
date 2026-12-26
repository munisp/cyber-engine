"""Synthetic, previously generated extracts. No producer or target is contacted."""
import json
import unittest

from cyberengine.assessment import cycle
from cyberengine.reports import POLICIES,project
from cyberengine.store import digest,now,txn,verify
from tests import test_service as base
from tests.test_exports import utc


def examples(at):
    package = dict(PkgName='REDACT',InstalledVersion='REDACT',VulnerabilityID='REDACT',Severity='HIGH')
    return {
        'dependency-review':dict(critical=0,high=0,medium=0,low=0,unassigned=0,components=1,vulnerabilities=0),
        'image-inventory':dict(SchemaVersion=2,CreatedAt=utc(at),Results=[
            dict(Class='os-pkgs',Target='REDACT',Vulnerabilities=[package,package])]),
        'package-review':dict(descriptor=dict(name='grype'),matches=[
            dict(artifact=dict(id='REDACT'),vulnerability=dict(id='REDACT',severity='Low'))]),
        'infrastructure-review':dict(summary=dict(failed=0,passed=1,skipped=0,parsing_errors=0),
            results=dict(failed_checks=[],passed_checks=[{}],skipped_checks=[])),
        'cloud-controls':[dict(status_code='PASS',time=at,severity='Medium')],
        'cloud-findings':dict(findings={'REDACT':dict(checked_items=1,flagged_items=1,level='warning')}),
        'findings-review':dict(count=2,next='REDACT',previous=None,results=[]),
        'exposure-review':[dict(Severity='High',details='REDACT')]
    }


def extracts(at):
    return {key:(POLICIES[key]['assets'][0],dict(producer=POLICIES[key]['profile'],complete=True,
            generated_at=at,assessed=1,payload=payload)) for key,payload in examples(at).items()}


class Projection(unittest.TestCase):
    def setUp(self):
        self.at=now()
        self.inputs=extracts(self.at)

    def run_check(self,name,**kw):
        asset,raw=self.inputs[name]
        return project(name,asset,raw|kw,self.at,digest('plan'))

    def test_eight_sanitized_extracts(self):
        outcomes=['pass','fail','fail','pass','pass','fail','unknown','fail']
        self.assertEqual(len(self.inputs),len(outcomes))
        for name,expected in zip(self.inputs,outcomes,strict=True):
            row=self.run_check(name)
            self.assertEqual(row['result'],expected)
            self.assertNotIn('REDACT',json.dumps(row))
            self.assertIn(self.run_check(name,complete=False)['result'],('unknown','fail'))
            for kw in [dict(producer='other'),dict(assessed=True),dict(complete=1),
                       dict(generated_at=self.at+1),dict(assessed=10001),dict(command='REDACT')]:
                with self.assertRaises(ValueError):
                    self.run_check(name,**kw)
        self.assertEqual(self.run_check('image-inventory')['summary']['findings'],1)

    def test_absent_coverage_and_incomplete_pages(self):
        image=self.inputs['image-inventory'][1]['payload']
        clean=dict(Class='os-pkgs',Target='REDACT')
        self.assertEqual(self.run_check('image-inventory',payload=image|dict(Results=[clean]))['result'],'pass')
        for entry in [dict(Class='os-pkgs'),clean|dict(Target=' '),clean|dict(Target=1),clean|dict(Target='x'*1025)]:
            with self.assertRaises(ValueError):
                self.run_check('image-inventory',payload=image|dict(Results=[entry]))
        check=dict(checked_items=1,flagged_items=0,level='info')
        self.assertEqual(self.run_check('cloud-findings',payload=dict(findings={'x':check}))['result'],'pass')
        for key,level in [(' ','warning'),('x',None),('x','other'),('x',[])]:
            with self.assertRaises(ValueError):
                self.run_check('cloud-findings',payload=dict(findings={key:check|dict(level=level)}))
        self.assertEqual(self.run_check('package-review',assessed=0,
            payload=dict(descriptor=dict(name='grype'),matches=[]))['result'],'unknown')
        self.assertEqual(self.run_check('exposure-review',complete=False,payload=[])['result'],'unknown')
        self.assertEqual(self.run_check('cloud-controls',payload=[dict(
            status_code='MANUAL',time=self.at)])['result'],'unknown')
        for active,false_p,expected in [(True,False,'fail'),(False,False,'pass'),(True,True,'pass')]:
            data=dict(count=1,previous=None,next=None,results=[
                dict(active=active,false_p=false_p,id=12,severity='High')])
            self.assertEqual(self.run_check('findings-review',payload=data)['result'],expected)

    def test_contradictions_and_bad_values(self):
        for name,patch in [('dependency-review',dict(critical=1)),('image-inventory',dict(Results='')),
            ('cloud-findings',dict(findings={'x':dict(checked_items=0,flagged_items=1,level='danger')})),
            ('findings-review',dict(count=True)),('package-review',dict(matches=[0]))]:
            with self.assertRaises(ValueError):
                self.run_check(name,payload=self.inputs[name][1]['payload']|patch)
        check=self.inputs['infrastructure-review'][1]['payload']
        check['summary']['parsing_errors']=1
        self.assertEqual(self.run_check('infrastructure-review')['result'],'unknown')
        check['summary']['passed']=0
        with self.assertRaises(ValueError):
            self.run_check('infrastructure-review')
        self.assertEqual(self.run_check('cloud-controls',payload=[
            dict(status_code='PASS',time=self.at-9)])['observed_at'],self.at-9)


class AuditAndWorkflow(unittest.TestCase):
    setUpClass = classmethod(base.Platform.setUpClass.__func__)
    tearDownClass = classmethod(base.Platform.tearDownClass.__func__)
    setUp = base.Platform.setUp
    token = base.Platform.token
    request = base.Platform.request

    def bind(self):
        self.name='package-review'
        self.plan=self.request('owner','assessment-plan',dict(bindings=[dict(
            control=self.name,asset='repo')],expires=now()+600,interval_seconds=60))['enrollment']
        asset,raw=extracts(now()-10)[self.name]
        self.body=project(self.name,asset,raw,now(),self.plan)

    def run_due(self):
        self.request('owner','assessment-command',dict(enrollment=self.plan,command='run'))
        return cycle(self.cfg,'harbor')[0]

    def view(self):
        return self.request('reviewer','assessment-overview')

    def test_grant_scope_and_replay(self):
        self.bind()
        self.assertIsNone(self.view()['failed_weight_percent'])
        self.request('release','assessment-overview',code=403)
        self.assertEqual(self.request('owner','assessment-overview',t='summit')['checks'],[])
        self.request('inventory','assessment-report',self.body,403)
        self.request('release','assessment-report',self.body,404,t='summit')
        for change in [dict(result='pass'),dict(summary=None),
                       dict(summary=self.body['summary']|dict(urgent=2))]:
            self.request('release','assessment-report',self.body|change,422)
        for k in ('accepted','duplicate'):
            self.assertTrue(self.request('release','assessment-report',self.body)[k])
        change=dict(summary=self.body['summary']|dict(fingerprint='3'*64))
        self.request('release','assessment-report',self.body|change,409)
        self.run_due()
        self.assertEqual(self.view()['checks'][0]['owner'],'dev')
        self.request('owner','assessment-command',dict(enrollment=self.plan,command='revoke'))
        self.assertEqual(self.view()['checks'],[])
        self.request('release','assessment-report',self.body,404)

    def test_priority_and_human_closure(self):
        self.bind()
        self.request('release','assessment-report',self.body)
        first=self.run_due()
        self.assertEqual(self.view()['checks'][0]['priority'],2)
        at=now()-6
        asset,raw=extracts(at)[self.name]
        raw['payload']['matches'][0]['vulnerability']['severity']='Critical'
        self.request('release','assessment-report',project(self.name,asset,raw,at,self.plan))
        second=self.run_due()
        self.assertEqual(first['incident'],second['incident'])
        self.assertEqual(self.view()['checks'][0]['priority'],1)
        self.assertEqual(self.view()['failed_weight_percent'],100)
        def act(actor,action,item,code=200):
            return self.request(actor,'decision',dict(action=action,case=item['incident'],
                                basis='policy',evidence=item['evidence']),code)
        act('analyst','ack',second)
        raw['payload']['matches']=[]
        raw['generated_at']=now()-1
        self.request('release','assessment-report',project(self.name,asset,raw,now(),self.plan))
        self.assertIsNone(self.view()['failed_weight_percent'])
        third=self.run_due()
        self.assertEqual(self.view()['awaiting_review'],1)
        act('owner','close',third,403)
        act('reviewer','verify',third)
        act('owner','close',third)
        view=self.view()
        self.assertEqual((view['awaiting_review'],len(view['trend'])),(0,3))
        self.assertNotIn('REDACT',json.dumps(view))

    def test_history_and_pending_failure_integrity(self):
        self.bind()
        self.request('release','assessment-report',self.body)
        for sql in ['DELETE FROM report_history','DELETE FROM report',
                    'UPDATE report SET pending_failure=NULL',
                    "UPDATE report_history SET body=json_set(body,'$.result','pass')",
                    "UPDATE report SET verdict='pass'"]:
            with self.assertRaises(ValueError),txn(self.cfg,'harbor') as db:
                db.execute(sql)
                verify(db,self.cfg,'harbor')
        with txn(self.cfg,'harbor') as db:
            db.execute('DELETE FROM report_history')
        self.request('reviewer','assessment-overview',code=503)
        self.request('owner','assessment-command',dict(enrollment=self.plan,command='run'),503)
        with self.assertRaises(ValueError):
            cycle(self.cfg,'harbor',lambda:now()+3)

    def test_file_enrollment_and_hard_links(self):
        from cyberengine.relay import relay
        self.bind()
        file=self.root/'extract'
        token=self.root/'scoped-token'
        token.write_text(self.token('release'))
        token.chmod(0o600)
        asset,raw=extracts(now())[self.name]
        def send():
            return relay(self.c,'harbor',self.plan,self.name,asset,token,file)
        envelope=dict(tenant='harbor',control=self.name,asset=asset,observed_at=now(),report=raw)
        file.write_text(json.dumps(envelope))
        file.chmod(0o600)
        with self.assertRaises(ValueError):
            send()
        file.write_text(json.dumps(envelope|dict(enrollment=self.plan)))
        link=self.root/'second-link'
        link.hardlink_to(file)
        with self.assertRaises(ValueError):
            send()
        link.unlink()
        self.assertTrue(send()['accepted'])

    def test_new_enrollment_requires_its_own_verification(self):
        self.bind()
        self.request('release','assessment-report',self.body)
        opening=self.run_due()
        case=opening['incident']
        def step(role,action,item,code=200):
            return self.request(role,'decision',dict(action=action,case=case,basis='policy',
                                evidence=item['evidence']),code)
        step('analyst','ack',opening)
        asset,raw=extracts(now()-1)[self.name]
        raw['payload']['matches']=[]
        self.request('release','assessment-report',project(self.name,asset,raw,now(),self.plan))
        step('reviewer','verify',self.run_due())
        self.request('owner','assessment-command',dict(enrollment=self.plan,command='revoke'))
        self.bind()
        self.request('release','assessment-report',project(self.name,asset,raw,now(),self.plan))
        again=self.run_due()
        self.assertEqual(again['incident'],case)
        step('owner','close',again,403)
        step('reviewer','verify',again)
        step('owner','close',again)

    def test_paused_and_expired_overview(self):
        self.bind()
        self.request('release','assessment-report',self.body)
        self.run_due()
        self.request('owner','assessment-command',dict(enrollment=self.plan,command='pause'))
        self.assertEqual(self.view()['checks'],[])
        cycle(self.cfg,'harbor',lambda:now()+601)
        view=self.view()
        self.assertEqual((view['state'],view['trend'],view['coverage_percent']),('expired',[],None))

    def test_snapshot_escapes_and_omits_contact_details(self):
        from scripts.dashboard import render
        self.bind()
        self.request('release','assessment-report',self.body)
        self.run_due()
        page=render('<script>demo</script>',self.view())
        self.assertNotIn('<script>',page)
        self.assertNotIn('REDACT',page)
        self.assertNotIn(self.body['summary']['fingerprint'],page)
        self.assertNotIn(self.plan,page)
        self.assertIn('default-src',page)
        self.assertIn('&lt;script&gt;',page)

    def test_signed_export_pinning_and_revocation_before_read(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.exceptions import InvalidSignature
        from scripts.signed_intake import deliver
        self.bind()
        signer=Ed25519PrivateKey.generate()
        token,export,sig,pin=(self.root/('signed-'+name) for name in ['token','export','sig','pin'])
        asset,raw=extracts(now())[self.name]
        envelope=dict(tenant='harbor',control=self.name,asset=asset,enrollment=self.plan,
                      observed_at=now(),report=raw)
        def send():
            return deliver(self.c,'harbor',self.plan,self.name,asset,token,export,sig,pin)
        token.write_text(self.token('release'))
        export.write_text(json.dumps(envelope))
        sig.write_bytes(signer.sign(export.read_bytes()))
        pin.write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes_raw())
        for f in [token,export,sig,pin]:
            f.chmod(0o600)
        with self.assertRaises(InvalidSignature):
            send()
        pin.write_bytes(signer.public_key().public_bytes_raw())
        export.write_text(json.dumps(envelope|dict(tenant='summit')))
        with self.assertRaises(InvalidSignature):
            send()
        sig.write_bytes(signer.sign(export.read_bytes()))
        with self.assertRaises(ValueError):
            send()
        export.write_text(json.dumps(envelope))
        sig.write_bytes(signer.sign(export.read_bytes()))
        self.assertTrue(send()['accepted'])
        self.assertTrue(send()['duplicate'])
        self.request('owner','assessment-command',dict(enrollment=self.plan,command='revoke'))
        export.unlink()
        sig.unlink()
        pin.unlink()
        with self.assertRaises(PermissionError):
            send()
