"""Tenant-scoped signed AI evidence, approval, drift and recovery."""
import json
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.agents import AgentBinding, Safeguards, evaluate
from cyberengine.store import canonical, digest, now, recover, snapshot, txn, verify
from scripts.agent_intake import deliver
from scripts.agent_lab import NAME, observation, packet, policy
from tests import test_service as base


class AgentChecks(TestCase):
    setUpClass=classmethod(base.Platform.setUpClass.__func__)
    tearDownClass=classmethod(base.Platform.tearDownClass.__func__)
    token=base.Platform.token
    request=base.Platform.request

    def setUp(self):
        base.Platform.setUp(self)
        self.key=Ed25519PrivateKey.generate()
        self.plan=policy(self.key)
        self.enroll()
        self.clock=now()

    def enroll(self):
        r=self.request('owner','agent-plan',self.plan)
        self.binding=AgentBinding(asset='model',enrollment=r['enrollment'])

    def report(self, **fields):
        return packet(self.key,observation(self.binding,**fields))

    def view(self,tenant='harbor'):
        return self.request('analyst','agent-status',t=tenant)[0]

    def review(self,receipt,code=200,decision='approve'):
        return self.request('reviewer','agent-review',self.binding.model_dump()|
                            dict(observation=receipt,decision=decision),code)

    def approved(self):
        ref=self.request('release','agent-report',self.report())['observation']
        approved=self.review(ref)
        return self.binding.model_dump()|dict(observation=ref,approval=approved['review'],tool='case-counts')

    def test_tenant_scope_and_roles(self):
        self.assertEqual(self.view()['reason'],'missing')
        self.assertEqual(self.view('summit')['state'],'disabled')
        self.request('identity','agent-grant',code=403)
        self.request('release','agent-status',code=403)
        self.request('analyst','agent-plan',self.plan,403)
        self.request('owner','agent-plan',self.plan,409)
        self.request('owner','agent-plan',self.plan|dict(asset='app'),403)
        self.request('release','agent-report',self.report(tenant='summit'),403)
        self.request('release','agent-report',self.report(),409,t='summit')
        self.request('identity','agent-report',self.report(),403)
        self.request('owner','agent-review',{},403)
        self.assertFalse(self.view()['allowed'])

    def test_changed_packet_wrong_key_unexpected_payload_and_replay(self):
        good=self.report()
        altered=json.loads(json.dumps(good))
        altered['evidence']['safeguards']['identity_scope']='unknown'
        self.request('release','agent-report',altered,403)
        self.request('release','agent-report',packet(Ed25519PrivateKey.generate(),observation(self.binding)),403)
        self.request('release','agent-report',good|dict(prompt='discard'),422)
        self.request('release','agent-report',good|dict(evidence=good['evidence']|dict(output='discard')),422)
        r=self.request('release','agent-report',good)
        self.assertFalse(r['duplicate'])
        self.assertEqual(self.request('release','agent-report',good),r|dict(duplicate=True))
        self.request('release','agent-report',self.report(observed_at=good['evidence']['observed_at'],
                                                          manifest_digest='1'*64),409)
        self.assertEqual(self.view()['reason'],'awaiting_review')

    def test_every_safeguard_blocks_on_failure_or_omission(self):
        for control in Safeguards.model_fields:
            for outcome,expected in [(None,'unknown'),('fail','fail')]:
                checks=dict.fromkeys(Safeguards.model_fields,'pass')
                if outcome is None:
                    del checks[control]
                else:
                    checks[control]=outcome
                with self.subTest(control=control,expected=expected):
                    verdict,results=evaluate(self.plan,observation(self.binding,safeguards=checks))
                    self.assertEqual((verdict,results[control]),(expected,expected))

    def test_provider_status_and_independent_hash_checks(self):
        for status,integrity,expected in [
            ('SECURE','MATCH','pass'),('SECURE','NOT_CHECKED','unknown'),
            ('CAUTION','MATCH','unknown'),('DENIED','MATCH','fail'),
            ('UNVERIFIED','MISMATCH','fail'),('PENDING_RESCAN','STALE','unknown'),
            ('UNKNOWN','NOT_FOUND','unknown'),('SECURE','MISMATCH','fail')]:
            evidence=observation(self.binding,response=dict(skill_identifier=NAME,status=status,integrity=integrity))
            self.assertEqual(evaluate(self.plan,evidence)[0],expected)
        for field in ['artifact_sha256','manifest_digest','request_hash']:
            self.assertEqual(evaluate(self.plan,observation(self.binding,**{field:'0'*64}))[0],'fail')
        self.assertEqual(evaluate(self.plan,observation(self.binding,request_hash=None))[0],'unknown')
        with self.assertRaises(ValueError):
            observation(self.binding,http_status=429)
        with self.assertRaises(ValueError):
            observation(self.binding,identifier=NAME.upper())

    def test_review_budget_and_denied_tool(self):
        query=self.approved()
        self.request('analyst','agent-read',query|dict(tool='event-count'),403)
        self.request('analyst','agent-read',query|dict(tool='other'),422)
        self.request('worker','agent-read',query,403)
        self.request('analyst','agent-read',query|dict(approval='0'*64),403)
        for n in (2,1,0):
            reply=self.request('analyst','agent-read',query)
            self.assertEqual(reply,dict(tool='case-counts',counts={},remaining=n))
        self.request('analyst','agent-read',query,403)
        self.assertEqual(self.view()['reason'],'limit_reached')

    def test_signed_drift_opens_case_and_cancels_approval(self):
        query=self.approved()
        stamp=self.view()['observed_at']+1
        with patch('cyberengine.agents.now',return_value=stamp):
            changed=self.report(observed_at=stamp,artifact_sha256='b'*64)
            receipt=self.request('release','agent-report',changed)
            self.assertTrue(self.request('release','agent-report',changed)['duplicate'])
            view=self.view()
            self.assertEqual(view['result'],'fail')
            self.assertFalse(view['allowed'])
            self.review(receipt['observation'],409)
            self.request('analyst','agent-read',query,409)
            cases=self.request('analyst','cases')
            self.assertEqual(len(cases),1)
            self.assertEqual((cases[0]['id'],cases[0]['title']),(view['incident'],'model_integrity'))
        with patch('cyberengine.agents.now',return_value=stamp+1):
            self.request('release','agent-report',self.report(observed_at=stamp+1))
            self.review(query['observation'],409)
            self.assertEqual(self.view()['reason'],'prior_observations_pending')
            self.review(self.view()['observation'],409)
            ack=self.binding.model_dump()|dict(observation=receipt['observation'])
            self.request('reviewer','agent-ack',ack)
            self.assertEqual(self.view()['reason'],'awaiting_review')
            self.assertEqual(self.request('analyst','cases')[0]['state'],'open')

    def test_stale_missing_and_changed_authority(self):
        query=self.approved()
        stamp=self.view()['valid_until']
        with patch('cyberengine.agents.now',return_value=stamp):
            self.assertEqual(self.view()['result'],'unknown')
            self.request('analyst','agent-read',query,403)
        with patch('cyberengine.agents.now',return_value=self.plan['expires']):
            self.assertEqual(self.request('release','agent-grant'),[])
            self.request('analyst','agent-read',query,403)
        self.scope['access']['harbor-reviewer']['until']=now()
        self.assertEqual(self.view()['state'],'scope_changed')
        self.request('analyst','agent-read',query,403)

    def test_withdrawal_and_reenrollment(self):
        query=self.approved()
        self.review(query['observation'],decision='reject')
        self.request('analyst','agent-read',query,403)
        self.review(query['observation'],409)
        prior=self.report()
        self.request('owner','agent-revoke',self.binding.model_dump())
        self.assertEqual(self.request('release','agent-grant'),[])
        self.enroll()
        self.request('analyst','agent-read',query,409)
        self.request('release','agent-report',prior,409)
        self.assertEqual(self.view()['reason'],'missing')

    def test_signed_file_checks_grant_before_read_and_rechecks_pin(self):
        with tempfile.TemporaryDirectory() as folder:
            paths=[Path(folder)/n for n in ('token','report','pin')]
            for path,value in zip(paths,[self.token('release').encode(),canonical(self.report()).encode(),
                                        self.key.public_key().public_bytes_raw()]):
                path.write_bytes(value)
                path.chmod(0o600)
            args=(self.c,'harbor',self.binding,*paths)
            with patch('scripts.agent_intake.read_file',side_effect=[paths[0].read_bytes(),paths[2].read_bytes(),
                       paths[1].read_bytes(),paths[0].read_bytes(),b'x'*32]), self.assertRaises(PermissionError):
                deliver(*args)
            self.assertEqual(self.view()['reason'],'missing')
            self.assertFalse(deliver(*args)['duplicate'])
            self.assertTrue(deliver(*args)['duplicate'])
            paths[2].write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes_raw())
            with self.assertRaises(InvalidSignature):
                deliver(*args)
            self.request('owner','agent-revoke',self.binding.model_dump())
            paths[1].unlink()
            with self.assertRaises(PermissionError):
                deliver(*args)

    def test_quarantine_integrity_and_recovery(self):
        query=self.approved()
        self.request('analyst','agent-read',query)
        with tempfile.TemporaryDirectory() as folder:
            backup=Path(folder)/'snapshot'
            head=snapshot(self.cfg,'harbor',backup)
            result=recover(self.cfg,'harbor',backup,head,Path(folder)/'copy')
            self.assertTrue(result['policy_matches'])
        with txn(self.cfg,'harbor') as db:
            verify(db,self.cfg,'harbor')
            db.execute("DELETE FROM assurance_history WHERE json_extract(body,'$.kind')='agent_read'")
        self.request('analyst','agent-read',query,503)
        self.request('reviewer','agent-status',code=503)
        self.assertEqual(self.view('summit')['state'],'disabled')

    def test_completed_trace_overrides_conflicting_passes(self):
        from cyberengine.agents import VIOLATIONS
        trace=observation(self.binding).trace.model_dump()
        self.assertEqual(set(VIOLATIONS),set(Safeguards.model_fields)-{'resource_limits'})
        for control,key in VIOLATIONS.items():
            with self.subTest(control=control):
                ev=observation(self.binding,trace=trace|{key:1})
                result,checks=evaluate(self.plan,ev)
                self.assertEqual((result,checks[control]),('fail','fail'))
        for key in ['max_depth','max_tokens','max_tool_calls']:
            for delta,expected in [(0,'pass'),(1,'fail')]:
                ev=observation(self.binding,trace=trace|{key:self.plan[key]+delta})
                self.assertEqual(evaluate(self.plan,ev)[0],expected)
        for partial in [None,trace|dict(complete=False),trace|dict(runs=0)]:
            self.assertEqual(evaluate(self.plan,observation(self.binding,trace=partial))[0],'unknown')
        evidence=self.report(trace=trace|dict(complete=False,unauthorized_tools=1))
        ref=self.request('release','agent-report',evidence)
        self.assertEqual(self.view()['results']['delegation'],'fail')
        self.assertEqual(self.view()['results']['output_validation'],'unknown')
        self.review(ref['observation'],409)

    def test_unknown_without_trace_never_releases_counts(self):
        o=self.request('release','agent-report',self.report(trace=None))
        self.review(o['observation'],409)
        self.assertEqual(self.view()['result'],'unknown')
        self.assertFalse(self.view()['allowed'])

    def test_private_agent_material_blocked_from_release(self):
        from scripts.release import check_source
        for value in [self.plan,self.report(),dict(skill_identifier=NAME,status='SECURE')]:
            with self.assertRaises(ValueError):
                check_source('nested.json',canonical([value]).encode())


    def test_adverse_queue_is_ordered_across_reenrollment_and_restart(self):
        from cyberengine.api import create
        from fastapi.testclient import TestClient
        first=self.request('release','agent-report',self.report(trace=None))
        old=self.binding.model_dump()|dict(observation=first['observation'])
        self.request('owner','agent-revoke',self.binding.model_dump())
        self.enroll()
        second=self.request('release','agent-report',self.report(artifact_sha256='9'*64))
        stamp=now()+1
        with patch('cyberengine.agents.now',return_value=stamp):
            current=self.request('release','agent-report',self.report(observed_at=stamp))
            self.c.close()
            self.c=TestClient(create(self.path))
            self.addCleanup(self.c.close)
            queue=self.view()['queue']
            self.assertEqual((queue['outstanding'],queue['oldest']['result']),(2,'unknown'))
            self.assertNotIn('queue',self.view('summit'))
            self.request('reviewer','agent-ack',old,409)
            one=self.binding.model_dump()|dict(observation=first['observation'])
            two=self.binding.model_dump()|dict(observation=second['observation'])
            self.request('reviewer','agent-ack',two,409)
            self.request('owner','agent-ack',one,403)
            self.request('reviewer','agent-ack',one,409,t='summit')
            self.review(current['observation'],409)
            ack=self.request('reviewer','agent-ack',one)
            self.assertEqual(ack['outstanding'],1)
            self.request('reviewer','agent-ack',one,409)
            self.assertEqual(self.view()['queue']['oldest']['result'],'fail')
            self.review(current['observation'],409)
            self.request('reviewer','agent-ack',two)
            self.assertFalse(self.view()['allowed'])
            self.review(current['observation'])
            self.assertTrue(self.view()['allowed'])
            with txn(self.cfg,'harbor') as db:
                db.execute('DELETE FROM assurance_history WHERE tag=?',(ack['receipt'],))
            self.request('analyst','agent-status',code=503)

    def test_acknowledgment_does_not_change_verdict_or_close_case(self):
        first=self.request('release','agent-report',self.report(manifest_digest='0'*64))
        ack=self.binding.model_dump()|dict(observation=first['observation'])
        self.request('reviewer','agent-ack',ack)
        self.review(first['observation'],409)
        self.assertEqual(self.view()['result'],'fail')
        self.assertEqual(self.request('analyst','cases')[0]['state'],'open')


class AgentMaterial(TestCase):
    def test_complete_inventory_binds_schema_description_and_artifact(self):
        from scripts.agent_material import fingerprints, from_completed_material
        from scripts.agent_lab import MANIFEST, ARTIFACT, PROVIDER
        tool=dict(name='case-counts',inputSchema=dict(type='object'),readOnly=True)
        other=dict(tool,name='event-count')
        def encode(items):
            return canonical(dict(jsonrpc='2.0',id=7,result=dict(tools=items))).encode()
        raw=b'synthetic skill artifact'
        pins=fingerprints(raw,encode([tool]))
        self.assertEqual(pins,dict(artifact_sha256=ARTIFACT,manifest_digest=MANIFEST))
        self.assertEqual(fingerprints(raw,encode([tool,other])),fingerprints(raw,encode([other,tool])))
        self.assertNotEqual(fingerprints(b'updated',encode([tool]))['artifact_sha256'],ARTIFACT)
        for field in [dict(description='private sample'),dict(readOnly=False),
                      dict(inputSchema=dict(type='object',properties={})),dict(name='another')]:
            self.assertNotEqual(fingerprints(raw,encode([tool|field]))['manifest_digest'],MANIFEST)
        data=from_completed_material(raw,encode([tool|dict(description='private sample')]),
            tenant='harbor',asset='model',enrollment='0'*64,identifier=NAME,
            http_status=200,observed_at=now(),request_hash=PROVIDER,
            response=dict(skill_identifier=NAME,status='SECURE',integrity='MATCH'),safeguards={})
        for value in ['private sample',NAME,'synthetic skill artifact','case-counts']:
            self.assertNotIn(value,data.model_dump_json())

    def test_partial_error_duplicate_or_malformed_inventories_stop_projection(self):
        from scripts.agent_material import fingerprints
        item=dict(name='case-counts',inputSchema=dict(type='object'))
        for data in [dict(tools=[]),dict(tools=[item,item]),dict(tools=[item],nextCursor='more'),
                     dict(tools=[dict(name='example')]),dict(tools=[item]*129)]:
            with self.assertRaises(ValueError):
                fingerprints(b'sample',canonical(dict(jsonrpc='2.0',id=1,result=data)).encode())
        for raw in [b'{"id":1,"id":2}',b'{"error":{}}',b'x'*1048577]:
            with self.assertRaises(ValueError):
                fingerprints(b'sample',raw)
