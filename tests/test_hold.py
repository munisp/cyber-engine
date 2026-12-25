"""Fabricated organizations only. Local evidence review cannot grant release authority."""
import concurrent.futures
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from cyberengine.api import create
from cyberengine.store import now,txn
from tests import test_service as base


class HoldTests(unittest.TestCase):
    setUpClass = classmethod(base.Platform.setUpClass.__func__)
    tearDownClass = classmethod(base.Platform.tearDownClass.__func__)
    setUp = base.Platform.setUp
    token = base.Platform.token
    request = base.Platform.request
    emit = base.Platform.emit
    cases = base.Platform.cases

    def state(self,tenant='harbor'):
        return self.request('reviewer','release-status',t=tenant)

    def submit(self):
        version = self.state()['version']
        request = dict(gate='identity',action='submit',version=version)
        tag = self.request('owner','release-review',request)['tag']
        return request|dict(previous=tag,action='examine')

    def test_independent_reviewer_and_no_production_operation(self):
        request = self.submit()
        self.request('owner','release-review',request,403)
        self.request('admin','release-review',request,403)
        self.request('reviewer','release-review',request|dict(action='approve'),422)
        self.request('reviewer','release-review',request|dict(production_ready=True),422)
        self.request('reviewer','release-review',request|dict(gate='invalid'),422)
        self.request('reviewer','release-review',request|dict(gate='operations'),409)
        result = self.request('reviewer','release-review',request)
        self.assertEqual(result['local_review'],'examined')
        self.assertFalse(result['production_ready'])
        self.request('reviewer','release-review',request,409)
        view = self.state()
        self.assertEqual(view['release'],'held')
        self.assertEqual(len(view['gates']),8)
        self.assertEqual({row['acceptance'] for row in view['gates'].values()},{'pending'})

    def test_revocation_and_corrections(self):
        request = self.submit()
        for actor,action,state in [('reviewer','request_changes','changes_requested'),
                                   ('owner','submit','submitted'),('reviewer','examine','examined'),
                                   ('owner','withdraw','withdrawn')]:
            receipt = self.request(actor,'release-review',request|dict(action=action))
            self.assertEqual(receipt['local_review'],state)
            request['previous'] = receipt['tag']
        self.request('reviewer','release-review',request,409)
        self.request('custodian','audit')

    def test_tenant_and_current_scope(self):
        request = self.submit()
        self.request('reviewer','release-review',request,409,t='summit')
        self.request('reviewer','release-review',request,403,t='summit',token=self.token('reviewer'))
        self.assertEqual(self.state('summit')['gates']['identity']['local_review'],'unreviewed')
        self.scope['public_routes']=[]
        self.request('reviewer','release-review',request,409)
        self.assertEqual(self.state()['gates']['identity']['local_review'],'superseded')

    def test_concurrent_decisions(self):
        request = self.submit()
        def decide(action):
            r = self.c.post('/v1/harbor/release-review',headers={'Authorization':'Bearer '+self.token('reviewer')},
                            json=request|dict(action=action))
            return r.status_code
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            self.assertEqual(sorted(pool.map(decide,['examine','request_changes'])),[200,409])

    def test_expiry_and_stale_checkpoint(self):
        request = self.submit()
        expires = self.state()['gates']['identity']['last']['expires']
        with patch('cyberengine.release_review.now',return_value=expires):
            self.request('reviewer','release-review',request,409)
            self.assertEqual(self.state()['gates']['identity']['local_review'],'expired')
        with patch('cyberengine.release_review.artifact_set',return_value='0'*64):
            self.request('reviewer','release-review',request,409)
            self.assertEqual(self.state()['gates']['identity']['local_review'],'superseded')

    def test_no_evidence_on_missing_files(self):
        with tempfile.TemporaryDirectory() as d,patch('cyberengine.release_review.BASE',Path(d)):
            self.request('reviewer','release-status',code=503)

    def test_modified_review_blocked(self):
        self.submit()
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE release_review SET body=json_set(body,'$.state','examined')")
        self.request('custodian','audit',code=503)
        self.request('reviewer','release-status',code=503)

    def test_deleted_reviews_detected_after_restart(self):
        request = self.submit()
        self.app = create(self.path)
        with base.TestClient(self.app) as client:
            self.c = client
            self.request('reviewer','release-review',request)
            with txn(self.cfg,'harbor') as db:
                db.execute('DELETE FROM release_review')
            self.request('reviewer','release-status',code=503)

    def test_config_cannot_assert_acceptance(self):
        cfg = json.loads(self.path.read_text())
        cfg['tenants']['harbor']['acceptance']='accepted'
        with tempfile.TemporaryDirectory() as d:
            f = Path(d)/'settings.json'
            f.write_text(json.dumps(cfg))
            with self.assertRaises(HTTPException):
                create(f)

    def test_gateway_time_scope_and_privacy(self):
        stamp = now()-1800
        marker = base.ev('artex_signal','marker',at=stamp)
        self.emit(marker)
        request = dict(evidence=marker['uid'])
        for e in [base.ev('process_alert','early',at=stamp-901),
                  base.ev('process_alert','late',at=stamp+901),
                  base.ev('process_alert','other',asset='web',at=stamp)]:
            self.emit(e)
        first = self.request('reviewer','gateway-review',request)
        self.assertEqual(first['context'],'unknown')
        self.assertTrue(first['window_complete'])
        self.emit(base.ev('identity_anomaly','additional',principal='partner',at=stamp+900))
        before = self.cases()
        result = self.request('reviewer','gateway-review',request)
        self.assertEqual(result['additional_open_alerts'],{'runtime':0,'identity':1,'network':0})
        self.assertEqual(self.cases(),before)
        for secret in [marker['uid'],'partner','harbor']:
            self.assertNotIn(secret,json.dumps(result))
        self.request('admin','maintenance',dict(source='identity',expires=now()+100))
        self.assertIsNone(self.request('reviewer','gateway-review',request)['additional_open_alerts']['identity'])

    def test_gateway_closed_and_untrusted_inputs(self):
        marker = base.ev('artex_signal','marker')
        self.emit(marker)
        request = dict(evidence=marker['uid'])
        self.request('reviewer','gateway-review',request,422,t='summit')
        self.request('analyst','gateway-review',request,403)
        self.request('reviewer','gateway-review',request|dict(target='example.invalid'),422)
        case, = self.cases()
        for actor,action in [('analyst','ack'),('reviewer','false_positive')]:
            self.request(actor,'decision',dict(action=action,case=case['id'],
                basis='approved_change',evidence=marker['uid']))
        self.request('reviewer','gateway-review',request,422)


class PreflightTests(unittest.TestCase):
    def setUp(self):
        from scripts.checkpoint import REPORTS
        self.data = {'evidence/'+f:(Path('evidence')/f).read_bytes() for f in REPORTS}
        self.data['example.py']=b'synthetic'
        self.seal()

    def seal(self):
        from scripts.checkpoint import NAME,inventory
        self.data[NAME] = json.dumps(inventory(self.data)).encode()

    def test_production_check_never_approves(self):
        from scripts.preflight import inspect
        report = inspect(self.data)
        self.assertEqual(report['release'],'held')
        self.assertFalse(report['production_ready'])
        self.assertEqual(len(report['pending']),8)
        self.data['example.py']=b'changed'
        with self.assertRaises(ValueError):
            inspect(self.data)

    def test_rehashed_claims_are_insufficient(self):
        from scripts.preflight import inspect
        for name,key,value in [('services','production','approved'),('mitre','tool_execution',True),
                               ('stream','missing_or_extra_rows',1),('cluster','workloads',1),
                               ('frameworks','effectiveness','certified')]:
            path = 'evidence/'+name+'.json'
            saved = self.data[path]
            self.data[path]=json.dumps(json.loads(saved)|{key:value}).encode()
            self.seal()
            with self.assertRaises(ValueError):
                inspect(self.data)
            self.data[path]=saved

    def test_rehashed_failed_regression(self):
        from scripts.preflight import inspect
        self.data['evidence/regression.txt']=self.data['evidence/regression.txt'].replace(
            b'... ok',b'... FAIL',1)
        self.seal()
        with self.assertRaises(ValueError):
            inspect(self.data)
