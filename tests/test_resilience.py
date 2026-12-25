"""Independent negative checks for local continuity, audit custody and health signals."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx

from cyberengine.store import audit,digest,now,txn
from scripts import anchor,watchdog
from scripts.preflight import check_resilience
from scripts.release import build,verify
from tests import test_service as base


class Anchors(unittest.TestCase):
    setUpClass=classmethod(base.Platform.setUpClass.__func__)
    tearDownClass=classmethod(base.Platform.tearDownClass.__func__)
    setUp=base.Platform.setUp

    def test_append_and_whole_chain_rollback(self):
        key=Ed25519PrivateKey.generate()
        first=anchor.seal(self.cfg,'harbor',key)
        with txn(self.cfg,'harbor') as db:
            audit(db,self.cfg,'harbor','harbor-owner','example',digest('synthetic'))
        second=anchor.seal(self.cfg,'harbor',key)
        def verify(receipt,expected):
            return anchor.confirm(self.cfg,'harbor',receipt,key.public_key(),expected)
        self.assertEqual(verify(first,digest(first))['unanchored'],1)
        self.assertEqual(verify(second,digest(second))['unanchored'],0)
        with self.assertRaises(ValueError):
            verify(first,digest(second))
        with txn(self.cfg,'harbor') as db:
            db.execute('DELETE FROM audit WHERE seq=?',(second['body']['seq'],))
        with self.assertRaisesRegex(ValueError,'rollback'):
            verify(second,digest(second))
        with txn(self.cfg,'harbor') as db:
            audit(db,self.cfg,'harbor','harbor-owner','example',digest('different'))
        with self.assertRaisesRegex(ValueError,'divergence'):
            verify(second,digest(second))

    def test_wrong_scope_signer_and_changed_payload(self):
        key=Ed25519PrivateKey.generate()
        receipt=anchor.seal(self.cfg,'harbor',key)
        pin=key.public_key()
        with self.assertRaises(ValueError):
            anchor.confirm(self.cfg,'summit',receipt,pin,digest(receipt))
        with self.assertRaises(InvalidSignature):
            anchor.confirm(self.cfg,'harbor',receipt,Ed25519PrivateKey.generate().public_key(),digest(receipt))
        changed=copy.deepcopy(receipt)
        changed['body']['seq']+=1
        with self.assertRaises(InvalidSignature):
            anchor.confirm(self.cfg,'harbor',changed,pin,digest(changed))
        self.scope['retention_days']+=1
        with self.assertRaises(ValueError):
            anchor.confirm(self.cfg,'harbor',receipt,pin,digest(receipt))


class Operations(unittest.TestCase):
    def test_local_only_and_bad_responses(self):
        row=dict(source='gateway',silent=False,attention=False,dropped=0,beat=now(),delay=0,
                 late=False,maintenance=False,until=0)
        good=dict(tenant='harbor',data=[row],audit_tag='a'*64)
        def observe(payload,base='https://127.0.0.1:8443'):
            def handler(request):
                return httpx.Response(200,json=payload)
            with httpx.Client(transport=httpx.MockTransport(handler)) as client:
                return watchdog.observe(client,base,'harbor','gateway','synthetic')
        for endpoint in ('http://127.0.0.1:8443','https://example.invalid:123','https://127.0.0.1:123/a'):
            with self.assertRaises(ValueError):
                observe(good,endpoint)
        self.assertEqual(observe(good),'healthy')
        for change in (dict(tenant='summit'),dict(data=[]),dict(data=[row,row]),dict(audit_tag=''),
                       dict(data=[row|dict(silent=1)]),dict(data=[row|dict(maintenance=True)])):
            self.assertEqual(observe(good|change),'unavailable')
        self.assertEqual(observe(good|dict(data=[row|dict(dropped=2)])),'alarm')
        self.assertEqual(observe(good|dict(data=[row|dict(maintenance=True,until=now()+10)])),'maintenance')

    def test_durable_monitored_scope(self):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)
            for state,changed,n in [('alarm',True,1),('alarm',False,1),('maintenance',True,2),
                                    ('unavailable',True,3),('healthy',True,4)]:
                self.assertEqual(watchdog.record(folder,'harbor','gateway',state),
                                 dict(state=state,changed=changed,sequence=n))
            for t,s in [('summit','gateway'),('harbor','inventory')]:
                with self.assertRaises(PermissionError):
                    watchdog.record(folder,t,s,'healthy')
            folder.chmod(0o755)
            with self.assertRaises(PermissionError):
                watchdog.record(folder,'harbor','gateway','healthy')

    def test_signer_and_reviewed_file_set(self):
        with tempfile.TemporaryDirectory() as d:
            key=Ed25519PrivateKey.generate()
            path=Path(d)/'stage.zip'
            files={'test':b'one'}
            sig=build(files,path,key)
            self.assertEqual(len(verify(path,sig,key.public_key(),files)),64)
            for alt in ({'test':b'two'},files|{'extra':b''},{}):
                with self.assertRaises(ValueError):
                    verify(path,sig,key.public_key(),alt)
            with self.assertRaises(InvalidSignature):
                verify(path,sig,Ed25519PrivateKey.generate().public_key(),files)
            path.write_bytes(path.read_bytes()+b'changed')
            with self.assertRaises(InvalidSignature):
                verify(path,sig,key.public_key(),files)

    def test_service_overclaims_and_incomplete_runs(self):
        baseline=json.loads(Path('evidence/resilience.json').read_bytes())
        check_resilience(baseline)
        for area,key,value in [('kafka','leader_loss',False),('postgres','recovery_ms',True),
                               ('keycloak','human_mfa',True),('keycloak','retired',200),
                               ('watchdog','external_delivery',True),('watchdog','recovery','unavailable'),
                               ('postgres','primary_stopped',False),('kafka','minimum_in_sync',1)]:
            attempt=copy.deepcopy(baseline)
            attempt[area][key]=value
            with self.assertRaises(ValueError):
                check_resilience(attempt)
        for area in ('postgres','kafka'):
            for tenant in ('harbor','summit'):
                for change in (dict(missing=1),dict(duplicates=False)):
                    attempt=copy.deepcopy(baseline)
                    attempt[area]['tenants'][tenant].update(change)
                    with self.assertRaises(ValueError):
                        check_resilience(attempt)
                attempt=copy.deepcopy(baseline)
                del attempt[area]['tenants'][tenant]
                with self.assertRaises(ValueError):
                    check_resilience(attempt)


class Reviews(unittest.TestCase):
    setUpClass=classmethod(base.Platform.setUpClass.__func__)
    tearDownClass=classmethod(base.Platform.tearDownClass.__func__)
    setUp=base.Platform.setUp
    token=base.Platform.token
    request=base.Platform.request

    def test_all_eight_synthetic_reviews_and_withdrawal(self):
        from scripts.review_packet import packet,verify_packet
        from cyberengine.store import canonical
        owner,reviewer=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
        view=self.request('owner','release-status')
        self.assertEqual(len(view['gates']),8)
        for gate in view['gates']:
            with self.assertRaises(ValueError):
                packet(self.cfg,'harbor',gate)
            submission=dict(gate=gate,version=view['version'],action='submit')
            tag=self.request('owner','release-review',submission)['tag']
            response=self.request('reviewer','release-review',submission|dict(action='examine',previous=tag))
            doc=canonical(packet(self.cfg,'harbor',gate)).encode()
            def sign(key):
                return key.public_key().public_bytes_raw(),key.sign(doc)
            first,second=sign(owner),sign(reviewer)
            def review(a,b,data=doc):
                return verify_packet(self.cfg,'harbor',gate,data,a,b)
            verified=review(first,second)
            self.assertEqual(verified['release'],'held')
            self.assertFalse(verified['production_ready'])
            with self.assertRaises(ValueError):
                review(first,first)
            with self.assertRaises(InvalidSignature):
                review(first,second,doc+b' ')
            with self.assertRaises(ValueError):
                verify_packet(self.cfg,'summit',gate,doc,first,second)
            self.request('owner','release-review',submission|dict(action='withdraw',previous=response['tag']))
            with self.assertRaises(ValueError):
                review(first,second)
