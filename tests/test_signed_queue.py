"""Signed file boundary and durable receipt tests against disposable API tenants."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx

from cyberengine.assessment import cycle
from cyberengine.store import now,txn
from scripts.signed_queue import SUPPORTED, POLICIES, step
from scripts.receipt_review import reconcile
from tests import test_service as base
from tests import test_assessment
from tests.test_exports import exports
from tests.test_posture import extracts


class Intake(unittest.TestCase):
    setUpClass = classmethod(base.Platform.setUpClass.__func__)
    tearDownClass = classmethod(base.Platform.tearDownClass.__func__)
    token = base.Platform.token
    request = base.Platform.request
    enroll = test_assessment.ScanSuite.enroll
    act = test_assessment.ScanSuite.act

    def setUp(self):
        base.Platform.setUp(self)
        self.at=now()-60
        self.inputs=test_assessment.fixtures(self.at)|exports(self.at)|extracts(self.at)
        self.plan=self.enroll([(k,a) for k,(a,_) in self.inputs.items()])
        self.key=Ed25519PrivateKey.generate()
        self.select('access-policy')

    def select(self,control):
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        asset,self.report=self.inputs[control]
        self.binding=('harbor',self.plan,control,asset)
        self.pin,self.auth,self.inbox,self.state=[root/k for k in ('pin','auth','inbox','state')]
        self.inbox.mkdir(mode=0o700)
        self.state.mkdir(mode=0o700)
        self.write(self.auth,self.token(POLICIES[control]['source']).encode())
        self.write(self.pin,self.key.public_key().public_bytes_raw())

    def write(self,path,data):
        path.write_bytes(data)
        path.chmod(0o600)

    def issue(self,n=1,**changed):
        row=dict(zip(('tenant','enrollment','control','asset'),self.binding))
        row.update(report=self.report,sequence=n,observed_at=self.at+n,previous='0'*64)
        raw=json.dumps(row|changed,indent=1).encode()
        self.write(self.inbox/f'{n:08d}.sig',self.key.sign(raw))
        self.write(self.inbox/f'{n:08d}.json',raw)
        return sha256(raw).hexdigest()

    def send(self):
        return step(self.c,self.binding,self.auth,self.pin,self.inbox,self.state)

    def entries(self):
        with closing(sqlite3.connect(self.state/'delivery.sqlite')) as db:
            return db.execute('SELECT fingerprint,receipt,duplicate FROM delivery ORDER BY seq').fetchall()

    def lost_receipt(self):
        post=self.c.post
        def interrupt(*args,**kwargs):
            self.assertTrue(post(*args,**kwargs).json()['data']['accepted'])
            raise httpx.ReadTimeout('interrupted')
        with patch.object(self.c,'post',interrupt),self.assertRaises(httpx.ReadTimeout):
            self.send()

    def test_all_profiles_and_data_minimization(self):
        self.assertEqual(set(self.inputs),SUPPORTED)
        self.assertEqual(len(SUPPORTED),19)
        for name in self.inputs:
            with self.subTest(control=name):
                self.select(name)
                digest=self.issue()
                self.assertEqual(self.send(),dict(state='accepted',sequence=1))
                self.assertEqual(self.send(),dict(state='waiting',sequence=2))
                (fingerprint,tag,duplicate),=self.entries()
                self.assertEqual((fingerprint,duplicate),(digest,0))
                self.assertRegex(tag,r'^[0-9a-f]{64}$')
                journal=(self.state/'delivery.sqlite').read_bytes()
                for forbidden in (b'REDACT',b'DROP_THIS',self.auth.read_bytes()):
                    self.assertNotIn(forbidden,journal)
        with txn(self.cfg,'harbor',False) as db:
            rows=[json.loads(s) for s, in db.execute('SELECT body FROM report_history')]
        self.assertEqual(len(rows),19)
        self.assertIn('unknown',[x['result'] for x in rows])
        self.assertNotIn('REDACT',json.dumps(rows))

    def test_signed_wrong_scope_and_shape(self):
        for change in [dict(tenant='summit'),dict(enrollment='f'*64),dict(asset='db'),
                       dict(control='host-configuration'),dict(sequence=True),dict(sequence=2),
                       dict(observed_at=now()+900),dict(observed_at=False),dict(extra=1)]:
            with self.subTest(change=change),self.assertRaises(ValueError):
                self.issue(**change)
                self.send()
        self.assertEqual(self.entries(),[])

    def test_signature_and_link_protection(self):
        self.issue()
        path=self.inbox/'00000001.json'
        self.write(path,path.read_bytes()+b' ')
        with self.assertRaises(InvalidSignature):
            self.send()
        self.issue()
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            self.send()
        path.rename(self.inbox/'other')
        path.symlink_to('other')
        with self.assertRaises(OSError):
            self.send()
        self.assertEqual(self.entries(),[])

    def test_order_gap_chain_and_time(self):
        self.issue(2)
        self.assertEqual(self.send(),dict(state='waiting',sequence=1))
        first=self.issue()
        self.assertEqual(self.send()['state'],'accepted')
        with self.assertRaises(ValueError):
            self.send()
        self.issue(2,previous=first,observed_at=self.at+1)
        with self.assertRaises(ValueError):
            self.send()
        self.issue(2,previous=first)
        self.assertEqual(self.send(),dict(state='accepted',sequence=2))
        self.assertEqual(len(self.entries()),2)

    def test_interruption_does_not_allow_pending_substitution(self):
        original=self.issue()
        self.lost_receipt()
        self.assertEqual(self.entries(),[(original,None,None)])
        (self.inbox/'00000001.json').unlink()
        with self.assertRaises(ValueError):
            self.send()
        self.issue(report=dict(result=False,message='same projection'))
        with self.assertRaises(ValueError):
            self.send()
        self.assertEqual(self.issue(),original)
        self.assertEqual(self.send()['state'],'duplicate')
        self.assertEqual(self.entries()[0][2],1)
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM report_history').fetchone()[0],1)

    def test_reauthorization_and_key_change(self):
        self.issue()
        self.lost_receipt()
        key=self.pin.read_bytes()
        self.write(self.pin,Ed25519PrivateKey.generate().public_key().public_bytes_raw())
        with self.assertRaises(PermissionError):
            self.send()
        self.write(self.pin,key)
        self.pin.unlink()
        self.act(self.plan,'pause')
        with self.assertRaises(PermissionError):
            self.send()
        self.act(self.plan,'resume')
        self.act(self.plan,'revoke')
        with self.assertRaises(PermissionError):
            self.send()
        self.assertEqual(self.entries()[0][1:],(None,None))

    def test_deny_before_read(self):
        self.pin.unlink()
        for token in (self.token('identity','summit'),self.token('runtime')):
            self.write(self.auth,token.encode())
            with self.assertRaises(PermissionError):
                self.send()
        self.write(self.auth,self.token('identity').encode())
        cycle(self.cfg,'harbor',lambda:now()+1201)
        with self.assertRaises(PermissionError):
            self.send()
        self.assertEqual(list(self.state.iterdir()),[])

    def test_two_workers(self):
        self.issue()
        with ThreadPoolExecutor(max_workers=2) as pool:
            states=[r['state'] for r in pool.map(lambda _:self.send(),range(2))]
        self.assertEqual(states.count('accepted'),1)
        self.assertTrue(set(states)<={'accepted','waiting','reconciled'})
        self.assertEqual(len(self.entries()),1)

    def test_custodian_rejects_wrong_receipt_and_truncated_history(self):
        first=self.issue()
        self.send()
        head=self.issue(2,previous=first)
        self.send()
        self.act(self.plan,'revoke')
        def review(count=2,last=head):
            return reconcile(self.cfg,self.binding,self.pin.read_bytes(),self.state,count,last)
        self.assertEqual(review(),2)
        with self.assertRaises(ValueError):
            review(last=first)
        with closing(sqlite3.connect(self.state/'delivery.sqlite')) as db:
            saved=db.execute('SELECT * FROM delivery').fetchall()
            for update in ("UPDATE delivery SET duplicate=1 WHERE seq=1",
                           "UPDATE delivery SET previous='invalid' WHERE seq=2",
                           "UPDATE delivery SET observation='invalid' WHERE seq=1",
                           "UPDATE delivery SET receipt='invalid' WHERE seq=2",
                           "DELETE FROM delivery WHERE seq=2"):
                with self.subTest(update=update):
                    db.execute(update)
                    db.commit()
                    with self.assertRaises(ValueError):
                        review()
                    if update.startswith('DELETE'):
                        with self.assertRaises(ValueError):
                            review(1,first)
                    with db:
                        db.execute('DELETE FROM delivery')
                        db.executemany('INSERT INTO delivery VALUES(?,?,?,?,?,?,?,?)',saved)

    def test_denial_between_reservation_and_submit(self):
        packet=self.issue()
        original=self.c.get
        calls=0
        def revoke_before_post(*args,**kwargs):
            nonlocal calls
            calls+=1
            if calls==3:
                self.act(self.plan,'revoke')
            return original(*args,**kwargs)
        with patch.object(self.c,'get',revoke_before_post),patch.object(self.c,'post') as post:
            with self.assertRaises(PermissionError):
                self.send()
            post.assert_not_called()
        self.assertEqual(self.entries(),[(packet,None,None)])

    def test_untrusted_response_cannot_advance_cursor(self):
        packet=self.issue()
        reply=dict(tenant='harbor',audit_tag='f'*64,data=dict(accepted=True,duplicate=False))
        for body in (reply|dict(tenant='summit'),reply|dict(audit_tag=None),
                     reply|dict(data=dict(accepted=True,duplicate=True)),
                     reply|dict(data=dict(accepted=1,duplicate=False))):
            with patch.object(self.c,'post',return_value=httpx.Response(200,json=body)):
                with self.assertRaises((TypeError,ValueError)):
                    self.send()
            self.assertEqual(self.entries(),[(packet,None,None)])
        with patch.object(self.c,'post',return_value=httpx.Response(503)):
            with self.assertRaises(TimeoutError):
                self.send()
        self.assertEqual(self.entries(),[(packet,None,None)])
        self.assertEqual(self.send()['state'],'accepted')
