"""Signed file boundary and durable receipt tests against disposable API tenants."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx

from cyberengine.assessment import cycle
from cyberengine.store import now,txn
from scripts import queue_custody as custody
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

    def snapshot(self,**changes):
        body=dict(zip(('tenant','enrollment','control','asset'),self.binding))
        body.update(observed_at=self.at,report=self.report)
        content=json.dumps(body|changes).encode()
        self.export=self.inbox/'snapshot'
        self.signature=self.inbox/'signature'
        self.write(self.export,content)
        self.write(self.signature,self.key.sign(content))

    def submit_snapshot(self,signed=True):
        from scripts.signed_intake import deliver
        from cyberengine.relay import relay
        args=(self.c,*self.binding,self.auth,self.export)
        if signed:
            return deliver(*args,self.signature,self.pin)
        return relay(*args)

    def test_snapshot_profiles_share_exactly_one_observation(self):
        for name in sorted(self.inputs):
            with self.subTest(name=name):
                self.select(name)
                self.snapshot()
                self.assertEqual(self.submit_snapshot(),dict(accepted=True,duplicate=False))
                self.assertEqual(self.submit_snapshot(False),dict(accepted=False,duplicate=True))
                self.issue(observed_at=self.at)
                self.assertEqual(self.send(),dict(state='duplicate',sequence=1))
        with txn(self.cfg,'harbor',False) as db:
            rows=db.execute('SELECT body FROM report_history').fetchall()
            self.assertEqual(len(rows),19)
            for body, in rows:
                self.assertNotIn('DROP_THIS',body)
                self.assertNotIn('REDACT',body)

    def test_no_profile_may_infer_missing_enrollment_from_current_grant(self):
        self.assertEqual(len(self.inputs),19)
        for name in sorted(self.inputs):
            self.select(name)
            self.snapshot()
            row=json.loads(self.export.read_bytes())
            del row['enrollment']
            raw=json.dumps(row).encode()
            self.write(self.export,raw)
            self.write(self.signature,self.key.sign(raw))
            with patch.object(self.c,'post') as post:
                for signed in (True,False):
                    with self.subTest(control=name,signed=signed),self.assertRaisesRegex(
                            ValueError,'Report binding mismatch'):
                        self.submit_snapshot(signed)
                post.assert_not_called()

    def test_misbound_or_ambiguous_snapshot_never_reaches_collector(self):
        with patch.object(self.c,'post') as post:
            for change in (dict(tenant='summit'),dict(asset='other'),dict(control='build-policy'),
                           dict(observed_at=True),dict(observed_at=now()+600),dict(extra=True)):
                self.snapshot(**change)
                for signed in (True,False):
                    with self.subTest(change=change,signed=signed),self.assertRaises(ValueError):
                        self.submit_snapshot(signed)
            self.snapshot()
            raw=b'{"tenant":"summit",'+self.export.read_bytes()[1:]
            self.write(self.export,raw)
            with self.assertRaises(InvalidSignature):
                self.submit_snapshot()
            self.write(self.signature,self.key.sign(raw))
            for signed in (True,False):
                with self.assertRaisesRegex(ValueError,'Repeated key'):
                    self.submit_snapshot(signed)
            post.assert_not_called()

    def test_prior_signed_and_plain_snapshot_cannot_cross_reenrollment(self):
        self.snapshot()
        self.act(self.plan,'revoke')
        new=self.enroll()
        self.binding=('harbor',new,'access-policy','app')
        for signed in (True,False):
            with self.assertRaisesRegex(ValueError,'Report binding mismatch'):
                self.submit_snapshot(signed)
        self.snapshot()
        self.assertTrue(self.submit_snapshot()['accepted'])

    def test_grant_must_remain_active_through_projection(self):
        from cyberengine.reports import project
        self.snapshot()
        def revoke(*args):
            result=project(*args)
            self.act(self.plan,'revoke')
            return result
        with patch('cyberengine.relay.project',revoke),self.assertRaises(PermissionError):
            self.submit_snapshot()
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM report_history').fetchone()[0],0)

    def test_direct_snapshot_rechecks_all_inputs_after_second_grant(self):
        from cyberengine.relay import SnapshotChanged
        self.snapshot()
        for signed,path in [(False,self.export),(True,self.export),(True,self.signature),(True,self.pin)]:
            calls=[]
            get=self.c.get
            def rotate(*args,**kwargs):
                response=get(*args,**kwargs)
                calls.append(response.status_code)
                if len(calls)==2:
                    replacement=path.with_name('next')
                    self.write(replacement,path.read_bytes())
                    replacement.replace(path)
                return response
            with self.subTest(signed=signed,name=path.name), patch.object(self.c,'get',rotate), \
                    patch.object(self.c,'post') as post:
                with self.assertRaises(SnapshotChanged):
                    self.submit_snapshot(signed)
                post.assert_not_called()
                self.assertEqual(calls,[200,200])
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM report_history').fetchone()[0],0)
        self.assertTrue(self.submit_snapshot()['accepted'])
        self.assertTrue(self.submit_snapshot(False)['duplicate'])

    def test_single_file_replacement_during_receipt_requires_reconciliation(self):
        from cyberengine.relay import ReceiptUnconfirmed
        self.snapshot()
        receipts=[]
        for signed,path in [(False,self.export),(True,self.export),(True,self.signature),(True,self.pin)]:
            def rotate(response):
                if response.request.method=='POST':
                    response.read()
                    receipts.append(response.json()['data'])
                    replacement=path.with_name('next')
                    self.write(replacement,path.read_bytes())
                    replacement.replace(path)
            self.c.event_hooks['response'].append(rotate)
            try:
                with self.subTest(name=path.name,signed=signed), self.assertRaises(ReceiptUnconfirmed):
                    self.submit_snapshot(signed)
            finally:
                self.c.event_hooks['response'].remove(rotate)
        self.assertEqual(receipts,[dict(accepted=True,duplicate=False)]+
                         [dict(accepted=False,duplicate=True)]*3)
        self.assertTrue(self.submit_snapshot()['duplicate'])
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM report_history').fetchone()[0],1)

    def test_lost_response_and_removed_snapshot_do_not_trigger_blind_retry(self):
        from cyberengine.relay import ReceiptUnconfirmed
        self.snapshot()
        def lose(response):
            if response.request.method=='POST':
                self.signature.unlink()
                raise httpx.ReadTimeout('synthetic response loss')
        self.c.event_hooks['response'].append(lose)
        try:
            with self.assertRaises(ReceiptUnconfirmed) as raised:
                self.submit_snapshot()
            self.assertNotIn(str(self.signature),str(raised.exception))
        finally:
            self.c.event_hooks['response'].remove(lose)
        self.snapshot()
        self.assertTrue(self.submit_snapshot()['duplicate'])

    def test_stable_snapshot_preserves_transport_error(self):
        self.snapshot()
        with patch.object(self.c,'post',side_effect=httpx.ReadTimeout('synthetic response loss')):
            with self.assertRaises(httpx.ReadTimeout):
                self.submit_snapshot()
        self.assertTrue(self.submit_snapshot()['accepted'])

    def test_replaced_snapshot_after_commit_cannot_replay_under_withdrawn_grant(self):
        from cyberengine.relay import ReceiptUnconfirmed
        self.snapshot()
        def rotate(response):
            if response.request.url.path.endswith('/assessment-report'):
                self.export.write_bytes(b'{}')
                self.act(self.plan,'revoke')
        self.c.event_hooks['response'].append(rotate)
        try:
            with self.assertRaises(ReceiptUnconfirmed):
                self.submit_snapshot()
        finally:
            self.c.event_hooks['response'].remove(rotate)
        with patch('scripts.signed_intake.read_file') as read:
            with self.assertRaises(PermissionError):
                self.submit_snapshot()
            read.assert_not_called()
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM report_history').fetchone()[0],1)

    def test_direct_receipt_never_reopens_export_after_submission(self):
        from cyberengine.private_files import read_file
        self.snapshot()
        for signed in (False,True):
            posted=[]
            def observe(response):
                if response.request.method=='POST':
                    posted.append(response.status_code)
            def guarded(path,limit):
                self.assertFalse(posted)
                return read_file(path,limit)
            self.c.event_hooks['response'].append(observe)
            try:
                with patch('cyberengine.relay.read_file',guarded), patch('scripts.signed_intake.read_file',guarded):
                    self.assertEqual(self.submit_snapshot(signed),dict(accepted=not signed,duplicate=signed))
                self.assertEqual(posted,[200])
            finally:
                self.c.event_hooks['response'].remove(observe)

    def test_polling_commands_stop_on_unconfirmed_input(self):
        from cyberengine import relay
        from scripts import signed_intake
        self.snapshot()
        for module,op,extra in [(relay,'relay',[]),(signed_intake,'deliver',[self.signature,self.pin])]:
            args=['intake',*self.binding,str(self.auth),str(self.export),*map(str,extra),
                  '--ca',str(self.path.parent/'tls.pem'),'--every','10']
            error=relay.ReceiptUnconfirmed('Reconcile the original report.')
            with self.subTest(command=op), patch.object(sys,'argv',args), \
                    patch.object(module,op,side_effect=error) as send, \
                    patch('time.sleep',side_effect=AssertionError('unexpected retry')), \
                    self.assertRaisesRegex(SystemExit,'Reconcile the original report'):
                module.main()
            send.assert_called_once()

    def test_direct_snapshot_checks_grant_before_file_metadata(self):
        self.snapshot()
        self.act(self.plan,'revoke')
        for signed in (False,True):
            with patch('cyberengine.relay.revisions') as versions, self.assertRaises(PermissionError):
                self.submit_snapshot(signed)
            versions.assert_not_called()

    def test_direct_snapshot_rejects_in_place_revision_during_projection(self):
        from cyberengine.relay import SnapshotChanged
        from cyberengine.reports import project
        self.snapshot()
        def revise(*args):
            result=project(*args)
            self.export.write_bytes(b'{}')
            return result
        with patch('cyberengine.relay.project',revise), patch.object(self.c,'post') as post:
            with self.assertRaises(SnapshotChanged):
                self.submit_snapshot()
            post.assert_not_called()

    def test_key_rotation_before_submit_requires_new_verification(self):
        from cyberengine.reports import project
        self.snapshot()
        def rotate(*args):
            self.write(self.pin,Ed25519PrivateKey.generate().public_key().public_bytes_raw())
            return project(*args)
        with patch('cyberengine.relay.project',rotate),patch.object(self.c,'post') as post:
            with self.assertRaisesRegex(PermissionError,'Producer key changed'):
                self.submit_snapshot()
            post.assert_not_called()

    def test_invalid_grants_stop_before_opening_snapshot(self):
        self.snapshot()
        self.export.unlink()
        self.pin.unlink()
        pair=['access-policy','app']
        good=dict(enrollment=self.plan,bindings=[pair],expires=now()+100)
        for change in (dict(expires=now()),dict(expires=True),dict(expires=now()+1.5),
                       dict(bindings=[pair,pair]),dict(bindings=[pair,['host-configuration','app']]),
                       dict(bindings=[pair,['access-policy','other']]),dict(bindings=[pair,[]]),
                       dict(bindings=[pair,['unregistered','app']]),dict(extra=True)):
            body=dict(data=good|change,tenant='harbor',audit_tag='a'*64)
            with patch.object(self.c,'get',return_value=httpx.Response(200,json=body)):
                for signed in (False,True):
                    with self.subTest(change=change,signed=signed),self.assertRaises(PermissionError):
                        self.submit_snapshot(signed)

    def test_same_tenant_response_for_other_queue_keeps_packet_pending(self):
        self.select('misp-attribute')
        self.issue()
        send = self.c.post
        captured = []
        def capture(*args, **kwargs):
            reply = send(*args, **kwargs)
            captured.append(reply)
            return reply
        with patch.object(self.c,'post',capture):
            self.assertEqual(self.send(),dict(state='accepted',sequence=1))
        self.select('indicator-lifetime')
        second = self.issue()
        with patch.object(self.c,'post',return_value=captured[0]):
            with self.assertRaisesRegex(ValueError,'response binding'):
                self.send()
        self.assertEqual(self.entries()[-1],(second,None,None))
        self.assertEqual(self.send(),dict(state='accepted',sequence=1))

    def test_prior_grant_cannot_authorize_opening_a_new_snapshot(self):
        self.snapshot()
        get = self.c.get
        grants = []
        def capture(*args, **kwargs):
            response = get(*args, **kwargs)
            grants.append(response)
            return response
        with patch.object(self.c,'get',capture):
            self.assertTrue(self.submit_snapshot()['accepted'])
        self.act(self.plan,'revoke')
        self.export.unlink()
        with patch.object(self.c,'get',return_value=grants[0]):
            with self.assertRaisesRegex(ValueError,'response binding'):
                self.submit_snapshot()

    def test_replay_of_same_snapshot_requires_fresh_receipt(self):
        self.snapshot()
        post = self.c.post
        replies = []
        def capture(*args, **kwargs):
            response = post(*args, **kwargs)
            replies.append(response)
            return response
        with patch.object(self.c,'post',capture):
            self.assertTrue(self.submit_snapshot()['accepted'])
        for signed in (True,False):
            with patch.object(self.c,'post',return_value=replies[0]):
                with self.assertRaisesRegex(ValueError,'response binding'):
                    self.submit_snapshot(signed)
        self.assertTrue(self.submit_snapshot()['duplicate'])

    def test_bound_response_matches_independently_read_audit_record(self):
        from cyberengine.store import digest,verify
        from cyberengine.types import Observation
        nonce = 'a1'*32
        headers = {'Authorization':'Bearer '+self.token('identity'),'X-Collector-Nonce':nonce}
        record = dict(control='access-policy',asset='app',enrollment=self.plan,
                      observed_at=self.at,result='unknown')
        for op,body in [('assessment-grant',None),('assessment-report',record),
                        ('assessment-report',record)]:
            response = self.c.request('POST' if body else 'GET','/v1/harbor/'+op,
                                      headers=headers,json=body)
            self.assertEqual(response.status_code,200)
            tag = response.json()['audit_tag']
            with txn(self.cfg,'harbor',False) as db:
                verify(db,self.cfg,'harbor')
                ref, = db.execute('SELECT ref FROM audit WHERE tag=? AND verb=?',(tag,op)).fetchone()
            model = Observation.model_validate(body).model_dump() if body else None
            self.assertEqual(ref,digest([{},model,response.json()['data']]))
            content = ['collector-response-v1','harbor',op,nonce,ref,tag]
            expected = sha256(json.dumps(content,separators=(',',':')).encode()).hexdigest()
            self.assertEqual(response.headers.get_list('X-Collector-Receipt'),[expected])
            self.assertNotIn(nonce,response.text)

    def test_invalid_nonce_cannot_commit_or_emit_receipt(self):
        path = '/v1/harbor/assessment-report'
        record = dict(control='access-policy',asset='app',enrollment=self.plan,
                      observed_at=self.at,result='unknown')
        auth = [('Authorization','Bearer '+self.token('identity'))]
        good = '0'*64
        for values in ([''],['A'*64],['a'*63],['b'*65],[good,good]):
            r = self.c.post(path,json=record,headers=auth+[('X-Collector-Nonce',v) for v in values])
            self.assertEqual(r.status_code,422)
            self.assertNotIn('X-Collector-Receipt',r.headers)
        r = self.c.post(path+'?offset=1',json=record,headers=auth+[('X-Collector-Nonce',good)])
        self.assertEqual(r.status_code,422)
        with txn(self.cfg,'harbor',False) as db:
            self.assertFalse(db.execute('SELECT 1 FROM report_history').fetchone())
        self.assertTrue(self.request('identity','assessment-report',record)['accepted'])

    def test_receipt_cannot_confirm_another_observation_with_same_nonce(self):
        packet = self.issue()
        post = self.c.post
        def change_timestamp(*args,**kwargs):
            kwargs['json']['observed_at'] -= 1
            return post(*args,**kwargs)
        with patch.object(self.c,'post',change_timestamp):
            with self.assertRaisesRegex(ValueError,'response binding'):
                self.send()
        self.assertEqual(self.entries(),[(packet,None,None)])
        self.assertEqual(self.send(),dict(state='accepted',sequence=1))

    def test_changed_tag_flags_or_duplicate_header_leave_one_pending_row(self):
        packet = self.issue()
        post = self.c.post
        for fault in ('tag','flags','double','absent'):
            def change_response(*args,**kwargs):
                r = post(*args,**kwargs)
                body,headers = r.json(),r.headers.multi_items()
                name = 'x-collector-receipt'
                if fault=='tag':
                    body['audit_tag']='a'*64
                if fault=='flags':
                    body['data']=dict(accepted=True,duplicate=False)
                if fault=='double':
                    headers.append((name,r.headers[name]))
                if fault=='absent':
                    headers = [(k,v) for k,v in headers if k!=name]
                return httpx.Response(200,json=body,headers=headers)
            with self.subTest(fault=fault),patch.object(self.c,'post',change_response):
                with self.assertRaisesRegex(ValueError,'response binding'):
                    self.send()
                self.assertEqual(self.entries(),[(packet,None,None)])
        self.assertEqual(self.send(),dict(state='duplicate',sequence=1))
        self.assertEqual(reconcile(self.cfg,self.binding,self.pin.read_bytes(),self.state,1,packet),1)

    def test_old_api_grant_without_binding_stops_before_input(self):
        self.snapshot()
        self.export.unlink()
        get = self.c.get
        def strip(*args,**kwargs):
            response = get(*args,**kwargs)
            del response.headers['X-Collector-Receipt']
            return response
        with patch.object(self.c,'get',strip),self.assertRaisesRegex(ValueError,'response binding'):
            self.submit_snapshot()

    def test_snapshot_receipt_rejects_ambiguous_and_unscoped_responses(self):
        from cyberengine.relay import parse_ack
        data=dict(accepted=True,duplicate=False)
        ack=dict(tenant='harbor',audit_tag='a'*64,data=data)
        self.assertEqual(parse_ack(httpx.Response(200,json=ack),'harbor'),(data,'a'*64))
        for change in (dict(audit_tag='unknown'),dict(tenant='summit'),dict(data=[]),
                       dict(data=data|dict(duplicate=True)),dict(data=data|dict(accepted=1)),
                       dict(data=data|dict(extra=True)),dict(extra=True)):
            with self.subTest(change=change),self.assertRaises(ValueError):
                parse_ack(httpx.Response(200,json=ack|change),'harbor')
        raw=json.dumps(ack).replace('"accepted": true','"accepted": false,"accepted": true')
        with self.assertRaisesRegex(ValueError,'Repeated key'):
            parse_ack(httpx.Response(200,content=raw),'harbor')

    def test_interrupted_snapshot_and_queue_reconcile_the_same_commit(self):
        self.snapshot()
        packet=self.issue(observed_at=self.at)
        submit=self.c.post

        def obscure_receipt(*args,**kwargs):
            reply=submit(*args,**kwargs)
            self.assertTrue(reply.json()['data']['accepted'])
            return httpx.Response(200,content=reply.content+b' '*65536)

        with patch.object(self.c,'post',obscure_receipt),self.assertRaisesRegex(ValueError,'Oversize'):
            self.submit_snapshot()
        self.assertEqual(self.send(),dict(state='duplicate',sequence=1))
        self.assertEqual(self.submit_snapshot(),dict(accepted=False,duplicate=True))
        (fingerprint,tag,duplicate),=self.entries()
        self.assertEqual((fingerprint,duplicate),(packet,1))
        self.assertRegex(tag,'^[0-9a-f]{64}$')
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM report_history').fetchone()[0],1)
        self.act(self.plan,'revoke')
        for attempt in (self.send,self.submit_snapshot):
            with self.assertRaises(PermissionError):
                attempt()
        self.assertEqual(self.entries(),[(packet,tag,1)])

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
                backup=self.seal_batch()
                self.assertEqual(self.confirm_batch(backup)[0][6],tag)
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

    def test_required_scope_stops_before_packet_read_or_reservation(self):
        from scripts import signed_queue as queue
        self.issue()
        marker=self.inbox/'.scope'
        paths=[]
        original=queue.read_file
        def track(path,limit):
            paths.append(path)
            return original(path,limit)
        with patch.object(queue,'read_file',track),patch.object(self.c,'post') as post:
            for mode in ('missing','foreign','truncated','public','symlink'):
                with self.subTest(mode=mode):
                    marker.unlink(missing_ok=True)
                    if mode=='symlink':
                        marker.symlink_to(self.pin)
                    elif mode!='missing':
                        self.write(marker,b'0'*(63 if mode=='truncated' else 64))
                        if mode=='public':
                            marker.chmod(0o644)
                    with self.assertRaises(queue.ScopeChanged):
                        step(self.c,self.binding,self.auth,self.pin,self.inbox,self.state,
                             require_scope=True)
                    if mode!='missing':
                        with self.assertRaises(queue.ScopeChanged):
                            self.send()
            post.assert_not_called()
        self.assertFalse(any(p.suffix in ('.json','.sig') for p in paths))
        self.assertEqual(self.entries(),[])
        marker.unlink()
        self.assertEqual(self.send(),dict(state='accepted',sequence=1))

    def test_direct_inbox_cannot_switch_to_marked_during_final_grant(self):
        from scripts.signed_queue import EvidenceChanged
        fingerprint=self.issue()
        marker=self.inbox/'.scope'
        original=self.c.get
        def switch(*args,**kwargs):
            response=original(*args,**kwargs)
            if (self.state/'journal.id').exists() and self.entries():
                self.write(marker,custody.scope_id(self.binding,self.pin.read_bytes()).encode())
            return response
        with patch.object(self.c,'get',switch),patch.object(self.c,'post') as post:
            with self.assertRaises(EvidenceChanged):
                self.send()
            post.assert_not_called()
        self.assertEqual(self.entries(),[(fingerprint,None,None)])
        self.assertEqual(self.send()['state'],'accepted')

    def test_scope_loss_after_server_commit_needs_rebound_retry(self):
        from scripts.signed_queue import EvidenceChanged,ScopeChanged
        fingerprint=self.issue()
        marker=self.inbox/'.scope'
        expected=custody.scope_id(self.binding,self.pin.read_bytes()).encode()
        self.write(marker,expected)
        def deliver():
            return step(self.c,self.binding,self.auth,self.pin,self.inbox,self.state,require_scope=True)
        original=self.c.post
        def detach(*args,**kwargs):
            response=original(*args,**kwargs)
            self.assertTrue(response.json()['data']['accepted'])
            marker.unlink()
            return response
        with patch.object(self.c,'post',detach),self.assertRaises(EvidenceChanged):
            deliver()
        with self.assertRaises(ScopeChanged):
            deliver()
        self.assertEqual(self.entries(),[(fingerprint,None,None)])
        self.write(marker,expected)
        self.assertEqual(deliver(),dict(state='duplicate',sequence=1))
        self.assertEqual(self.entries()[0][2],1)
        self.assertEqual(deliver(),dict(state='waiting',sequence=2))

    def test_replaced_packet_during_final_grant_stops_before_submit(self):
        from scripts.signed_queue import EvidenceChanged
        fingerprint=self.issue()
        path=self.inbox/'00000001.json'
        original=self.c.get
        def replace(*args,**kwargs):
            reply=original(*args,**kwargs)
            if (self.state/'journal.id').exists() and self.entries():
                staged=self.inbox/'replacement'
                self.write(staged,path.read_bytes())
                staged.replace(path)
            return reply
        with patch.object(self.c,'get',replace),patch.object(self.c,'post') as post:
            with self.assertRaises(EvidenceChanged):
                self.send()
            post.assert_not_called()
        self.assertEqual(self.entries(),[(fingerprint,None,None)])
        self.assertEqual(self.send()['state'],'accepted')

    def test_signature_removed_after_acceptance_requires_intact_original(self):
        from scripts.signed_queue import EvidenceChanged
        fingerprint=self.issue()
        signature=self.inbox/'00000001.sig'
        saved=signature.read_bytes()
        original=self.c.post
        def detach(*args,**kwargs):
            reply=original(*args,**kwargs)
            self.assertTrue(reply.json()['data']['accepted'])
            signature.unlink()
            return reply
        with patch.object(self.c,'post',detach),self.assertRaises(EvidenceChanged):
            self.send()
        self.assertEqual(self.entries(),[(fingerprint,None,None)])
        self.write(signature,b'x'*64)
        with self.assertRaises(InvalidSignature):
            self.send()
        self.assertEqual(self.entries(),[(fingerprint,None,None)])
        self.write(signature,saved)
        self.assertEqual(self.send()['state'],'duplicate')
        self.assertEqual(self.entries()[0][2],1)
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM report_history').fetchone()[0],1)

    def test_lost_local_continuity_never_confirms_server_acceptance(self):
        from scripts.signed_queue import EvidenceChanged,JournalChanged
        original=self.c.post
        for control,change,reason in [('host-configuration','pin',EvidenceChanged),
                                      ('misp-attribute','marker',JournalChanged),
                                      ('indicator-lifetime','packet',EvidenceChanged),
                                      ('restore-report','folder',EvidenceChanged)]:
            with self.subTest(control=control):
                self.select(control)
                fingerprint=self.issue()
                def replace(*args,**kwargs):
                    reply=original(*args,**kwargs)
                    self.assertTrue(reply.json()['data']['accepted'])
                    if change=='folder':
                        self.inbox.chmod(0o755)
                    else:
                        path={'marker':self.state/'journal.id','packet':self.inbox/'00000001.json',
                              'pin':self.pin}[change]
                        staged=path.with_suffix('.stage')
                        self.write(staged,path.read_bytes())
                        staged.replace(path)
                    return reply
                with patch.object(self.c,'post',replace),self.assertRaises(reason):
                    self.send()
                self.assertEqual(self.entries(),[(fingerprint,None,None)])
                self.inbox.chmod(0o700)
                self.assertEqual(self.send()['state'],'duplicate')
                self.assertEqual(self.entries()[0][2],1)

    def test_changed_evidence_then_withdrawal_leaves_pending_and_never_reopens(self):
        from scripts.signed_queue import EvidenceChanged
        fingerprint=self.issue()
        post=self.c.post
        def retire(*args,**kwargs):
            result=post(*args,**kwargs)
            self.assertTrue(result.json()['data']['accepted'])
            self.pin.unlink()
            return result
        with patch.object(self.c,'post',retire),self.assertRaises(EvidenceChanged):
            self.send()
        self.act(self.plan,'revoke')
        with patch('scripts.signed_queue.read_file') as read, self.assertRaises(PermissionError):
            self.send()
        read.assert_not_called()
        self.assertEqual(self.entries(),[(fingerprint,None,None)])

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

    def packets(self):
        return [(p.read_bytes(),p.with_suffix('.sig').read_bytes())
                for p in sorted(self.inbox.glob('*.json'))]

    def seal_batch(self,*,pending=False):
        self.signer=Ed25519PrivateKey.generate()
        self.proof=custody.attest(self.binding,self.key,self.packets())
        self.public=self.pin.read_bytes()
        self.second=self.signer.public_key().public_bytes_raw()
        return custody.seal(self.cfg,self.binding,self.public,self.proof,self.state,self.signer,pending=pending)

    def confirm_batch(self,archive):
        return custody.confirm(self.cfg,self.binding,self.public,self.second,archive,custody.digest(archive))

    def test_producer_attests_only_complete_valid_sequences(self):
        first=self.issue()
        self.issue(2,previous=first)
        a,b=self.packets()
        for invalid in ([],[b],[a,a],[b,a]):
            with self.assertRaises(ValueError):
                custody.attest(self.binding,self.key,invalid)
        with self.assertRaises(InvalidSignature):
            custody.attest(self.binding,self.key,[a,(b[0]+b' ',b[1])])
        self.issue(2,previous=first,observed_at=self.at+1)
        with self.assertRaises(ValueError):
            custody.attest(self.binding,self.key,self.packets())

    def test_relinked_interior_packet_cannot_be_sealed(self):
        first=self.issue()
        self.send()
        self.issue(2,previous=first)
        self.send()
        self.seal_batch()
        args=(self.cfg,self.binding,self.public,self.proof,self.state)
        with self.assertRaises(ValueError):
            custody.seal(*args,self.key)
        with closing(sqlite3.connect(self.state/'delivery.sqlite')) as db,db:
            db.execute('UPDATE delivery SET fingerprint=? WHERE seq=1',('a'*64,))
            db.execute('UPDATE delivery SET previous=? WHERE seq=2',('a'*64,))
            # Exercise producer verification independently of the local cursor.
            custody.checkpoint(db,db.execute('SELECT * FROM delivery WHERE seq=2').fetchone())
        with self.assertRaises(ValueError):
            custody.seal(*args,self.signer)

    def test_custodian_cannot_override_producer_or_ledger(self):
        first=self.issue()
        self.send()
        backup=self.seal_batch()
        for position,bad in enumerate(('a'*64,'b'*64,self.at,'c'*64,1)):
            with self.subTest(position=position):
                body=json.loads(json.dumps(backup['body']))
                body['entries'][0][position]=bad
                with self.assertRaises(ValueError):
                    self.confirm_batch(custody.sign(self.signer,body))
        body=json.loads(json.dumps(backup['body']))
        body['manifest']['body']['chain']='0'*64
        with self.assertRaises(InvalidSignature):
            self.confirm_batch(custody.sign(self.signer,body))
        with self.assertRaises(InvalidSignature):
            self.confirm_batch(backup|dict(signature='0'*128))
        self.issue(2,previous=first)
        self.send()
        with self.assertRaises(ValueError):
            self.confirm_batch(backup)

    def test_recovery_requires_receipts_and_preserves_prior_state(self):
        self.issue()
        self.lost_receipt()
        with self.assertRaises(ValueError):
            self.seal_batch()
        self.assertEqual(self.send()['state'],'duplicate')
        archive=self.seal_batch()
        parent=self.state.parent
        target=parent/'archive'
        expected=custody.save(target,archive)
        with self.assertRaises(FileExistsError):
            custody.save(target,archive)
        args=(self.cfg,self.binding,self.public,self.second,archive)
        with self.assertRaises(ValueError):
            custody.recover(*args,'0'*64,parent)
        with patch.object(custody,'sync_dir',side_effect=OSError),self.assertRaises(OSError):
            custody.recover(*args,expected,parent)
        self.assertEqual(list(parent.glob('recovered-*')),[])
        before=self.entries()
        old=self.state
        self.act(self.plan,'revoke')
        self.pin.unlink()
        for path in self.inbox.iterdir():
            path.unlink()
        self.state=custody.recover(*args,expected,parent)
        self.assertNotEqual(old,self.state)
        self.assertTrue((old/'delivery.sqlite').exists())
        self.assertEqual(before,self.entries())
        with self.assertRaises(PermissionError):
            self.send()

    def test_custody_cli_offline_roundtrip(self):
        self.issue()
        self.send()
        self.seal_batch()
        root=self.state.parent
        secret,second,proof,target=[root/name for name in ('secret','public','proof','archive')]
        self.write(secret,self.signer.private_bytes_raw())
        self.write(second,self.second)
        custody.save(proof,self.proof)
        def invoke(cmd,key,*extra):
            return subprocess.run([sys.executable,'-m','scripts.queue_custody',cmd,self.path,
                *self.binding,self.pin,key,target,*extra],capture_output=True,check=True,text=True).stdout.strip()
        expected=invoke('seal',secret,'--manifest',proof,'--state',self.state)
        self.assertEqual(expected,sha256(target.read_bytes()).hexdigest())
        self.assertEqual(target.stat().st_mode&0o777,0o600)
        self.assertNotIn(self.auth.read_bytes(),target.read_bytes())
        secret.unlink()
        self.assertEqual(json.loads(invoke('check',second,'--expected',expected)),
                         dict(verified_rows=1,release='held'))
        state=Path(invoke('restore',second,'--expected',expected,'--parent',root))
        self.assertEqual(state.parent,root)
        self.state=state
        self.assertEqual(self.send(),dict(state='waiting',sequence=2))
        target.chmod(0o644)
        with self.assertRaises(subprocess.CalledProcessError):
            invoke('check',second,'--expected',expected)

    def reserve(self):
        with patch.object(self.c,'post',side_effect=httpx.ConnectError('before submit')):
            with self.assertRaises(httpx.ConnectError):
                self.send()

    def pending_args(self,archive):
        return self.cfg,self.binding,self.public,self.second,archive,custody.digest(archive)

    def test_reserved_tail_needs_live_grant_and_unchanged_packet(self):
        first=self.issue()
        self.send()
        second=self.issue(2,previous=first)
        self.reserve()
        archive=self.seal_batch(pending=True)
        args=self.pending_args(archive)
        mark=archive['body']['interruption']
        self.assertEqual((mark['status'],mark['server_receipt']),('reserved',None))
        with self.assertRaises(ValueError):
            custody.confirm(*args)
        self.act(self.plan,'pause')
        self.state=custody.recover(*args,self.state.parent,pending=True)
        with self.assertRaises(PermissionError):
            self.send()
        self.act(self.plan,'resume')
        (self.inbox/'00000002.json').unlink()
        with self.assertRaises(ValueError):
            self.send()
        self.issue(2,previous=first,report=dict(result=True,message='new bytes'))
        with self.assertRaises(ValueError):
            self.send()
        self.assertEqual(self.entries()[-1],(second,None,None))
        self.assertEqual(self.issue(2,previous=first),second)
        self.assertEqual(self.send(),dict(sequence=2,state='accepted'))
        with self.assertRaises(ValueError):
            custody.confirm(*args,pending=True)
        with self.assertRaises(ValueError):
            self.seal_batch(pending=True)

    def test_committed_pending_tail_requires_fresh_receipt(self):
        self.issue()
        self.lost_receipt()
        archive=self.seal_batch(pending=True)
        args=self.pending_args(archive)
        mark=archive['body']['interruption']
        self.assertEqual(mark['status'],'committed')
        self.assertRegex(mark['server_receipt'],r'^[a-f0-9]{64}$')
        self.state=custody.recover(*args,self.state.parent,pending=True)
        self.assertIsNone(self.entries()[0][1])
        self.lost_duplicate()
        with self.assertRaises(ValueError):
            custody.confirm(*args,pending=True)
        retry=self.seal_batch(pending=True)
        self.state=custody.recover(*self.pending_args(retry),self.state.parent,pending=True)
        self.assertEqual(self.send()['state'],'duplicate')
        self.assertNotEqual(self.entries()[0][1],mark['server_receipt'])
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM report_history').fetchone()[0],1)

    def lost_duplicate(self):
        post=self.c.post
        def interrupt(*args,**kwargs):
            self.assertTrue(post(*args,**kwargs).json()['data']['duplicate'])
            raise httpx.ReadTimeout('second interruption')
        with patch.object(self.c,'post',interrupt),self.assertRaises(httpx.ReadTimeout):
            self.send()

    def test_pending_cannot_hide_a_gap_or_replace_ledger_witness(self):
        first=self.issue()
        self.send()
        self.issue(2,previous=first)
        self.lost_receipt()
        archive=self.seal_batch(pending=True)
        for field,bad in [('status','reserved'),('anchor','0'*64),('server_receipt',None)]:
            body=json.loads(json.dumps(archive['body']))
            body['interruption'][field]=bad
            altered=custody.sign(self.signer,body)
            with self.subTest(field=field),self.assertRaises(ValueError):
                custody.confirm(*self.pending_args(altered),pending=True)
        with closing(sqlite3.connect(self.state/'delivery.sqlite')) as db,db:
            db.execute('UPDATE delivery SET receipt=NULL,duplicate=NULL WHERE seq=1')
        with self.assertRaises(ValueError):
            self.seal_batch(pending=True)

    def test_pending_review_after_revocation_never_authorizes_replay(self):
        self.issue()
        self.reserve()
        archive=self.seal_batch(pending=True)
        self.act(self.plan,'revoke')
        self.pin.unlink()
        self.state=custody.recover(*self.pending_args(archive),self.state.parent,pending=True)
        with self.assertRaises(PermissionError):
            self.send()
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM report_history').fetchone()[0],0)

    def test_cli_requires_explicit_pending_mode(self):
        self.issue()
        self.lost_receipt()
        self.seal_batch(pending=True)
        root=self.state.parent
        secret,public,manifest,target=[root/k for k in ('secret','public','manifest','target')]
        self.write(secret,self.signer.private_bytes_raw())
        self.write(public,self.second)
        custody.save(manifest,self.proof)
        def invoke(cmd,key,*extra):
            return subprocess.run([sys.executable,'-m','scripts.queue_custody',cmd,self.path,
                *self.binding,self.pin,key,target,*extra],capture_output=True,check=True,text=True).stdout.strip()
        expected=invoke('seal',secret,'--manifest',manifest,'--state',self.state,'--pending')
        secret.unlink()
        with self.assertRaises(subprocess.CalledProcessError):
            invoke('restore',public,'--expected',expected,'--parent',root)
        data=json.loads(invoke('check',public,'--expected',expected,'--pending'))
        self.assertEqual(data,dict(verified_rows=1,release='held',server_state='committed',
                                   acknowledged_rows=0,pending_sequence=1))
        self.state=Path(invoke('restore',public,'--parent',root,'--expected',expected,'--pending'))
        self.assertEqual(self.send()['state'],'duplicate')

    def test_pending_recovery_all_profiles_preserves_results(self):
        for name in self.inputs:
            with self.subTest(control=name):
                self.select(name)
                self.issue()
                self.lost_receipt()
                archive=self.seal_batch(pending=True)
                self.state=custody.recover(*self.pending_args(archive),self.state.parent,pending=True)
                self.assertEqual(self.send(),dict(sequence=1,state='duplicate'))
                self.assertEqual(self.confirm_batch(self.seal_batch())[0][-1],1)
        with txn(self.cfg,'harbor',False) as db:
            history=[json.loads(r[0]) for r in db.execute('SELECT body FROM report_history')]
        self.assertEqual(len(history),19)
        self.assertEqual({r['control'] for r in history},set(self.inputs))
        self.assertIn('unknown',{r['result'] for r in history})

    def test_pending_binding_and_expiry_checked_separately(self):
        self.issue()
        self.reserve()
        archive=self.seal_batch(pending=True)
        args=self.pending_args(archive)
        for binding in [('summit',*self.binding[1:]),('harbor','a'*64,*self.binding[2:]),
                        ('harbor',self.plan,'host-configuration','app')]:
            with self.subTest(binding=binding),self.assertRaises(ValueError):
                custody.recover(self.cfg,binding,*args[2:],self.state.parent,pending=True)
        self.assertEqual(list(self.state.parent.glob('recovered-*')),[])
        cycle(self.cfg,'harbor',lambda:now()+1201)
        self.state=custody.recover(*args,self.state.parent,pending=True)
        self.pin.unlink()
        with self.assertRaises(PermissionError):
            self.send()
        self.assertEqual(self.entries()[0][1:],(None,None))

    def assert_journal_blocked(self):
        from scripts.signed_queue import JournalChanged,read_file
        def guarded(path,limit):
            self.assertNotEqual(path.parent,self.inbox,'report opened after journal damage')
            return read_file(path,limit)
        with patch('scripts.signed_queue.read_file',guarded),patch.object(self.c,'post') as post:
            with self.assertRaises(JournalChanged):
                self.send()
            post.assert_not_called()

    def test_changed_interior_receipt_stops_before_next_input(self):
        prior=self.issue()
        self.send()
        head=self.issue(2,previous=prior)
        self.send()
        self.issue(3,previous=head)
        with closing(sqlite3.connect(self.state/'delivery.sqlite')) as db,db:
            db.execute('UPDATE delivery SET duplicate=1 WHERE seq=1')
        self.assert_journal_blocked()
        self.assertEqual(len(self.entries()),2)

    def test_lost_pending_reservation_cannot_be_replaced(self):
        self.issue()
        self.lost_receipt()
        archive=self.seal_batch(pending=True)
        with closing(sqlite3.connect(self.state/'delivery.sqlite')) as db,db:
            db.execute('DELETE FROM delivery')
        self.assert_journal_blocked()
        self.state=custody.recover(*self.pending_args(archive),self.state.parent,pending=True)
        self.assertEqual(self.send(),dict(state='duplicate',sequence=1))

    def test_missing_or_truncated_database_cannot_auto_initialize(self):
        self.issue()
        self.send()
        path=self.state/'delivery.sqlite'
        path.unlink()
        self.assert_journal_blocked()
        self.assertFalse(path.exists())
        self.write(path,b'')
        self.assert_journal_blocked()

    def test_swapped_or_lost_journal_marker(self):
        self.issue()
        self.send()
        marker=self.state/'journal.id'
        expected=marker.read_bytes()
        self.write(marker,b'f'*64)
        self.assert_journal_blocked()
        marker.unlink()
        self.assert_journal_blocked()
        self.write(marker,expected)
        self.assertEqual(self.send(),dict(state='waiting',sequence=2))

    def test_rollback_preserves_guard_and_trigger_removal_blocks(self):
        prior=self.issue()
        self.send()
        self.issue(2,previous=prior)
        with closing(sqlite3.connect(self.state/'delivery.sqlite')) as db:
            db.execute('DELETE FROM delivery')
            db.rollback()
        self.assertEqual(self.send(),dict(state='accepted',sequence=2))
        with closing(sqlite3.connect(self.state/'delivery.sqlite')) as db,db:
            db.execute('DROP TRIGGER invalidate_delete')
        self.assert_journal_blocked()

    def test_legacy_journal_requires_signed_recovery(self):
        prior=self.issue()
        self.send()
        # Recreate just the original eight-column table in a private folder.
        old=self.state
        self.state=old.parent/'legacy'
        self.state.mkdir(mode=0o700)
        path=self.state/'delivery.sqlite'
        self.write(path,b'')
        with closing(sqlite3.connect(old/'delivery.sqlite')) as src, closing(sqlite3.connect(path)) as dst, dst:
            dst.execute(src.execute("SELECT sql FROM sqlite_schema WHERE name='delivery'").fetchone()[0])
            dst.executemany('INSERT INTO delivery VALUES(?,?,?,?,?,?,?,?)',src.execute('SELECT * FROM delivery'))
        self.assert_journal_blocked()
        archive=self.seal_batch()
        self.state=custody.recover(*self.pending_args(archive),old.parent)
        self.issue(2,previous=prior)
        self.assertEqual(self.send(),dict(state='accepted',sequence=2))
        self.assertEqual(len(self.entries()),2)

    def test_offline_review_is_read_only_and_requires_both_files(self):
        from scripts.signed_queue import JournalChanged,review_journal
        head=self.issue()
        self.send()
        self.seal_batch()
        def review():
            return reconcile(self.cfg,self.binding,self.public,self.state,1,head)
        self.assertEqual(review(),1)
        with review_journal(self.state) as db:
            with self.assertRaises(sqlite3.OperationalError):
                db.execute('DELETE FROM delivery')
        for name in ('journal.id','delivery.sqlite'):
            path=self.state/name
            original=path.read_bytes()
            path.unlink()
            for operation in (review,self.seal_batch):
                with self.subTest(name=name,operation=operation.__name__),self.assertRaises(JournalChanged):
                    operation()
                self.assertFalse(path.exists())
            self.write(path,original)
        self.assertEqual(review(),1)

    def test_offline_guard_rejects_invalidated_cursor_with_identical_receipts(self):
        from scripts.signed_queue import JournalChanged
        head=self.issue()
        self.send()
        accepted=self.seal_batch()
        before=self.entries()
        with closing(sqlite3.connect(self.state/'delivery.sqlite')) as db,db:
            db.execute('UPDATE delivery SET duplicate=duplicate')
        self.assertEqual(self.entries(),before)
        with self.assertRaises(JournalChanged):
            reconcile(self.cfg,self.binding,self.public,self.state,1,head)
        with self.assertRaises(JournalChanged):
            custody.seal(self.cfg,self.binding,self.public,self.proof,self.state,self.signer)
        # An independently saved archive remains usable without the damaged journal.
        self.assertEqual(len(self.confirm_batch(accepted)),1)

    def test_marker_replacement_during_validation_prevents_signature(self):
        from scripts.signed_queue import JournalChanged
        self.issue()
        self.send()
        self.seal_batch()
        marker=self.state/'journal.id'
        original=custody.validate
        def replace(*args,**kwargs):
            result=original(*args,**kwargs)
            other=self.state/'copy'
            self.write(other,marker.read_bytes())
            other.replace(marker)
            return result
        with patch.object(custody,'validate',replace),patch.object(custody,'sign') as sign:
            with self.assertRaises(JournalChanged):
                custody.seal(self.cfg,self.binding,self.public,self.proof,self.state,self.signer)
            sign.assert_not_called()

    def test_unrecognized_schema_cannot_claim_pre_marker_migration(self):
        from scripts.signed_queue import JournalChanged
        self.issue()
        self.send()
        (self.state/'journal.id').unlink()
        with closing(sqlite3.connect(self.state/'delivery.sqlite')) as db,db:
            db.execute('DROP TABLE instance')
            db.execute('DROP TABLE progress')
        with self.assertRaises(JournalChanged):
            self.seal_batch()

    def test_interrupted_seal_rejects_authentic_anchor_before_receipt(self):
        self.issue()
        with txn(self.cfg,'harbor',False) as db:
            early=db.execute('SELECT tag FROM audit ORDER BY seq DESC LIMIT 1').fetchone()[0]
        self.lost_receipt()
        archive=self.seal_batch(pending=True)
        body=archive['body']
        altered=body|dict(interruption=body['interruption']|dict(anchor=early))
        with self.assertRaises(ValueError):
            custody.confirm(*self.pending_args(custody.sign(self.signer,altered)),pending=True)
        self.assertEqual(len(custody.confirm(*self.pending_args(archive),pending=True)),1)

    def test_multirow_review_resolves_receipts_with_one_ordered_audit_scan(self):
        from contextlib import contextmanager
        head='0'*64
        for n in range(1,9):
            head=self.issue(n,previous=head)
            if n==4:
                self.lost_receipt()
            self.send()
        statements=[]
        @contextmanager
        def trace(*args):
            with txn(*args) as db:
                db.set_trace_callback(statements.append)
                yield db
        with patch('scripts.receipt_review.txn',trace):
            self.assertEqual(reconcile(self.cfg,self.binding,self.pin.read_bytes(),self.state,8,head),8)
        lookups=[q for q in statements if 'FROM audit' in q and "verb='assessment-report'" in q]
        self.assertEqual(len(lookups),1)
        self.assertIn('ORDER BY seq',lookups[0])

    def test_intact_cursor_does_not_prove_receipt_belongs_to_observation(self):
        from scripts.signed_queue import checkpoint,review_journal
        first=self.issue()
        self.send()
        head=self.issue(2,previous=first)
        self.send()
        self.seal_batch()
        with txn(self.cfg,'harbor',False) as db:
            grant=db.execute("SELECT tag FROM audit WHERE verb='assessment-grant' LIMIT 1").fetchone()[0]
        with closing(sqlite3.connect(self.state/'delivery.sqlite')) as db,db:
            db.execute('UPDATE delivery SET receipt=? WHERE seq=1',(grant,))
            checkpoint(db,db.execute('SELECT * FROM delivery WHERE seq=2').fetchone())
        with review_journal(self.state) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM delivery').fetchone()[0],2)
        with self.assertRaises(ValueError):
            reconcile(self.cfg,self.binding,self.public,self.state,2,head)
        with self.assertRaises(ValueError):
            custody.seal(self.cfg,self.binding,self.public,self.proof,self.state,self.signer)

    def test_multiple_first_acceptances_block_even_with_valid_duplicate_tag(self):
        from cyberengine.store import audit,verify
        head=self.issue()
        self.lost_receipt()
        self.assertEqual(self.send()['state'],'duplicate')
        sealed=self.seal_batch()
        with txn(self.cfg,'harbor') as db:
            actor,ref=db.execute("""SELECT actor,ref FROM audit
                WHERE verb='assessment-report' ORDER BY seq LIMIT 1""").fetchone()
            audit(db,self.cfg,'harbor',actor,'assessment-report',ref)
            verify(db,self.cfg,'harbor')
        with self.assertRaises(ValueError):
            reconcile(self.cfg,self.binding,self.public,self.state,1,head)
        with self.assertRaises(ValueError):
            self.confirm_batch(sealed)

    def test_trusted_archive_distinguishes_two_genuine_duplicate_receipts(self):
        from scripts.review_delivery import compare
        from scripts.signed_queue import checkpoint
        head=self.issue()
        self.lost_receipt()
        self.lost_duplicate()
        with txn(self.cfg,'harbor',False) as db:
            earlier=db.execute("""SELECT tag FROM audit WHERE verb='assessment-report'
                                ORDER BY seq DESC LIMIT 1""").fetchone()[0]
        self.assertEqual(self.send()['state'],'duplicate')
        archive=self.seal_batch()
        args=self.pending_args(archive)
        self.assertEqual(compare(*args,self.state)['matched_rows'],1)
        with closing(sqlite3.connect(self.state/'delivery.sqlite')) as db,db:
            self.assertNotEqual(db.execute('SELECT receipt FROM delivery').fetchone()[0],earlier)
            db.execute('UPDATE delivery SET receipt=?',(earlier,))
            checkpoint(db,db.execute('SELECT * FROM delivery').fetchone())
        # Both receipts are valid for the same report, but only one is in the archive.
        self.assertEqual(reconcile(self.cfg,self.binding,self.public,self.state,1,head),1)
        with self.assertRaisesRegex(ValueError,'differs from signed'):
            compare(*args,self.state)
        repaired=custody.recover(*args,self.state.parent)
        self.assertEqual(compare(*args,repaired)['matched_rows'],1)

    def test_review_command_after_revocation_has_no_producer_inputs_or_grant(self):
        self.issue()
        self.lost_receipt()
        archive=self.seal_batch(pending=True)
        folder=self.state.parent
        second=folder/'public'
        self.write(second,self.second)
        target=folder/'backup'
        expected=custody.save(target,archive)
        self.act(self.plan,'revoke')
        self.auth.unlink()
        self.inbox.rename(folder/'removed')
        def run(pin,*args):
            return subprocess.run([sys.executable,'-m','scripts.review_delivery',self.path,
                *self.binding,self.pin,second,target,self.state,'--expected',pin,*args],
                capture_output=True,text=True,timeout=30)
        result=run(expected,'--pending')
        self.assertEqual(result.returncode,0)
        self.assertEqual(json.loads(result.stdout),dict(matched_rows=1,acknowledged_rows=0,
                         pending_sequence=1,release='held'))
        for denial in (run(expected),run('f'*64,'--pending')):
            self.assertEqual(denial.returncode,2)
            self.assertEqual(denial.stdout,'')
            self.assertNotIn(str(folder),denial.stderr)
            self.assertNotIn(self.plan,denial.stderr)
        self.assertEqual(self.entries()[0][1:],(None,None))

    def test_combined_review_after_revocation_and_distinct_keys(self):
        from scripts import anchor
        from scripts.review_delivery import review_chain
        self.issue()
        self.send()
        archive=self.seal_batch()
        self.act(self.plan,'run')
        cycle(self.cfg,'harbor')
        self.act(self.plan,'revoke')
        self.auth.unlink()
        self.inbox.rename(self.state.parent/'withdrawn')
        args=(*self.pending_args(archive),self.state)
        auditor=Ed25519PrivateKey.generate()
        receipt=anchor.seal(self.cfg,'harbor',auditor)
        public=auditor.public_key().public_bytes_raw()
        pin=custody.digest(receipt)
        results=review_chain(*args,public,receipt,pin)
        self.assertEqual(results,dict(matched_rows=1,acknowledged_rows=1,pending_sequence=None,
            release='held',customer_acceptance='pending',history=dict(reports=1,failures=1,
            unknowns=0,outstanding_adverse=0,latest_referenced=True)))
        for key in [self.key,self.signer]:
            reused=anchor.seal(self.cfg,'harbor',key)
            with self.assertRaisesRegex(ValueError,'distinct'):
                review_chain(*args,key.public_key().public_bytes_raw(),reused,custody.digest(reused))
        with self.assertRaises(ValueError):
            review_chain(*args,public,receipt,'0'*64)
        with self.assertRaises(InvalidSignature):
            review_chain(*args,Ed25519PrivateKey.generate().public_key().public_bytes_raw(),receipt,pin)
        with self.assertRaises(ValueError):
            review_chain(*args[:5],'0'*64,self.state,public,receipt,pin)

    def test_combined_review_rejects_commit_between_ledger_reads(self):
        from scripts import anchor,review_delivery
        self.issue()
        self.send()
        archive=self.seal_batch()
        auditor=Ed25519PrivateKey.generate()
        receipt=anchor.seal(self.cfg,'harbor',auditor)
        original=review_delivery.checked_history
        withdrawals=[]
        def concurrent_withdrawal(*args,**options):
            result=original(*args,**options)
            self.assertEqual(result['quality']['distinct_references'],0)
            self.act(self.plan,'revoke')
            withdrawals.append(self.plan)
            return result
        with patch.object(review_delivery,'checked_history',concurrent_withdrawal),self.assertRaises(ValueError):
            review_delivery.review_chain(*self.pending_args(archive),self.state,
                auditor.public_key().public_bytes_raw(),receipt,custody.digest(receipt),quality=True)
        self.assertEqual(withdrawals,[self.plan])
        # The archive remains valid. Only its comparison at the previous head was blocked.
        self.assertEqual(len(self.confirm_batch(archive)),1)
        current=anchor.seal(self.cfg,'harbor',auditor)
        result=review_delivery.review_chain(*self.pending_args(archive),self.state,
            auditor.public_key().public_bytes_raw(),current,custody.digest(current))
        self.assertEqual(result['history']['outstanding_adverse'],1)
        self.assertFalse(result['history']['latest_referenced'])

    def test_combined_review_cli_does_not_downgrade_partial_inputs(self):
        from scripts import anchor
        self.issue()
        self.send()
        archive=self.seal_batch()
        self.act(self.plan,'revoke')
        folder=self.state.parent
        self.write(folder/'custodian',self.second)
        trusted=custody.save(folder/'backup',archive)
        key=Ed25519PrivateKey.generate()
        receipt=anchor.seal(self.cfg,'harbor',key)
        self.write(folder/'receipt',json.dumps(receipt).encode())
        self.write(folder/'auditor',key.public_key().public_bytes_raw())
        flags=['--audit-public',folder/'auditor','--audit-receipt',folder/'receipt',
               '--audit-expected',custody.digest(receipt)]
        def run(options):
            return subprocess.run([sys.executable,'-m','scripts.review_delivery',self.path,
                *self.binding,self.pin,folder/'custodian',folder/'backup',self.state,'--expected',trusted,
                *options],capture_output=True,text=True,timeout=35)
        ok=run(flags)
        self.assertEqual(ok.returncode,0,ok.stderr)
        self.assertEqual(json.loads(ok.stdout)['history']['outstanding_adverse'],1)
        for options in [flags[:2],flags+['--pending'],flags[:-1]+['0'*64]]:
            denied=run(options)
            self.assertEqual(denied.returncode,2)
            self.assertEqual(denied.stdout,'')
            self.assertNotIn(str(folder),denied.stderr)
            self.assertNotIn(self.plan,denied.stderr)
