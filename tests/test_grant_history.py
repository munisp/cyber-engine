"""Synthetic grant histories joined to the staging API, queue and audit checkpoint."""
import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.assessment import cycle
from cyberengine.store import now, digest, txn
from scripts import anchor, grant_history, queue_custody as custody
from scripts.release import check_document
from scripts.review_delivery import review_chain
from tests import test_signed_queue as queue


class GrantReview(unittest.TestCase):
    setUpClass=classmethod(queue.Intake.setUpClass.__func__)
    tearDownClass=classmethod(queue.Intake.tearDownClass.__func__)
    token=queue.Intake.token
    request=queue.Intake.request
    enroll=queue.Intake.enroll
    act=queue.Intake.act
    select=queue.Intake.select
    send=queue.Intake.send
    seal_batch=queue.Intake.seal_batch
    packets=queue.Intake.packets
    issue=queue.Intake.issue
    write=queue.Intake.write

    def setUp(self):
        queue.base.Platform.setUp(self)
        self.at=now()-60
        self.inputs=queue.test_assessment.fixtures(self.at)
        self.plan=self.enroll()
        self.key=Ed25519PrivateKey.generate()
        self.observer=Ed25519PrivateKey.generate()
        self.reader=self.observer.public_key().public_bytes_raw()
        self.select('access-policy')
        self.tags=self.grants()
        self.first=self.issue()
        self.docs=[self.witness()]

    def grants(self):
        tags=[]
        for _ in range(4):
            response=self.c.get('/v1/harbor/assessment-grant',
                headers={'Authorization':'Bearer '+self.auth.read_text()}).raise_for_status().json()
            self.end=response['data']['expires']
            tags.append(response['audit_tag'])
        return tags

    def witness(self,n=1,previous='0'*64):
        return grant_history.attest(self.cfg,self.binding,self.pin.read_bytes(),self.observer,
            n,previous,*self.packets()[n-1],self.end,self.tags)

    def finish(self,second=False):
        self.assertEqual(self.send()['state'],'accepted')
        if second:
            self.tags=self.grants()
            self.issue(2,previous=self.first)
            self.docs.append(self.witness(2,self.first))
            self.assertEqual(self.send()['state'],'accepted')
        archive=self.seal_batch()
        self.act(self.plan,'run')
        cycle(self.cfg,'harbor')
        self.act(self.plan,'revoke')
        self.auth.unlink()
        for path in self.inbox.iterdir():
            path.unlink()
        auditor=Ed25519PrivateKey.generate()
        receipt=anchor.seal(self.cfg,'harbor',auditor)
        self.args=(self.cfg,self.binding,self.public,self.second,archive,digest(archive),
                   self.state,auditor.public_key().public_bytes_raw(),receipt,digest(receipt))

    def review(self,docs,observer=None,pin=None):
        return review_chain(*self.args,grants=(observer or self.reader,docs,pin or digest(docs)))

    def test_offline_multiple_packets_after_withdrawal_and_expiry(self):
        self.finish(second=True)
        with patch('scripts.grant_history.now',return_value=self.end+1):
            result=self.review(self.docs)
        self.assertEqual(result['grant_history'],dict(packets=2,matched_grants=8,ordered=True,release='held'))
        # One evaluation consumes one adverse observation. Both deliveries
        # can be fully witnessed while the second still awaits assessment.
        self.assertEqual(result['history'],dict(reports=2,failures=1,unknowns=0,
                                                outstanding_adverse=1,latest_referenced=False))
        self.assertEqual(result['customer_acceptance'],'pending')
        for documents in (self.docs[::-1],self.docs[:1],self.docs[:1]*2):
            with self.assertRaises(ValueError):
                self.review(documents)
        changed=custody.sign(self.observer,self.docs[1]['body']|dict(tags=self.docs[0]['body']['tags']))
        with self.assertRaises(grant_history.GrantMismatch):
            self.review([self.docs[0],changed])

    def test_signed_claims_must_match_original_scope_order_and_clock(self):
        self.finish()
        for change in [dict(tags=self.tags[::-1]),dict(tags=self.tags[:1]+self.tags[2:]),
                       dict(tags=self.tags[:2]*2),dict(tags=['f'*64]*4),dict(deadline=self.end-1),
                       dict(issued=self.end),dict(issued=True),dict(sequence=True),dict(packet='f'*64),
                       dict(observation='0'*64),dict(tenant_scope='0'*64),dict(scope='0'*64)]:
            changed=custody.sign(self.observer,self.docs[0]['body']|change)
            with self.subTest(field=next(iter(change))),self.assertRaises(grant_history.GrantMismatch):
                self.review([changed])

    def test_observer_signature_archive_pin_and_distinct_roles(self):
        self.finish()
        with self.assertRaises(ValueError):
            self.review(self.docs,pin='0'*64)
        for key in (self.public,self.second,self.args[7]):
            with self.assertRaisesRegex(ValueError,'distinct'):
                self.review(self.docs,key)
        with self.assertRaises(InvalidSignature):
            self.review(self.docs,Ed25519PrivateKey.generate().public_key().public_bytes_raw())
        with self.assertRaises(ValueError):
            check_document(self.docs)

    def test_capture_blocks_stale_grants_changed_plan_and_retroactive_attestation(self):
        self.grants()
        with self.assertRaises(grant_history.GrantMismatch):
            self.witness()
        self.act(self.plan,'pause')
        self.act(self.plan,'resume')
        self.tags=self.tags[:2]+self.grants()[-2:]
        with self.assertRaises(grant_history.GrantMismatch):
            self.witness()
        self.tags=self.grants()
        self.send()
        self.tags=self.grants()
        with self.assertRaises(grant_history.GrantMismatch):
            self.witness()

    def test_block_untrusted_producer_or_expired_authority_before_signing(self):
        with patch('scripts.grant_history.now',return_value=self.end),self.assertRaises(ValueError):
            self.witness()
        with patch.object(self,'observer',self.key),self.assertRaises(ValueError):
            self.witness()
        self.write(self.inbox/'00000001.sig',bytes(64))
        with self.assertRaises(InvalidSignature):
            self.witness()

    def test_review_detects_a_commit_between_archive_and_grant_checks(self):
        self.finish()
        original=grant_history.match
        def later(*args):
            self.request('analyst','assessment-status')
            return original(*args)
        with patch.object(grant_history,'match',later),self.assertRaises(grant_history.GrantMismatch):
            self.review(self.docs)

    def test_pause_before_delivery_invalidates_prior_collection_window(self):
        self.act(self.plan,'pause')
        self.act(self.plan,'resume')
        self.finish()
        # The relay obtained a live grant after resumption. The earlier
        # observation window still cannot support uninterrupted authority.
        ordinary=review_chain(*self.args)
        self.assertEqual(ordinary['acknowledged_rows'],1)
        self.assertNotIn('grant_history',ordinary)
        with self.assertRaises(grant_history.GrantMismatch):
            self.review(self.docs)

    def test_other_tenant_receipts_do_not_establish_coverage(self):
        self.enroll(tenant='summit')
        peer=self.c.get('/v1/summit/assessment-grant',
            headers={'Authorization':'Bearer '+self.token('identity','summit')}).raise_for_status().json()
        self.finish()
        changed=custody.sign(self.observer,self.docs[0]['body']|
                             dict(tags=[peer['audit_tag'],*self.tags[1:]]))
        with self.assertRaises(grant_history.GrantMismatch):
            self.review([changed])

    def test_grants_after_original_acceptance_cannot_replace_capture(self):
        self.send()
        tags=self.grants()
        with txn(self.cfg,'harbor',False) as db:
            head=db.execute('SELECT tag FROM audit ORDER BY seq DESC LIMIT 1').fetchone()[0]
        entries=self.seal_batch()['body']['entries']
        bogus=[custody.sign(self.observer,self.docs[0]['body']|dict(tags=tags,issued=now()))]
        with self.assertRaises(grant_history.GrantMismatch):
            grant_history.match(self.cfg,self.binding,self.public,self.reader,bogus,digest(bogus),entries,head)

    def test_private_cli_requires_all_proofs_and_prints_only_summary(self):
        self.finish()
        root=self.state.parent
        def file(name,data):
            path=root/name
            self.write(path,data if type(data) is bytes else json.dumps(data).encode())
            return path
        args=[sys.executable,'-m','scripts.review_delivery',self.path,*self.binding,self.pin,
              file('custodian',self.second),file('archive',self.args[4]),self.state,'--expected',self.args[5],
              '--audit-public',file('audit',self.args[7]),'--audit-receipt',file('receipt',self.args[8]),
              '--audit-expected',self.args[9],'--grant-public',file('observer',self.reader),
              '--grant-history',file('grants',self.docs)]
        def run(*extra):
            return subprocess.run(args+list(extra),capture_output=True,timeout=20)
        self.assertEqual(run().returncode,2)
        self.assertEqual(run('--grant-expected','0'*64).returncode,2)
        ok=run('--grant-expected',digest(self.docs))
        self.assertEqual(ok.returncode,0)
        self.assertEqual(json.loads(ok.stdout),self.review(self.docs))
        self.assertNotIn(self.tags[0].encode(),ok.stdout)
        self.assertNotIn(self.plan.encode(),ok.stdout)

    def interruption(self,committed=False):
        if committed:
            queue.Intake.lost_receipt(self)
        else:
            queue.Intake.reserve(self)
        self.signer=Ed25519PrivateKey.generate()
        self.public=self.pin.read_bytes()
        self.second=self.signer.public_key().public_bytes_raw()
        manifest=custody.attest(self.binding,self.key,self.packets())
        self.seal_args=(self.cfg,self.binding,self.public,manifest,self.state,self.signer)
        self.grants=(self.reader,self.docs,digest(self.docs))
        archive=custody.seal(*self.seal_args,pending=True,grants=self.grants)
        return self.cfg,self.binding,self.public,self.second,archive,digest(archive)

    def test_reservation_restores_an_empty_receipt_then_accepts_original(self):
        from scripts.review_delivery import compare
        args=self.interruption()
        self.assertEqual(args[4]['body']['purpose'],custody.WITNESSED)
        with self.assertRaises(ValueError):
            check_document(args[4])
        self.state=custody.recover(*args,self.state.parent,pending=True,grants=self.grants)
        summary=compare(*args,self.state,pending=True,grants=self.grants)
        self.assertEqual(summary['server_state'],'reserved')
        self.assertEqual(summary['acknowledged_rows'],0)
        self.assertEqual(summary['grant_history']['matched_grants'],4)
        self.assertEqual(queue.Intake.entries(self),[(self.first,None,None)])
        self.assertEqual(self.send()['state'],'accepted')
        with self.assertRaises(ValueError):
            custody.confirm(*args,pending=True,grants=self.grants)

    def test_partial_batch_restores_prefix_and_pending_observation(self):
        self.send()
        self.tags=self.grants()
        self.issue(2,previous=self.first)
        self.docs.append(self.witness(2,self.first))
        args=self.interruption()
        self.assertEqual(args[4]['body']['interruption']['grant_history']['matched_grants'],8)
        self.state=custody.recover(*args,self.state.parent,pending=True,grants=self.grants)
        first,second=queue.Intake.entries(self)
        self.assertIsNotNone(first[1])
        self.assertEqual(second[1:],(None,None))
        self.assertEqual(self.send(),dict(sequence=2,state='accepted'))

    def test_grant_history_expiry_and_resumption_block_unsubmitted_tail(self):
        args=self.interruption()
        with patch('scripts.grant_history.now',return_value=self.end),self.assertRaises(ValueError):
            custody.recover(*args,self.state.parent,pending=True,grants=self.grants)
        self.act(self.plan,'pause')
        self.act(self.plan,'resume')
        with self.assertRaises(grant_history.GrantMismatch):
            custody.confirm(*args,pending=True,grants=self.grants)
        with self.assertRaises(grant_history.GrantMismatch):
            custody.seal(*self.seal_args,pending=True,grants=self.grants)

    def test_committed_tail_prior_to_withdrawal_is_historical_only(self):
        from scripts.review_delivery import compare
        args=self.interruption(committed=True)
        self.act(self.plan,'revoke')
        with patch('scripts.grant_history.now',return_value=self.end+60):
            self.state=custody.recover(*args,self.state.parent,pending=True,grants=self.grants)
            result=compare(*args,self.state,pending=True,grants=self.grants)
        self.assertEqual(result['server_state'],'committed')
        self.assertEqual(result['acknowledged_rows'],0)
        self.assertEqual(queue.Intake.entries(self),[(self.first,None,None)])
        with self.assertRaises(PermissionError):
            self.send()

    def test_failed_proof_cannot_be_downgraded_to_an_unwitnessed_archive(self):
        args=self.interruption()
        parent=self.state.parent
        original=set(parent.iterdir())
        for value in (None,(self.reader,self.docs,'0'*64),(self.second,self.docs,digest(self.docs)),
                      (self.public,self.docs,digest(self.docs)),(self.reader,[],digest([]))):
            with self.assertRaises(ValueError):
                custody.recover(*args,parent,pending=True,grants=value)
        self.assertEqual(set(parent.iterdir()),original)
        legacy=custody.seal(*self.seal_args,pending=True)
        with self.assertRaises(ValueError):
            custody.confirm(*args[:4],legacy,digest(legacy),pending=True,grants=self.grants)
        with self.assertRaises(ValueError):
            custody.seal(*self.seal_args,grants=self.grants)
        with self.assertRaises(ValueError):
            custody.seal(*self.seal_args,pending=True,grants=(self.second,self.docs,digest(self.docs)))

    def test_intervening_withdrawal_removes_inactive_restore_directory(self):
        args=self.interruption()
        parent=self.state.parent
        original=set(parent.iterdir())
        sync=custody.sync_dir
        def withdraw(path):
            sync(path)
            if path==parent:
                self.act(self.plan,'revoke')
        with patch.object(custody,'sync_dir',withdraw),self.assertRaises(grant_history.GrantMismatch):
            custody.recover(*args,parent,pending=True,grants=self.grants)
        self.assertEqual(set(parent.iterdir()),original)
        self.assertEqual(queue.Intake.entries(self),[(self.first,None,None)])

    def test_resigned_grants_do_not_replace_authorization_before_interruption(self):
        args=self.interruption()
        for change in [dict(sequence=False),dict(tags=self.tags[::-1]),dict(deadline=self.end-1),
                       dict(observation='a'*64),dict(packet='b'*64),dict(tags=self.tags[1:2]*4)]:
            docs=[custody.sign(self.observer,self.docs[0]['body']|change)]
            with self.subTest(field=next(iter(change))),self.assertRaises(grant_history.GrantMismatch):
                custody.seal(*self.seal_args,pending=True,grants=(self.reader,docs,digest(docs)))
        bad=args[4]['body']
        bad['interruption']['grant_history']['packets']=True
        forged=custody.sign(self.signer,bad)
        with self.assertRaises(ValueError):
            custody.confirm(*args[:4],forged,digest(forged),pending=True,grants=self.grants)

    def test_witnessed_cli_requires_matching_grants_across_all_steps(self):
        from pathlib import Path
        self.interruption(committed=True)
        root=self.state.parent
        def file(name,data):
            path=root/name
            self.write(path,data if type(data) is bytes else json.dumps(data).encode())
            return path
        private=file('custodian-private',self.signer.private_bytes_raw())
        public=file('custodian-public',self.second)
        manifest=file('manifest',self.seal_args[3])
        output=root/'sealed'
        flags=['--grant-public',file('observer',self.reader),'--grant-history',file('history',self.docs),
               '--grant-expected',digest(self.docs)]
        def run(op,key,*extra):
            cmd=['scripts.review_delivery'] if op=='compare' else ['scripts.queue_custody',op]
            return subprocess.run([sys.executable,'-m',*cmd,self.path,*self.binding,
                                   self.pin,key,output,*extra],capture_output=True,text=True,timeout=30)
        args=['--pending','--state',self.state,'--manifest',manifest]
        self.assertNotEqual(run('seal',private,*args,*flags[:-2]).returncode,0)
        self.assertFalse(output.exists())
        sealed=run('seal',private,*args,*flags)
        self.assertEqual(sealed.returncode,0)
        private.unlink()
        pending=['--pending','--expected',sealed.stdout.strip()]
        for incomplete in ([],flags[:-2],flags[:-1]+['0'*64]):
            rejected=run('check',public,*pending,*incomplete)
            self.assertNotEqual(rejected.returncode,0)
            self.assertFalse(rejected.stdout)
            self.assertNotIn(str(root),rejected.stderr)
        checked=json.loads(run('check',public,*pending,*flags).stdout)
        self.assertEqual(checked['server_state'],'committed')
        self.assertEqual(checked['grant_history']['matched_grants'],4)
        origin=set(root.iterdir())
        self.assertNotEqual(run('restore',public,*pending,'--parent',root).returncode,0)
        self.assertEqual(set(root.iterdir()),origin)
        result=run('restore',public,*pending,'--parent',root,*flags)
        self.assertEqual(result.returncode,0)
        self.state=Path(result.stdout.strip())
        compared=run('compare',public,self.state,*pending,*flags)
        self.assertEqual(json.loads(compared.stdout)['grant_history'],checked['grant_history'])
        self.assertNotIn(self.tags[0],compared.stdout)
        self.assertEqual(self.send()['state'],'duplicate')
