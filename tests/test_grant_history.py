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
