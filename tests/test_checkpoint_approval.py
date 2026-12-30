"""Independent synthetic review, publication and guarded restart checks."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.checkpoints import (RestartDenied, advance, approve, authorize_restart,
                                     confirm, confirm_restart, review, seal)
from cyberengine.stage import write_private
from cyberengine.store import audit, canonical, digest, load, txn
from scripts.release import check_document
from tests import test_service as base


def public(key):
    return key.public_key().public_bytes_raw().hex()


class SignedRenewal(unittest.TestCase):
    setUpClass=classmethod(base.Platform.setUpClass.__func__)
    tearDownClass=classmethod(base.Platform.tearDownClass.__func__)

    def setUp(self):
        base.Platform.setUp(self)
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder=Path(tmp.name)
        self.policy={}
        self.proofs=[]
        for t in self.cfg['tenants']:
            signer,reader=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
            prior=seal(self.cfg,t,signer)
            self.policy[t]=dict(custodian=public(signer),reviewer=public(reader),baseline=digest(prior))
            self.proofs.append(self.proof(t,signer,prior))
            if t=='harbor':
                self.signer,self.reader,self.prior=signer,reader,prior
        self.cfg['checkpoint_reviewers']=self.policy
        self.pin=digest(self.prior)
        self.append()
        self.reviewed=review(self.cfg,'harbor',self.prior,self.signer.public_key(),self.pin)['review_digest']

    def proof(self,t,key,doc):
        path=self.folder/digest(doc)
        pub=path.with_suffix('.pub')
        write_private(pub,key.public_key().public_bytes_raw())
        write_private(path,canonical(doc).encode())
        return t,pub,path,digest(doc)

    def append(self):
        with txn(self.cfg,'harbor') as db:
            audit(db,self.cfg,'harbor','harbor-owner','example',digest('test'))

    def sign(self):
        return approve(self.cfg,'harbor',self.prior,self.reader,self.pin,self.reviewed)

    def renew(self,doc):
        return advance(self.cfg,'harbor',self.prior,self.signer,self.pin,self.reviewed,approval=doc)

    def test_stale_position_and_changed_reviewer_have_distinct_refusals(self):
        from cyberengine.checkpoints import screen_restart
        from scripts.stream_restart import confirm_refusal
        # A second config in the same directory leaves the shared fixture intact.
        path=self.path.with_name('renewal.json')
        self.addCleanup(path.unlink,missing_ok=True)
        config=json.loads(self.path.read_bytes()) | dict(
            require_restart_checkpoints=True,checkpoint_reviewers=deepcopy(self.policy))
        path.write_text(canonical(config))
        self.assertEqual(confirm_refusal('stale',path,self.proofs),'audit_tail')
        with self.assertRaises(ValueError):
            confirm_refusal('reviewer',path,self.proofs)
        current=[row for row in self.proofs if row[0]!='harbor']
        current.append(self.proof('harbor',self.signer,self.renew(self.sign())))
        screen_restart(load(path),current)
        for role in ('reviewer','stale'):
            with self.assertRaisesRegex(ValueError,'unexpected restart clearance'):
                confirm_refusal(role,path,current)
        config['checkpoint_reviewers']['harbor']['reviewer']=public(Ed25519PrivateKey.generate())
        path.write_text(canonical(config))
        self.assertEqual(confirm_refusal('reviewer',path,current),'signature')
        with self.assertRaises(ValueError):
            confirm_refusal('stale',path,current)

    def test_two_keys_guard_growth_and_idle_tenant(self):
        doc=self.renew(self.sign())
        body=doc['body']
        self.assertEqual(body['version'],3)
        proof=body['approval']
        self.reader.public_key().verify(bytes.fromhex(proof['signature']),canonical(proof['body']).encode())
        self.assertEqual(proof['body']['reviewed'],self.reviewed)
        current=[x for x in self.proofs if x[0]!='harbor']+[self.proof('harbor',self.signer,doc)]
        for missing in (None,self.proofs,current[1:]):
            with self.assertRaises(RestartDenied):
                authorize_restart(self.cfg,missing)
        with patch.dict(self.policy['harbor'],reviewer=public(Ed25519PrivateKey.generate())):
            with self.assertRaises(RestartDenied):
                authorize_restart(self.cfg,current)
        self.assertNotIn('_restart_heads',self.cfg)
        authorize_restart(self.cfg,current)
        self.assertEqual(set(self.cfg['_restart_heads']),{'summit','harbor'})
        self.assertEqual(self.cfg['_restart_heads']['harbor'],(body['seq'],body['head']))

    def reviewed_set(self):
        doc = self.renew(self.sign())
        return [self.proof('harbor', self.signer, doc),
                next(proof for proof in self.proofs if proof[0] == 'summit')]

    def test_independent_witness_matches_without_installing_worker_guards(self):
        key = Ed25519PrivateKey.generate()
        observation = seal(self.cfg, 'harbor', key)
        proofs = self.reviewed_set()[::-1]
        result = confirm_restart(self.cfg, proofs, 'harbor', observation, key.public_key(),
                                 digest(observation))
        self.assertEqual(result, dict(verified_through=observation['body']['seq'],
                                      checkpoint_tenants=2, customer_acceptance='pending'))
        self.assertNotIn('_restart_heads', self.cfg)
        self.append()
        with self.assertRaises(RestartDenied):
            authorize_restart(self.cfg, proofs)

    def test_witness_cannot_double_as_custodian_or_reviewer(self):
        proofs = self.reviewed_set()
        for signer in (self.signer, self.reader):
            observation = seal(self.cfg, 'harbor', signer)
            with self.assertRaisesRegex(RestartDenied, 'independent'):
                confirm_restart(self.cfg, proofs, 'harbor', observation, signer.public_key(),
                                digest(observation))

    def test_current_baseline_alone_does_not_prove_review(self):
        key = Ed25519PrivateKey.generate()
        observation = seal(self.cfg, 'summit', key)
        with self.assertRaisesRegex(RestartDenied, 'continuation'):
            confirm_restart(self.cfg, self.reviewed_set(), 'summit', observation, key.public_key(),
                            digest(observation))

    def test_witness_cannot_authorize_a_later_reviewed_head(self):
        key = Ed25519PrivateKey.generate()
        observation = seal(self.cfg, 'harbor', key)
        self.append()
        self.reviewed = review(self.cfg, 'harbor', self.prior, self.signer.public_key(),
                               self.pin)['review_digest']
        self.assertEqual(confirm(self.cfg, 'harbor', observation, key.public_key(),
                                 digest(observation))['unanchored'], 1)
        with self.assertRaisesRegex(RestartDenied, 'position'):
            confirm_restart(self.cfg, self.reviewed_set(), 'harbor', observation, key.public_key(),
                            digest(observation))

    def test_reviewed_start_requires_complete_unchanged_proofs_and_policy(self):
        key = Ed25519PrivateKey.generate()
        observation = seal(self.cfg, 'harbor', key)
        proofs = self.reviewed_set()
        for supplied in (None, [], proofs[:1], proofs + proofs, self.proofs):
            with self.assertRaises(RestartDenied):
                confirm_restart(self.cfg, supplied, 'harbor', observation, key.public_key(),
                                digest(observation))
        cfg = self.cfg.copy()
        del cfg['checkpoint_reviewers']
        with self.assertRaises(RestartDenied):
            confirm_restart(cfg, proofs, 'harbor', observation, key.public_key(), digest(observation))
        proofs[1][2].write_text('{}')
        with self.assertRaises(RestartDenied):
            confirm_restart(self.cfg, proofs, 'harbor', observation, key.public_key(), digest(observation))

    def test_witness_pin_signature_and_tenant_checked_independently(self):
        key = Ed25519PrivateKey.generate()
        wrong = Ed25519PrivateKey.generate()
        proofs = self.reviewed_set()
        observed = seal(self.cfg, 'harbor', key)
        peer = seal(self.cfg, 'summit', key)
        for packet, reader, pin in [(observed, wrong, digest(observed)), (observed, key, '0'*64),
                                    (peer, key, digest(peer))]:
            with self.assertRaises(RestartDenied):
                confirm_restart(self.cfg, proofs, 'harbor', packet, reader.public_key(), pin)
        self.assertNotIn('_restart_heads', self.cfg)

    def test_approval_window_is_for_issuance_only(self):
        start=self.prior['body']['at']+1
        with patch('cyberengine.checkpoints.now',return_value=start):
            proof=self.sign()
        for stamp in (start-1,start+300):
            with patch('cyberengine.checkpoints.now',return_value=stamp),self.assertRaises(ValueError):
                self.renew(proof)
        with patch('cyberengine.checkpoints.now',return_value=start+299):
            doc=self.renew(proof)
        with patch('cyberengine.checkpoints.now',return_value=start+900):
            check=review(self.cfg,'harbor',doc,self.signer.public_key(),digest(doc))
            self.assertEqual(check['additional_rows'],0)
            args=(self.cfg,'harbor',doc,self.signer,digest(doc),check['review_digest'])
            self.assertEqual(advance(*args),doc)
            with self.assertRaises(ValueError):
                advance(*args,approval=proof)
            with self.assertRaises(ValueError):
                approve(*args[:3],self.reader,*args[4:])

    def test_changed_head_and_replayed_review_rejected(self):
        proof=self.sign()
        self.append()
        with self.assertRaises(ValueError):
            self.sign()
        with self.assertRaises(ValueError):
            self.renew(proof)
        self.reviewed=review(self.cfg,'harbor',self.prior,self.signer.public_key(),self.pin)['review_digest']
        with self.assertRaises(ValueError):
            self.renew(proof)
        self.assertEqual(self.renew(self.sign())['body']['seq'],self.prior['body']['seq']+2)

    def test_reviewer_is_required_and_cannot_be_replaced_by_custodian(self):
        with self.assertRaises(ValueError):
            approve(self.cfg,'harbor',self.prior,self.signer,self.pin,self.reviewed)
        with self.assertRaises(ValueError):
            self.renew(None)
        doc=self.renew(self.sign())
        for field,value in (('previous','0'*64),('approval',None),('previous_seq',0)):
            body=doc['body']|{field:value}
            changed=dict(body=body,signature=self.signer.sign(canonical(body).encode()).hex())
            with self.assertRaises(ValueError):
                confirm(self.cfg,'harbor',changed,self.signer.public_key(),digest(changed))
        body=deepcopy(doc['body'])
        proof=body['approval']
        proof['signature']=self.signer.sign(canonical(proof['body']).encode()).hex()
        changed=dict(body=body,signature=self.signer.sign(canonical(body).encode()).hex())
        with self.assertRaises(InvalidSignature):
            confirm(self.cfg,'harbor',changed,self.signer.public_key(),digest(changed))

    def test_fail_closed_policy_and_legacy_baseline(self):
        peer=self.policy['summit']
        for bad in (None,{},dict(harbor=peer),*[self.policy|dict(harbor=self.policy['harbor']|change)
                for change in (dict(reviewer=peer['custodian']),dict(reviewer=public(self.signer)),
                               dict(baseline='1'*64),dict(extra=True),dict(custodian='bad'))]):
            with patch.dict(self.cfg,checkpoint_reviewers=bad),self.assertRaises(ValueError):
                self.sign()
        plain=self.cfg.copy()
        del plain['checkpoint_reviewers']
        proof=self.sign()
        with self.assertRaises(ValueError):
            advance(plain,'harbor',self.prior,self.signer,self.pin,self.reviewed,approval=proof)
        v3=self.renew(proof)
        with self.assertRaises(ValueError):
            confirm(plain,'harbor',v3,self.signer.public_key(),digest(v3))
        legacy=advance(plain,'harbor',self.prior,self.signer,self.pin,self.reviewed)
        for fresh in (legacy,seal(self.cfg,'harbor',self.signer)):
            with self.assertRaises(ValueError):
                review(self.cfg,'harbor',fresh,self.signer.public_key(),digest(fresh))
            with self.assertRaises(RestartDenied):
                authorize_restart(self.cfg,[self.proof('harbor',self.signer,fresh),
                                            next(p for p in self.proofs if p[0]=='summit')])

        # A reconciled v2 receipt can be pinned at migration. The first
        # subsequent change still needs an independent reviewer signature.
        self.prior=legacy
        self.pin=self.policy['harbor']['baseline']=digest(legacy)
        self.append()
        self.reviewed=review(self.cfg,'harbor',legacy,self.signer.public_key(),self.pin)['review_digest']
        with self.assertRaises(ValueError):
            self.renew(None)
        updated=self.renew(self.sign())
        self.assertEqual(updated['body']['previous'],self.pin)
        self.assertEqual(updated['body']['version'],3)

    def test_private_approval_and_policy_stay_out_of_release(self):
        for doc in (self.sign(),dict(checkpoint_reviewers=self.policy)):
            with self.assertRaises(ValueError):
                check_document(dict(nested=[doc]))
        path=self.folder/'duplicate'
        path.write_text('{"checkpoint_reviewers": {}, "checkpoint_reviewers": null}')
        with self.assertRaises(ValueError):
            load(path)

    def test_cli_requires_approval_and_preserves_inputs(self):
        cfg=self.path.with_name('review.json')
        self.addCleanup(cfg.unlink,missing_ok=True)
        write_private(cfg,canonical(json.loads(self.path.read_bytes())|dict(checkpoint_reviewers=self.policy)).encode())
        reader,signer,proof,new=[self.folder/k for k in ('reviewer','signer','review','new')]
        write_private(reader,self.reader.private_bytes_raw())
        write_private(signer,self.signer.private_bytes_raw())
        old=self.folder/self.pin
        def run(mode,key,out,*options,ok=True):
            p=subprocess.run([sys.executable,'-m','scripts.anchor',mode,cfg,'harbor',key,old,
                              '--expected',self.pin,'--reviewed',self.reviewed,'--out',out,*options],
                             capture_output=True,timeout=30)
            self.assertEqual(p.returncode==0,ok)
            return p.stdout.decode().strip()
        run('advance',signer,new,ok=False)
        self.assertFalse(new.exists())
        self.assertEqual(run('approve',reader,proof),digest(json.loads(proof.read_bytes())))
        self.assertEqual(proof.stat().st_mode&0o077,0)
        self.assertEqual(run('advance',signer,new,'--approval',proof),digest(json.loads(new.read_bytes())))
        self.assertEqual(json.loads(old.read_bytes()),self.prior)
        self.assertEqual(json.loads(new.read_bytes())['body']['approval'],json.loads(proof.read_bytes()))

    def test_multiple_generations_reject_old_signature_and_policy_drift(self):
        first=self.sign()
        self.prior=self.renew(first)
        self.pin=digest(self.prior)
        self.append()
        self.reviewed=review(self.cfg,'harbor',self.prior,self.signer.public_key(),self.pin)['review_digest']
        with self.assertRaises(ValueError):
            self.renew(first)
        second=self.sign()
        with patch.dict(self.policy['harbor'],baseline='f'*64),self.assertRaises(ValueError):
            self.renew(second)
        new=self.renew(second)
        self.assertEqual(new['body']['previous'],self.pin)
        self.assertEqual(confirm(self.cfg,'harbor',new,self.signer.public_key(),digest(new))['unanchored'],0)

    def test_review_schema_even_with_valid_reviewer_signature(self):
        statement=self.sign()['body']
        for change in (dict(expires=float(statement['expires'])),dict(issued=True),
                       dict(expires=statement['expires']+1),dict(tenant='summit'),dict(extra=1),
                       dict(purpose='staging-audit'),dict(custodian=public(self.reader))):
            body=statement|change
            proof=dict(body=body,signature=self.reader.sign(canonical(body).encode()).hex())
            with self.subTest(field=next(iter(change))),self.assertRaises(ValueError):
                self.renew(proof)
