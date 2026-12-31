"""Repeatable offline renewal with synthetic local signer and tenant stores."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.checkpoints import advance,confirm,review,seal
from cyberengine.stage import write_private
from cyberengine.store import audit,canonical,digest,txn,verify
from scripts.anchor import save
from tests import test_service as base


class Renewal(unittest.TestCase):
    setUpClass=classmethod(base.Platform.setUpClass.__func__)
    tearDownClass=classmethod(base.Platform.tearDownClass.__func__)

    def setUp(self):
        base.Platform.setUp(self)
        self.key=Ed25519PrivateKey.generate()
        self.public=self.key.public_key()
        self.prior=seal(self.cfg,'harbor',self.key)
        self.pin=digest(self.prior)

    def append(self,label):
        with txn(self.cfg,'harbor') as db:
            return audit(db,self.cfg,'harbor','harbor-owner','example',digest(label))

    def inspect(self):
        return review(self.cfg,'harbor',self.prior,self.public,self.pin)

    def renew(self,checked):
        return advance(self.cfg,'harbor',self.prior,self.key,self.pin,checked['review_digest'])

    def test_repeated_growth_binds_each_predecessor_and_remains_read_only(self):
        for i in range(3):
            old=self.prior['body']
            head=self.append(i)
            checked=self.inspect()
            self.assertEqual(checked['additional_rows'],1)
            doc=self.renew(checked)
            body=doc['body']
            self.public.verify(bytes.fromhex(doc['signature']),canonical(body).encode())
            self.assertEqual(body['version'],2)
            self.assertEqual(body['previous'],self.pin)
            self.assertEqual(body['previous_seq'],old['seq'])
            self.assertEqual(body['head'],head)
            self.assertEqual(digest({k:v for k,v in body.items() if k!='at'}),checked['review_digest'])
            self.assertEqual(confirm(self.cfg,'harbor',doc,self.public,digest(doc))['unanchored'],0)
            self.prior,self.pin=doc,digest(doc)
            self.assertEqual(self.renew(self.inspect()),doc)

    def test_intervening_write_or_peer_review_cannot_authorize_current_state(self):
        self.append('reviewed')
        checked=self.inspect()
        peer=seal(self.cfg,'summit',self.key)
        other=review(self.cfg,'summit',peer,self.public,digest(peer))
        with self.assertRaisesRegex(ValueError,'review changed'):
            self.renew(other)
        self.append('after review')
        with self.assertRaisesRegex(ValueError,'review changed'):
            self.renew(checked)
        self.assertEqual(self.inspect()['additional_rows'],2)

    def test_shortened_or_forked_valid_ledger_cannot_be_renewed(self):
        self.append('baseline')
        self.prior=self.renew(self.inspect())
        self.pin=digest(self.prior)
        self.append('later')
        checked=self.inspect()
        with txn(self.cfg,'harbor') as db:
            db.execute('DELETE FROM audit WHERE seq>=?',(self.prior['body']['seq'],))
        for label in (None,'other','equal length','longer'):
            if label:
                self.append(label)
            with txn(self.cfg,'harbor',False) as db:
                self.assertTrue(verify(db,self.cfg,'harbor'))
            for action in (self.inspect,lambda:self.renew(checked)):
                with self.assertRaisesRegex(ValueError,'rollback or divergence'):
                    action()

    def test_wrong_pin_signer_changed_scope_and_unsigned_tail_refused(self):
        self.append('new')
        checked=self.inspect()
        with self.assertRaises(InvalidSignature):
            advance(self.cfg,'harbor',self.prior,Ed25519PrivateKey.generate(),self.pin,checked['review_digest'])
        with self.assertRaisesRegex(ValueError,'unexpected receipt'):
            review(self.cfg,'harbor',self.prior,self.public,'f'*64)
        with patch.dict(self.scope,{'sources':[]}):
            with self.assertRaisesRegex(ValueError,'wrong scope'):
                self.renew(checked)
        with txn(self.cfg,'harbor') as db:
            db.execute('UPDATE audit SET at=at+1 WHERE seq=(SELECT max(seq) FROM audit)')
        with self.assertRaisesRegex(ValueError,'audit integrity'):
            self.renew(checked)

    def test_malformed_signed_predecessors_and_clock_regression_rejected(self):
        self.append('new')
        checked=self.inspect()
        with patch('cyberengine.checkpoints.now',side_effect=[self.prior['body']['at'],0]):
            with self.assertRaisesRegex(ValueError,'clock regression'):
                self.renew(checked)
        valid=self.renew(checked)['body']
        for mutation in (dict(previous='x'),dict(previous_seq=True),dict(previous_seq=0),
                         dict(previous_seq=valid['seq']),dict(version=1)):
            body=valid|mutation
            doc=dict(body=body,signature=self.key.sign(canonical(body).encode()).hex())
            with self.assertRaises(ValueError):
                confirm(self.cfg,'harbor',doc,self.public,digest(doc))

    def test_private_publication_is_exclusive_and_sync_failure_leaves_no_partial_file(self):
        with tempfile.TemporaryDirectory() as folder:
            target=Path(folder)/'receipt'
            with patch('scripts.anchor.os.fsync',side_effect=OSError):
                with self.assertRaises(OSError):
                    save(target,self.prior)
            self.assertEqual(list(target.parent.iterdir()),[])
            self.assertEqual(save(target,self.prior),self.pin)
            self.assertEqual(target.stat().st_mode & 0o077,0)
            with self.assertRaises(FileExistsError):
                save(target,dict(changed=True))
            self.assertEqual(json.loads(target.read_bytes()),self.prior)

    def test_offline_commands_require_fresh_review_and_preserve_input(self):
        with tempfile.TemporaryDirectory() as folder:
            private,public,old,new=[Path(folder)/x for x in ('private','public','old','new')]
            write_private(private,self.key.private_bytes_raw())
            write_private(public,self.public.public_bytes_raw())
            def run(mode,key,path,*args,success=True):
                result=subprocess.run([sys.executable,'-m','scripts.anchor',mode,self.path,'harbor',
                                       key,path,*args],capture_output=True,timeout=45)
                self.assertEqual(result.returncode==0,success)
                return result.stdout.strip()
            pin=run('seal',private,old)
            original=old.read_bytes()
            self.append('first')
            def inspect():
                return json.loads(run('review',public,old,'--expected',pin))['review_digest']
            stale=inspect()
            self.append('later')
            args=('--expected',pin,'--out',new,'--reviewed')
            self.assertFalse(run('advance',private,old,*args,stale,success=False))
            self.assertFalse(new.exists())
            new_pin=run('advance',private,old,*args,inspect())
            self.assertEqual(old.read_bytes(),original)
            self.assertEqual(json.loads(new.read_bytes())['body']['previous'],pin.decode())
            result=json.loads(run('confirm',public,new,'--expected',new_pin))
            self.assertEqual(result['unanchored'],0)


class JointRenewal(unittest.TestCase):
    """Local signing uses both tenant ledgers without starting a listener."""

    def setUp(self):
        from scripts.lab import Lab
        from cyberengine.stage import bootstrap
        from cyberengine.store import init, load
        lab = self.lab = Lab.__new__(Lab)
        lab.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        lab.path = bootstrap(lab.root/'store')
        self.cfg = load(lab.path)
        init(self.cfg)
        for tenant in self.cfg['tenants']:
            self.append(tenant)
        self.previous, _ = lab.checkpoints(None)
        policy = json.loads(lab.path.read_bytes())
        policy['checkpoint_reviewers'] = lab.review_policy
        lab.path.write_text(canonical(policy))
        self.append('harbor')

    def append(self, tenant):
        with txn(self.cfg,tenant) as db:
            audit(db,self.cfg,tenant,tenant+'-owner','example',digest(tenant))

    def test_both_reviews_and_barrier_precede_approval(self):
        from cyberengine import checkpoints
        order = []
        def record(*args):
            order.append(args[1])
            return review(*args)
        with patch.object(checkpoints,'review',record):
            proofs,states = self.lab.checkpoints(self.previous, before_sign=lambda:order.append('ready'))
        self.assertEqual(order,['harbor','summit','ready','harbor'])
        self.assertEqual(states,dict(harbor='reviewer_signed',summit='unchanged'))
        self.assertEqual(proofs[1][-1], self.previous[1][-1])
        self.assertNotEqual(proofs[0][-1], self.previous[0][-1])
        with self.assertRaises(RuntimeError):
            self.lab.checkpoints(self.previous)

    def test_peer_review_failure_cannot_issue_first_approval(self):
        def block_peer(*args):
            if args[1]=='summit':
                raise ValueError('peer stopped')
            return review(*args)
        with patch('cyberengine.checkpoints.review',block_peer), patch('cyberengine.checkpoints.approve') as sign:
            with self.assertRaisesRegex(ValueError,'peer stopped'):
                self.lab.checkpoints(self.previous)
            sign.assert_not_called()

    def test_replaced_predecessor_blocks_even_an_identical_copy(self):
        source = self.previous[1][2]
        new = source.with_suffix('.replacement')
        write_private(new,source.read_bytes())
        new.replace(source)
        with patch('cyberengine.checkpoints.approve') as sign:
            with self.assertRaisesRegex(RuntimeError,'predecessor'):
                self.lab.checkpoints(self.previous)
            sign.assert_not_called()

    def test_change_at_barrier_stops_approval(self):
        def change():
            key = self.cfg['_root']/'summit'/'audit.key'
            new = key.with_suffix('.replacement')
            write_private(new,key.read_bytes())
            new.replace(key)
        with patch('cyberengine.checkpoints.approve') as sign:
            with self.assertRaisesRegex(RuntimeError,'checkpoint inputs'):
                self.lab.checkpoints(self.previous,before_sign=change)
            sign.assert_not_called()

    def test_late_peer_commit_leaves_no_partial_checkpoint_set(self):
        folders = set(self.lab.root.iterdir())
        with self.assertRaisesRegex(ValueError,'review changed'):
            self.lab.checkpoints(self.previous,before_sign=lambda:self.append('summit'))
        self.assertEqual(folders,set(self.lab.root.iterdir()))
        _,states = self.lab.checkpoints(self.previous)
        self.assertEqual(set(states.values()),{'reviewer_signed'})

    def test_wrong_refusal_exit_blocks_both_signers(self):
        from concurrent.futures import ThreadPoolExecutor
        from scripts.stream import renew_after_refusal
        with ThreadPoolExecutor(1) as pool, patch('cyberengine.checkpoints.approve') as sign:
            for code in (0,True,3.0,2):
                with self.subTest(code=code), self.assertRaisesRegex(RuntimeError,'stale refusal'):
                    renew_after_refusal(pool,self.lab,self.previous,lambda *_:code,lambda:1)
            sign.assert_not_called()

    def test_review_error_drains_refusal_worker(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from scripts.stream import renew_after_refusal
        started,release,done = Event(),Event(),Event()
        def refuse(*args):
            started.set()
            self.assertTrue(release.wait(5))
            done.set()
            return 3
        def fail(*args):
            self.assertTrue(started.wait(5))
            release.set()
            raise ValueError('review stopped')
        with ThreadPoolExecutor(1) as pool, patch('cyberengine.checkpoints.review',fail):
            with self.assertRaisesRegex(ValueError,'review stopped'):
                renew_after_refusal(pool,self.lab,self.previous,refuse,lambda:1)
            self.assertTrue(done.is_set())
