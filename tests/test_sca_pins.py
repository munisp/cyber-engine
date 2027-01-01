"""Synthetic source continuity checks, separate from the native Indexer exercise."""
import json
from pathlib import Path
import tempfile
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.store import canonical,digest,now
from scripts import indexer_access,sca_pins,sca_writer
from scripts.release import check_source


class SourceReceipt(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root/'indexer').mkdir()
        for name in ('indexer/issuer','indexer/node','harbor','generation_harbor',
                     'next_harbor','next_generation_harbor'):
            file=self.root/(name+'.pem')
            file.write_bytes(('synthetic-'+name).encode())
            file.chmod(0o600)
        self.certs=sca_pins.identities(self.root)
        self.grant=dict(tenant='harbor',expires=now()+180,enrollment=digest('first'),
                        bindings=[['host-configuration','app']])
        self.path=self.root/'sca.receipt'
        self.projection=digest('synthetic projection')
        self.key=Ed25519PrivateKey.generate()
        self.pin=('harbor',indexer_access.SCA_ID,1,0,1)
        self.expected=sca_pins.seal(self.path,self.key,self.grant,self.certs,self.projection,'a'*22,self.pin)
        self.args=self.path,self.expected,self.key.public_key()

    def test_recover_in_new_interpreter_with_two_grants(self):
        grants=iter([self.grant,self.grant])
        self.assertEqual(sca_pins.restart(*self.args,lambda:next(grants),self.projection),
                         ('a'*22,self.pin))
        self.assertIsNone(next(grants,None))
        self.assertEqual(self.path.stat().st_mode&0o777,0o600)
        with self.assertRaises(FileExistsError):
            sca_pins.seal(self.path,self.key,self.grant,self.certs,self.projection,'b'*22,self.pin)

    def test_approval_must_still_match_on_return(self):
        for change in ({'expires':now()},{'expires':True},{'enrollment':digest('next')},
                       {'expires':self.grant['expires']+1},{'tenant':'summit'},
                       {'bindings':[['host-configuration','web']]},{'extra':False}):
            grants=iter([self.grant,self.grant|change])
            with self.subTest(change=change),self.assertRaises(RuntimeError):
                sca_pins.restart(*self.args,lambda:next(grants),self.projection)
        def revoked():
            raise PermissionError()
        with self.assertRaises(PermissionError):
            sca_pins.restart(*self.args,revoked,self.projection)

    def test_certificate_replacement_during_recovery_blocks_use(self):
        def grants():
            yield self.grant
            (self.root/'next_generation_harbor.pem').write_bytes(b'changed')
            yield self.grant
        sequence=grants()
        with self.assertRaisesRegex(RuntimeError,'scope changed'):
            sca_pins.restart(*self.args,lambda:next(sequence),self.projection)

    def test_every_identity_and_selected_projection_bound(self):
        for i in range(6):
            changed=self.certs.copy()
            changed[i]=digest('other')
            with self.subTest(i=i),self.assertRaises(sca_pins.BindingChanged):
                sca_pins.reopen(*self.args,self.grant,changed,self.projection)
        with self.assertRaises(sca_pins.BindingChanged):
            sca_pins.reopen(*self.args,self.grant,self.certs,digest('other'))
        with self.assertRaises(RuntimeError):
            sca_pins.binding(self.grant,self.certs[:5]+[self.certs[0]],self.projection)

    def test_independent_pin_and_verification_key_required(self):
        inputs=self.grant,self.certs,self.projection
        with self.assertRaises(InvalidSignature):
            sca_pins.reopen(self.path,self.expected,Ed25519PrivateKey.generate().public_key(),*inputs)
        doc=json.loads(self.path.read_bytes())
        doc['body']['generation']='b'*22
        self.path.write_text(canonical(doc))
        with self.assertRaises(InvalidSignature):
            sca_pins.reopen(self.path,digest(doc),self.key.public_key(),*inputs)
        doc['signature']=self.key.sign(canonical(doc['body']).encode()).hex()
        self.path.write_text(canonical(doc))
        with self.assertRaisesRegex(RuntimeError,'receipt changed'):
            sca_pins.reopen(*self.args,*inputs)

    def test_signed_malformed_revision_fails(self):
        doc=json.loads(self.path.read_bytes())
        for field,bad in [('generation','short'),('extra','x'),('purpose','other'),
                          ('revision',['summit',*self.pin[1:]]),('revision',['harbor',digest('other'),1,0,1]),
                          ('revision',list(self.pin[:2])+[True,0,1]),('revision',list(self.pin[:2])+[1,-1,1])]:
            body=doc['body']|{field:bad}
            item=dict(body=body,signature=self.key.sign(canonical(body).encode()).hex())
            self.path.write_text(canonical(item))
            with self.subTest(field=field,bad=bad),self.assertRaises(RuntimeError):
                sca_pins.reopen(self.path,digest(item),self.key.public_key(),self.grant,self.certs,self.projection)

    def test_private_regular_canonical_file_only(self):
        original=self.path.read_bytes()
        for raw in (original+b' ',b'{"body":{},'+original[1:],original[:40],b' '*4097):
            self.path.write_bytes(raw)
            with self.assertRaises((RuntimeError,ValueError)):
                sca_pins.reopen(*self.args,self.grant,self.certs,self.projection)
        self.path.write_bytes(original)
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            sca_pins.reopen(
                *self.args,self.grant,self.certs,self.projection)
        self.path.unlink()
        with self.assertRaisesRegex(RuntimeError,'receipt unavailable'):
            sca_pins.restart(*self.args,lambda:self.grant,self.projection)

    def test_private_revisions_cannot_enter_release(self):
        raw=self.path.read_bytes()
        body=json.loads(raw)['body']
        del body['purpose']
        for name,data in [('sca.receipt',b'truncated'),('renamed',raw),('archive.json',canonical([body]).encode()),
                          ('copy.jsonl',b'{}\n'+raw),('copy.yaml',raw)]:
            with self.subTest(name=name),self.assertRaises(ValueError):
                check_source(name,data)


class InterruptedWriter(unittest.TestCase):
    def setUp(self):
        self.new_lab()

    def new_lab(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root/'indexer').mkdir(mode=0o700)
        (self.root/'witness').mkdir(mode=0o700)
        for name in sca_pins.IDENTITIES:
            path=self.root/(name+'.pem')
            path.write_bytes(('synthetic-'+name).encode())
            path.chmod(0o600)
        self.grant=dict(tenant='harbor',expires=now()+180,enrollment=digest('current'),
                        bindings=[['host-configuration','app']])
        self.projection=digest('synthetic projection')
        self.position=('a'*22,('harbor',indexer_access.SCA_ID,1,0,1))
        self.path=self.root/'sca.receipt'
        self.early=self.root/'unfinished.receipt'

    def publish(self,phase='after_receipt',grant=None):
        path=self.path if phase=='after_receipt' else self.early
        return sca_writer.interrupt(path,grant or (lambda:self.grant),self.projection,*self.position,phase)

    def test_process_loss_on_each_side_of_publication(self):
        prior,status=self.publish('before_receipt')
        self.assertEqual(status,73)
        self.assertFalse(self.early.exists())
        with self.assertRaisesRegex(RuntimeError,'receipt unavailable'):
            sca_pins.restart(self.early,*sca_writer.reference(self.early,prior),lambda:self.grant,self.projection)
        current,status=self.publish()
        self.assertEqual(status,74)
        self.assertNotEqual(current,prior)
        with self.assertRaises(sca_writer.CheckpointChanged):
            sca_writer.reference(self.path,prior)
        self.assertEqual(sca_pins.restart(self.path,*sca_writer.reference(self.path,current),
                                          lambda:self.grant,self.projection),self.position)

    @staticmethod
    def replace_same(path):
        other=path.with_suffix('.copy')
        other.write_bytes(path.read_bytes())
        other.chmod(0o600)
        other.replace(path)

    def test_recovery_pins_each_file_through_restart_and_close(self):
        trusted,_=self.publish()
        guard=sca_writer.Recovery(self.path,trusted)
        self.assertEqual(guard.restart(lambda:self.grant,self.projection),self.position)
        guard.confirm(lambda:self.grant,self.projection)
        for name in ('sca.receipt','witness/sca.receipt',*(role+'.pem' for role in sca_pins.IDENTITIES)):
            with self.subTest(role=name):
                self.new_lab()
                trusted,_=self.publish()
                guard=sca_writer.Recovery(self.path,trusted)
                self.replace_same(self.root/name)
                with self.assertRaises(sca_writer.CheckpointChanged):
                    sca_writer.Recovery(self.path,trusted)
                with self.assertRaises(sca_writer.CheckpointChanged):
                    guard.restart(lambda:self.fail('used changed input'),self.projection)
                with self.assertRaises(sca_writer.CheckpointChanged):
                    guard.confirm(lambda:self.grant,self.projection)

    def test_replacement_during_return_from_child_discards_valid_result(self):
        trusted,_=self.publish()
        guard=sca_writer.Recovery(self.path,trusted)
        def grants():
            yield self.grant
            self.replace_same(sca_writer.checkpoint(self.path))
            yield self.grant
        it=grants()
        with self.assertRaises(sca_writer.CheckpointChanged):
            guard.restart(lambda:next(it),self.projection)

    def test_close_catches_change_during_grant_and_parent_replacement(self):
        trusted,_=self.publish()
        guard=sca_writer.Recovery(self.path,trusted)
        def change():
            self.replace_same(self.path)
            return self.grant
        with self.assertRaises(sca_writer.CheckpointChanged):
            guard.confirm(change,self.projection)
        self.new_lab()
        trusted,_=self.publish()
        guard=sca_writer.Recovery(self.path,trusted)
        witness=sca_writer.checkpoint(self.path)
        old=self.root/'saved'
        witness.parent.rename(old)
        witness.parent.mkdir(mode=0o700)
        (old/witness.name).rename(witness)
        with self.assertRaises(sca_writer.CheckpointChanged):
            guard.confirm(lambda:self.grant,self.projection)

    def test_repeated_signer_cannot_replace_committed_pair(self):
        trusted,_=self.publish()
        witness=sca_writer.checkpoint(self.path)
        saved=witness.read_bytes(),self.path.read_bytes()
        with self.assertRaisesRegex(RuntimeError,'writer exit'):
            self.publish()
        self.assertEqual(saved,(witness.read_bytes(),self.path.read_bytes()))
        witness.unlink()
        with self.assertRaises(FileNotFoundError):
            sca_writer.reference(self.path,trusted)

    def test_closing_grant_rejects_new_enrollment_and_expiry(self):
        for phase,change in [('before_receipt',dict(expires=now())),
                             ('after_receipt',dict(enrollment=digest('new enrollment')))]:
            grants=iter([self.grant,self.grant|change])
            with self.subTest(phase=phase),self.assertRaisesRegex(RuntimeError,'grant|scope changed'):
                self.publish(phase,lambda:next(grants))

    def test_writer_rechecks_publication_after_final_authorization(self):
        for name in ('sca.receipt','witness/sca.receipt','generation_harbor.pem'):
            with self.subTest(target=name):
                self.new_lab()
                def grants():
                    yield self.grant
                    self.replace_same(self.root/name)
                    yield self.grant
                it=grants()
                with self.assertRaisesRegex(RuntimeError,'checkpoint|scope changed'):
                    self.publish(grant=lambda:next(it))

    def test_early_exit_cannot_be_completed_later_or_used_for_recovery(self):
        early,_=self.publish('before_receipt')
        with self.assertRaisesRegex(RuntimeError,'unfinished'):
            sca_writer.Recovery(self.early,early)
        self.early.write_bytes(b'{}')
        self.early.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError,'unexpected SCA publication'):
            sca_writer.reference(self.early,early)

    def test_same_role_replacement_before_child_stops_publication(self):
        def grant():
            self.replace_same(self.root/'harbor.pem')
            return self.grant
        with self.assertRaisesRegex(RuntimeError,'scope changed'):
            self.publish(grant=grant)
        self.assertFalse(sca_writer.checkpoint(self.path).exists())

    def test_role_change_during_signing_blocks_handoff(self):
        def grants():
            yield self.grant
            (self.root/'generation_harbor.pem').write_bytes(b'replaced')
            yield self.grant
        it=grants()
        with self.assertRaisesRegex(RuntimeError,'scope changed'):
            self.publish(grant=lambda:next(it))

    def test_invalid_revision_and_revocation_prevent_write(self):
        def revoked():
            raise PermissionError()
        with self.assertRaises(PermissionError):
            self.publish(grant=revoked)
        self.position=('a'*22,('harbor',indexer_access.SCA_ID,True,0,1))
        with self.assertRaisesRegex(RuntimeError,'invalid SCA position'):
            self.publish()
        self.assertFalse(self.path.exists())
        self.assertFalse(sca_writer.checkpoint(self.path).exists())

    def test_witness_must_be_private_and_canonical(self):
        trusted,_=self.publish()
        path=sca_writer.checkpoint(self.path)
        raw=path.read_bytes()
        self.assertEqual(set(json.loads(raw)),{'purpose','receipt','verification_key'})
        self.assertEqual(path.stat().st_mode&0o777,0o600)
        path.parent.chmod(0o755)
        with self.assertRaisesRegex(RuntimeError,'private SCA'):
            sca_writer.reference(self.path,trusted)
        path.parent.chmod(0o700)
        for other in (raw+b' ',raw[:-3],b'{"purpose":"other",'+raw[1:],
                      canonical(json.loads(raw)|dict(receipt=digest('other'))).encode()):
            path.write_bytes(other)
            with self.assertRaises((ValueError,RuntimeError)):
                sca_writer.reference(self.path,trusted)

    def test_checkpoint_excluded_from_release_even_without_purpose(self):
        self.publish()
        raw=sca_writer.checkpoint(self.path).read_bytes()
        item=json.loads(raw)
        del item['purpose']
        for value in [raw,canonical(dict(items=[item])).encode(),canonical(dict(purpose=sca_writer.PURPOSE)).encode()]:
            with self.assertRaises(ValueError):
                check_source('renamed.json',value)
