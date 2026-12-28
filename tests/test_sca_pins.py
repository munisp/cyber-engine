"""Synthetic source continuity checks, separate from the native Indexer exercise."""
import json
from pathlib import Path
import tempfile
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.store import canonical,digest,now
from scripts import indexer_access,sca_pins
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
