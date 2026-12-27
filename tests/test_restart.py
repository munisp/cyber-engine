"""Synthetic tenant receipts and local copies only. No external trust service."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from cyberengine.api import create
from cyberengine.checkpoints import RestartDenied
from cyberengine.stage import issue,write_private
from cyberengine.store import audit,canonical,digest,txn,verify
from scripts import anchor
from tests import test_service as base


class GuardedRestart(unittest.TestCase):
    setUpClass=classmethod(base.Platform.setUpClass.__func__)
    tearDownClass=classmethod(base.Platform.tearDownClass.__func__)

    def setUp(self):
        base.Platform.setUp(self)
        root=tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.folder=Path(root.name)
        original=self.path.read_bytes()
        self.addCleanup(self.path.write_bytes,original)
        self.settings=json.loads(original)
        self.settings['require_restart_checkpoints']=True
        self.path.write_text(canonical(self.settings))
        self.keys={t:Ed25519PrivateKey.generate() for t in self.cfg['tenants']}
        self.proofs=self.seal()

    def seal(self):
        proofs=[]
        for tenant,key in self.keys.items():
            doc=anchor.seal(self.cfg,tenant,key)
            public=self.folder/(tenant+'.pub')
            if not public.exists():
                write_private(public,key.public_key().public_bytes_raw())
            path=self.folder/(digest(doc)+'.receipt')
            if not path.exists():
                write_private(path,canonical(doc).encode())
            proofs.append([tenant,public,path,digest(doc)])
        return proofs

    def append(self,ref):
        with txn(self.cfg,'harbor') as db:
            return audit(db,self.cfg,'harbor','harbor-owner','example',digest(ref))

    def refuse(self,proofs):
        with patch('cyberengine.api.init') as init,self.assertRaises(RestartDenied):
            create(self.path,checkpoints=proofs)
        init.assert_not_called()

    def test_required_set_is_exact_and_pins_cannot_be_substituted(self):
        a,b=self.proofs
        for proofs in [None,[],[a],[a,a],[a,b,b],[a,['third',*b[1:]]],
                       [a,[b[0],a[1],*b[2:]]],[a,[b[0],*a[1:]]],[a,[*b[:3],a[3]]]]:
            self.refuse(proofs)
        for value in (None,0,'true'):
            self.path.write_text(canonical(self.settings|dict(require_restart_checkpoints=value)))
            self.refuse(self.proofs)

    def test_unanchored_append_allowed_offline_but_blocks_restart(self):
        self.append('new')
        (tenant,_,receipt,pin),_=self.proofs
        status=anchor.confirm(self.cfg,tenant,json.loads(receipt.read_bytes()),
                              self.keys[tenant].public_key(),pin)
        self.assertEqual(status['unanchored'],1)
        self.refuse(self.proofs)
        app=create(self.path,checkpoints=self.seal()[::-1])
        self.assertEqual(len(app.state.cfg['_restart_heads']),2)

    def test_receipt_encoding_scope_and_signature_checked_before_start(self):
        a,b=self.proofs
        doc=json.loads(a[2].read_bytes())
        a[2].chmod(0o644)
        self.refuse(self.proofs)
        a[2].chmod(0o600)
        a[2].write_text('{"signature":"extra",'+canonical(doc)[1:])
        self.refuse(self.proofs)
        changed=doc|dict(signature='00'*64)
        a[2].write_text(canonical(changed))
        self.refuse([[*a[:3],digest(changed)],b])
        a[2].write_text(canonical(doc))
        self.settings['tenants']['harbor']['sources']=[]
        self.path.write_text(canonical(self.settings))
        self.refuse(self.proofs)

    def test_missing_database_cannot_trigger_fresh_bootstrap(self):
        path=self.path.parent/'summit'/'state.db'
        path.rename(path.with_suffix('.preserved'))
        self.refuse(self.proofs)
        self.assertFalse(path.exists())

    def test_full_history_is_checked_even_when_signed_tag_survives(self):
        self.append('second')
        proofs=self.seal()
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE audit SET at=at+1 WHERE seq=1")
        self.refuse(proofs)

    def test_rollback_and_divergence_block_only_changed_store_after_start(self):
        self.append('observed')
        proofs=self.seal()
        app=create(self.path,checkpoints=proofs)
        with txn(self.cfg,'harbor') as db:
            db.execute('DELETE FROM audit WHERE seq=(SELECT max(seq) FROM audit)')
        self.refuse(proofs)
        with self.assertRaisesRegex(ValueError,'restart checkpoint'):
            with txn(app.state.cfg,'harbor',False):
                self.fail('shortened store opened')
        new_head=self.append('different')
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(verify(db,self.cfg,'harbor'),new_head)
        self.refuse(proofs)
        client=TestClient(app)
        self.addCleanup(client.close)
        for tenant,code in [('harbor',503),('summit',200),('summit',200)]:
            token=issue(self.path,tenant,'analyst')
            r=client.get('/v1/'+tenant+'/source-health',headers={'Authorization':'Bearer '+token})
            self.assertEqual(r.status_code,code)
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(verify(db,self.cfg,'harbor'),new_head)
