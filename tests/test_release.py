from scripts.release import build, activate, verify
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pathlib import Path
import tempfile, unittest

class SignedRelease(unittest.TestCase):

    def test_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            key = Ed25519PrivateKey.generate()
            p = Path(d)
            first = p / 'one.zip'
            second = p / 'two.zip'
            sig = build({'sample': 'a'.encode()}, first, key)
            sig2 = build({'sample': b'b'}, second, key)
            old = activate(p, first, sig, key.public_key())
            new = activate(p, second, sig2, key.public_key())
            self.assertNotEqual(old, new)
            with self.assertRaises(InvalidSignature):
                activate(p, first, sig2, key.public_key())
            self.assertEqual((p / 'active').read_text(), new)
            activate(p, first, sig, key.public_key())
            self.assertEqual((p / 'active').read_text(), old)

    def test_private_delivery_state_cannot_be_packaged(self):
        import json
        from scripts.queue_custody import PRODUCER,INTERRUPTED,CUSTODY
        files=[('journal.id',b'0'*64),('sub/delivery.sqlite-wal',b'x'),('notes',b'SQLite format 3\x00'),
               ('logs/engine.log',b'staging'),('reports/00000001.json',b'{}'),('00000001.sig',b'x'*64),
               ('renamed',json.dumps(dict(tenant='harbor',enrollment='stub',control='access-policy',
                    asset='app',sequence=1,previous='0'*64,report={})).encode())]
        for purpose in (PRODUCER,INTERRUPTED,CUSTODY):
            files.append(('renamed.json',json.dumps(dict(body=dict(purpose=purpose))).encode()))
        with tempfile.TemporaryDirectory() as d:
            key=Ed25519PrivateKey.generate()
            out=Path(d)/'staging.zip'
            for name,raw in files:
                with self.subTest(name=name),self.assertRaises(ValueError):
                    build({'source.txt':b'allowed',name:raw},out,key)
                self.assertFalse(out.exists())
            build({'evidence/providers.json':b'{"checks":{}}'},out,key)
            self.assertTrue(out.exists())

    def test_force_added_queue_material_stops_inventory(self):
        import subprocess
        from scripts.release import contents
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            subprocess.run(['git','init','-q'],cwd=root,check=True)
            (root/'.gitignore').write_text('journal.id\n')
            (root/'journal.id').write_text('0'*64)
            subprocess.run(['git','add','-f','.gitignore','journal.id'],cwd=root,check=True)
            with self.assertRaises(ValueError):
                contents(root)
