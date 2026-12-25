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
