"""Local file and witness invariants. The HTTPS drill runs separately in make stream."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.store import digest
from cyberengine.types import Batch
from scripts.anchor import save
from scripts.event_review import manifest
from scripts.event_spool import Outbox, ReviewRequired, capture_windows
from scripts.release import check_source
from tests.test_service import ev


class InventorySpool(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder = self.root / 'outbox'
        self.folder.mkdir(mode=0o700)
        self.cfg = dict(mode='isolated', issuer='lab', tenants={
            t: dict(sources=['inventory'], assets={'app': {}}, access={
                t+'-inventory': dict(role='collector', source='inventory')
            }) for t in ('harbor', 'summit')
        })
        self.batches = [dict(events=[ev('inventory', str(i))]) for i in range(3)]
        key = Ed25519PrivateKey.generate()
        path = self.root / 'manifest'
        pin = save(path, manifest(self.cfg, 'harbor', 'inventory', self.batches, key))
        self.sender = (path, key.public_key(), pin)
        self.box = Outbox(self.folder, self.cfg, 'harbor', self.sender)

    def restore(self, expected):
        return Outbox(self.folder, self.cfg, 'harbor', self.sender, expected)

    def acknowledge(self, i):
        self.box.capture(i, self.batches[i])
        self.box.reserve(i)
        self.box.record(i, digest(['synthetic receipt', i]))

    def test_capture_can_finish_before_first_send_and_reopen_each_step(self):
        with capture_windows({'harbor': self.box}, {'harbor': self.batches}, 1, lambda: 20) as slots:
            self.assertEqual(slots['harbor'][-1].result(timeout=3), 20)
            self.assertEqual(self.box.position, (0, self.sender[2]))
        for i in range(3):
            self.box = self.restore(self.box.position)
            self.assertEqual(self.box.reserve(i), Batch.model_validate(self.batches[i]).model_dump()['events'])
            self.box.record(i, digest(i))
        self.assertEqual(self.restore(self.box.position).position[0], 3)

    def test_failed_producer_signals_waiting_sender(self):
        self.batches[1] = self.batches[2]
        with self.assertRaises(ValueError):
            with capture_windows({'harbor': self.box}, {'harbor': self.batches}, 1, lambda: 20) as slots:
                with self.assertRaises(ValueError):
                    slots['harbor'][-1].result(timeout=3)
        self.assertFalse((self.folder / '1.batch').exists())

    def test_pending_claim_requires_review_before_any_retry(self):
        self.acknowledge(0)
        self.box.capture(1, self.batches[1])
        self.box.reserve(1)
        with self.assertRaises(ReviewRequired):
            self.box.reserve(1)
        with self.assertRaises(ReviewRequired):
            self.restore(self.box.position)
        self.box.record(1, digest(1))
        with self.assertRaises(ReviewRequired):
            self.restore((0, self.sender[2]))

    def test_reject_new_session_on_existing_folder_and_reordered_batches(self):
        with self.assertRaises(FileExistsError):
            Outbox(self.folder, self.cfg, 'harbor', self.sender)
        with self.assertRaises(ValueError):
            self.box.capture(0, self.batches[1])
        self.box.capture(1, self.batches[1])
        with self.assertRaises(FileExistsError):
            self.box.capture(1, self.batches[1])
        with self.assertRaises(ValueError):
            self.box.reserve(1)
        with self.assertRaises(FileNotFoundError):
            self.box.record(0, digest(0))

    def test_restart_revalidates_scope_key_and_pin(self):
        path, public, pin = self.sender
        cfg = deepcopy(self.cfg)
        cfg['tenants']['harbor']['assets']['other'] = {}
        for conf, tenant, sender in [
                (cfg, 'harbor', self.sender), (self.cfg, 'summit', self.sender),
                (self.cfg, 'harbor', (path, public, digest('other')))]:
            with self.assertRaises(ValueError):
                Outbox(self.folder, conf, tenant, sender, self.box.position)
        with self.assertRaises(InvalidSignature):
            Outbox(self.folder, self.cfg, 'harbor',
                   (path, Ed25519PrivateKey.generate().public_key(), pin), self.box.position)

    def test_restore_checks_whole_prefix_even_after_a_later_receipt(self):
        self.acknowledge(0)
        self.acknowledge(1)
        for suffix in ('tag', 'claim', 'batch'):
            path = self.folder / ('0.'+suffix)
            original = path.read_bytes()
            path.write_bytes((self.folder / ('1.'+suffix)).read_bytes())
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                self.restore(self.box.position)
            path.write_bytes(original)
        (self.folder / '0.batch').unlink()
        with self.assertRaises(FileNotFoundError):
            self.restore(self.box.position)

    def test_delivery_rechecks_local_payload_privacy_and_bytes(self):
        self.box.capture(0, self.batches[0])
        path = self.folder / '0.batch'
        alias = self.root / 'alias'
        alias.hardlink_to(path)
        with self.assertRaises(ValueError):
            self.box.reserve(0)
        path.unlink()
        path.symlink_to(alias)
        with self.assertRaises(OSError):
            self.box.reserve(0)
        path.unlink()
        alias.rename(path)
        path.write_bytes(path.read_bytes()+b' ')
        with self.assertRaises(ValueError):
            self.box.reserve(0)
        self.assertFalse((self.folder / '0.claim').exists())
        self.folder.chmod(0o755)
        with self.assertRaises(ValueError):
            self.restore(self.box.position)

    def test_release_excludes_state_and_renamed_batch(self):
        self.acknowledge(0)
        for path in self.folder.iterdir():
            with self.subTest(name=path.name), self.assertRaises(ValueError):
                check_source(path.name, path.read_bytes())
        with self.assertRaises(ValueError):
            check_source('example.json', (self.folder / '0.batch').read_bytes())
