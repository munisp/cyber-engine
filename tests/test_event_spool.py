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


class DeliveryWitness(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.data, self.journal, self.pins = self.paths = tuple(
            self.root / name for name in ('data', 'history', 'trust'))
        for directory in self.paths:
            directory.mkdir(mode=0o700)
        self.cfg = dict(mode='isolated', issuer='lab', tenants={
            t: dict(sources=['inventory'], assets={'app': {}}, access={
                t+'-inventory': dict(role='collector', source='inventory')
            }) for t in ('harbor', 'summit')
        })
        self.key = Ed25519PrivateKey.generate()
        self.producer = Ed25519PrivateKey.generate()
        self.batches = [dict(events=[ev('inventory', str(i))]) for i in range(3)]
        packet = manifest(self.cfg, 'harbor', 'inventory', self.batches, self.producer)
        path = self.root/'sender'
        self.sender = (path, self.producer.public_key(), save(path, packet))
        self.box = self.open(create=True)
        for i, batch in enumerate(self.batches):
            self.box.capture(i, batch)

    def open(self, key=None, **kwargs):
        from scripts.event_spool import WitnessedOutbox
        return WitnessedOutbox(*self.paths, self.cfg, 'harbor', self.sender, key or self.key, **kwargs)

    def test_saved_receipts_advance_only_the_confirmed_prefix(self):
        for i in range(3):
            box = self.open()
            self.assertEqual(box.position[0], i)
            self.assertEqual(box.sequence, 2*i+1)
            self.assertEqual(box.reserve(i)[0]['uid'], digest(str(i)))
            box.record(i, digest(['ack', i]))
        recovered = self.open()
        self.assertEqual(recovered.position, box.position)
        self.assertEqual(recovered.sequence, 7)
        with self.assertRaises(ValueError):
            recovered.reserve(0)
        with self.assertRaises(ValueError):
            self.open(create=True)

    def test_stale_sender_cannot_overwrite_a_new_reservation(self):
        old = self.open()
        self.box.reserve(0)
        self.box.record(0, digest('ack'))
        with self.assertRaises(FileExistsError):
            old.reserve(0)
        self.assertEqual(self.open().position[0], 1)

    def test_lost_claim_cannot_hide_signed_intent(self):
        self.box.reserve(0)
        (self.data/'0.claim').unlink()
        with self.assertRaises(ReviewRequired):
            self.open()

    def test_crash_between_receipt_and_witness_requires_review(self):
        self.box.reserve(0)
        self.box.box.record(0, digest('ack'))
        with self.assertRaises(ReviewRequired):
            self.open()

    def test_losing_either_side_of_publication_stops_recovery(self):
        self.box.reserve(0)
        self.box.record(0, digest('ack'))
        for path in (self.pins/'2.pin', self.journal/'1.witness', self.journal/'2.witness'):
            displaced = self.root/'displaced'
            path.rename(displaced)
            with self.subTest(path=path.name), self.assertRaises(ValueError):
                self.open()
            displaced.rename(path)
        # Rolling all untrusted files back to genesis cannot defeat retained pins.
        for name in ('1.witness', '2.witness'):
            (self.journal/name).unlink()
        for name in ('0.claim', '0.tag'):
            (self.data/name).unlink()
        with self.assertRaises(ValueError):
            self.open()

    def test_witness_key_and_source_scope_are_not_interchangeable(self):
        with self.assertRaises(InvalidSignature):
            self.open(Ed25519PrivateKey.generate())
        with self.assertRaises(ValueError):
            self.open(self.producer)
        self.cfg['tenants']['harbor']['assets']['other'] = {}
        with self.assertRaises(ValueError):
            self.open()

    def test_altered_receipt_and_resealed_corrupt_signature(self):
        import json
        from cyberengine.store import canonical
        self.box.reserve(0)
        self.box.record(0, digest('ack'))
        tag = self.data/'0.tag'
        tag.write_text(digest('other'))
        with self.assertRaises(ValueError):
            self.open()
        tag.write_text(digest('ack'))
        path = self.journal/'2.witness'
        packet = json.loads(path.read_bytes())
        packet['signature'] = '00'*64
        path.write_text(canonical(packet))
        (self.pins/'2.pin').write_text(digest(packet))
        with self.assertRaises(InvalidSignature):
            self.open()

    def test_witness_files_must_stay_private_and_separate(self):
        from scripts.event_spool import WitnessedOutbox
        path = self.journal/'0.witness'
        for name in (path.name, 'renamed.json'):
            with self.assertRaises(ValueError):
                check_source(name, path.read_bytes())
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            self.open()
        path.chmod(0o600)
        nested = self.data/'inner'
        nested.mkdir(mode=0o700)
        for unsafe in (self.journal, nested):
            with self.assertRaises(ValueError):
                WitnessedOutbox(self.data, self.journal, unsafe, self.cfg, 'harbor', self.sender, self.key)
