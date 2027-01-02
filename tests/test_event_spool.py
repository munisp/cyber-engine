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
from scripts.event_spool import Outbox, ReviewRequired, capture_windows, CaptureStamp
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

    def test_full_batch_encoding_matches_independent_receipt_and_envelope(self):
        import json
        from hashlib import sha256
        from scripts.event_spool import PURPOSE
        raw = dict(events=[ev('inventory', str(i), at=100, principal='analyst',
                              count=i, version='v1.0', component='lib') for i in range(200)])
        request = Batch.model_validate(raw).model_dump()
        def encode(obj):
            return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()
        expected = sha256(encode([{}, request, dict(accepted=200, dropped=0)])).hexdigest()
        folder = self.root/'large'
        folder.mkdir(mode=0o700)
        producer = Ed25519PrivateKey.generate()
        path = self.root/'large.manifest'
        pin = save(path, manifest(self.cfg, 'harbor', 'inventory', [raw], producer))
        box = Outbox(folder, self.cfg, 'harbor', (path, producer.public_key(), pin))
        self.assertEqual(box.entries, ((200, expected),))
        box.capture(0, raw)
        packet = dict(purpose=PURPOSE, pin=pin, index=0, request=request)
        self.assertEqual((folder/'0.batch').read_bytes(), encode(packet))
        self.assertEqual(box.read(0), request['events'])
        request['events'][-1]['count'] = 0
        (folder/'0.batch').write_bytes(encode(packet))
        with self.assertRaises(ValueError):
            box.reserve(0)
        self.assertFalse((folder/'0.claim').exists())

    def test_normalized_receipts_match_standard_codec_across_event_fields(self):
        from cyberengine.store import canonical
        from cyberengine.types import Event
        from scripts.event_spool import _request
        from pydantic_core import to_json
        full = ev('inventory', 'full', asset='a' * 64, at=2**31 - 1, principal='A.b-c_9',
                  peer='p', advisory='ADV-0', change='c', component='v', count=0,
                  version='1.2', remediates='f'*64)
        self.assertEqual(set(full), set(Event.model_fields))
        for rows in ([full], [self.batches[0]['events'][0], full] * 100):
            batch = Batch.model_validate(dict(events=rows))
            request = _request(batch)
            self.assertEqual(request, batch.model_dump())
            self.assertEqual(to_json(request), canonical(batch.model_dump()).encode())

    def test_reopen_checks_the_full_normalized_acknowledged_batch(self):
        self.acknowledge(0)
        path = self.folder/'0.batch'
        raw = path.read_bytes()
        for old, bad in ((b'"count":null', b'"count":0'),
                         (b'"asset":"app"', b'"asset":"app","asset":"app"'),
                         (b'"dropped":0', b'"dropped":false')):
            with self.subTest(old=old):
                changed = raw.replace(old, bad)
                self.assertNotEqual(changed, raw)
                path.write_bytes(changed)
                with self.assertRaises(ValueError):
                    self.restore(self.box.position)
        path.write_bytes(raw)
        self.assertEqual(self.restore(self.box.position).position, self.box.position)

    def test_saved_batch_requires_exact_envelope_and_nested_encoding(self):
        self.box.capture(0, self.batches[0])
        path = self.folder/'0.batch'
        raw = path.read_bytes()
        self.assertEqual(self.box.read(0), Batch.model_validate(self.batches[0]).model_dump()['events'])
        for old, new in [(b'"index":0', b'"index":0,"index":0'),
                         (b'"index":0', b'"index":false'),
                         (b'"index":0', b'"index":1'),
                         (b'"dropped":0', b'"dropped":0,"dropped":0'),
                         (b'"kind":"inventory"', b'"kind":"other","kind":"inventory"'),
                         (b'"asset":"app"', b'"asset":"other"'),
                         (b'"asset":"app"', b'"asset": "app"')]:
            with self.subTest(change=new):
                self.assertIn(old, raw)
                path.write_bytes(raw.replace(old, new, 1))
                with self.assertRaises(ValueError):
                    self.box.reserve(0)
                self.assertFalse((self.folder/'0.claim').exists())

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


class CaptureRecovery(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.data, self.journal, self.pins, self.captures = [
            self.root/name for name in ('events', 'journal', 'pins', 'captures')]
        for folder in (self.data, self.journal, self.pins, self.captures):
            folder.mkdir(mode=0o700)
        self.cfg = dict(mode='isolated', issuer='lab', tenants={
            t: dict(sources=['inventory'], assets={'app': {}}, access={
                t+'-inventory': dict(role='collector', source='inventory')
            }) for t in ('harbor', 'summit')
        })
        self.key = Ed25519PrivateKey.generate()
        producer = Ed25519PrivateKey.generate()
        self.export = [dict(events=[ev('inventory', str(i))]) for i in range(4)]
        path = self.root/'manifest'
        ref = save(path, manifest(self.cfg, 'harbor', 'inventory', self.export, producer))
        self.sender = (path, producer.public_key(), ref)
        box = self.open(create=True)
        for i in range(2):
            box.capture(i, self.export[i])
        box.reserve(0)
        box.record(0, digest('first receipt'))

    def open(self, **options):
        from scripts.event_spool import WitnessedOutbox
        options.setdefault('captures', self.captures)
        return WitnessedOutbox(self.data, self.journal, self.pins, self.cfg,
                               'harbor', self.sender, self.key, **options)

    def delivery_fixture(self):
        from scripts.event_spool import DeliveryOrigins, WitnessedOutbox
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        folders = [root/name for name in ('data','journal','pins','captures')]
        for folder in folders:
            folder.mkdir(mode=0o700)
        def reopen(create=False):
            return WitnessedOutbox(*folders[:3],self.cfg,'harbor',self.sender,self.key,
                                   create=create,captures=folders[3])
        writer = reopen(True)
        history = DeliveryOrigins(writer)
        for i in range(2):
            writer.capture(i,self.export[i])
        history.ready(writer,0)
        writer.reserve(0)
        writer.record(0,digest('receipt'),origins=history)
        return history,reopen,folders

    def test_original_delivery_files_survive_sender_change_and_new_capture(self):
        history,reopen,folders = self.delivery_fixture()
        box = reopen()
        self.assertEqual(history.confirm(box.restart_boundary()),
                         dict(batches=1,delivery_files=2,journal_files=6,manifest_files=3))
        box.capture(2,self.export[2])
        history.ready(box,1)
        box.reserve(1)
        box.record(1,digest('second'),origins=history)
        self.assertEqual(history.confirm(reopen().restart_boundary()),
                         dict(batches=2,delivery_files=4,journal_files=10,manifest_files=3))

    def test_identical_replacement_before_first_pause_cannot_become_the_anchor(self):
        paths = [(0,'manifest.pin'),(3,'manifest.pin'),(0,'0.claim'),(0,'0.tag')]
        for i in range(3):
            paths.extend([(1,f'{i}.witness'),(2,f'{i}.pin')])
        for folder,name in paths:
            with self.subTest(folder=folder,name=name):
                history,reopen,folders = self.delivery_fixture()
                self.replace_capture_file(folders[folder]/name)
                cut = reopen().restart_boundary()
                with self.assertRaises(ValueError):
                    history.confirm(cut)
                self.assertFalse((folders[0]/'1.claim').exists())

    def test_manifest_replacement_before_final_verification_is_rejected(self):
        history,reopen,_ = self.delivery_fixture()
        self.replace_capture_file(self.sender[0])
        with self.assertRaises(ValueError):
            history.confirm(reopen().restart_boundary())

    def test_new_sender_cannot_reset_or_borrow_delivery_origins(self):
        from scripts.event_spool import DeliveryOrigins
        history,reopen,_ = self.delivery_fixture()
        _,other,_ = self.delivery_fixture()
        with self.assertRaises(ValueError):
            DeliveryOrigins(reopen())
        with self.assertRaises(ValueError):
            history.ready(other(),1)
        with self.assertRaises(ValueError):
            history.confirm(other().restart_boundary())
        box = reopen()
        box.reserve(1)
        box.record(1,digest('untracked'))
        with self.assertRaises(ValueError):
            history.ready(box,2)
        with self.assertRaises(ValueError):
            history.confirm(box.restart_boundary())

    def test_capture_origins_bind_delivered_and_unsent_revisions_before_pause(self):
        for root, suffix in ((self.data,'batch'), (self.captures,'pin'), (self.pins,'seal')):
            for i in (0,1):
                with self.subTest(file=suffix, index=i):
                    box = self.open()
                    stamps = [CaptureStamp(1,box.capture_identity(n)) for n in (0,1)]
                    self.assertEqual(box.confirm_origins(box.restart_boundary(),stamps),1)
                    self.replace_capture_file(root/f'{i}.{suffix}')
                    # A fresh boundary alone would accept the identical bytes.
                    peer = self.open()
                    with self.assertRaises(ValueError):
                        peer.confirm_origins(peer.restart_boundary(),stamps)
                    self.assertFalse((self.data/'1.claim').exists())

    def test_origin_set_requires_original_order_scope_and_full_floor(self):
        box = self.open()
        stamps = [CaptureStamp(1,box.capture_identity(n)) for n in (0,1)]
        cut = box.restart_boundary()
        wrong = CaptureStamp(1,('summit', *stamps[0].identity[1:]))
        for changed in (stamps[:1], stamps[::-1], [wrong,stamps[1]], [1,stamps[1]], stamps*2):
            with self.assertRaises(ValueError):
                box.confirm_origins(cut,changed)
        self.assertEqual(self.open().confirm_origins(cut,stamps),1)

    def test_stopped_prefix_survives_reopen_and_permitted_refill(self):
        pin = self.open().prefix_pin(stopped=True)
        recovered = self.open()
        self.assertEqual(recovered.resume_capture(self.export, reviewed=pin), 2)
        recovered.check_prefix(pin, stopped=False)
        with self.assertRaises(ValueError):
            recovered.check_prefix(pin, stopped=True)
        self.assertEqual(recovered.position[0], 1)
        self.assertFalse((self.data/'1.claim').exists())

    def test_reviewed_prefix_refuses_identical_replacement_in_each_store(self):
        for path in (self.sender[0], self.data/'0.tag', self.journal/'1.witness',
                     self.pins/'1.seal', self.captures/'1.pin', self.data/'1.batch'):
            with self.subTest(file=path.name):
                pin = self.open().prefix_pin(stopped=True)
                replacement = self.root/'copy'
                replacement.write_bytes(path.read_bytes())
                replacement.chmod(0o600)
                replacement.replace(path)
                reopened = self.open()
                with self.assertRaises(ReviewRequired):
                    reopened.resume_capture(self.export, reviewed=pin)
                self.assertFalse((self.data/'2.batch').exists())

    def test_changed_journal_during_source_review_prevents_refill(self):
        from unittest.mock import patch
        box = self.open()
        pin = box.prefix_pin(stopped=True)
        validate = box.box.checked

        def change(index, batch, **kwargs):
            if index == 3:
                path = self.journal/'0.witness'
                replacement = self.root/'copy'
                replacement.write_bytes(path.read_bytes())
                replacement.chmod(0o600)
                replacement.replace(path)
            return validate(index, batch, **kwargs)

        with patch.object(box.box, 'checked', side_effect=change), self.assertRaises(ReviewRequired):
            box.resume_capture(self.export, reviewed=pin)
        self.assertFalse((self.data/'2.batch').exists())

    def test_changed_prefix_after_refill_stops_before_intent(self):
        box = self.open()
        pin = box.prefix_pin(stopped=True)
        box.resume_capture(self.export, reviewed=pin)
        (self.data/'0.tag').unlink()
        with self.assertRaisesRegex(ValueError, "unconfirmed inventory outbox"):
            box.check_prefix(pin, stopped=False)
        self.assertFalse((self.journal/'3.witness').exists())

    def test_unreviewed_extension_and_wrong_pin_prevent_refill(self):
        box = self.open()
        pin = box.prefix_pin(stopped=True)
        with self.assertRaises(ReviewRequired):
            box.resume_capture(self.export, reviewed=digest('peer'))
        box.capture(2, self.export[2])
        with self.assertRaises(ValueError):
            self.open().resume_capture(self.export, reviewed=pin)
        self.assertFalse((self.data/'3.batch').exists())

    def test_planned_restart_allows_independent_later_capture(self):
        active = self.open()
        boundary = active.restart_boundary()
        reopened = self.open()
        active.capture(2, self.export[2])
        reopened.confirm_restart(boundary)
        self.assertEqual(reopened.position, active.position)
        self.assertFalse((self.data/'1.claim').exists())

    def test_same_byte_replacements_are_not_the_same_restart(self):
        for path in (self.sender[0], self.data/'0.tag', self.data/'0.claim',
                     self.journal/'2.witness', self.pins/'2.pin', self.pins/'1.seal',
                     self.data/'1.batch', self.captures/'1.pin'):
            with self.subTest(file=path.name):
                expected = self.open().restart_boundary()
                replacement = self.root/'replacement'
                replacement.write_bytes(path.read_bytes())
                replacement.chmod(0o600)
                replacement.replace(path)
                with self.assertRaises(ValueError):
                    self.open().confirm_restart(expected)
        self.assertFalse((self.data/'1.claim').exists())

    def test_restart_rejects_preexisting_damage_to_witnessed_unsent_capture(self):
        box = self.open()
        (self.data/'1.batch').write_bytes(b'{}')
        boundary = box.restart_boundary()
        with self.assertRaises(ValueError):
            self.open().confirm_restart(boundary)

    def test_restart_rejects_growth_of_delivery_history(self):
        box = self.open()
        expected = box.restart_boundary()
        box.reserve(1)
        with self.assertRaises(ValueError):
            box.restart_boundary()
        box.record(1, digest('receipt'))
        with self.assertRaises(ValueError):
            self.open().confirm_restart(expected)

    def paired_senders(self):
        from scripts.event_spool import WitnessedOutbox
        paths = [self.root/('peer-'+name) for name in ('data','journal','pins','captures')]
        for path in paths:
            path.mkdir(mode=0o700)
        key = Ed25519PrivateKey.generate()
        producer = Ed25519PrivateKey.generate()
        path = self.root/'peer-manifest'
        ref = save(path, manifest(self.cfg, 'summit', 'inventory', self.export, producer))
        sender = (path, producer.public_key(), ref)

        def reopen(t, create=False):
            if t == 'harbor':
                return self.open()
            return WitnessedOutbox(*paths[:3], self.cfg, t, sender, key,
                                   captures=paths[3], create=create)
        peer = reopen('summit', True)
        peer.capture(0, self.export[0])
        peer.reserve(0)
        peer.record(0, digest('peer receipt'))
        return {'harbor':self.open(), 'summit':peer}, reopen

    def due_pair(self):
        from concurrent.futures import Future
        from scripts.stream import pause_senders, review_backlog
        boxes, reopen = self.paired_senders()
        observed = pause_senders(boxes, 1)
        boxes['summit'].capture(1,self.export[1])
        staged = {t:[Future() for _ in self.export] for t in boxes}
        for t in boxes:
            boxes[t].capture(2,self.export[2])
            for i, item in enumerate(staged[t][:3]):
                item.set_result(CaptureStamp(0, boxes[t].capture_identity(i)))
        restored = {t:reopen(t) for t in boxes}

        def verify(callback, at=1_200_000):
            return review_backlog(restored, staged, observed, 1, at, callback)
        return boxes, restored, staged, verify

    def replace_capture_file(self, path):
        copy = self.root/'same-bytes'
        copy.write_bytes(path.read_bytes())
        copy.chmod(0o600)
        copy.replace(path)

    def test_review_follows_new_due_captures_without_reissuing_reads(self):
        from scripts.stream import pause_senders, review_through_release
        _, restored, staged, _ = self.due_pair()
        observed = pause_senders(restored, 1)
        finalized = []
        times = iter([1_199_999, 1_200_000, 1_200_010])
        result = review_through_release(restored, staged, observed, 1, times.__next__,
                                        lambda: finalized.append(True))
        self.assertEqual(finalized, [True])
        self.assertEqual(result['extensions_us'], [1_200_000])
        self.assertEqual(result['review_us'], [1_199_999, 1_200_010])
        for tenant, box in restored.items():
            self.assertEqual(result['verified_backlog'][tenant]['batches'], 2)
            self.assertEqual(box.position[0], 1)
            self.assertFalse(box.pending)

    def test_ledger_change_on_extended_pass_blocks_both_senders(self):
        from scripts.stream import pause_senders, review_through_release
        _, restored, staged, _ = self.due_pair()
        observed = pause_senders(restored, 1)
        times = iter([1_199_999, 1_200_000, 1_200_010])
        calls = []
        def guard():
            calls.append('guard')
            if len(calls)==3:
                raise RuntimeError('advanced during extension')
        with self.assertRaisesRegex(RuntimeError, 'advanced during extension'):
            review_through_release(restored, staged, observed, 1, times.__next__,
                                   lambda: calls.append('seal'), recheck=guard)
        self.assertEqual(calls,['seal','guard','guard'])
        self.assertEqual(pause_senders(restored, 1), observed)

    def test_changed_newly_due_capture_blocks_both_senders(self):
        from scripts.stream import pause_senders, review_through_release
        _, restored, staged, _ = self.due_pair()
        observed = pause_senders(restored, 1)
        times = iter([1_000_000, 1_200_001])
        path = restored['summit'].box.folder/'2.batch'
        with self.assertRaises(ValueError):
            review_through_release(restored, staged, observed, 1, times.__next__,
                                   lambda: self.replace_capture_file(path))
        self.assertEqual(pause_senders(restored, 1), observed)

    def test_clock_rollback_during_extended_review_stops_release(self):
        from scripts.stream import pause_senders, review_through_release
        _, restored, staged, _ = self.due_pair()
        observed = pause_senders(restored, 1)
        times = iter([1_000_000, 1_200_001, 1_200_000])
        with self.assertRaisesRegex(RuntimeError, 'clock regressed'):
            review_through_release(restored, staged, observed, 1, times.__next__, lambda: None)
        self.assertEqual(pause_senders(restored, 1), observed)

    def test_original_capture_required_before_either_tenant_resumes(self):
        _, restored, _, verify = self.due_pair()
        box = restored['summit']
        self.replace_capture_file(box.box.folder/'2.batch')
        with self.assertRaises(ValueError):
            verify(self.fail)
        for peer in restored.values():
            self.assertEqual(peer.position[0], 1)
            self.assertFalse(peer.pending)

    def test_capture_worker_retains_original_identity_across_fresh_sender(self):
        from scripts.event_spool import WitnessedOutbox
        from scripts.stream import deliver_capture
        paths = [self.root/name for name in ('store', 'signatures', 'witness', 'history')]
        for path in paths:
            path.mkdir(mode=0o700)

        def sender(create=False):
            return WitnessedOutbox(*paths[:3], self.cfg, 'harbor', self.sender, self.key,
                                   captures=paths[3], create=create)

        with capture_windows({'harbor': sender(True)}, {'harbor': self.export}, 1, lambda: 20) as slots:
            last = slots['harbor'][-1].result(timeout=5)
            self.assertEqual(last.at, 20)
        stamps = [slot.result() for slot in slots['harbor']]
        restored = sender()
        restored.confirm_capture(3, last)
        self.replace_capture_file(paths[3]/'0.pin')
        with self.assertRaises(ValueError):
            deliver_capture(restored, 0, stamps[0], self.fail)
        self.assertEqual(sender().position[0], 0)
        self.assertFalse((paths[0]/'0.claim').exists())

    def test_capture_stamp_survives_sender_reopen_and_later_append(self):
        from scripts.stream import deliver_capture
        box = self.open()
        stamp = CaptureStamp(12, box.capture_identity(1))
        box.capture(2, self.export[2])
        restored = self.open()
        def submit(events):
            self.assertEqual(len(events), 1)
            return dict(accepted=1, dropped=0), digest('second')
        deliver_capture(restored, 1, stamp, submit)
        self.assertEqual(self.open().position[0], 2)

    def test_peer_or_different_index_never_creates_intent(self):
        from scripts.stream import deliver_capture
        _, restored, staged, _ = self.due_pair()
        box = restored['harbor']
        for stamp in (staged['summit'][1].result(), staged['harbor'][2].result(), None):
            with self.assertRaises(ValueError):
                deliver_capture(box, 1, stamp, self.fail)
        self.assertFalse(box.pending)
        self.assertFalse((self.data/'1.claim').exists())

    def test_same_bytes_after_review_never_reach_submit(self):
        from scripts.stream import deliver_capture
        _, restored, staged, verify = self.due_pair()
        verify(lambda: None)
        box = restored['harbor']
        for path in (self.captures/'1.pin', self.pins/'1.seal', self.data/'1.batch'):
            with self.subTest(path=path.name):
                stamp = CaptureStamp(10, box.capture_identity(1))
                self.replace_capture_file(path)
                with self.assertRaises(ValueError):
                    deliver_capture(box, 1, stamp, self.fail)
                self.assertFalse(box.pending)

    def test_replacement_after_reservation_stops_before_send(self):
        from scripts.stream import deliver_capture
        box = self.open()
        stamp = CaptureStamp(10, box.capture_identity(1))
        reserve = box.reserve
        def changed(index):
            events = reserve(index)
            self.replace_capture_file(self.pins/'1.seal')
            return events
        box.reserve = changed
        with self.assertRaises(ValueError):
            deliver_capture(box, 1, stamp, self.fail)
        with self.assertRaises(ReviewRequired):
            self.open()

    def test_replaced_manifest_blocks_first_intent_without_writing(self):
        for path in (self.sender[0], self.data/'manifest.pin', self.captures/'manifest.pin'):
            box = self.open()
            self.replace_capture_file(path)
            with self.subTest(file=path.name), self.assertRaises(ValueError):
                box.reserve(1)
            self.assertFalse(box.pending)
            self.assertFalse((self.journal/'3.witness').exists())
            self.assertFalse((self.data/'1.claim').exists())

    def test_identical_replacement_during_intent_stops_before_claim(self):
        from unittest.mock import patch
        box = self.open()
        write = box._append

        def change(phase, position):
            write(phase, position)
            self.replace_capture_file(self.data/'1.batch')

        with patch.object(box, '_append', side_effect=change), self.assertRaises(ValueError):
            box.reserve(1)
        self.assertFalse((self.data/'1.claim').exists())
        with self.assertRaises(ReviewRequired):
            self.open()

    def test_claim_replacement_after_reservation_never_reaches_transport(self):
        from scripts.stream import deliver_capture
        from unittest.mock import patch
        box = self.open()
        stamp = CaptureStamp(10, box.capture_identity(1))
        reserve = box.reserve

        def replace(index):
            events = reserve(index)
            self.replace_capture_file(self.data/'1.claim')
            return events

        with patch.object(box, 'reserve', side_effect=replace), self.assertRaises(ValueError):
            deliver_capture(box, 1, stamp, self.fail)
        self.assertFalse((self.data/'1.tag').exists())
        with self.assertRaises(ReviewRequired):
            self.open()

    def test_pending_intent_replacement_requires_review_after_reply(self):
        from scripts.stream import deliver_capture
        box = self.open()
        stamp = CaptureStamp(10, box.capture_identity(1))
        calls = []

        def submit(events):
            calls.append(len(events))
            self.replace_capture_file(self.journal/'3.witness')
            return dict(accepted=1, dropped=0), digest('synthetic receipt')

        with self.assertRaises(ValueError):
            deliver_capture(box, 1, stamp, submit)
        self.assertEqual(calls, [1])
        self.assertFalse((self.data/'1.tag').exists())
        self.assertFalse((self.journal/'4.witness').exists())
        with self.assertRaises(ReviewRequired):
            self.open()

    def test_changed_intent_pin_blocks_receipt_without_capture_worker(self):
        box = self.open()
        box.reserve(1)
        self.replace_capture_file(self.pins/'3.pin')
        with self.assertRaises(ValueError):
            box.record(1, digest('response'))
        self.assertFalse((self.data/'1.tag').exists())
        with self.assertRaises(ReviewRequired):
            self.open()

    def test_replaced_provisional_tag_during_capture_scan_cannot_be_signed(self):
        from unittest.mock import patch
        box = self.open()
        box.reserve(1)
        box.capture(2, self.export[2])
        scan = box._observe_captures

        def replace(phase, position):
            scan(phase, position)
            self.replace_capture_file(self.data/'1.tag')

        with patch.object(box, '_observe_captures', side_effect=replace), self.assertRaises(ValueError):
            box.record(1, digest('reply'))
        self.assertTrue(box.pending)
        self.assertFalse((self.journal/'4.witness').exists())
        self.assertFalse((self.pins/'4.pin').exists())
        with self.assertRaises(ReviewRequired):
            self.open()

    def test_unexpected_tag_after_claim_blocks_transport_and_receipt(self):
        from scripts.stream import deliver_capture
        from unittest.mock import patch
        box = self.open()
        stamp = CaptureStamp(10, box.capture_identity(1))
        reserve = box.reserve
        tag = self.data/'1.tag'

        def unexpected(index):
            events = reserve(index)
            tag.write_text(digest('unconfirmed'))
            tag.chmod(0o600)
            return events

        with patch.object(box, 'reserve', side_effect=unexpected), self.assertRaises(ReviewRequired):
            deliver_capture(box, 1, stamp, self.fail)
        with self.assertRaises(ReviewRequired):
            box.record(1, digest('late'))
        self.assertEqual(tag.read_text(), digest('unconfirmed'))
        self.assertFalse((self.journal/'4.witness').exists())

    def test_partial_tag_loss_does_not_allow_reuse_of_live_reservation(self):
        box = self.open()
        box.reserve(1)
        path = box.box.record(1, digest('provisional'))
        path.unlink()
        with self.assertRaises(ReviewRequired):
            box.confirm_reservation(1)
        with self.assertRaises(ReviewRequired):
            box.record(1, digest('replacement'))
        with self.assertRaises(ReviewRequired):
            self.open()

    def test_concurrent_later_capture_preserves_checked_reservation(self):
        box = self.open()
        original = box.reserve(1)
        self.assertEqual(len(original), 1)
        with self.assertRaises(ValueError):
            box.confirm_reservation(True)
        with self.assertRaises(ValueError):
            box.confirm_reservation(2)
        box.capture(2, self.export[2])
        box.confirm_reservation(1)
        box.record(1, digest('reply'))
        with self.assertRaises(ValueError):
            box.confirm_reservation(1)
        restored = self.open()
        self.assertEqual(restored.position, box.position)
        self.assertEqual(restored.capture_floor, 3)

    def test_missing_reply_keeps_intent_and_never_retries(self):
        import httpx
        from scripts.stream import deliver_capture, LostReply
        box = self.open()
        stamp = CaptureStamp(10, box.capture_identity(1))
        calls = []
        def lose(events):
            calls.append(len(events))
            raise httpx.ReadTimeout('no response')
        with self.assertRaises(LostReply) as caught:
            deliver_capture(box, 1, stamp, lose)
        self.assertEqual((caught.exception.tenant,caught.exception.index),('harbor',1))
        self.assertIsInstance(caught.exception.__cause__,httpx.ReadTimeout)
        box.confirm_reservation(1)
        with self.assertRaises(ValueError):
            deliver_capture(box, 1, stamp, lose)
        with self.assertRaises(ReviewRequired):
            self.open()
        self.assertEqual(calls, [1])
        self.assertFalse((self.data/'1.tag').exists())

    def test_changed_capture_during_lost_read_stops_shared_window(self):
        import httpx
        from scripts.stream import deliver_capture, LostReply
        box = self.open()
        stamp = CaptureStamp(10, box.capture_identity(1))
        def lose(events):
            self.replace_capture_file(self.data/'1.batch')
            raise httpx.ReadError('no response')
        with self.assertRaises(ValueError) as caught:
            deliver_capture(box, 1, stamp, lose)
        self.assertNotIsInstance(caught.exception,LostReply)
        self.assertTrue(box.pending)
        self.assertFalse((self.data/'1.tag').exists())

    def test_lost_read_with_changed_claim_is_not_isolated(self):
        import httpx
        from scripts.stream import deliver_capture, LostReply
        box = self.open()
        stamp = CaptureStamp(10, box.capture_identity(1))
        def lose(events):
            self.replace_capture_file(self.data/'1.claim')
            raise httpx.ReadTimeout('no response')
        with self.assertRaises(ValueError) as caught:
            deliver_capture(box, 1, stamp, lose)
        self.assertNotIsInstance(caught.exception,LostReply)
        with self.assertRaises(ReviewRequired):
            self.open()

    def test_changed_capture_while_waiting_for_reply_requires_review(self):
        from scripts.stream import deliver_capture
        box = self.open()
        stamp = CaptureStamp(10, box.capture_identity(1))
        calls = []
        def submit(events):
            calls.append(len(events))
            self.replace_capture_file(self.data/'1.batch')
            return dict(accepted=1, dropped=0), digest('uncertain')
        with self.assertRaises(ValueError):
            deliver_capture(box, 1, stamp, submit)
        self.assertEqual(calls, [1])
        self.assertFalse((self.data/'1.tag').exists())
        with self.assertRaises(ReviewRequired):
            self.open()

    def test_due_captures_verified_without_claiming_or_blocking_later_append(self):
        boxes, restored, _, verify = self.due_pair()
        def append():
            boxes['summit'].capture(3, self.export[3])
        self.assertEqual(verify(append), {t:dict(batches=2,events=2) for t in boxes})
        self.assertEqual(verify(lambda:None,1_199_999), {t:dict(batches=1,events=1) for t in boxes})
        for box in restored.values():
            self.assertFalse((box.box.folder/'1.claim').exists())
            self.assertEqual(box.position[0],1)
            self.assertFalse(box.pending)

    def test_damaged_peer_tail_stops_both_before_authorization(self):
        _, restored, _, verify = self.due_pair()
        peer = restored['summit']
        # A valid record from the other sender cannot attest this scope.
        (peer.pins/'2.seal').write_bytes((self.pins/'2.seal').read_bytes())
        with self.assertRaises((ValueError, InvalidSignature)):
            verify(self.fail)
        for box in restored.values():
            self.assertEqual(box.position[0],1)
            self.assertFalse((box.box.folder/'1.claim').exists())

    def test_due_capture_replacement_during_ledger_review_blocks_release(self):
        _, _, _, verify = self.due_pair()
        def replace():
            path = self.data/'2.batch'
            temp = self.root/'same'
            temp.write_bytes(path.read_bytes())
            temp.chmod(0o600)
            temp.replace(path)
        with self.assertRaisesRegex(RuntimeError, 'capture changed'):
            verify(replace)

    def test_capture_exception_prevents_partial_restart(self):
        from concurrent.futures import Future
        _, _, staged, verify = self.due_pair()
        slot = staged['summit'][2] = Future()
        slot.set_exception(OSError('staging interrupted'))
        with self.assertRaisesRegex(OSError,'staging interrupted'):
            verify(self.fail)

    def test_sender_scope_requires_original_revision_until_signing(self):
        from types import SimpleNamespace
        from cyberengine.stage import write_private
        from cyberengine.store import canonical
        from scripts.stream import freeze_sender_scope
        path = self.root/'plan'
        lab = SimpleNamespace(path=path)
        raw = canonical(self.cfg).encode()
        write_private(path, raw)
        with self.assertRaises(RuntimeError):
            freeze_sender_scope(lab, dict(self.cfg, issuer='different'))
        config, unchanged = freeze_sender_scope(lab, self.cfg)
        self.assertEqual(config, dict(self.cfg, _root=self.root))
        unchanged()
        replacement = self.root/'new'
        write_private(replacement, raw)
        replacement.replace(path)
        with self.assertRaisesRegex(RuntimeError, 'sender scope'):
            unchanged()

    def test_scope_change_while_draining_aborts_both_prepared_senders(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from time import monotonic_ns
        from types import SimpleNamespace
        from cyberengine.stage import write_private
        from cyberengine.store import canonical
        from scripts.stream import freeze_sender_scope, pause_senders, restart_senders

        boxes, restore = self.paired_senders()
        boundary = pause_senders(boxes, 1)
        path = self.root/'config'
        write_private(path, canonical(self.cfg).encode())
        _, unchanged = freeze_sender_scope(SimpleNamespace(path=path), self.cfg)
        opened = {t: Event() for t in boxes}

        def reopen(t):
            box = restore(t)
            opened[t].set()
            return box

        def drain():
            self.assertTrue(all(event.wait(5) for event in opened.values()))
            path.write_text(canonical(dict(self.cfg, tenants={})))
            unchanged()
            self.fail('release after scope change')

        with ThreadPoolExecutor(2) as pool:
            with self.assertRaisesRegex(RuntimeError, 'sender scope'):
                restart_senders(pool, boundary, 1, reopen, self.fail, self.fail,
                                monotonic_ns, drain=drain, review=self.fail, confirm=self.fail)
            self.assertEqual(pool.submit(pause_senders, boxes, 1).result(timeout=5), boundary)

    def test_failed_file_replay_prevents_checkpoint_signing_after_shutdown(self):
        from concurrent.futures import ThreadPoolExecutor
        from time import monotonic_ns
        from scripts.stream import pause_senders, restart_senders
        boxes, restore = self.paired_senders()
        boundary = pause_senders(boxes, 1)
        drained = []

        def reopen(t):
            if t == 'summit':
                raise ValueError('unverified sender')
            return restore(t)

        with ThreadPoolExecutor(2) as pool:
            with self.assertRaisesRegex(ValueError, 'unverified sender'):
                restart_senders(pool, boundary, 1, reopen, self.fail, self.fail,
                                monotonic_ns, drain=lambda: drained.append(True),
                                review=self.fail, confirm=self.fail)
            self.assertEqual(drained, [True])
            self.assertEqual(pause_senders(boxes, 1), boundary)

    def test_replay_reads_local_files_during_review_but_waits_to_compare_ledgers(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from time import monotonic_ns
        from scripts.stream import pause_senders, restart_senders
        boxes, restore = self.paired_senders()
        opened = {t:Event() for t in boxes}
        approved = Event()
        compared = []
        validated = []

        def reopen(t):
            box = restore(t)
            opened[t].set()
            return box

        def compare(t, box):
            self.assertTrue(approved.is_set())
            self.assertEqual(box.position, boxes[t].position)
            compared.append(t)

        def review():
            self.assertTrue(all(e.wait(5) for e in opened.values()))
            self.assertFalse(compared or validated)
            approved.set()
            return monotonic_ns(), compare

        def validate(t):
            self.assertCountEqual(compared, boxes.keys())
            validated.append(t)

        with ThreadPoolExecutor(2) as pool:
            result, _, _, timing = restart_senders(pool, pause_senders(boxes, 1), 1, reopen,
                                                  lambda:2, validate, monotonic_ns, review=review)
        self.assertCountEqual(validated, boxes.keys())
        self.assertEqual(pause_senders(result, 1), pause_senders(boxes, 1))
        for row in timing.values():
            self.assertGreater(row['review_overlap_us'], 0)
            self.assertLessEqual(row['replayed_us'], row['joining_us'])

    def test_review_failure_drains_waiting_workers_before_return(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from time import monotonic_ns
        from scripts.stream import pause_senders, restart_senders
        boxes, restore = self.paired_senders()
        boundary = pause_senders(boxes, 1)
        opened = {t:Event() for t in boxes}

        def reopen(t):
            box = restore(t)
            opened[t].set()
            return box

        def refuse():
            self.assertTrue(all(e.wait(5) for e in opened.values()))
            raise RuntimeError('review withheld')

        with ThreadPoolExecutor(2) as pool:
            with self.assertRaisesRegex(RuntimeError, 'review withheld'):
                restart_senders(pool, boundary, 1, reopen, self.fail, self.fail,
                                monotonic_ns, review=refuse, confirm=self.fail)
            self.assertEqual(pool.submit(pause_senders, boxes, 1).result(timeout=5), boundary)

    def test_file_replacement_during_shutdown_blocks_signing(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from time import monotonic_ns
        from scripts.stream import pause_senders, restart_senders
        boxes,restore=self.paired_senders()
        replayed=Event()


        def reopen(tenant):
            box=restore(tenant)
            if tenant=='harbor':
                original=box.confirm_restart
                def check(expected):
                    original(expected)
                    replayed.set()
                box.confirm_restart=check
            return box

        def drain():
            self.assertTrue(replayed.wait(5))
            old=self.journal/'2.witness'
            other=self.root/'replacement'
            other.write_bytes(old.read_bytes())
            other.chmod(0o600)
            other.replace(old)


        with ThreadPoolExecutor(2) as pool:
            with self.assertRaisesRegex(RuntimeError,'before signing'):
                restart_senders(pool,pause_senders(boxes,1),1,reopen,self.fail,
                                self.fail,monotonic_ns,drain=drain,review=self.fail,confirm=self.fail)

    def test_file_replacement_during_review_blocks_ledger_and_delivery(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from time import monotonic_ns
        from scripts.stream import pause_senders, restart_senders
        boxes,restore=self.paired_senders()
        replayed=Event()
        compared=[]

        def reopen(tenant):
            box=restore(tenant)
            if tenant=='harbor':
                original=box.confirm_restart
                def check(expected):
                    original(expected)
                    replayed.set()
                box.confirm_restart=check
            return box

        def review():
            self.assertTrue(replayed.wait(5))
            old=self.journal/'2.witness'
            other=self.root/'replacement'
            other.write_bytes(old.read_bytes())
            other.chmod(0o600)
            other.replace(old)
            return monotonic_ns(), lambda tenant,box:compared.append(tenant)

        with ThreadPoolExecutor(2) as pool:
            with self.assertRaisesRegex(RuntimeError,'before ledger comparison'):
                restart_senders(pool,pause_senders(boxes,1),1,reopen,lambda:2,
                                self.fail,monotonic_ns,review=review,confirm=self.fail)
        self.assertEqual(compared,['summit'])

    def test_recovery_wait_excludes_review_and_turns_are_disjoint(self):
        from concurrent.futures import ThreadPoolExecutor
        from time import monotonic_ns
        from scripts.stream import pause_senders, restart_senders
        boxes,restore=self.paired_senders()
        with ThreadPoolExecutor(2) as pool:
            _,_,_,timings=restart_senders(pool,pause_senders(boxes,1),1,restore,
                                        lambda:2,lambda t:None,monotonic_ns)
        intervals=[]
        for row in timings.values():
            self.assertEqual(row['turn_wait_us'],row['first_us']-row['queued_us']+
                             row['joining_us']-row['permitted_us'])
            intervals.extend([(row['first_us'],row['replayed_us']),
                              (row['joining_us'],row['last_us'])])
        intervals.sort()
        for left,right in zip(intervals,intervals[1:]):
            self.assertLessEqual(left[1],right[0])

    def test_reconciliation_failure_blocks_both_live_checks(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from time import monotonic_ns
        from scripts.stream import pause_senders, restart_senders
        boxes, restore = self.paired_senders()
        finished = Event()

        def compare(t, box):
            if t == 'harbor':
                raise RuntimeError('unmatched ledger')
            finished.set()

        with ThreadPoolExecutor(2) as pool:
            with self.assertRaisesRegex(RuntimeError, 'unmatched ledger'):
                restart_senders(pool, pause_senders(boxes, 1), 1, restore, lambda:2, self.fail,
                                monotonic_ns, review=lambda:(monotonic_ns(), compare), confirm=self.fail)
            self.assertTrue(finished.is_set())

    def test_stopped_configuration_requires_private_exact_snapshot(self):
        from types import SimpleNamespace
        from scripts.stream import stopped_config
        from cyberengine.store import canonical
        path = self.root/'stopped'
        lab = SimpleNamespace(path=path)
        path.write_text(canonical(self.cfg))
        path.chmod(0o600)
        cfg = stopped_config(lab, self.cfg)
        self.assertEqual(cfg, self.cfg | {'_root':self.root})
        for change in [canonical(self.cfg | {'issuer':'changed'}), canonical(self.cfg)+' ']:
            path.write_text(change)
            with self.assertRaises(RuntimeError):
                stopped_config(lab, self.cfg)
        path.write_text(canonical(self.cfg))
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            stopped_config(lab, self.cfg)

    def test_restart_cannot_substitute_peer_with_same_delivery_count(self):
        from concurrent.futures import ThreadPoolExecutor
        from scripts.stream import pause_senders, restart_senders
        from time import monotonic_ns
        boxes, reopen = self.paired_senders()
        with ThreadPoolExecutor(2) as pool, self.assertRaises(RuntimeError):
            restart_senders(pool, pause_senders(boxes, 1), 1, lambda t:reopen('summit'), lambda:2, self.fail, monotonic_ns)

    def test_restart_retains_file_identity_across_shutdown_before_reopen(self):
        from concurrent.futures import ThreadPoolExecutor
        from scripts.stream import pause_senders, restart_senders
        from time import monotonic_ns
        boxes, reopen = self.paired_senders()
        boundary = pause_senders(boxes, 1)
        old = self.journal/'2.witness'
        replacement = self.root/'new'
        replacement.write_bytes(old.read_bytes())
        replacement.chmod(0o600)
        replacement.replace(old)
        with ThreadPoolExecutor(2) as pool, self.assertRaises(ValueError):
            restart_senders(pool, boundary, 1, reopen, lambda:2, self.fail, monotonic_ns)

    def test_restart_rechecks_both_senders_after_the_last_api_check(self):
        from concurrent.futures import ThreadPoolExecutor
        from scripts.stream import pause_senders, restart_senders
        from time import monotonic_ns
        boxes, reopen = self.paired_senders()
        def validate(tenant):
            if tenant == 'summit':
                (self.data/'1.claim').write_bytes(b'incomplete')
        with ThreadPoolExecutor(2) as pool, self.assertRaises(ValueError):
            restart_senders(pool, pause_senders(boxes, 1), 1, reopen, lambda:2, validate, monotonic_ns)

    def test_both_tenant_checks_run_and_drain_before_failure_returns(self):
        from concurrent.futures import ThreadPoolExecutor
        from scripts.stream import pause_senders, restart_senders
        from threading import Barrier, Event
        from time import monotonic_ns
        boxes, reopen = self.paired_senders()
        gate, finished = Barrier(2), Event()

        def validate(t):
            gate.wait(3)
            if t == 'harbor':
                raise RuntimeError('receipt mismatch')
            finished.set()

        with ThreadPoolExecutor(2) as pool:
            with self.assertRaisesRegex(RuntimeError, 'receipt mismatch'):
                restart_senders(pool, pause_senders(boxes, 1), 1, reopen, lambda:2, validate, monotonic_ns)
            self.assertTrue(finished.is_set())

    def test_startup_and_replay_must_both_finish_before_validation(self):
        from concurrent.futures import ThreadPoolExecutor
        from scripts.stream import pause_senders, restart_senders
        from threading import Event
        from time import monotonic_ns
        boxes, restore = self.paired_senders()
        started = Event()
        ready = Event()
        def reopen(t):
            started.set()
            self.assertTrue(ready.wait(5))
            return restore(t)
        def start():
            self.assertTrue(started.wait(5))
            ready.set()
            return 2
        validated = []
        with ThreadPoolExecutor(2) as pool:
            result, checked, _, timing = restart_senders(pool, pause_senders(boxes, 1), 1, reopen,
                                                        start, validated.append, monotonic_ns)
            self.assertEqual(set(result), set(boxes))
            self.assertEqual(checked, 2)
            self.assertCountEqual(validated, ['harbor','summit'])
            self.assertEqual([row['records'] for row in timing.values()], [3,3])
            with self.assertRaises(RuntimeError):
                restart_senders(pool, pause_senders(boxes, 1), 1, reopen, lambda:1, validated.append, monotonic_ns)
            self.assertEqual(len(validated), 2)

    def test_recovers_only_missing_suffix_without_reserving_or_rewriting(self):
        before = {p:(p.stat().st_ino,p.stat().st_ctime_ns,p.read_bytes())
                  for p in self.root.glob('*/*')}
        box = self.open()
        self.assertEqual(box.resume_capture(self.export), 2)
        self.assertEqual(self.open().resume_capture(self.export), 4)
        for p, expected in before.items():
            self.assertEqual((p.stat().st_ino,p.stat().st_ctime_ns,p.read_bytes()), expected)
        self.assertFalse((self.data/'1.claim').exists())
        self.assertEqual(box.position[0], 1)
        for i in range(1, 4):
            self.assertEqual(box.reserve(i), Batch.model_validate(self.export[i]).model_dump()['events'])
            box.record(i, digest(i))
        self.assertEqual(self.open().position[0], 4)

    def test_checks_the_whole_source_before_appending_even_one_batch(self):
        for i in (0, 1, 3):
            changed = deepcopy(self.export)
            changed[i] = self.export[2]
            with self.subTest(index=i), self.assertRaises(ValueError):
                self.open().resume_capture(changed)
        self.assertFalse((self.data/'2.batch').exists())
        self.assertFalse((self.captures/'2.pin').exists())

    def test_all_three_unsent_files_lost_cannot_be_refilled(self):
        for path in (self.data/'1.batch', self.captures/'1.pin', self.pins/'1.seal'):
            path.unlink()
        box = self.open()
        self.assertEqual((box.capture_floor, box.position[0]), (2, 1))
        with self.assertRaises(ValueError):
            box.resume_capture(self.export)
        with self.assertRaises(ValueError):
            box.capture(1, self.export[1])
        self.assertFalse((self.data/'1.batch').exists())
        self.assertFalse((self.data/'2.batch').exists())

    def test_later_capture_during_send_advances_signed_receipt_floor(self):
        import json
        box = self.open()
        box.reserve(1)
        box.capture(2, self.export[2])
        box.record(1, digest('receipt'))
        self.assertEqual([json.loads((self.journal/f'{i}.witness').read_bytes())['body']['capture_floor']
                          for i in range(5)], [0, 2, 2, 2, 3])
        self.assertEqual(self.open().capture_floor, 3)
        self.assertEqual(self.open().resume_capture(self.export), 3)

    def test_partial_future_seal_does_not_block_an_earlier_send_or_count_as_saved(self):
        box = self.open()
        path = self.pins/'2.seal'
        path.write_bytes(b'partial')
        path.chmod(0o600)
        box.reserve(1)
        box.record(1, digest('receipt'))
        self.assertEqual(self.open().capture_floor, 2)
        with self.assertRaises(ValueError):
            self.open().resume_capture(self.export)

    def test_valid_signature_cannot_lower_or_inflate_the_receipt_floor(self):
        import json
        from cyberengine.store import canonical
        path = self.journal/'2.witness'
        original = json.loads(path.read_bytes())['body']
        for value in (1, -1, 5, 2.0, True, None):
            body = dict(original, capture_floor=value)
            packet = dict(body=body, signature=self.key.sign(canonical(body).encode()).hex())
            path.write_bytes(canonical(packet).encode())
            (self.pins/'2.pin').write_text(digest(packet))
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.open()

    def test_changed_payload_after_intent_is_not_claimed_even_with_matching_pin(self):
        from hashlib import sha256
        from unittest.mock import patch
        box = self.open()
        write = box._append
        def change(phase, position):
            write(phase, position)
            raw = (self.data/'0.batch').read_bytes()
            (self.data/'1.batch').write_bytes(raw)
            (self.captures/'1.pin').write_text(sha256(raw).hexdigest())
        with patch.object(box, '_append', side_effect=change), self.assertRaises(ValueError):
            box.reserve(1)
        self.assertFalse((self.data/'1.claim').exists())
        with self.assertRaises(ReviewRequired):
            self.open()

    def test_reservation_opens_twice_but_parses_identical_bytes_once(self):
        from unittest.mock import patch
        box = self.open()
        with patch.object(box.box, '_snapshot', wraps=box.box._snapshot) as reads, \
                patch.object(box.box, 'checked', wraps=box.box.checked) as checks:
            events = box.reserve(1)
        self.assertEqual(events, Batch.model_validate(self.export[1]).model_dump()['events'])
        self.assertEqual((reads.call_count, checks.call_count), (2, 1))

    def test_lost_pair_cannot_be_recreated_by_either_capture_path(self):
        box = self.open()
        (self.data/'1.batch').unlink()
        (self.captures/'1.pin').unlink()
        with self.assertRaises(ValueError):
            self.open().resume_capture(self.export)
        with self.assertRaises(ValueError):
            box.capture(1, self.export[1])
        self.assertFalse((self.data/'1.batch').exists())
        self.assertFalse((self.captures/'1.pin').exists())
        self.assertFalse((self.data/'2.batch').exists())

    def test_signature_binds_the_manifest_index_and_exact_stored_digest(self):
        # Construct the verifier's message independently of the writer.
        from hashlib import sha256
        from cyberengine.store import canonical
        ref = sha256((self.data/'1.batch').read_bytes()).hexdigest()
        body = dict(purpose='cyber-engine/inventory-capture/v1', manifest=self.sender[2],
                    index=1, sha256=ref)
        path = self.pins/'1.seal'
        self.key.public_key().verify(path.read_bytes(), canonical(body).encode())
        for change in [dict(index=0), dict(manifest=digest('other tenant')),
                       dict(sha256=digest('other batch')), dict(purpose='delivery')]:
            path.write_bytes(self.key.sign(canonical(body | change).encode()))
            with self.subTest(change=change), self.assertRaises(InvalidSignature):
                self.open().resume_capture(self.export)
            with self.assertRaises(InvalidSignature):
                self.open().reserve(1)
        self.assertFalse((self.journal/'3.witness').exists())
        self.assertFalse((self.data/'1.claim').exists())
        self.assertFalse((self.data/'2.batch').exists())

    def test_missing_or_truncated_seal_stops_before_append(self):
        path = self.pins/'1.seal'
        path.write_bytes(path.read_bytes()[:32])
        with self.assertRaises(ValueError):
            self.open().resume_capture(self.export)
        path.unlink()
        with self.assertRaises(ValueError):
            self.open().resume_capture(self.export)
        with self.assertRaises(FileNotFoundError):
            self.open().reserve(1)
        self.assertFalse((self.data/'2.batch').exists())

    def test_confirmed_seal_is_required_on_delivery_restart(self):
        path = self.pins/'0.seal'
        path.write_bytes((self.pins/'1.seal').read_bytes())
        with self.assertRaises(InvalidSignature):
            self.open()

    def test_interrupted_signature_publication_prevents_resume(self):
        from unittest.mock import patch
        box = self.open()
        with patch('scripts.event_spool.publish_capture', side_effect=OSError):
            with self.assertRaises(OSError):
                box.capture(2, self.export[2])
        self.assertTrue((self.captures/'2.pin').exists())
        with self.assertRaises(ValueError):
            self.open().resume_capture(self.export)
        self.assertFalse((self.data/'3.batch').exists())

    def test_signature_changed_after_intent_blocks_claim_and_replay(self):
        from unittest.mock import patch
        box = self.open()
        write = box._append
        def change_after_intent(phase, position):
            write(phase, position)
            (self.pins/'1.seal').write_bytes((self.pins/'0.seal').read_bytes())
        with patch.object(box, '_append', side_effect=change_after_intent):
            with self.assertRaises(InvalidSignature):
                box.reserve(1)
        self.assertFalse((self.data/'1.claim').exists())
        with self.assertRaises(ReviewRequired):
            self.open()

    def test_capture_signature_files_are_excluded_from_release(self):
        with self.assertRaises(ValueError):
            check_source('example.seal', b'0'*64)
        with self.assertRaises(ValueError):
            check_source('example.json', b'{"purpose":"cyber-engine/inventory-capture/v1"}')

    def test_one_sided_loss_of_an_unsent_batch_cannot_be_refilled(self):
        for path in (self.data/'1.batch', self.captures/'1.pin'):
            moved = self.root/'saved'
            path.rename(moved)
            with self.subTest(file=path.name), self.assertRaises(ValueError):
                self.open().resume_capture(self.export)
            self.assertFalse(path.exists())
            self.assertFalse((self.data/'2.batch').exists())
            moved.rename(path)

    def test_interrupted_pin_publication_and_unexpected_files_stop_recovery(self):
        from unittest.mock import patch
        box = self.open()
        with patch('scripts.event_spool.record_tag', side_effect=OSError):
            with self.assertRaises(OSError):
                box.capture(2, self.export[2])
        self.assertTrue((self.data/'2.batch').exists())
        with self.assertRaises(ValueError):
            self.open().resume_capture(self.export)
        (self.data/'2.batch').rename(self.data/'unexpected')
        with self.assertRaises(ValueError):
            self.open().resume_capture(self.export)

    def test_capture_pins_cannot_be_downgraded_reordered_or_made_public(self):
        with self.assertRaises(ValueError):
            self.open(captures=None)
        with self.assertRaises(ValueError):
            self.open(captures=self.pins)
        self.captures.chmod(0o755)
        with self.assertRaises(ValueError):
            self.open()
        self.captures.chmod(0o700)
        (self.captures/'1.pin').write_bytes((self.captures/'0.pin').read_bytes())
        box = self.open()
        with self.assertRaises(ValueError):
            box.resume_capture(self.export)
        with self.assertRaises(ValueError):
            box.reserve(1)
        self.assertFalse((self.journal/'3.witness').exists())

    def test_pin_cannot_replace_manifest_validation(self):
        from hashlib import sha256
        path = self.data/'1.batch'
        path.write_bytes((self.data/'0.batch').read_bytes())
        (self.captures/'1.pin').write_bytes(sha256(path.read_bytes()).hexdigest().encode())
        with self.assertRaises(ValueError):
            self.open().resume_capture(self.export)

    def test_lost_confirmed_pin_blocks_sender_recovery(self):
        (self.captures/'0.pin').unlink()
        with self.assertRaises(FileNotFoundError):
            self.open()

    def test_unresolved_intent_also_stops_capture_resume(self):
        box = self.open()
        box.reserve(1)
        with self.assertRaises(ValueError):
            box.resume_capture(self.export)
        with self.assertRaises(ReviewRequired):
            self.open()
        self.assertFalse((self.data/'2.batch').exists())

    def test_directory_replacement_or_permission_change_blocks_further_writes(self):
        import shutil
        box = self.open()
        self.captures.chmod(0o755)
        with self.assertRaises(ValueError):
            box.resume_capture(self.export)
        self.captures.chmod(0o700)
        previous = self.root/'prior'
        self.captures.rename(previous)
        shutil.copytree(previous, self.captures)
        with self.assertRaises(ValueError):
            box.capture(2, self.export[2])
        with self.assertRaises(ValueError):
            box.reserve(1)
        self.assertFalse((self.journal/'3.witness').exists())
        self.assertFalse((self.data/'2.batch').exists())
