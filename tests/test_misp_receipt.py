"""Offline receipt tests with generated identities and synthetic records."""
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.store import canonical, digest, now
from scripts import misp_receipt as receipt
from scripts.misp_core import Revision
from scripts.release import check_document


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path = Path(root.name) / 'receipt'
        self.org, self.event, self.uid = (str(uuid4()) for _ in range(3))
        self.attr = dict(uuid=self.uid, timestamp='1700000000', deleted=False, to_ids=False,
                         value='synthetic record', type='text', category='Other', comment='')
        self.grant = dict(tenant='harbor', enrollment='a'*64, expires=now()+600,
                          bindings=[['misp-attribute', 'web']])
        self.rev = Revision('10', '1700000001', '11', self.attr['timestamp'], '5')
        self.w = receipt.seal(self.path, self.authorized, self.org, self.event, self.attr, self.rev)

    def authorized(self):
        return self.grant.copy()

    def test_reopen_in_new_process_and_minimize_retained_data(self):
        raw = self.path.read_text()
        self.assertEqual(receipt.recover(self.w, self.authorized, self.attr), self.rev)
        self.assertEqual(self.path.read_text(), raw)
        for item in (self.org, self.event, self.uid, self.attr['value'], self.grant['enrollment']):
            self.assertNotIn(item, raw)
        with self.assertRaises(ValueError):
            check_document({'nested': [json.loads(raw)]})
        with self.assertRaises(FileExistsError):
            receipt.seal(self.path, self.authorized, self.org, self.event, self.attr, self.rev)

    def test_no_rebinding_to_another_organization_event_or_attribute(self):
        for i in range(3):
            ids = [self.org, self.event, self.uid]
            ids[i] = str(uuid4())
            other = replace(self.w, source=receipt.source_id(*ids))
            with self.subTest(position=i), self.assertRaises(RuntimeError):
                receipt.recover(other, self.authorized, self.attr | dict(uuid=ids[2]))

    def test_projection_has_to_match_the_signed_export(self):
        for change in [dict(uuid=str(uuid4())), dict(timestamp='1700000001'), dict(value='other'),
                       dict(to_ids=0), dict(deleted=True), dict(extra='unexpected')]:
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                receipt.recover(self.w, self.authorized, self.attr | change)

    def test_reject_changed_or_inactive_scope(self):
        for change in [dict(tenant='peer'), dict(bindings=[['misp-attribute', 'app']]),
                       dict(enrollment='b'*64), dict(expires=now()), dict(expires=True),
                       dict(expires=self.grant['expires']+1)]:
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                receipt.recover(self.w, lambda: self.grant | change, self.attr)

    def test_withdrawal_or_replacement_during_verification_blocks_use(self):
        grants = iter([self.grant, self.grant | dict(enrollment='b'*64)])
        with self.assertRaisesRegex(RuntimeError, 'recovery changed'):
            receipt.recover(self.w, lambda: next(grants), self.attr)
        grants = iter([self.grant, self.grant | dict(expires=now())])
        with self.assertRaisesRegex(RuntimeError, 'inactive'):
            receipt.seal(self.path.with_name('new'), lambda: next(grants),
                         self.org, self.event, self.attr, self.rev)

    def test_signer_pin_and_revision_are_independent_checks(self):
        other = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
        for change in [dict(public=other), dict(expected='0'*64)]:
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                receipt.recover(replace(self.w, **change), self.authorized, self.attr)
        doc = json.loads(self.path.read_text())
        doc['body']['revision']['row_id'] = '12'
        self.path.write_text(canonical(doc))
        with self.assertRaises(RuntimeError):
            receipt.recover(replace(self.w, expected=digest(doc), identity=receipt.file_identity(self.path)),
                            self.authorized, self.attr)

    def test_missing_ambiguous_or_exposed_receipt_fails_closed(self):
        raw = self.path.read_text()
        for bad in [raw+' ', '{"body":{},'+raw[1:], raw[:-1], ' '*4097]:
            self.path.write_text(bad)
            with self.assertRaises(RuntimeError):
                receipt.recover(self.w, self.authorized, self.attr)
        self.path.write_text(raw)
        self.path.chmod(0o644)
        with self.assertRaises(RuntimeError):
            receipt.recover(self.w, self.authorized, self.attr)
        self.path.unlink()
        with self.assertRaises(RuntimeError):
            receipt.recover(self.w, self.authorized, self.attr)

    def test_refuse_invalid_revisions_before_writing(self):
        path = self.path.with_name('invalid')
        for change in [dict(row_time='1'), dict(event_time=True), dict(event_id='03'),
                       dict(row_id='0'), dict(distribution='1')]:
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                receipt.seal(path, self.authorized, self.org, self.event, self.attr,
                             replace(self.rev, **change))
            self.assertFalse(path.exists())

    def archive(self):
        from scripts.misp_export import retain
        return retain(self.path.with_name('export'), self.w, self.authorized, self.attr)

    def test_encrypted_export_reopens_without_original_projection(self):
        from scripts.misp_export import restore
        archive = self.archive()
        raw = archive.path.read_text()
        for item in (self.org, self.event, self.uid, self.attr['value'], self.grant['enrollment'],
                     archive.key.hex()):
            self.assertNotIn(item, raw)
        with self.assertRaises(ValueError):
            check_document(json.loads(raw))
        with self.assertRaises(FileExistsError):
            self.archive()
        expected = digest(self.attr)
        del self.attr
        for _ in range(2):
            self.assertEqual(digest(restore(archive, self.w, self.authorized)), expected)
        self.assertEqual(archive.path.read_text(), raw)

    def test_export_requires_both_retained_inputs_and_original_key(self):
        from scripts.misp_export import restore
        archive = self.archive()
        for other in [replace(archive, key=bytes(32)), replace(archive, pin='0'*64)]:
            with self.assertRaises(RuntimeError):
                restore(other, self.w, self.authorized)
        self.path.unlink()
        with self.assertRaises(RuntimeError):
            restore(archive, self.w, self.authorized)

    def test_export_resealed_ciphertext_and_grant_substitution_refused(self):
        from scripts.misp_export import restore
        archive = self.archive()
        for change in [dict(tenant='summit'), dict(enrollment='c'*64),
                       dict(bindings=[['misp-attribute','another']]),dict(expires=now())]:
            with self.assertRaises(RuntimeError):
                restore(archive, self.w, lambda:self.grant | change)
        packet = json.loads(archive.path.read_bytes())
        data = packet['ciphertext']
        packet['ciphertext'] = ('0' if data[0]!='0' else '1') + data[1:]
        archive.path.write_text(canonical(packet))
        with self.assertRaises(RuntimeError):
            restore(replace(archive,pin=digest(packet),identity=receipt.file_identity(archive.path)),
                    self.w, self.authorized)

    def test_export_withdrawal_on_return_prevents_use(self):
        from scripts.misp_export import restore
        archive = self.archive()
        calls = iter([self.grant, self.grant | dict(expires=now())])
        with self.assertRaisesRegex(RuntimeError,'inactive'):
            restore(archive,self.w,lambda: next(calls))

    def test_export_change_during_final_grant_check_blocks_release(self):
        from scripts.misp_export import restore
        archive = self.archive()
        calls = iter([False,True])
        def checked():
            if next(calls):
                archive.path.write_text('{}')
            return self.authorized()
        with self.assertRaisesRegex(RuntimeError,'export changed'):
            restore(archive,self.w,checked)

    @staticmethod
    def identical_copy(path):
        new = path.with_suffix('.copy')
        new.write_bytes(path.read_bytes())
        new.chmod(0o600)
        new.replace(path)

    def swap_on_close(self, path):
        calls = iter([False, True])
        def authorized():
            if next(calls):
                self.identical_copy(path)
            return self.authorized()
        return authorized

    def test_receipt_replacement_blocks_new_and_restarted_readers(self):
        raw = self.path.read_bytes()
        with self.assertRaisesRegex(RuntimeError, 'recovery changed'):
            receipt.recover(self.w, self.swap_on_close(self.path), self.attr)
        self.assertEqual(self.path.read_bytes(), raw)
        with self.assertRaisesRegex(RuntimeError, 'receipt replaced'):
            receipt.recover(self.w, self.authorized, self.attr)
        with self.assertRaisesRegex(RuntimeError, 'receipt replaced'):
            self.archive()

    def test_replacement_during_capture_never_returns_a_witness(self):
        path = self.path.with_name('fresh')
        with self.assertRaisesRegex(RuntimeError, 'changed during capture'):
            receipt.seal(path, self.swap_on_close(path), self.org, self.event, self.attr, self.rev)
        self.assertTrue(path.exists())

    def test_export_replacement_during_retention_withholds_key(self):
        from scripts.misp_export import retain
        path = self.path.with_name('fresh')
        with self.assertRaisesRegex(RuntimeError, 'export changed'):
            retain(path, self.w, self.swap_on_close(path), self.attr)
        self.assertTrue(path.exists())

    def test_export_replacement_during_recovery_blocks_release_and_reopen(self):
        from scripts.misp_export import restore
        archive = self.archive()
        raw = archive.path.read_bytes()
        with self.assertRaisesRegex(RuntimeError, 'export changed'):
            restore(archive, self.w, self.swap_on_close(archive.path))
        self.assertEqual(archive.path.read_bytes(), raw)
        with self.assertRaisesRegex(RuntimeError, 'inputs changed'):
            restore(archive, self.w, self.authorized)

    def test_recovered_attribute_still_depends_on_original_receipt(self):
        from scripts.misp_export import restore
        archive = self.archive()
        with self.assertRaisesRegex(RuntimeError, 'receipt replaced'):
            restore(archive, self.w, self.swap_on_close(self.path))

    def test_unchanged_files_in_a_replaced_parent_are_not_the_same_handoff(self):
        from scripts.misp_export import restore
        archive = self.archive()
        parent = self.path.parent
        old = parent.with_name(parent.name+'-original')
        parent.rename(old)
        try:
            parent.mkdir(mode=0o700)
            for file in old.iterdir():
                file.rename(parent/file.name)
            with self.assertRaisesRegex(RuntimeError, 'inputs changed'):
                restore(archive, self.w, self.authorized)
        finally:
            old.rmdir()
