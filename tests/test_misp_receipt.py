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
            receipt.recover(replace(self.w, expected=digest(doc)), self.authorized, self.attr)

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
