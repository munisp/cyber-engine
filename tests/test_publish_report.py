"""Synthetic producer handoff, independent of the native provider suites."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from unittest import TestCase

from cryptography.exceptions import InvalidSignature

from scripts.publish_report import publish
from scripts.signed_queue import SUPPORTED
from tests import test_signed_queue as base


class Publication(TestCase):
    setUpClass = classmethod(base.Intake.setUpClass.__func__)
    tearDownClass = classmethod(base.Intake.tearDownClass.__func__)
    setUp = base.Intake.setUp
    token = base.Intake.token
    request = base.Intake.request
    enroll = base.Intake.enroll
    act = base.Intake.act
    select = base.Intake.select
    write = base.Intake.write
    send = base.Intake.send
    entries = base.Intake.entries
    reserve = base.Intake.reserve

    def source(self, **changes):
        envelope = dict(zip(('tenant', 'enrollment', 'control', 'asset'), self.binding))
        envelope.update(sequence=1, previous='0'*64, report=self.report, observed_at=self.at+1)
        raw = json.dumps(envelope | changes, indent=2).encode()
        self.raw = self.inbox.parent/'export'
        self.sig = self.inbox.parent/'detached'
        self.write(self.raw, raw)
        self.write(self.sig, self.key.sign(raw))
        self.expected = sha256(raw).hexdigest()
        return self.expected

    def stage(self, client=None):
        return publish(client or self.c, self.binding, self.auth, self.pin, self.inbox,
                       self.state, self.raw, self.sig, self.expected)

    def test_all_formats_preserve_input_and_leave_acceptance_to_relay(self):
        self.assertEqual(set(self.inputs), SUPPORTED)
        for control in self.inputs:
            with self.subTest(control=control):
                self.select(control)
                fingerprint = self.source()
                self.assertEqual(self.stage(), dict(sequence=1, state='staged'))
                self.assertEqual(self.entries(), [])
                for name, source in [('00000001.json', self.raw), ('00000001.sig', self.sig)]:
                    f = self.inbox/name
                    self.assertEqual(f.read_bytes(), source.read_bytes())
                    self.assertEqual(f.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(f.stat().st_nlink, 1)
                self.assertEqual(self.send(), dict(state='accepted', sequence=1))
                self.assertEqual(self.entries()[0][0], fingerprint)

    def test_signed_wrong_binding_time_chain_key_and_pin(self):
        for changes in (dict(tenant='summit'), dict(enrollment='f'*64), dict(asset='db'),
                        dict(sequence=2), dict(previous='f'*64), dict(observed_at=self.at-604801)):
            self.source(**changes)
            with self.assertRaises(ValueError):
                self.stage()
        self.source()
        self.expected = '0'*64
        with self.assertRaises(ValueError):
            self.stage()
        self.source()
        self.write(self.sig, b'0'*64)
        with self.assertRaises(InvalidSignature):
            self.stage()
        self.assertEqual(list(self.inbox.iterdir()), [])

    def test_concurrent_publish_and_conflicting_signed_replacement(self):
        self.source()
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda _: self.stage()['state'], range(2)))
        self.assertCountEqual(results, ['staged', 'unchanged'])
        old = {f:(f.stat().st_ino, f.read_bytes()) for f in self.inbox.iterdir()}
        self.source(report={'result':True})
        with self.assertRaises(ValueError):
            self.stage()
        self.assertEqual(old, {f:(f.stat().st_ino, f.read_bytes()) for f in self.inbox.iterdir()})

    def test_revocation_before_visibility_and_before_reopening_sources(self):
        self.source()
        detached = self.inbox/'00000001.sig'
        case = self

        class Withdraw:
            def get(self, *args, **kwargs):
                if detached.exists():
                    case.act(case.plan, 'revoke')
                return case.c.get(*args, **kwargs)

        with self.assertRaises(PermissionError):
            self.stage(Withdraw())
        self.assertEqual(detached.read_bytes(), self.sig.read_bytes())
        self.assertFalse((self.inbox/'00000001.json').exists())
        self.raw.unlink()
        self.pin.unlink()
        with self.assertRaises(PermissionError):
            self.stage()
        self.assertEqual(self.entries(), [])

    def test_only_exact_pending_packet_can_be_reinstated(self):
        original = self.source()
        self.stage()
        self.reserve()
        (self.inbox/'00000001.json').unlink()
        (self.inbox/'00000001.sig').unlink()
        self.source(report={'result':True})
        with self.assertRaises(ValueError):
            self.stage()
        self.assertEqual(self.source(), original)
        self.assertEqual(self.stage()['state'], 'staged')
        self.assertEqual(self.send()['state'], 'accepted')
        self.source(sequence=2, previous=original)
        with self.assertRaises(ValueError):
            self.stage()
        self.source(sequence=2, previous=original, observed_at=self.at+2)
        self.assertEqual(self.stage()['sequence'], 2)
        self.assertEqual(self.send()['sequence'], 2)

    def test_inbox_marker_and_untrusted_files_fail_closed(self):
        self.source()
        os.link(self.raw, self.raw.parent/'alias')
        with self.assertRaises(ValueError):
            self.stage()
        (self.raw.parent/'alias').unlink()
        (self.inbox/'00000001.sig').symlink_to(self.sig)
        with self.assertRaises(OSError):
            self.stage()
        (self.inbox/'00000001.sig').unlink()
        self.write(self.inbox/'.scope', b'0'*64)
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse((self.inbox/'00000001.json').exists())

    def test_changed_producer_pin_before_final_link_keeps_json_invisible(self):
        self.source()
        detached = self.inbox/'00000001.sig'
        case = self

        class Rotate:
            def get(self, *args, **kwargs):
                result = case.c.get(*args, **kwargs)
                if detached.exists():
                    case.write(case.pin, b'1'*32)
                return result

        with self.assertRaises(ValueError):
            self.stage(Rotate())
        self.assertTrue(detached.exists())
        self.assertFalse((self.inbox/'00000001.json').exists())
        self.assertEqual(self.entries(), [])

    def during_last_grant(self, change):
        case = self
        class Change:
            def get(self, *args, **kwargs):
                response = case.c.get(*args, **kwargs)
                if (case.inbox/'00000001.sig').exists():
                    change()
                return response
        return Change()

    def replace(self, path):
        copy = path.with_name('copy')
        self.write(copy, path.read_bytes())
        copy.replace(path)

    def test_identical_replacements_before_visibility_require_fresh_verification(self):
        from scripts.signed_queue import EvidenceChanged
        for control, item in [('host-configuration','packet'), ('misp-attribute','signature'),
                              ('indicator-lifetime','pin'), ('restore-report','detached'),
                              ('access-policy','scope'), ('backup-current','journal')]:
            with self.subTest(item=item):
                self.select(control)
                self.source()
                target = self.inbox/'00000001.json'
                path = dict(packet=self.raw, signature=self.sig, pin=self.pin,
                            detached=self.inbox/'00000001.sig', scope=self.inbox/'.scope',
                            journal=self.state/'journal.id')[item]
                client = self.during_last_grant(lambda: self.replace(path))
                with self.assertRaises(ValueError if item == 'journal' else EvidenceChanged):
                    self.stage(client)
                self.assertFalse(target.exists())
                self.assertEqual(self.entries(), [])
                self.assertEqual(self.stage()['state'], 'staged')
                self.assertEqual(self.entries(), [])
                self.assertEqual(self.send()['state'], 'accepted')

    def test_disappearing_signature_never_exposes_json(self):
        from scripts.signed_queue import EvidenceChanged
        self.source()
        detached = self.inbox/'00000001.sig'
        with self.assertRaises(EvidenceChanged):
            self.stage(self.during_last_grant(detached.unlink))
        self.assertFalse((self.inbox/'00000001.json').exists())
        self.assertEqual(self.send(), dict(state='waiting',sequence=1))
        self.assertEqual(self.stage()['state'], 'staged')

    def test_replaced_complete_pair_never_returns_unchanged_during_same_attempt(self):
        from scripts.signed_queue import EvidenceChanged
        self.source()
        self.stage()
        target = self.inbox/'00000001.json'
        case = self
        class ReplaceOnRetry:
            calls = 0
            def get(self, *args, **kwargs):
                response = case.c.get(*args, **kwargs)
                self.calls += 1
                if self.calls == 3:
                    case.replace(target)
                return response
        with self.assertRaises(EvidenceChanged):
            self.stage(ReplaceOnRetry())
        self.assertEqual(self.entries(), [])
        self.assertEqual(self.stage()['state'], 'unchanged')

    def test_report_ages_out_during_grant(self):
        from unittest.mock import patch
        from scripts.publish_report import now
        stamp = now()
        self.source(observed_at=stamp-604799)
        with patch('scripts.publish_report.now', return_value=stamp) as clock:
            def expire():
                clock.return_value += 2
            with self.assertRaises(ValueError):
                self.stage(self.during_last_grant(expire))
        self.assertTrue((self.inbox/'00000001.sig').exists())
        self.assertFalse((self.inbox/'00000001.json').exists())
        self.assertEqual(self.entries(), [])
