"""Synthetic lifecycle receipt checks, independent of the native GraphQL exercise."""
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.store import canonical, digest, now
from scripts import cti_receipt as receipt
from scripts.release import check_source


class LifecycleReceipt(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory()))/'lifecycle.receipt'
        self.grant = dict(tenant='harbor', bindings=[['indicator-lifetime','web']],
                          expires=now()+120, enrollment='a'*64)
        self.row = dict(id='00000000-0000-4000-8000-000000000001',
                        standard_id='indicator--00000000-0000-4000-8000-000000000002')
        self.position = ('B'*22, ('opencti_stix_domain_objects-000001', self.row['id'], 1, 0, 1))
        self.data = dict(type='indicator', spec_version='2.1', id=self.row['standard_id'],
                         created='2026-01-01T00:00:00Z', modified='2026-01-01T00:01:00Z',
                         valid_from='2026-01-01T00:00:00Z', valid_until='2026-01-01T06:00:00Z',
                         revoked=False)
        self.witness = receipt.seal(self.path, lambda:self.grant, self.row, self.position, self.data)
        self.args = dict(path=str(self.path), public=self.witness.public,
                         expected=self.witness.expected, grant=self.grant, row=self.row)

    def test_new_reader_recovers_exact_projection_with_two_live_checks(self):
        before = self.path.read_bytes()
        calls = []
        def grant():
            calls.append(1)
            return self.grant.copy()
        self.assertEqual(receipt.recover(self.witness,grant,self.row),(self.position,self.data))
        self.assertEqual(len(calls),2)
        self.assertEqual(self.path.read_bytes(),before)
        self.assertNotIn(self.grant['enrollment'].encode(),before)
        self.assertNotIn(self.row['id'].encode(),before)
        self.assertEqual(self.path.stat().st_mode & 0o777,0o600)
        with self.assertRaises(FileExistsError):
            receipt.seal(self.path,grant,self.row,self.position,self.data)
        with self.assertRaises(ValueError):
            check_source('evidence/renamed.json',before)

    def test_no_substitution_of_grant_or_selected_indicator(self):
        for changed in [dict(tenant='summit'),dict(enrollment='b'*64),dict(expires=now()),
                        dict(expires=self.grant['expires']+1),dict(expires=True),
                        dict(bindings=[['indicator-lifetime','app']]),dict(extra=True)]:
            with self.subTest(change=changed), self.assertRaises(RuntimeError):
                receipt.reopen(**(self.args | dict(grant=self.grant | changed)))
        for changed in [dict(id='00000000-0000-4000-8000-000000000009'),
                        dict(standard_id='indicator--00000000-0000-4000-8000-000000000009')]:
            with self.assertRaises(RuntimeError):
                receipt.reopen(**(self.args | dict(row=self.row | changed)))

    def test_changed_closing_grant_withholds_the_recovered_reference(self):
        for changed in [dict(enrollment='b'*64),dict(expires=now()),dict(bindings=[])]:
            grants = iter([self.grant, self.grant | changed])
            with self.subTest(change=changed), self.assertRaises(RuntimeError):
                receipt.recover(self.witness,lambda:next(grants),self.row)

    def test_identical_replacement_before_or_during_recovery_stops_delivery(self):
        def swap():
            new = self.path.with_suffix('.new')
            new.write_bytes(self.path.read_bytes())
            new.chmod(0o600)
            new.replace(self.path)
        calls = []
        def authorize():
            calls.append(1)
            if len(calls)==2:
                swap()
            return self.grant
        with self.assertRaises(RuntimeError):
            receipt.recover(self.witness,authorize,self.row)
        self.assertEqual(len(calls),2)
        with self.assertRaises(RuntimeError):
            receipt.recover(self.witness,authorize,self.row)
        self.assertEqual(len(calls),3)

    def test_rehash_cannot_replace_a_signature_or_issuer(self):
        before = self.path.read_bytes()
        for change in [dict(generation='C'*22),dict(revision=[2,1,1]),
                       dict(lifecycle=self.data | dict(revoked=True))]:
            doc = json.loads(before)
            doc['body'].update(change)
            self.path.write_bytes(canonical(doc).encode())
            with self.assertRaises(InvalidSignature):
                receipt.reopen(**(self.args | dict(expected=digest(doc))))
        self.path.write_bytes(before)
        public = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
        with self.assertRaises(InvalidSignature):
            receipt.reopen(**(self.args | dict(public=public)))

    def test_reject_invalid_or_overbroad_projection_before_signing(self):
        for change in [dict(revoked=0),dict(pattern='extra'),dict(spec_version='2.0'),
                       dict(valid_until=self.data['valid_from']),dict(modified='2025-01-01T00:00:00Z')]:
            with self.assertRaises(RuntimeError):
                receipt.body(self.grant,self.row,'B'*22,[1,0,1],self.data | change)
        for revision in ([True,0,1],[1,-1,1],[1,0,0],[1,0,2**63],[1,1]):
            with self.assertRaises(RuntimeError):
                receipt.body(self.grant,self.row,'B'*22,revision,self.data)

    def test_worker_rejects_unpinned_or_noncanonical_bytes_without_output(self):
        command = [sys.executable,'-m','scripts.cti_receipt']
        before = self.path.read_bytes()
        for raw in [before+b' ', b'{"body":{},'+before[1:], before[:-1], b' '*4097]:
            self.path.write_bytes(raw)
            result = subprocess.run(command,input=canonical(self.args).encode(),capture_output=True,timeout=15)
            self.assertEqual((result.returncode,result.stdout,result.stderr),(1,b'',b''))
        self.path.write_bytes(before)
        with self.assertRaises(RuntimeError):
            receipt.recover(replace(self.witness,expected='0'*64),lambda:self.grant,self.row)
