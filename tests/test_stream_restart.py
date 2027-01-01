"""Private handoff evidence and actual prepared process refusal."""
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.stage import bootstrap
from cyberengine.store import canonical, digest
from scripts import stream_restart as handoff
from scripts.lab import BASE
from scripts.release import check_document


class PlannedStop(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder = self.root / ('a' * 32)
        self.folder.mkdir(mode=0o700)
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes_raw().hex()
        self.config = dict(require_restart_checkpoints=True, tenants={'harbor': {}, 'summit': {}})
        self.body = dict(purpose=handoff.PURPOSE, config=digest(self.config), port=8443,
                         batches=66, folder=self.folder.name, challenge=digest('launch'),
                         senders=dict(harbor=digest('one'), summit=digest('two')),
                         checkpoints=dict(harbor=digest('three'), summit=digest('four')))

    def confirm(self, pin):
        return handoff.verify(self.folder, pin, self.public, self.body['challenge'], self.config)

    def test_private_listener_requires_complete_single_frame_for_this_child(self):
        pid = os.getpid()
        pin = digest('one signed handoff')
        frame = handoff.listener_frame(pin, pid)

        def receive(payload):
            read, write = os.pipe()
            with os.fdopen(write, 'wb') as out:
                out.write(payload)
            return handoff.await_listener(os.fdopen(read, 'rb'), pin, pid, timeout=1)

        self.assertGreater(receive(frame), 0)
        for payload in (b'', frame[:-1], frame+b'x', frame*2,
                        handoff.listener_frame(pin, pid+1),
                        handoff.listener_frame(digest('other launch'), pid)):
            with self.subTest(length=len(payload)), self.assertRaises(ValueError):
                receive(payload)

    def test_listener_requires_close_even_after_matching_bytes(self):
        pin, pid = digest('standby'), os.getpid()
        for data in (b'', handoff.listener_frame(pin, pid)):
            read, write = os.pipe()
            with os.fdopen(write, 'wb', buffering=0) as out, os.fdopen(read, 'rb') as pipe:
                out.write(data)
                with self.assertRaises(ValueError):
                    handoff.await_listener(pipe, pin, pid, timeout=0.02)
                self.assertTrue(pipe.closed)

    def test_listener_does_not_replace_isolated_health_validation(self):
        status = dict(mode='isolated', status='running', checkpoint_tenants=2)
        self.assertEqual(handoff.health_count(json.dumps(status).encode()), 2)
        for changed in (dict(mode='other'), dict(status='stopped'), dict(extra=1),
                        dict(checkpoint_tenants=2.0), dict(checkpoint_tenants=True),
                        dict(checkpoint_tenants=1)):
            with self.subTest(change=changed), self.assertRaises(ValueError):
                handoff.health_count(canonical(status | changed).encode())
        with self.assertRaises(ValueError):
            handoff.health_count(b'{"mode":"isolated","status":"running",'
                                 b'"checkpoint_tenants":1,"checkpoint_tenants":2}')

    def test_private_single_publication_and_review(self):
        pin = handoff.publish(self.folder, self.body, self.key)
        self.assertEqual(self.confirm(pin), self.body)
        with self.assertRaises(FileExistsError):
            handoff.publish(self.folder, self.body, self.key)
        packet = json.loads((self.folder/'handoff.json').read_bytes())
        with self.assertRaises(ValueError):
            check_document({'nested': [packet]})

    def test_refusal_handoffs_are_private_and_only_for_renewal(self):
        for role in ('stale', 'reviewer'):
            body = self.body | dict(purpose=handoff.purpose(role))
            pin = handoff.publish(self.folder, body, self.key, role)
            with self.assertRaises(ValueError):
                handoff.verify(self.folder, pin, self.public, body['challenge'], self.config, role)
            path = self.folder/(role+'.json')
            with self.assertRaisesRegex(ValueError,'private staging evidence'):
                check_document([dict(copy=json.loads(path.read_bytes()))])
            path.unlink()
            body['batches'] = 133
            pin = handoff.publish(self.folder, body, self.key, role)
            self.assertEqual(handoff.verify(self.folder, pin, self.public, body['challenge'],
                                            self.config, role), body)
            with self.assertRaises(ValueError):
                handoff.verify(self.folder, pin, self.public, digest('other'), self.config, role)
            with self.assertRaises(ValueError):
                handoff.verify(self.folder, pin, self.public, body['challenge'],
                               self.config | dict(extra=True), role)
            # Even a valid signature cannot turn a refusal into a startup.
            path.rename(self.folder/'handoff.json')
            with self.assertRaises(ValueError):
                self.confirm(pin)
            (self.folder/'handoff.json').unlink()

    def test_refusal_roles_cannot_be_exchanged(self):
        body = self.body | dict(purpose=handoff.purpose('stale'), batches=133)
        pin = handoff.publish(self.folder, body, self.key, 'reviewer')
        with self.assertRaises(ValueError):
            handoff.verify(self.folder, pin, self.public, body['challenge'], self.config, 'reviewer')
        with self.assertRaises(ValueError):
            handoff.handoff_path(self.folder, 'other')

    def test_unrelated_denial_cannot_confirm_either_refusal(self):
        path = bootstrap(self.root/'engine')
        config = json.loads(path.read_bytes()) | dict(require_restart_checkpoints=True)
        path.write_text(canonical(config))
        for role in ('stale', 'reviewer'):
            with self.assertRaisesRegex(ValueError, 'invalid inventory restart handoff'):
                handoff.confirm_refusal(role, path, [])
        self.assertFalse(list(path.parent.rglob('*.db')))

    def test_fresh_launch_and_config_are_required(self):
        pin = handoff.publish(self.folder, self.body, self.key)
        with self.assertRaises(ValueError):
            handoff.verify(self.folder, pin, self.public, digest('next'), self.config)
        with self.assertRaises(ValueError):
            self.confirm(digest('another'))
        with self.assertRaises(InvalidSignature):
            other = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
            handoff.verify(self.folder, pin, other, self.body['challenge'], self.config)
        self.config['tenants']['harbor']['revision'] = 2
        with self.assertRaises(ValueError):
            self.confirm(pin)

    def test_rehashed_file_cannot_change_a_sender(self):
        handoff.publish(self.folder, self.body, self.key)
        path = self.folder/'handoff.json'
        packet = json.loads(path.read_bytes())
        packet['body']['senders']['summit'] = digest('changed')
        path.write_text(canonical(packet))
        with self.assertRaises(InvalidSignature):
            self.confirm(digest(packet))

    def test_signed_partial_ambiguous_or_mistyped_handoffs_stop(self):
        changes = [dict(port=True), dict(port=443), dict(batches=66.0),
                   dict(extra=True), dict(folder='b'*32), dict(purpose='other')]
        for field in ('senders','checkpoints'):
            for group in ({'harbor': digest('one')}, dict.fromkeys(handoff.TENANTS,digest('one')),
                          dict(harbor='wrong', summit=digest('two'))):
                changes.append({field:group})
        for change in changes:
            with self.subTest(change=change):
                pin = handoff.publish(self.folder, self.body | change, self.key)
                with self.assertRaises(ValueError):
                    self.confirm(pin)
                (self.folder/'handoff.json').unlink()

    def test_file_revision_and_tenant_are_bound_to_the_stopped_prefix(self):
        boundaries = {t:(t, digest(t), digest(t+'tip'), (66, digest(t+'tag')), 68,
                         [(1, 2)], [(1, 3, 5, 7, 11)]) for t in handoff.TENANTS}
        refs = handoff.boundary_refs(boundaries, 66)
        with self.assertRaises(ValueError):
            handoff.boundary_refs(boundaries | dict(harbor=boundaries['summit']), 66)
        with self.assertRaises(ValueError):
            handoff.boundary_refs(boundaries, 133)
        boundaries['harbor'][-1][0] = (1, 4, 5, 7, 11)
        changed = handoff.boundary_refs(boundaries, 66)
        self.assertNotEqual(refs['harbor'], changed['harbor'])
        self.assertEqual(refs['summit'], changed['summit'])

    def write_proofs(self, config):
        config['checkpoint_reviewers'] = {}
        for t in handoff.TENANTS:
            public = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
            config['checkpoint_reviewers'][t] = dict(custodian=public.hex())
            receipt = {'tenant':t, 'invalid':True}
            self.body['checkpoints'][t] = digest(receipt)
            for ext, data in [('pub',public), ('receipt',canonical(receipt).encode())]:
                path = self.folder/(t+'.'+ext)
                path.write_bytes(data)
                path.chmod(0o600)

    def test_recheck_rejects_changed_custodian_or_checkpoint(self):
        self.write_proofs(self.config)
        def check():
            return handoff.proof_files(self.folder, self.body, self.config)
        self.assertEqual(len(check()), 2)
        for path in self.folder.iterdir():
            before = path.read_bytes()
            path.write_bytes(b'{}')
            with self.assertRaises(ValueError):
                check()
            path.write_bytes(before)
        (self.folder/'summit.pub').unlink()
        with self.assertRaises(FileNotFoundError):
            check()

    def test_prepared_process_waits_then_refuses_invalid_audit_proofs(self):
        self.prepared_refusal(replace_input=False)

    def test_prepared_process_rejects_replaced_input_before_audit_screen(self):
        self.prepared_refusal(replace_input=True)

    def prepared_refusal(self, replace_input):
        # Configuration is absent until imports finish. A valid handoff with
        # matching file hashes must still go through the independent audit guard.
        with subprocess.Popen([sys.executable, '-m', 'scripts.stream_restart'], cwd=self.root,
                              env=dict(PATH=os.environ['PATH'], PYTHONPATH=str(BASE)),
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            try:
                self.assertTrue(select.select([proc.stdout], [], [], 30)[0])
                _, challenge = proc.stdout.readline(128).decode().split()
                self.assertFalse((self.root/'engine').exists())
                path = bootstrap(self.root/'engine')
                config = json.loads(path.read_bytes()) | dict(require_restart_checkpoints=True)
                self.write_proofs(config)
                path.write_text(canonical(config))
                self.body.update(config=digest(config), challenge=challenge)
                pin = handoff.publish(self.folder, self.body, self.key)
                revision = handoff.handoff_revision(path, self.folder, 'standby')
                if replace_input:
                    new = self.folder/'copy'
                    new.write_bytes(path.read_bytes())
                    new.chmod(0o600)
                    new.replace(path)
                notice, error = proc.communicate(canonical([self.folder.name, pin, self.public, revision]).encode(),
                                            timeout=20)
                self.assertEqual(notice, b'')
                self.assertEqual(proc.returncode, 3)
                if replace_input:
                    self.assertEqual(error, b'')
                else:
                    self.assertIn(b'Restart blocked by audit checkpoint.', error)
                self.assertFalse(list(path.parent.rglob('*.db')))
            finally:
                if proc.poll() is None:
                    proc.kill()

    def test_handoff_tracks_identical_replacements_of_each_input(self):
        self.write_proofs(self.config)
        path = self.root/'config.json'
        path.write_text(canonical(self.config))
        path.chmod(0o600)
        handoff.publish(self.folder, self.body, self.key)
        def identity():
            return handoff.handoff_revision(path, self.folder, 'standby')
        for item in [path, *self.folder.iterdir()]:
            with self.subTest(item=item.name):
                before = identity()
                new = item.with_suffix('.new')
                new.write_bytes(item.read_bytes())
                new.chmod(0o600)
                new.replace(item)
                self.assertNotEqual(identity(), before)

    def test_publication_rejects_replacement_before_dispatch(self):
        self.write_proofs(self.config)
        proofs = handoff.proof_files(self.folder, self.body, self.config)
        original = tuple(proofs), handoff.versions(*(p for _,key,doc,_ in proofs for p in (key,doc)))
        handoff.check_publication(proofs[::-1], original)
        old = self.folder/'summit.receipt'
        new = self.folder/'copy'
        new.write_bytes(old.read_bytes())
        new.chmod(0o600)
        new.replace(old)
        self.assertEqual(handoff.proof_files(self.folder, self.body, self.config), proofs)
        with self.assertRaises(ValueError):
            handoff.check_publication(proofs, original)
