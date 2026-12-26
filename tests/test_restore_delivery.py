"""A recovered revoked queue cannot use the original journal or running ledger."""
from hashlib import sha256
from unittest import TestCase

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.assessment import cycle
from cyberengine.store import snapshot, digest
from scripts.anchor import seal
from scripts.restore_delivery import rehearse
from tests import test_signed_queue as base


class Recovery(TestCase):
    setUpClass = classmethod(base.Intake.setUpClass.__func__)
    tearDownClass = classmethod(base.Intake.tearDownClass.__func__)
    token = base.Intake.token
    request = base.Intake.request
    enroll = base.Intake.enroll
    act = base.Intake.act
    select = base.Intake.select
    write = base.Intake.write
    issue = base.Intake.issue
    send = base.Intake.send
    seal_batch = base.Intake.seal_batch
    packets = base.Intake.packets

    def setUp(self):
        base.Intake.setUp(self)
        self.issue()
        self.send()
        self.archive = self.seal_batch()
        self.auditor = Ed25519PrivateKey.generate()
        self.root = self.state.parent

    def capture(self, name):
        receipt = seal(self.cfg, 'harbor', self.auditor)
        path = self.root/name
        self.assertEqual(snapshot(self.cfg, 'harbor', path), receipt['body']['head'])
        return dict(receipt=receipt, audit_expected=digest(receipt),
                    image=path, image_sha256=sha256(path.read_bytes()).hexdigest())

    def restore(self, **changes):
        args = dict(cfg=self.cfg, binding=self.binding, producer=self.public, custodian=self.second,
                    archive=self.archive, expected=digest(self.archive),
                    auditor=self.auditor.public_key().public_bytes_raw())
        return rehearse(**(args | changes))

    def test_missing_originals_and_unevaluated_failure(self):
        self.act(self.plan, 'revoke')
        bundle = self.capture('sealed')
        self.state.rename(self.root/'out-of-service')
        self.inbox.rename(self.root/'retired')
        self.auth.unlink()
        tenant = self.cfg['_root']/'harbor'
        for file in tenant.glob('state.db*'):
            file.rename(self.root/file.name)
        result = self.restore(**bundle)
        self.assertEqual(result, dict(matched_rows=1, acknowledged_rows=1, pending_sequence=None,
                         revoked=True, promoted=False, pending_operations=0,
                         release='held', customer_acceptance='pending',
                         history=dict(reports=1, failures=0, unknowns=0,
                                      outstanding_adverse=1, latest_referenced=False)))
        self.assertFalse(list(tenant.glob('state.db*')))
        self.assertFalse(self.state.exists())

    def test_active_and_paused_snapshots_block_even_with_matching_signatures(self):
        with self.assertRaises(ValueError):
            self.restore(**self.capture('active'))
        self.act(self.plan, 'pause')
        with self.assertRaises(ValueError):
            self.restore(**self.capture('paused'))

    def test_before_withdrawal_and_incomplete_journal(self):
        first = sha256((self.inbox/'00000001.json').read_bytes()).hexdigest()
        self.issue(2, previous=first)
        self.send()
        earlier = self.capture('earlier')
        self.act(self.plan, 'revoke')
        current = self.capture('current')
        with self.assertRaises(InvalidTag):
            self.restore(**(current | {k:earlier[k] for k in ('image', 'image_sha256')}))
        with self.assertRaises(ValueError):
            self.restore(**current)

    def test_recovered_unknown_and_failure_keep_their_separate_results(self):
        self.act(self.plan, 'run')
        cycle(self.cfg, 'harbor')
        first = sha256((self.inbox/'00000001.json').read_bytes()).hexdigest()
        self.issue(2, previous=first, report={'result':None})
        self.send()
        self.archive = self.seal_batch()
        self.act(self.plan, 'run')
        cycle(self.cfg, 'harbor')
        self.act(self.plan, 'revoke')
        current = self.capture('current')
        self.assertEqual(self.restore(**current)['history'], dict(reports=2, failures=1,
                         unknowns=1, outstanding_adverse=0, latest_referenced=True))

    def test_independent_digests_key_scope_and_private_image(self):
        self.act(self.plan, 'revoke')
        current = self.capture('current')
        for changes in [dict(image_sha256='0'*64), dict(expected='0'*64),
                        dict(audit_expected='0'*64), dict(auditor=self.public),
                        dict(binding=('summit', *self.binding[1:])),
                        dict(binding=(*self.binding[:3], 'db'))]:
            with self.assertRaises((ValueError, InvalidSignature)):
                self.restore(**(current | changes))
        with self.assertRaises(InvalidSignature):
            self.restore(**current, auditor=Ed25519PrivateKey.generate().public_key().public_bytes_raw())
        link = self.root/'alias'
        link.symlink_to(current['image'])
        with self.assertRaises(OSError):
            self.restore(**(current | dict(image=link)))
        current['image'].chmod(0o644)
        with self.assertRaises(ValueError):
            self.restore(**current)

    def test_one_tenant_image_with_separate_archives_for_all_report_profiles(self):
        # Synthetic export projections only. Each journal must match exactly
        # one binding even when all 19 use the same producer and snapshot.
        failed = {'access-policy', 'build-policy', 'restore-report', 'image-inventory',
                  'package-review', 'cloud-findings', 'exposure-review'}
        unknown = {'workload-policy', 'misp-attribute', 'findings-review'}
        archives = {self.binding: (self.archive, self.second)}
        for name in self.inputs:
            if name == 'access-policy':
                continue
            self.select(name)
            self.issue()
            self.send()
            archive = self.seal_batch()
            archives[self.binding] = archive, self.second
        self.assertEqual(len(archives), 19)
        self.act(self.plan, 'run')
        cycle(self.cfg, 'harbor')
        self.act(self.plan, 'revoke')
        current = self.capture('portfolio')
        bindings = list(archives)
        for i, (binding, (archive, second)) in enumerate(archives.items()):
            with self.subTest(control=binding[2]):
                args = dict(current, archive=archive, expected=digest(archive), custodian=second)
                outcome = self.restore(**args, binding=binding)
                self.assertEqual(outcome['history'], dict(reports=1, outstanding_adverse=0,
                    failures=int(binding[2] in failed), unknowns=int(binding[2] in unknown),
                    latest_referenced=True))
                with self.assertRaises(ValueError):
                    self.restore(**args, binding=bindings[i-1])
