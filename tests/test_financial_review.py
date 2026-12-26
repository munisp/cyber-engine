"""Independent tests of withdrawn-mandate evidence, with synthetic API records."""
from copy import deepcopy
from unittest import TestCase
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.store import digest, canonical, txn
from scripts.anchor import confirm, seal
from scripts.financial_review import commitment, review
from scripts.release import check_source
from tests import test_financial as base


class FinancialHistory(TestCase):
    setUpClass = classmethod(base.Finance.setUpClass.__func__)
    tearDownClass = classmethod(base.Finance.tearDownClass.__func__)
    token = base.Finance.token
    request = base.Finance.request
    enroll = base.Finance.enroll
    target = base.Finance.target
    view = base.Finance.view

    def setUp(self):
        base.Finance.setUp(self)
        self.enroll()
        self.auditor = Ed25519PrivateKey.generate()
        self.request('database', 'fs-batch', self.raw)
        self.pin = commitment('harbor', self.key, self.plan, [self.raw])

    def withdraw(self):
        self.request('owner', 'fs-revoke', dict(enrollment=self.key))

    def check(self, **changes):
        receipt = seal(self.cfg, 'harbor', self.auditor)
        args = dict(tenant='harbor', enrollment=self.key, expected=self.pin, receipt=receipt,
                    auditor=self.auditor.public_key(), checkpoint=digest(receipt))
        return review(self.cfg, **(args | changes))

    def test_only_withdrawal_enables_review_and_open_stays_open(self):
        with self.assertRaises(ValueError):
            self.check()
        self.withdraw()
        before = seal(self.cfg, 'harbor', self.auditor)
        self.assertEqual(self.check(), dict(revisions=1, closed=0, outstanding=1,
                         historical_failures=0, historical_unknowns=0, withdrawn=True,
                         release='held', customer_acceptance='pending'))
        self.assertEqual(before['body']['head'], seal(self.cfg,'harbor',self.auditor)['body']['head'])
        self.assertEqual(self.view()['state'], 'revoked')
        self.request('database', 'fs-batch', self.raw, 403)

    def test_closure_preserved_but_signature_or_input_substitution_blocks(self):
        target = self.target()
        self.request('reviewer', 'fs-verify', target)
        self.request('owner', 'fs-close', target)
        self.withdraw()
        self.assertEqual(self.check()['closed'], 1)
        changed = deepcopy(self.raw)
        changed['core']['rows'][0]['amount_minor'] += 1
        for args in [dict(expected=commitment('harbor', self.key, self.plan, [changed])),
                     dict(checkpoint='0'*64), dict(enrollment='0'*64), dict(tenant='summit')]:
            with self.assertRaises(ValueError):
                self.check(**args)
        with self.assertRaises(InvalidSignature):
            self.check(auditor=Ed25519PrivateKey.generate().public_key())
        with self.assertRaises(ValueError):
            commitment('harbor', self.key, self.plan, [self.raw, self.raw])

    def test_signature_key_separation_and_private_manifest_exclusion(self):
        self.withdraw()
        self.auditor = self.keys['rail']
        with self.assertRaises(ValueError):
            self.check()
        pin = dict(purpose='settlement-history-v1', enrollment=self.key, expected=self.pin)
        with self.assertRaises(ValueError):
            check_source('aggregate.json', canonical([pin]).encode())

    def test_ledger_change_during_review_and_deleted_evidence_block(self):
        self.withdraw()
        def advance(*args):
            result = confirm(*args)
            self.view()
            return result
        old = seal(self.cfg, 'harbor', self.auditor)
        with patch('scripts.financial_review.confirm', side_effect=advance):
            with self.assertRaises(ValueError):
                self.check()
        with self.assertRaises(ValueError):
            self.check(receipt=old, checkpoint=digest(old))
        current = seal(self.cfg, 'harbor', self.auditor)
        with txn(self.cfg, 'harbor') as db:
            db.execute("DELETE FROM assurance_history WHERE json_extract(body,'$.kind')='fs_batch'")
        with self.assertRaises(ValueError):
            review(self.cfg, 'harbor', self.key, self.pin, current,
                   self.auditor.public_key(), digest(current))

    def test_renewal_cannot_substitute_a_new_mandate(self):
        self.withdraw()
        previous = self.key
        self.enroll()
        with self.assertRaises(ValueError):
            self.check()
        self.assertEqual(self.check(enrollment=previous)['outstanding'], 1)

    def test_corrections_retain_references_and_missing_delivery(self):
        from cyberengine import financial as fs
        from scripts.financial_review import check_revision
        settings, keys = base.enrollment("SN")
        plan = fs.FinancialPlan.model_validate(settings)
        packet = base.window(self.key, keys, self.stamp, "SN")
        packet['assurance']['internal']['commission_at'] = None
        before = fs.FinancialBatch.model_validate(base.sign(packet, keys))
        after = deepcopy(packet)
        after.update(revision=2, observed_at=self.stamp+1)
        after['assurance']['internal']['commission_at'] = self.stamp
        def compare(candidate):
            signed = fs.FinancialBatch.model_validate(base.sign(candidate, keys))
            check_revision(plan, before, signed, self.stamp+1)
        compare(after)
        for source in ('core', 'rail'):
            missing = deepcopy(after)
            missing[source]['rows'].pop()
            with self.assertRaises(ValueError):
                compare(missing)
        after['assurance']['internal']['report_ref'] = digest('replacement')
        with self.assertRaises(ValueError):
            compare(after)
