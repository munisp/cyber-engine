"""Regression coverage for optional model routes and independent channel evidence."""
import json
from unittest import TestCase

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.agents import AgentBinding, evaluate, signed_bytes
from cyberengine.model_assurance import ChannelChecks, witness_bytes
from cyberengine.store import canonical, digest
from scripts.agent_lab import observation, packet, policy
from scripts.model_review import enrollment, route, window
from scripts.release import check_document
from tests import test_service as base


class IndependentReview(TestCase):
    setUpClass = classmethod(base.Platform.setUpClass.__func__)
    tearDownClass = classmethod(base.Platform.tearDownClass.__func__)
    request = base.Platform.request
    token = base.Platform.token

    def setUp(self):
        base.Platform.setUp(self)
        self.key = Ed25519PrivateKey.generate()
        self.witness = Ed25519PrivateKey.generate()
        self.plan = enrollment(self.key, self.witness)

    def enroll(self, plan=None):
        response = self.request('owner', 'agent-plan', plan or self.plan)
        return AgentBinding(asset='model', enrollment=response['enrollment'])

    def test_plan_requires_independent_key_unique_routes_and_public_asset(self):
        self.request('owner', 'agent-plan', enrollment(self.key, self.key), 422)
        settings = self.plan['assurance']
        for changes, status in [(dict(channel='app'), 403), (dict(channel='absent'), 403),
                                (dict(approved=[]), 422), (dict(approved=[route('local')]*2), 422),
                                (dict(approved=[route('hosted') | dict(url='discard')]), 422)]:
            self.request('owner', 'agent-plan', self.plan | dict(assurance=settings | changes), status)
        self.enroll()

    def test_legacy_canonical_bytes_and_receipt_are_stable(self):
        binding = self.enroll(policy(self.key))
        old = observation(binding, trace=None)
        raw = old.model_dump(exclude={'assurance'})
        msg = canonical(['cyber-engine/agent-observation/v1', raw]).encode()
        self.assertEqual(signed_bytes(old), msg)
        first = self.request('release', 'agent-report', dict(evidence=raw, signature=self.key.sign(msg).hex()))
        repeat = self.request('release', 'agent-report', packet(self.key, old))
        self.assertEqual(repeat, first | dict(duplicate=True))
        self.request('release', 'agent-report', packet(self.key, window(binding, self.witness)), 409)

    def test_optional_profile_cannot_be_omitted_to_gain_access(self):
        binding = self.enroll()
        ref = self.request('release', 'agent-report', packet(self.key, observation(binding)))
        view = self.request('analyst', 'agent-status')[0]
        self.assertEqual((view['result'], view['results']['outcome_match']), ('unknown','unknown'))
        self.request('reviewer', 'agent-review', binding.model_dump() |
                     dict(observation=ref['observation'], decision='approve'), 409)

    def test_signature_binds_scope_routes_claim_trace_and_record(self):
        binding = self.enroll()
        good = window(binding, self.witness)
        for field, value in [('tenant','summit'), ('asset','other'), ('observed_at',good.observed_at+1),
                             ('enrollment','a'*64)]:
            with self.assertRaises(InvalidSignature):
                evaluate(self.plan, good.model_copy(update={field:value}))
        for item in ['digest','route','trace','record','channel']:
            changed = good.model_copy(deep=True)
            data = changed.assurance
            if item == 'digest':
                data.claimed_digest = digest('other')
            elif item == 'route':
                data.routes[0].hosting = 'hosted'
            elif item == 'trace':
                changed.trace.runs += 1
            elif item == 'record':
                data.witness.record.checks.change_review = 'unknown'
            else:
                data.witness.record.channel = 'app'
                data.witness.signature = self.witness.sign(witness_bytes(changed, data.witness.record)).hex()
            self.request('release', 'agent-report', packet(self.key, changed), 403)
        self.request('release', 'agent-report', packet(self.key, window(binding, self.key)), 403)
        self.assertEqual(self.request('analyst', 'agent-status')[0]['reason'], 'missing')
        self.request('release', 'agent-report', packet(self.key, good))
        view = self.request('analyst', 'agent-status')[0]
        self.assertEqual((view['result'],view['reason'],len(view['results'])), ('pass','awaiting_review',26))
        self.assertNotIn('signature', json.dumps(view))

    def test_each_independent_check_is_required(self):
        binding = self.enroll()
        for field in ChannelChecks.model_fields:
            for expected in ['fail','unknown']:
                checks = dict.fromkeys(ChannelChecks.model_fields, 'pass')
                if expected == 'unknown':
                    del checks[field]
                else:
                    checks[field] = expected
                verdict, results = evaluate(self.plan, window(binding, self.witness, checks=checks))
                self.assertEqual((verdict, results[field]), (expected,expected))

    def test_route_coverage_agreement_and_stop_precedence(self):
        binding = self.enroll()
        for kwargs, expected in [
            (dict(routes=[route('local'), route('hosted')]), 'pass'),
            (dict(routes=[]), 'unknown'), (dict(complete=False), 'unknown'),
            (dict(covered_runs=3), 'unknown'), (dict(covered_runs=5), 'unknown'),
            (dict(continued_after_stop=None), 'unknown'), (dict(outcome=None), 'unknown'),
            (dict(claimed_digest=None), 'unknown'), (dict(outcome='exception'), 'fail'),
            (dict(continued_after_stop=True, complete=False), 'fail'),
            (dict(routes=[route('hosted') | dict(hosting='local')]), 'fail'),
            (dict(routes=[route('local'), route('hosted') | dict(model_digest=digest('new'))]), 'fail')]:
            with self.subTest(kwargs=kwargs):
                self.assertEqual(evaluate(self.plan, window(binding, self.witness, **kwargs))[0], expected)

    def test_unapproved_route_opens_case_even_without_witness(self):
        binding = self.enroll()
        bad = window(binding, None, routes=[route('local') | dict(model_digest='d'*64)])
        report = packet(self.key, bad)
        first = self.request('release', 'agent-report', report)
        self.assertEqual(self.request('release', 'agent-report', report), first | dict(duplicate=True))
        view = self.request('analyst', 'agent-status')[0]
        self.assertEqual((view['result'],view['queue']['outstanding']), ('fail',1))
        self.assertTrue(view['incident'])
        self.assertEqual(view['results']['outcome_match'], 'unknown')

    def test_private_policy_and_subrecords_stay_out_of_archives(self):
        evidence = window(self.enroll(), self.witness).assurance
        for item in [self.plan['assurance'], evidence.model_dump(), evidence.witness.model_dump(),
                     evidence.witness.record.model_dump(), dict(purpose='cyber-engine/model-witness/v1')]:
            with self.assertRaises(ValueError):
                check_document(item)
