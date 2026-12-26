"""Optional, offline verification of completed model routing and outcome evidence."""
from typing import Annotated, Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import Field, field_validator

from .store import canonical
from .types import HashId, Id, Small, Strict

PURPOSE = 'cyber-engine/model-witness/v1'
Result = Literal['pass', 'fail', 'unknown']


class ModelRoute(Strict):
    model_digest: HashId
    hosting: Literal['local', 'hosted']


def identities(routes):
    return {(r.model_digest, r.hosting) for r in routes}


class ModelPolicy(Strict):
    channel: Id
    witness_public: HashId
    approved: list[ModelRoute] = Field(min_length=1, max_length=4)

    @field_validator('approved')
    @classmethod
    def unique(cls, routes):
        if len(identities(routes)) != len(routes):
            raise ValueError('duplicate model route')
        return routes


class ChannelChecks(Strict):
    inventory_reconciled: Result = 'unknown'
    patch_current: Result = 'unknown'
    mfa: Result = 'unknown'
    exposed_keys_resolved: Result = 'unknown'
    least_privilege: Result = 'unknown'
    change_review: Result = 'unknown'
    stop_propagated: Result = 'unknown'


class WitnessRecord(Strict):
    channel: Id
    outcome_digest: HashId | None = None
    checks: ChannelChecks


class WitnessProof(Strict):
    record: WitnessRecord
    signature: Annotated[str, Field(pattern='^[0-9a-f]{128}$')]


class ModelEvidence(Strict):
    routes: list[ModelRoute] = Field(max_length=32)
    covered_runs: Small
    complete: bool
    continued_after_stop: bool | None = None
    claimed_digest: HashId | None = None
    witness: WitnessProof | None = None


def witness_bytes(evidence, record):
    """Bind the independent record to this exact tenant, grant and observation."""
    unsigned = evidence.model_dump(exclude={'assurance': {'witness'}})
    return canonical([PURPOSE, unsigned, record.model_dump()]).encode()


def assess(policy, evidence):
    """Verify the countersignature here so offline evaluation has the same semantics."""
    results = dict.fromkeys((*ChannelChecks.model_fields, 'model_routes',
                             'stop_observed', 'outcome_match'), 'unknown')
    report = evidence.assurance
    if not report:
        return results
    allowed = identities(policy.approved)
    if identities(report.routes) - allowed:
        results['model_routes'] = 'fail'
    elif (report.routes and report.complete and evidence.trace and evidence.trace.complete
          and report.covered_runs == evidence.trace.runs > 0):
        results['model_routes'] = 'pass'
    if report.continued_after_stop is True:
        results['stop_observed'] = 'fail'
    elif report.continued_after_stop is False and results['model_routes'] == 'pass':
        results['stop_observed'] = 'pass'

    proof = report.witness
    if proof:
        record = proof.record
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(policy.witness_public))
        key.verify(bytes.fromhex(proof.signature), witness_bytes(evidence, record))
        if record.channel != policy.channel:
            raise ValueError('witness outside approved channel')
        results.update(record.checks.model_dump())
        if report.claimed_digest and record.outcome_digest:
            results['outcome_match'] = ('pass' if report.claimed_digest == record.outcome_digest
                                        else 'fail')
    return results
