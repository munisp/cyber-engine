"""Signed, pre-existing agent evidence and a read-only local release decision."""
import json
from typing import Annotated, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import Field

from .engine import check, ingest
from .model_assurance import ModelEvidence, ModelPolicy, assess
from .release_review import active
from .stakeholders import append, latest
from .store import canonical, digest, now, verify
from .types import Batch, Event, HashId, Id, Small, Strict

PURPOSE = 'cyber-engine/agent-observation/v1'
Tool = Literal['case-counts', 'event-count']
Outcome = Literal['pass', 'fail', 'unknown']


class Safeguards(Strict):
    # Explicitly incomplete reports are evidence gaps. No prompt or output fields.
    instruction_isolation: Outcome = 'unknown'
    retrieval_provenance: Outcome = 'unknown'
    output_validation: Outcome = 'unknown'
    sensitive_data: Outcome = 'unknown'
    dependency_review: Outcome = 'unknown'
    execution_isolation: Outcome = 'unknown'
    egress_control: Outcome = 'unknown'
    identity_scope: Outcome = 'unknown'
    delegation: Outcome = 'unknown'
    memory_isolation: Outcome = 'unknown'
    human_oversight: Outcome = 'unknown'
    resource_limits: Outcome = 'unknown'


class Trace(Strict):
    """Counters from one completed review window. No tool arguments or prompt content."""
    complete: bool
    runs: Small
    max_tool_calls: Small
    max_tokens: Small
    max_depth: Small
    instruction_overrides: Small
    untrusted_retrievals: Small
    unvalidated_outputs: Small
    sensitive_releases: Small
    unreviewed_dependencies: Small
    unsandboxed_runs: Small
    unauthorized_egress: Small
    excess_privileges: Small
    unauthorized_tools: Small
    cross_tenant_writes: Small
    approval_bypasses: Small


VIOLATIONS = {
    'instruction_isolation': 'instruction_overrides',
    'retrieval_provenance': 'untrusted_retrievals',
    'output_validation': 'unvalidated_outputs',
    'sensitive_data': 'sensitive_releases',
    'dependency_review': 'unreviewed_dependencies',
    'execution_isolation': 'unsandboxed_runs',
    'egress_control': 'unauthorized_egress',
    'identity_scope': 'excess_privileges',
    'delegation': 'unauthorized_tools',
    'memory_isolation': 'cross_tenant_writes',
    'human_oversight': 'approval_bypasses',
}


class AgentPlan(Strict):
    assurance: ModelPolicy | None = None
    asset: Id
    identifier_digest: HashId
    artifact_sha256: HashId
    manifest_digest: HashId
    provider_hash: HashId
    producer_public: HashId
    tools: list[Tool] = Field(min_length=1, max_length=2)
    expires: Small
    max_age: int = Field(ge=60, le=86400)
    read_limit: int = Field(ge=1, le=100)
    max_tool_calls: int = Field(ge=0, le=1000)
    max_tokens: int = Field(ge=1, le=1000000)
    max_depth: int = Field(ge=0, le=20)


class AgentBinding(Strict):
    asset: Id
    enrollment: HashId


class AgentEvidence(AgentBinding):
    tenant: Id
    observed_at: Small
    identifier_digest: HashId
    artifact_sha256: HashId
    manifest_digest: HashId
    provider_hash: HashId | None
    status: Literal['SECURE','CAUTION','DENIED','UNVERIFIED','PENDING_RESCAN','UNKNOWN']
    integrity: Literal['MATCH','MISMATCH','NOT_CHECKED','STALE','NOT_FOUND']
    safeguards: Safeguards
    trace: Trace | None = None
    assurance: ModelEvidence | None = None


class AgentReport(Strict):
    evidence: AgentEvidence
    signature: Annotated[str, Field(pattern='^[0-9a-f]{128}$')]


class AgentAcknowledgment(AgentBinding):
    observation: HashId


class AgentReview(AgentBinding):
    observation: HashId
    decision: Literal['approve','reject']


class AgentRead(AgentBinding):
    observation: HashId
    approval: HashId
    tool: Tool


def payload(evidence):
    # Preserve v1 canonical bytes and idempotency for existing packets, including null trace.
    return evidence.model_dump(exclude={'assurance'} if evidence.assurance is None else set())


def signed_bytes(evidence):
    return canonical([PURPOSE, payload(evidence)]).encode()


def evaluate(plan, evidence):
    results = evidence.safeguards.model_dump()
    trace = evidence.trace
    if trace:
        for control, counter in VIOLATIONS.items():
            if getattr(trace, counter):
                results[control] = 'fail'
        if any(getattr(trace, field)>plan[field] for field in ('max_tool_calls','max_tokens','max_depth')):
            results['resource_limits'] = 'fail'
    if not trace or not trace.complete or not trace.runs:
        results = {k:'unknown' if v=='pass' else v for k,v in results.items()}
    for field in ('manifest_digest', 'artifact_sha256', 'provider_hash'):
        observed = getattr(evidence, field)
        results[field] = ('unknown' if observed is None else
                          'pass' if observed == plan[field] else 'fail')
    if evidence.integrity == 'MISMATCH' or evidence.status in ('DENIED', 'UNVERIFIED'):
        results['clearance'] = 'fail'
    elif (evidence.status, evidence.integrity) == ('SECURE', 'MATCH') and evidence.provider_hash:
        results['clearance'] = 'pass'
    else:
        results['clearance'] = 'unknown'
    if plan.get('assurance'):
        results.update(assess(ModelPolicy.model_validate(plan['assurance']), evidence))
    elif evidence.assurance is not None:
        raise ValueError('model policy required')
    verdict = ('fail' if 'fail' in results.values() else
               'unknown' if 'unknown' in results.values() else 'pass')
    return verdict, results


def state(db, scope, asset, stamp):
    plan = latest(db, 'agent_plan').get(asset)
    if not plan:
        return None, 'disabled'
    if plan['revoked']:
        return plan, 'revoked'
    if stamp >= plan['expires']:
        return plan, 'expired'
    if (plan['scope'] != digest(scope) or not active(scope, plan['actor'], 'owner', stamp)
            or scope['assets'].get(asset, {}).get('type') != 'ai' or 'release' not in scope['sources']):
        return plan, 'scope_changed'
    return plan, 'active'


def backlog(db, asset):
    """Fold verified history in receipt order across enrollments of this tenant asset."""
    pending = {}
    anchor = None
    for body, tag in db.execute("SELECT body,tag FROM assurance_history ORDER BY seq"):
        item = json.loads(body)
        if item['kind']=='agent_report' and item['result'] in ('fail','unknown'):
            evidence = item['signed_packet']['evidence']
            if evidence['asset']==asset:
                pending[tag] = dict(observation=tag, observed_at=item['observed_at'],
                                    result=item['result'], incident=item['incident'],
                                    controls=sorted(k for k,v in item['results'].items() if v!='pass'))
        if item['kind']=='agent_ack' and item['id']==asset:
            if not pending or item['observation']!=next(iter(pending)) or item['previous']!=anchor:
                raise ValueError('invalid agent review order')
            del pending[item['observation']]
            anchor = tag
    return dict(outstanding=len(pending), oldest=next(iter(pending.values()),None), anchor=anchor)


def decision(db, scope, asset, stamp):
    plan, status = state(db, scope, asset, stamp)
    view = dict(asset=asset, state=status, result='unknown', allowed=False, reason=status,
                results={}, tools=[], external_execution=False)
    if not plan:
        return view
    view.update(enrollment=plan['enrollment'], expires=plan['expires'])
    if status != 'active':
        return view
    key = plan['enrollment']
    view['queue'] = backlog(db, asset)
    observation = latest(db, 'agent_report').get(key)
    view.update(tools=plan['tools'], reason='missing', skill=plan['identifier_digest'],
                baseline=plan['artifact_sha256'], manifest=plan['manifest_digest'],
                limits={k:plan[k] for k in ('max_tool_calls','max_tokens','max_depth','read_limit')})
    if not observation:
        return view
    tag = observation['tag']
    until = min(plan['expires'], observation['observed_at'] + plan['max_age'])
    view.update(observation=tag, observed_at=observation['observed_at'], valid_until=until)
    member = scope['access'].get(observation['actor'], {})
    if stamp >= until or not active(scope, observation['actor'], 'collector', stamp) or member.get('source') != 'release':
        return view | dict(reason='stale_or_withdrawn')
    submitted = observation['signed_packet']['evidence']
    if plan.get('assurance'):
        report = submitted.get('assurance') or {}
        view.update(channel=plan['assurance']['channel'], routes=report.get('routes', []),
                    approved_routes=plan['assurance']['approved'])
    trace = submitted['trace']
    view.update(artifact=submitted['artifact_sha256'], reported_manifest=submitted['manifest_digest'])
    view.update(runs=trace['runs'] if trace else 0,
                result=observation['result'], results=observation['results'],
                incident=observation['incident'], clearance=observation['clearance'])
    if view['result'] != 'pass':
        return view | dict(reason='findings' if view['result']=='fail' else 'incomplete')
    if view['queue']['outstanding']:
        return view | dict(reason='prior_observations_pending')
    review = latest(db, 'agent_review').get(tag)
    if not review or (review['decision']=='approve' and review.get('anchor')!=view['queue']['anchor']):
        return view | dict(reason='awaiting_review')
    if review['decision'] != 'approve' or not active(scope, review['actor'], 'reviewer', stamp):
        return view | dict(reason='review_denied')
    usage = latest(db, 'agent_read').get(key, {}).get('count', 0)
    remaining = plan['read_limit'] - usage
    return view | dict(allowed=remaining>0, approval=review['tag'], remaining=remaining,
                       reason='reviewed' if remaining>0 else 'limit_reached')


def handle(db, cfg, t, who, source, op, x):
    verify(db, cfg, t)
    scope = cfg['tenants'][t]
    stamp = now()
    if op == 'agent-status':
        return [decision(db, scope, asset, stamp) for asset, meta in scope['assets'].items()
                if meta['type']=='ai']
    if op in ('agent-grant','agent-report'):
        check(source=='release',403)
    if op == 'agent-grant':
        return [dict(asset=asset, enrollment=plan['enrollment'], expires=plan['expires'])
                for asset,plan in latest(db,'agent_plan').items()
                if state(db, scope, asset, stamp)[1]=='active']
    data = x.evidence if op=='agent-report' else x
    asset = data.asset
    plan, status = state(db, scope, asset, stamp)
    if op == 'agent-plan':
        check(scope['assets'].get(asset,{}).get('type')=='ai' and 'release' in scope['sources'],403)
        check(status in ('disabled','expired','revoked'),409)
        check(stamp < x.expires <= min(scope['access'][who]['until'], stamp+86400*30))
        check(len(x.tools)==len(set(x.tools)))
        if x.assurance:
            check(x.assurance.channel in scope['public_routes'] and
                  x.assurance.channel in scope['assets'], 403)
            check(x.assurance.witness_public != x.producer_public)
        entry = x.model_dump(exclude_none=True) | dict(scope=digest(scope),revoked=False)
        enrollment = digest([t,who,stamp,entry,plan['tag'] if plan else None])
        append(db,cfg,t,who,'agent_plan',asset,entry | dict(enrollment=enrollment))
        return dict(enrollment=enrollment, expires=x.expires)
    check(plan and plan['enrollment']==data.enrollment,409)
    key = plan['enrollment']
    if op == 'agent-revoke':
        check(not plan['revoked'],409)
        append(db,cfg,t,who,'agent_plan',asset,dict(enrollment=key,revoked=True,expires=plan['expires']))
        return dict(state='revoked')
    check(status=='active',403)
    if op == 'agent-report':
        check(data.tenant==t and data.identifier_digest==plan['identifier_digest'],403)
        check(plan['at']<=data.observed_at<=stamp and stamp-data.observed_at<=604800)
        try:
            public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(plan['producer_public']))
            public.verify(bytes.fromhex(x.signature), signed_bytes(data))
        except (ValueError,InvalidSignature):
            check(False,403)
        prior = latest(db,'agent_report').get(key)
        packet = dict(evidence=payload(data), signature=x.signature)
        fingerprint = digest(packet)
        if prior and fingerprint==prior['fingerprint']:
            return dict(observation=prior['tag'], duplicate=True)
        check(not prior or data.observed_at>prior['observed_at'],409)
        check(data.assurance is None or plan.get('assurance'), 409)
        try:
            verdict, results = evaluate(plan, data)
        except (ValueError, InvalidSignature):
            check(False, 403)
        incident = None
        if verdict=='fail':
            uid = digest([PURPOSE,t,key,fingerprint])
            event = Event(schema_version='1.0',kind='model_integrity',asset=asset,
                          at=data.observed_at,uid=uid)
            ingest(db,cfg,t,who,source,Batch(events=[event]),cfg['_kev'])
            incident = digest(['model_integrity',[uid]])
        record = append(db,cfg,t,who,'agent_report',key,
                        dict(fingerprint=fingerprint,observed_at=data.observed_at,
                             result=verdict,results=results,incident=incident,
                             clearance=data.status, signed_packet=packet))
        return dict(observation=record['tag'],duplicate=False)
    view = decision(db,scope,asset,stamp)
    if op=='agent-ack':
        check(who!=plan['actor'],403)
        queue = view['queue']
        check(queue['oldest'] and queue['oldest']['observation']==x.observation,409)
        row = append(db,cfg,t,who,'agent_ack',asset,
                     dict(enrollment=key,observation=x.observation,previous=queue['anchor']))
        return dict(receipt=row['tag'],outstanding=queue['outstanding']-1)
    check(view.get('observation')==x.observation,409)
    if op == 'agent-review':
        check(who!=plan['actor'],403)
        previous = latest(db,'agent_review').get(x.observation)
        if x.decision=='approve':
            check(view['reason']=='awaiting_review',409)
        else:
            check(not previous or previous['decision']=='approve',409)
        row = append(db,cfg,t,who,'agent_review',x.observation,dict(decision=x.decision,anchor=view['queue']['anchor']))
        return dict(review=row['tag'],decision=x.decision)
    check(op=='agent-read' and view['allowed'] and x.tool in view['tools']
          and view['approval']==x.approval,403)
    if x.tool=='event-count':
        result = dict(events=db.execute('SELECT count(*) FROM event').fetchone()[0])
    else:
        result = dict(db.execute('SELECT state,count(*) FROM incident GROUP BY state'))
    count = plan['read_limit']-view['remaining']+1
    append(db,cfg,t,who,'agent_read',key,dict(request=x.model_dump(),count=count,result=digest(result)))
    return dict(tool=x.tool,counts=result,remaining=view['remaining']-1)
