from pydantic import BaseModel, ConfigDict, Field
from typing import Literal, Annotated

Id = Annotated[str, Field(pattern='^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')]
Small = Annotated[int, Field(ge=0, le=2 ** 31 - 1)]

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)

class Event(Strict):
    schema_version: Literal['1.0']
    uid: Annotated[str, Field(pattern='^[0-9a-f]{64}$')]
    at: Small
    asset: Id
    kind: Id
    remediates: Annotated[str, Field(pattern='^[0-9a-f]{64}$')] | None = None
    principal: Id | None = None
    peer: Id | None = None
    version: Id | None = None
    advisory: Id | None = None
    count: Small | None = None
    change: Id | None = None
    component: Id | None = None

class Batch(Strict):
    events: list[Event] = Field(max_length=200)
    dropped: Small = 0

class Decision(Strict):
    case: Id
    action: Literal['ack', 'escalate', 'false_positive', 'verify', 'close', 'reopen', 'correct']
    basis: Literal['approved_change', 'service_owner', 'telemetry', 'recovery_drill',
        'policy', 'identity', 'runtime', 'network', 'storage']
    evidence: Id

class Proposal(Strict):
    case: Id
    action: Literal['temporary_gate', 'ticket']
    ttl: int = Field(ge=5, le=1800)

class Vote(Strict):
    action_id: Id
    scope: Id
    decision: Literal['approve', 'reject', 'rollback']

class Dispatch(Strict):
    action_id: Id
    scope: Id

class Hold(Strict):
    enabled: bool

class Gap(Strict):
    task: Annotated[str, Field(pattern='^NW-(00[1-9]|0[12][0-9]|03[0-2])$')]
    severity: Literal['critical', 'high', 'medium', 'low']
    owner: Id
    due: Small
    retest: Id
    state: Literal['open', 'retest', 'verified_local']
    evidence: Id | None = None
    previous: Annotated[str, Field(pattern='^[a-f0-9]{64}$')] | None = None

class Maintenance(Strict):
    source: Id
    expires: Small

class Cost(Strict):
    staff_cents: Small
    standby_cents: Small
    support_cents: Small
    storage_cents_gb: Small
    ingest_cents_million: Small
    monthly_multiplier: int = Field(ge=1, le=100000)
    margin_percent: int = Field(ge=0, le=90)

HashId = Annotated[str,Field(pattern='^[0-9a-f]{64}$')]

class Binding(Strict):
    control: Id
    asset: Id

class Enrollment(Strict):
    bindings: list[Binding] = Field(min_length=1, max_length=64)
    interval_seconds: int = Field(ge=60, le=86400)
    expires: Small

class ScanCommand(Strict):
    enrollment: HashId
    command: Literal['pause','resume','run','revoke']

class ReportSummary(Strict):
    findings: int = Field(ge=0,le=10000)
    urgent: int = Field(ge=0,le=10000)
    assessed: int = Field(ge=0,le=10000)
    incomplete: bool
    fingerprint: HashId

class Observation(Binding):
    summary: ReportSummary | None = None
    enrollment: HashId
    observed_at: Small
    result: Literal['pass','fail','unknown']


class TechniqueReview(Strict):
    technique: Annotated[str,Field(pattern=r'^(AML\.)?T[0-9]{4}(\.[0-9]{3})?$')]
    evidence: HashId | None = None


class ExerciseReview(Strict):
    origin: Literal['navigator','caldera','atomic-red-team','artex','internal']
    domain: Literal['enterprise','mobile','ics','atlas'] = 'enterprise'
    release: Literal['20.2','2026.12']
    asset: Id
    start: Small
    end: Small
    expected: list[TechniqueReview] = Field(min_length=1,max_length=200)


class ProgramItem(Strict):
    reference: Id
    evidence: HashId


class ProgramReview(Strict):
    framework: Literal['inform','engage']
    items: list[ProgramItem] = Field(min_length=1,max_length=81)


class ReleaseReview(Strict):
    gate: Id
    version: HashId
    action: Literal['submit','withdraw','examine','request_changes']
    previous: HashId | None = None


class GatewayReview(Strict):
    evidence: HashId


class Invitation(Strict):
    subject: Id
    capabilities: Annotated[list[Annotated[int,Field(ge=1,le=16)]], Field(min_length=1,max_length=16)]
    expires: Small
    previous: HashId | None = None


class Membership(Strict):
    subject: Id
    action: Literal['approve','accept','decline','revoke']
    previous: HashId
