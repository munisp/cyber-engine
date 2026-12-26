"""Local financial assurance. Only completed synthetic records, no payment execution."""
import calendar
from datetime import date, datetime, timedelta, timezone
from typing import Annotated, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import Field

from .engine import check
from .types import Strict, Small, HashId

UMOA = frozenset("BJ BF CI GW ML NE SN TG".split())
CURRENCY = {"NG": "NGN", "GH": "GHS", **dict.fromkeys(UMOA, "XOF")}
LICENSES = {
    "NG": ("deposit_bank", "payment_bank", "microfinance", "psp", "finance_company", "development_bank"),
    "GH": ("regulated_institution",),
    "UMOA": ("payment_provider",),
}
PURPOSE = "cyber-engine/financial-synthetic/v1"
SOURCES = ("core", "rail", "assurance")
# One explicit opt-in covers the entire fictional settlement service.
ASSETS = {"app": "api", "db": "database", "web": "gateway", "backup": "storage", "model": "ai"}
Proof = Annotated[str, Field(pattern="^[0-9a-f]{128}$")]


class FinancialPlan(Strict):
    country: Literal["NG", "GH", "BJ", "BF", "CI", "GW", "ML", "NE", "SN", "TG"]
    institution: Literal["deposit_bank", "payment_bank", "microfinance", "psp", "finance_company",
                         "development_bank", "regulated_institution", "payment_provider"]
    tier: Annotated[int, Field(ge=1, le=5)] | None = None
    assets: list[Literal["app", "db", "web", "backup", "model"]] = Field(min_length=5, max_length=5)
    expires: Small
    core_key: HashId
    rail_key: HashId
    assurance_key: HashId
    max_age_seconds: Annotated[int, Field(ge=60, le=86400)]
    review_limit_minor: Annotated[int, Field(gt=0, le=10**11)]
    # Scenario assumptions in whole local currency units and basis points per year.
    loss_low: Small
    loss_high: Small
    likelihood_bps: Annotated[int, Field(ge=0, le=10000)]


def validate_plan(plan, scope, actor, stamp):
    location = "UMOA" if plan.country in UMOA else plan.country
    check(plan.institution in LICENSES[location] and (plan.tier is not None) == (location == "GH"))
    check(plan.loss_low <= plan.loss_high)
    check(set(plan.assets) == set(ASSETS))
    check(all(scope["assets"].get(k, {}).get("type") == kind for k, kind in ASSETS.items()), 403)
    check(stamp < plan.expires <= min(scope["access"][actor]["until"], stamp + 30*86400))
    keys = {plan.core_key, plan.rail_key, plan.assurance_key}
    check(len(keys) == 3 and "0"*64 not in keys)


class Posting(Strict):
    # Synthetic, window-local matching number. No account, PAN or customer fields.
    ref: Annotated[int, Field(ge=1, le=999999)]
    amount_minor: Annotated[int, Field(gt=0, le=10**11)]
    channel: Literal["mobile", "ussd", "web", "agent", "card", "api"]
    reversed: bool


class Book(Strict):
    complete: bool
    rows: list[Posting] = Field(max_length=64)


class Exercise(Strict):
    completed: Small
    report_ref: HashId
    authorized: bool
    independent: bool
    exercised: Small
    linked: Small
    findings_open: Small
    # Evidence of a previous delivery. No submission is performed here.
    central_bank_at: Small | None = None
    commission_at: Small | None = None


class FinancialEvidence(Strict):
    # None always means absent evidence. No imputation from a different source.
    board_review: bool | None = None
    risk_register: bool | None = None
    response_drill: bool | None = None
    channel_auth: bool | None = None
    privileged_review: bool | None = None
    separated_approvals: bool | None = None
    supplier_access_review: bool | None = None
    supplier_exit_test: bool | None = None
    cloud_baseline: bool | None = None
    api_access_review: bool | None = None
    recovery_seconds: Small | None = None
    data_loss_seconds: Small | None = None
    restored_ledger_match: bool | None = None
    model_validation: bool | None = None
    model_drift: bool | None = None
    model_bias: bool | None = None
    model_robustness: bool | None = None
    training_integrity: bool | None = None
    alert_review_complete: bool | None = None
    red: Exercise | None = None
    internal: Exercise | None = None
    external: Exercise | None = None


class FinancialBinding(Strict):
    enrollment: HashId


class FinancialBatch(FinancialBinding):
    tenant: Literal["harbor", "summit"]
    sequence: Annotated[int, Field(ge=1, le=2147483647)]
    revision: Annotated[int, Field(ge=1, le=9999)]
    observed_at: Small
    currency: Literal["NGN", "GHS", "XOF"]
    core: Book
    rail: Book
    assurance: FinancialEvidence
    core_signature: Proof
    rail_signature: Proof
    assurance_signature: Proof


class FinancialReview(FinancialBinding):
    finding: HashId
    receipt: HashId


def message(packet, source):
    from .store import canonical
    # Every producer signs its part with the same tenant, enrollment and window.
    fields = ("tenant", "enrollment", "sequence", "revision", "observed_at", "currency", source)
    return canonical([PURPOSE, source, {k: packet[k] for k in fields}]).encode()


def authenticate(batch, tenant, plan, start, stamp):
    check(batch.tenant == tenant and batch.currency == CURRENCY[plan.country], 403)
    check(start <= batch.observed_at <= stamp)
    payload = batch.model_dump()
    for source in SOURCES:
        key = bytes.fromhex(getattr(plan, source+"_key"))
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(
                bytes.fromhex(payload[source+"_signature"]), message(payload, source))
        except (InvalidSignature, ValueError):
            check(False, 403)
    for book in (batch.core, batch.rail):
        check(len({r.ref for r in book.rows}) == len(book.rows))
    reports = [e for e in (batch.assurance.internal, batch.assurance.external, batch.assurance.red) if e]
    check(len({e.report_ref for e in reports}) == len(reports))
    for e in reports:
        check(e.report_ref != "0"*64)
        check(0 < e.completed <= batch.observed_at and e.linked <= e.exercised)
        for delivery in (e.central_bank_at, e.commission_at):
            check(delivery is None or e.completed <= delivery <= batch.observed_at)


def verdict(*values):
    if False in values:
        return "fail"
    return "pass" if values and all(v is True for v in values) else "unknown"


def local_day(stamp, country):
    zone = timezone(timedelta(hours=1 if country in ("NG", "BJ", "NE") else 0))
    return datetime.fromtimestamp(stamp, zone).date()


def calendar_review(plan, evidence, stamp):
    """Planning dates only. Retain two distinct exercise and two receipt obligations."""
    today = local_day(stamp, plan.country)
    results = []
    if plan.country == "GH":
        periods = {"red": (1, 1, 2, 3, 3)[plan.tier-1]}
    elif plan.country in UMOA:
        periods = {"internal": 1, "external": 1}
    else:
        return results
    for name, years in periods.items():
        e = getattr(evidence, name)
        item = dict(kind=name, years=years, next_due=None, state="unknown", delivery=[])
        results.append(item)
        if not e or not e.independent or not e.authorized or not e.exercised:
            continue
        day = local_day(e.completed, plan.country)
        year = day.year + years
        due = date(year, day.month, min(day.day, calendar.monthrange(year, day.month)[1]))
        item.update(next_due=due.isoformat(), state="overdue" if today > due else "scheduled")
        if plan.country in UMOA:
            limit = day + timedelta(days=30)
            for recipient in ("central_bank", "commission"):
                sent = getattr(e, recipient+"_at")
                if sent is None:
                    state = "overdue" if today > limit else "pending"
                else:
                    state = "late" if local_day(sent, plan.country) > limit else "recorded"
                item["delivery"].append(dict(recipient=recipient, due=limit.isoformat(), state=state))
    return results


def evaluate(plan, batch, scope, stamp):
    e = batch.assurance
    dates = calendar_review(plan, e, stamp)
    a, b = ({r.ref: r for r in book.rows} for book in (batch.core, batch.rail))
    common = a.keys() & b.keys()
    different = sum(a[k] != b[k] for k in common)
    missing = len(a.keys() ^ b.keys())
    complete = batch.core.complete and batch.rail.complete
    value = lambda row: 0 if row.reversed else row.amount_minor
    delta = sum(map(value, a.values())) - sum(map(value, b.values()))
    payment = ("fail" if different or (complete and missing) else
               "pass" if complete and common else "unknown")
    # A threshold crossing is only a review signal. Never infer fraud or block a transfer.
    alerts = sum(value(r) >= plan.review_limit_minor for r in a.values())
    controls = {
        "governance": verdict(e.board_review, e.risk_register),
        "payments": payment,
        "channels": verdict(e.channel_auth),
        "privilege": verdict(e.privileged_review, e.separated_approvals),
        "fraud_review": verdict(e.alert_review_complete) if complete and a else "unknown",
        "supplier": verdict(e.supplier_access_review, e.supplier_exit_test),
        "response": verdict(e.response_drill),
        "recovery": verdict(e.restored_ledger_match,
                            None if e.recovery_seconds is None else e.recovery_seconds <= scope["rto_seconds"],
                            None if e.data_loss_seconds is None else e.data_loss_seconds <= scope["rpo_seconds"]),
        "cloud_api": verdict(e.cloud_baseline, e.api_access_review),
        "model": verdict(e.model_validation, e.model_drift, e.model_bias, e.model_robustness,
                         e.training_integrity),
    }
    exercises = {}
    for name in ("red", "internal", "external"):
        r = getattr(e, name)
        if not r and name != "red" and plan.country not in UMOA:
            continue
        controls[name] = verdict(r.authorized, r.independent, r.exercised > 0, r.findings_open == 0,
                                 r.linked == r.exercised) if r else "unknown"
        if r:
            exercises[name] = r.model_dump(include={"report_ref", "exercised", "linked", "findings_open"})
    for item in dates:
        if item["state"] == "overdue" or any(x["state"] in ("overdue", "late") for x in item["delivery"]):
            controls[item["kind"]] = "fail"
        elif any(x["state"] == "pending" for x in item["delivery"]) and controls[item["kind"]] == "pass":
            controls[item["kind"]] = "unknown"
    stale = stamp - batch.observed_at > plan.max_age_seconds or stamp < batch.observed_at
    if stale:
        controls = {k: "unknown" if v == "pass" else v for k, v in controls.items()}
    return dict(controls=controls, calendar=dates, exercises=exercises, stale=stale,
                settlement=dict(comparable=len(common), mismatched=different, unmatched=missing,
                                net_difference_minor=delta if complete else None,
                                alerts=alerts, complete=complete))
