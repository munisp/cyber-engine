"""Ordered settlement windows, independent retest review and executive read model."""
import json

from . import financial as fs
from .assurance import GATES
from .engine import check
from .release_review import active
from .stakeholders import append, latest
from .store import now, digest, verify, txn

DOMAINS = {
    "governance": ["governance"],
    "risk_management": ["governance", "payments", "fraud_review"],
    "technology_and_third_parties": ["channels", "privilege", "cloud_api", "supplier"],
    "incident_response": ["response"],
    "resilience": ["recovery"],
}


EXERCISES = ("internal", "external", "red")
DELIVERIES = ("commission_at", "central_bank_at")


def reports(batch):
    return {item.report_ref: (kind, item) for kind in EXERCISES
            if (item := getattr(batch.assurance, kind))}


def retain_facts(prior, incoming):
    """A completed report can gain receipts. A different result needs a new reference."""
    for ref, (kind, old) in reports(prior).items():
        if ref in incoming:
            name, new = incoming[ref]
            check(kind == name and old.model_dump(exclude=set(DELIVERIES)) ==
                  new.model_dump(exclude=set(DELIVERIES)), 409)
            for key in DELIVERIES:
                if getattr(old, key) is not None:
                    check(getattr(old, key) == getattr(new, key), 409)


def windows(db, enrollment, candidate=None):
    records = {}
    incoming = reports(candidate) if candidate else {}
    duplicate = None
    for raw, tag in db.execute("SELECT body,tag FROM assurance_history ORDER BY seq"):
        row = json.loads(raw)
        if row["id"] != enrollment:
            continue
        if row["kind"] == "fs_batch":
            batch = fs.FinancialBatch.model_validate(row["signed_packet"])
            if candidate and duplicate is None:
                if (batch.sequence, batch.revision) == (candidate.sequence, candidate.revision):
                    check(batch == candidate, 409)
                    duplicate = tag
                else:
                    retain_facts(batch, incoming)
            prev = records.get(batch.sequence)
            records[batch.sequence] = dict(
                batch=batch, receipt=tag, checks=row["checks"], reviewer=None, closed=False,
                finding=prev["finding"] if prev else tag,
                original=prev["original"] if prev else row["checks"])
        elif row["kind"] in ("fs_verify", "fs_close"):
            current = records[row["sequence"]]
            if current["receipt"] != row["receipt"] or current["finding"] != row["finding"]:
                raise ValueError("inconsistent window review")
            if row["kind"] == "fs_verify":
                current["reviewer"] = row["actor"]
            else:
                current["closed"] = True
    return records, duplicate


def status(row, plan, scope, stamp):
    result = fs.evaluate(plan, row["batch"], scope, stamp)
    good = all(v == "pass" for v in result["controls"].values())
    valid = active(scope, row["reviewer"], "reviewer", stamp)
    if row["closed"]:
        state = "closed"
    elif not good:
        state = "needs_evidence"
    else:
        state = "verified" if valid else "awaiting_review"
    return dict(state=state, finding=row["finding"], receipt=row["receipt"],
                sequence=row["batch"].sequence, revision=row["batch"].revision,
                observed_at=row["batch"].observed_at, original=row["original"], **result)


def receipt_gaps(rows):
    """Per-window evidence gaps, including windows between the first and last."""
    counts = dict(pending=0, overdue=0, late=0)
    first = None
    for row in rows:
        for item in row["calendar"]:
            for delivery in item["delivery"]:
                state = delivery["state"]
                if state in counts:
                    counts[state] += 1
                    gap = dict(sequence=row["sequence"], revision=row["revision"],
                               kind=item["kind"], **delivery)
                    if first is None or gap["due"] < first["due"]:
                        first = gap
    return dict(counts=counts, earliest=first)


def report(records, plan, enrollment, scope, stamp):
    rows = [status(r, plan, scope, stamp) for r in records.values()]
    country = plan.country
    latest_row = rows[-1] if rows else None
    checks = latest_row["controls"] if rows else {}
    def group(fields):
        values = [checks.get(k, "unknown") for k in fields]
        return "fail" if "fail" in values else "pass" if set(values) == {"pass"} else "unknown"
    csat = {k: group(v) for k, v in DOMAINS.items()} if country == "NG" else {}
    # A prior completed review remains historical, never a current control approval.
    pending = [r for r in rows if r["state"] != "closed"]
    return dict(state="active", enrollment=enrollment, country=country, institution=plan.institution,
                tier=plan.tier, expires=plan.expires, currency=fs.CURRENCY[country],
                package={"NG": "CBN CSAT", "GH": "BoG CISD 121–122"}.get(country, "BCEAO 82–84"),
                csat_draft=csat, as_of=stamp, latest=latest_row, outstanding=len(pending),
                oldest=pending[0] if pending else None, windows=len(rows),
                receipt_gaps=receipt_gaps(rows),
                counts={k: list(checks.values()).count(k) for k in ("pass", "fail", "unknown")},
                annual_scenario_units=[v*plan.likelihood_bps/10000 for v in (plan.loss_low, plan.loss_high)],
                assumptions=dict(low=plan.loss_low, high=plan.loss_high, likelihood_bps=plan.likelihood_bps),
                release="held", customer_acceptance="pending", gates=GATES,
                external_review=["local_applicability", "licensing", "privacy", "model_calibration"],
                submitted=False, synthetic=True)


def report_due(cfg, tenant):
    """Record changed decisions and elapsed deadlines while the console runs."""
    with txn(cfg, tenant) as db:
        doc = handle(db, cfg, tenant, "reporter", None, "fs-status", None)
        if doc["state"] != "active":
            return False
        doc.pop("as_of")
        key = doc["enrollment"]
        prev = latest(db, "fs_summary").get(key)
        if prev and prev["reference"] == digest(doc):
            return False
        check(now() < doc["expires"], 409)
        append(db, cfg, tenant, "reporter", "fs_summary", key,
               dict(reference=digest(doc), counts=doc["counts"], outstanding=doc["outstanding"],
                    oldest=doc["oldest"]["receipt"] if doc["oldest"] else None))
        return True


def historical_outstanding(db, enrollment):
    # Do not expose previous reports, keys or finding IDs under a replacement mandate.
    pending = set()
    for raw in db.execute("SELECT body FROM assurance_history ORDER BY seq"):
        row = json.loads(raw[0])
        if row["id"] == enrollment:
            continue
        if row["kind"] == "fs_batch":
            pending.add((row["id"], row["signed_packet"]["sequence"]))
        elif row["kind"] == "fs_close":
            pending.discard((row["id"], row["sequence"]))
    return len(pending)


def handle(db, cfg, t, who, source, op, x):
    verify(db, cfg, t)
    scope, stamp = cfg["tenants"][t], now()
    record = latest(db, "fs_plan").get("settlement")
    state = "disabled"
    if record:
        plan = fs.FinancialPlan.model_validate(record["plan"])
        enrollment = record["tag"]
        if enrollment in latest(db, "fs_revoke"):
            state = "revoked"
        elif stamp >= plan.expires:
            state = "expired"
        elif record["scope"] != digest([t, scope]) or not active(scope, record["actor"], "owner", stamp):
            state = "scope_changed"
        else:
            state = "active"
    if op == "fs-plan":
        check(state != "active", 409)
        fs.validate_plan(x, scope, who, stamp)
        row = append(db, cfg, t, who, "fs_plan", "settlement",
                     dict(plan=x.model_dump(), scope=digest([t, scope])))
        return dict(enrollment=row["tag"], expires=x.expires)
    if op == "fs-status" and state != "active":
        return dict(state=state, release="held", customer_acceptance="pending")
    check(state == "active", 403)
    if x:
        check(x.enrollment == enrollment, 409)
    if op == "fs-revoke":
        append(db, cfg, t, who, "fs_revoke", enrollment, {})
        return dict(state="revoked")
    if op == "fs-batch":
        check(source == "database" and source in scope["sources"], 403)
        fs.authenticate(x, t, plan, record["at"], stamp)
    records, duplicate = windows(db, enrollment, x if op == "fs-batch" else None)
    if op == "fs-status":
        doc = report(records, plan, enrollment, scope, stamp)
        doc["prior_outstanding"] = historical_outstanding(db, enrollment)
        check(now() < plan.expires, 409)
        return doc
    check(now() < plan.expires, 409)
    if op == "fs-batch":
        # A lost acknowledgement may arrive after correction or closure. This only
        # acknowledges the exact historical packet and never refreshes its evidence.
        if duplicate is not None:
            return dict(receipt=duplicate, duplicate=True)
        previous = records.get(x.sequence)
        if previous:
            prior = previous["batch"]
            check(not previous["closed"] and x.revision == prior.revision+1
                  and x.observed_at > prior.observed_at, 409)
            for source_book in ("core", "rail"):
                before = getattr(prior, source_book)
                after = getattr(x, source_book)
                check({r.ref for r in before.rows} <= {r.ref for r in after.rows}, 409)
            for item in fs.calendar_review(plan, prior.assurance, stamp):
                if any(d["state"] != "recorded" for d in item["delivery"]):
                    # Do not rotate out a missing or late obligation in the same window.
                    replacement = getattr(x.assurance, item["kind"])
                    check(replacement and replacement.report_ref ==
                          getattr(prior.assurance, item["kind"]).report_ref, 409)
            for name in EXERCISES:
                older, newer = getattr(prior.assurance, name), getattr(x.assurance, name)
                if older:
                    check(newer and newer.completed >= older.completed, 409)
        else:
            check(x.revision == 1 and x.sequence == len(records)+1 and x.sequence <= 256, 409)
            if records:
                check(x.observed_at > records[x.sequence-1]["batch"].observed_at, 409)
        result = fs.evaluate(plan, x, scope, stamp)
        check(not result["stale"], 409)
        row = append(db, cfg, t, who, "fs_batch", enrollment,
                     dict(signed_packet=x.model_dump(), checks=result["controls"]))
        return dict(receipt=row["tag"], duplicate=False, controls=result["controls"])
    oldest = next((r for r in records.values() if not r["closed"]), None)
    check(oldest and oldest["finding"] == x.finding and oldest["receipt"] == x.receipt, 409)
    current = status(oldest, plan, scope, now())
    if op == "fs-verify":
        check(who != record["actor"], 403)
        check(current["state"] == "awaiting_review", 409)
    else:
        check(op == "fs-close" and who != oldest["reviewer"], 403)
        check(current["state"] == "verified", 409)
    row = append(db, cfg, t, who, op.replace("-", "_"), enrollment,
                 dict(finding=x.finding, receipt=x.receipt, sequence=current["sequence"]))
    return dict(decision=row["tag"])
