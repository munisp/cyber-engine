"""Role-bound desk operations over the existing per-organization audit and assessment stores."""

import json
from typing import Literal

from cyberengine import api, assessment, stakeholders
from cyberengine.engine import check
from cyberengine.store import audit, digest, now, txn, verify
from cyberengine.types import HashId, Strict

from .posture import Scenario, describe, library, loss, score

SECTORS = {"harbor": "healthcare", "summit": "financial services"}
READ = {"owner", "reviewer", "analyst", "custodian"}
ACTIONS = {"ack": "analyst", "verify": "reviewer", "close": "owner"}


class Work(Strict):
    enrollment: HashId
    case: HashId
    action: Literal["ack", "verify", "close"]
    evidence: HashId


def active_status(db, cfg, t, at):
    return assessment.view(db, cfg["tenants"][t], at, cfg["_scheduler"].get(t))


def snapshot(db, cfg, t, at):
    scope = cfg["tenants"][t]
    status = active_status(db, cfg, t, at)
    view = assessment.overview(db, scope, at, cfg["_scheduler"].get(t))
    active = status["state"] == "active"
    doc = describe(scope, view, SECTORS[t])
    doc.update(
        tenant=t,
        service=scope["service"],
        as_of=at,
        state=status["state"],
        counts=view["counts"],
        overdue=view["overdue"],
        awaiting_review=view["awaiting_review"],
        expires=status.get("expires"),
        generation=status.get("generation", 0),
        enrollment=status.get("enrollment") if status["state"] in ("paused", "active") else None,
        trend=[],
        scenario=None,
        report=None,
        release="held",
        customer_acceptance="pending",
    )
    if not active:
        return doc
    plan = status["enrollment"]
    scenario = stakeholders.latest(db, "loss_model").get(plan)
    if scenario:
        doc["scenario"] = dict(
            tag=scenario["tag"], inputs=scenario["inputs"], estimate=scenario["estimate"]
        )
    report = stakeholders.latest(db, "board_report").get(plan)
    if report:
        doc["report"] = dict(report["summary"], receipt=report["tag"])
    for row in db.execute(
        """SELECT generation,started,results FROM assessment
            WHERE plan=? ORDER BY generation DESC LIMIT 12""",
        (plan,),
    ):
        items = json.loads(row["results"])
        for item in items:
            item["high"] = scope["assets"][item["asset"]]["criticality"] == "high"
        m = score(items)
        doc["trend"].insert(
            0, dict(run=row["generation"], at=row["started"], score=m["score"], coverage=m["coverage"])
        )
    results = {(r["control"], r["asset"]): r for r in status["results"]}
    for check_item in doc["controls"]:
        record = results.get((check_item["control"], check_item["asset"]), {})
        if record.get("observed_at") == check_item["observed_at"]:
            check_item["report_ref"] = record.get("report_ref")
        if check_item["case"] and record.get("incident") == check_item["case"]:
            check_item["evidence"] = record.get("evidence")
    return doc


def report_due(cfg, t):
    """Persist one summary per observed generation while a plan is active. No outbound delivery."""
    with txn(cfg, t) as db:
        at = now()
        status = active_status(db, cfg, t, at)
        if status["state"] != "active" or not status["generation"]:
            return False
        plan = status["enrollment"]
        verify(db, cfg, t)
        last = stakeholders.latest(db, "board_report").get(plan)
        if last and last["summary"]["generation"] == status["generation"]:
            return False
        doc = snapshot(db, cfg, t, at)
        summary = {
            key: doc[key]
            for key in (
                "tenant",
                "as_of",
                "generation",
                "summary",
                "counts",
                "overdue",
                "awaiting_review",
                "model",
                "release",
                "customer_acceptance",
            )
        }
        summary["actions"] = [
            {k: item[k] for k in ("label", "owner", "result", "due", "action")}
            for item in doc["controls"]
            if item["case"]
        ][:5]
        check(active_status(db, cfg, t, now())["state"] == "active", 409)
        stakeholders.append(db, cfg, t, "reporter", "board_report", plan, dict(summary=summary))
        return True


def seats(cfg, assignments):
    # Bind invitations at authentication time. Later approvals require a fresh sign-in.
    result = {}
    for t, identity in assignments.items():
        check(t in SECTORS and t in cfg["tenants"], 403)
        member = cfg["tenants"][t]["access"].get(identity)
        check(
            member and member["role"] in READ | {"stakeholder", "admin"} and member["until"] > now(),
            403,
        )
        invitation = None
        if member["role"] == "stakeholder":
            with txn(cfg, t, False) as db:
                verify(db, cfg, t)
                row = stakeholders.latest(db, "membership").get(identity, {})
                invitation = (
                    row.get("approval")
                    if row.get("state") == "active"
                    else row.get("tag")
                    if row.get("state") == "approved"
                    else None
                )
        result[t] = dict(identity=identity, role=member["role"], invitation=invitation)
    return result


def dispatch(cfg, session, t, op, data):
    check(t in session["seats"] and type(data) is dict, 403)
    seat = session["seats"][t]
    who, role = seat["identity"], seat["role"]
    with txn(cfg, t) as db:
        scope = cfg["tenants"][t]
        stamp = now()
        check(session["exp"] > stamp and api.release_review.active(scope, who, role, stamp), 403)
        verify(db, cfg, t)
        if op == "portfolio":
            check(role in READ and not data, 403)
            doc = snapshot(db, cfg, t, stamp)
            result = {k: doc[k] for k in ("tenant", "state", "summary", "counts", "overdue", "as_of")}
        elif op == "names":
            check(not data)
            result = api.NAMES
        elif op == "overview":
            check(role in READ and not data, 403)
            result = snapshot(db, cfg, t, stamp)
            result["library"] = library(scope)
        elif op in ("scenario", "work"):
            status = active_status(db, cfg, t, stamp)
            check(
                role in READ
                and status["state"] == "active"
                and data.get("enrollment") == status["enrollment"],
                403,
            )
            if op == "scenario":
                check(role == "owner", 403)
                s = Scenario.model_validate(data)
                prev = stakeholders.latest(db, "loss_model").get(s.enrollment, {})
                check(s.previous == prev.get("tag"), 409)
                result = stakeholders.append(
                    db,
                    cfg,
                    t,
                    who,
                    "loss_model",
                    s.enrollment,
                    dict(inputs=s.model_dump(), estimate=loss(s)),
                )
            else:
                job = Work.model_validate(data)
                check(role == ACTIONS[job.action], 403)
                doc = snapshot(db, cfg, t, stamp)
                item = next((i for i in doc["controls"] if i["case"] == job.case), None)
                check(item and item.get("evidence") == job.evidence, 409)
                if job.action != "ack":
                    check(item["result"] == "pass", 409)
                decision = api.m.Decision(
                    case=job.case, action=job.action, basis="telemetry", evidence=job.evidence
                )
                result = api.handle(db, cfg, t, who, role, None, session, "decision", decision, {})
        else:
            check(
                op
                in (
                    "stakeholder-status",
                    "stakeholder-invite",
                    "stakeholder-decision",
                    "capability-board",
                    "fs-status", "fs-verify", "fs-close", "fs-revoke",
                    "agent-status",
                    "agent-ack",
                    "agent-review",
                    "agent-revoke",
                    "assessment-plan",
                    "assessment-command",
                ),
                403,
            )
            roles, model = api.ACCESS[op]
            check(role in roles and (model or not data), 403)
            x = model.model_validate(data) if model else None
            result = api.handle(
                db, cfg, t, who, role, None, dict(session, invitation=seat["invitation"]), op, x, {}
            )
        check(session["exp"] > now(), 403)
        tag = audit(db, cfg, t, who, "desk." + op, digest([data, result]))
        finished = now()
        scope = cfg.get("tenants", {}).get(t)
        check(scope is not None and cfg.get("mode") == "isolated"
              and session["exp"] > finished
              and api.release_review.active(scope, who, role, finished), 403)
        check(finished >= stamp, 409)
        if op in ("assessment-plan", "assessment-command"):
            assessment.confirm_publication(db, scope, op, x, finished)
        elif op in ("work", "scenario"):
            plan = assessment.current(db)
            check(plan and plan["state"] == "active" and plan["id"] == data["enrollment"]
                  and not assessment.invalid(plan, scope, finished), 409)
            if op == "work":
                assessment.confirm_publication(db, scope, "decision", decision, finished)
        return dict(tenant=t, data=result, audit_tag=tag)
