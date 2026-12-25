"""Coverage-aware scores, selected evidence references and advisory triage."""

import csv
from collections import Counter
from pathlib import Path
from typing import Annotated

from pydantic import Field, model_validator

from cyberengine.catalog import NAMES
from cyberengine.reports import POLICIES
from cyberengine.store import digest
from cyberengine.types import HashId, Strict

WEIGHTS = {"Prevent": 30, "Detect": 20, "Exposure": 20, "Recover": 15, "Govern": 15}
with (Path(__file__).parents[1] / "ops/assurance.csv").open() as f:
    reader = csv.DictReader(f)
    PACKS = reader.fieldnames[3:]
    CATALOG = {row["control"]: row for row in reader}
if set(CATALOG) != set(POLICIES) or {r["dimension"] for r in CATALOG.values()} != set(WEIGHTS):
    raise ValueError("Incomplete evidence library")
MODEL = digest([CATALOG, WEIGHTS, POLICIES, "scoped-v1"])

Money = Annotated[int, Field(ge=0, le=100_000_000)]


class Scenario(Strict):
    enrollment: HashId
    previous: HashId | None
    hourly_usd: Money
    recovery_usd: Money
    downtime_hours: Annotated[int, Field(ge=1, le=8760)]
    before_percent: Annotated[int, Field(ge=0, le=100)]
    after_percent: Annotated[int, Field(ge=0, le=100)]
    annual_cost_usd: Money

    @model_validator(mode="after")
    def ordered(self):
        if self.after_percent > self.before_percent:
            raise ValueError("Residual probability exceeds baseline")
        return self


def loss(s):
    # One binary occurrence per year. Compute in cents using whole percentages.
    impact = s.hourly_usd * s.downtime_hours + s.recovery_usd
    before = impact * s.before_percent
    after = impact * s.after_percent
    return dict(
        impact_usd=impact,
        annual_before_usd=before / 100,
        annual_after_usd=after / 100,
        net_benefit_usd=(before - after - 100 * s.annual_cost_usd) / 100,
    )


def library(scope):
    return [
        dict(
            control=k,
            capability=NAMES[int(row["capability"]) - 1],
            dimension=row["dimension"],
            references={p: row[p] for p in PACKS if row[p]},
            label=POLICIES[k]["label"],
            assets=sorted(set(POLICIES[k]["assets"]) & scope["assets"].keys()),
            provider=POLICIES[k]["profile"],
            source=POLICIES[k]["source"],
            max_age=POLICIES[k]["max_age"],
            review=POLICIES[k]["review"],
        )
        for k, row in CATALOG.items()
        if POLICIES[k]["source"] in scope["sources"]
    ]


# Synthetic labelled neighbors. Inputs are gap, urgent, high criticality and late.
TRAIN = [
    ((1, 0, 0, 0), "restore evidence"),
    ((1, 0, 1, 0), "restore evidence"),
    ((1, 0, 1, 1), "restore evidence"),
    ((0, 1, 1, 0), "expedite review"),
    ((0, 1, 0, 0), "expedite review"),
    ((0, 0, 1, 1), "expedite review"),
    ((0, 0, 0, 0), "owner review"),
    ((0, 0, 1, 0), "owner review"),
    ((0, 0, 0, 1), "owner review"),
]
GUIDE = {
    "restore evidence": "Request a current, complete report from the approved owner.",
    "expedite review": "Ask the duty analyst to review business impact and the remediation deadline.",
    "owner review": "Ask the owner for a corrective plan and independent retest.",
}


def advise(item):
    if item["result"] not in ("fail", "unknown"):
        return None
    flags = [item["result"] == "unknown", bool(item.get("urgent")), item["high"], item["overdue"]]
    factors = [
        n
        for n, v in zip(("evidence gap", "urgent findings", "critical asset", "past due"), flags)
        if v
    ]

    def distance(row):
        return sum(w for a, b, w in zip(flags, row[0], (8, 4, 2, 1)) if a != b)

    near = sorted(TRAIN, key=distance)[:3]
    choice, votes = Counter(y for _, y in near).most_common(1)[0]
    return dict(
        model="synthetic-knn-3-v1",
        factors=factors or ["failed check"],
        votes=votes,
        label=choice if votes >= 2 else "manual review",
        guidance=GUIDE[choice] if votes >= 2 else "Request analyst review.",
        advisory_only=True,
    )


def score(items):
    groups = {}
    for d, weight in WEIGHTS.items():
        rows = [i for i in items if CATALOG[i["control"]]["dimension"] == d]
        total = sum(1 + int(i["high"]) for i in rows)
        good = sum(1 + int(i["high"]) for i in rows if i["result"] == "pass")
        groups[d] = dict(
            weight=weight,
            checks=len(rows),
            passed=sum(i["result"] == "pass" for i in rows),
            points=round(100 * good / total, 1) if total else None,
        )
    measured = sum(i["result"] in ("pass", "fail") for i in items)
    coverage = round(100 * measured / len(items), 1) if items else None
    complete = all(
        any(i["result"] in ("pass", "fail") and CATALOG[i["control"]]["dimension"] == d for i in items)
        for d in WEIGHTS
    )
    ready = complete and measured * 5 >= len(items) * 4
    return dict(
        score=round(sum(v["points"] * v["weight"] / 100 for v in groups.values()), 1)
        if ready
        else None,
        coverage=coverage,
        measured=measured,
        total=len(items),
        dimensions=groups,
        confidence="insufficient"
        if not ready
        else "complete"
        if measured == len(items)
        else "partial",
    )


def aggregate(cohort):
    # Only whole fixed cohorts may be published. No arbitrary grouping or per-peer output.
    if len(cohort) < 10 or len({row[0] for row in cohort}) != len(cohort):
        return None
    if any(type(v) not in (float, int) or not 0 <= v <= 100 for _, v in cohort):
        return None
    values = sorted(v for _, v in cohort)
    return dict(
        size=len(values),
        median=round((values[(len(values) - 1) // 2] + values[len(values) // 2]) / 2, 1),
    )


def benchmark(items, summary, sector):
    canonical = {(name, rule["assets"][0]) for name, rule in POLICIES.items()}
    if (
        sector not in ("healthcare", "financial services")
        or summary["score"] is None
        or {(i["control"], i["asset"]) for i in items} != canonical
        or len(items) != len(canonical)
    ):
        return None
    # Deterministic synthetic participants. Never query another tenant's database.
    cohort = []
    for peer in range(24):
        sample = [
            dict(
                i,
                result="fail"
                if int(digest([sector, peer, i["control"]])[:6], 16) % 100 < 6 + peer * 2
                else "pass",
            )
            for i in items
        ]
        cohort.append((peer, score(sample)["score"]))
    result = aggregate(cohort)
    return dict(
        result, sector=sector, synthetic=True, difference=round(summary["score"] - result["median"], 1)
    )


def describe(scope, overview, sector):
    items = overview["checks"]
    for item in items:
        meta = CATALOG[item["control"]]
        item.update(
            high=scope["assets"][item["asset"]]["criticality"] == "high",
            dimension=meta["dimension"],
            capability=NAMES[int(meta["capability"]) - 1],
        )
        item["advice"] = advise(item)
    summary = score(items)
    frameworks = {}
    for pack in PACKS:
        outcomes = {}
        for name, row in CATALOG.items():
            if row[pack]:
                matches = [i["result"] for i in items if i["control"] == name]
                outcomes.setdefault(row[pack], []).extend(matches or ["unscoped"])
        frameworks[pack] = {ref: dict(Counter(states)) for ref, states in outcomes.items()}
    domains = {n: dict(Counter(i["result"] for i in items if i["capability"] == n)) for n in NAMES}
    return dict(
        summary=summary,
        controls=items,
        domains=domains,
        references=frameworks,
        benchmark=benchmark(items, summary, sector),
        model=MODEL,
    )
