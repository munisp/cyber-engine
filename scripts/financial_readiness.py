"""Create an offline handoff. Independent acceptance cannot be supplied through this tool."""
import argparse
import json
from pathlib import Path

from cyberengine.financial import CURRENCY, UMOA
from scripts.preflight import inspect
from scripts.regression_inventory import verify_results
from scripts.release import contents

OWNERS = {
    "client_scope": "Bank sponsor and privacy lead",
    "identity": "Identity lead and key custodians",
    "distribution": "Release manager",
    "real_sources": "Payment operations and provider owners",
    "security_review": "Independent security assessor",
    "availability": "Reliability lead",
    "continuity": "Business service owner",
    "operations": "Support lead",
}
MARKETS = sorted(set(CURRENCY) | {"SL", "LR", "GM", "GN", "CV"})


def package(files, country):
    if country not in MARKETS:
        raise ValueError("unsupported country")
    readiness = inspect(files)
    verify_results(files)
    if (readiness["release"] != "held" or readiness["production_ready"] is not False
            or readiness["customer_acceptance"] != "pending"
            or set(readiness["pending"]) != set(OWNERS)):
        raise ValueError("unexpected release boundary")
    tasks = {k: dict(owner=OWNERS[k], evidence=v, status="pending")
             for k, v in readiness["pending"].items()}
    for item, owner, requirement in [
        ("applicability", "Local counsel", "Confirm entity class, effective rules, filing dates and exceptions"),
        ("service_license", "Compliance lead", "Verify provider and assessor eligibility for the proposed work"),
        ("privacy", "Privacy lead", "Approve retention, residency, cross-border transfer and deletion controls"),
        ("financial_model", "Risk committee", "Validate assumptions, independent backtesting and decision limits"),
        ("pilot", "Bank and delivery leads", "Agree on scope, data restrictions, stop criteria and documented acceptance"),
    ]:
        tasks[item] = dict(owner=owner, evidence=requirement, status="pending")
    references = {
        "NG": ["CBN CSAT 2026 supporting documentation", "Confirm applicable CBN framework by license"],
        "GH": ["BoG CISD 2026 sections 121 and 122", "Confirm tier, directions and CSA license"],
    }.get(country, ["BCEAO 001-01-2024 articles 82–84", "Confirm national privacy rules"] if country in UMOA else [])
    return dict(country=country, references=references,
                profile="partial draft" if references else "unmapped",
                source_sha256=json.loads(files["evidence/checkpoint.json"])["source_sha256"],
                tests=readiness["local_tests"], release="held", submitted=False,
                customer_acceptance="pending", tasks=tasks)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("country", choices=MARKETS)
    print(json.dumps(package(contents(Path.cwd()), parser.parse_args().country),
                     indent=2, ensure_ascii=False, sort_keys=True))
