"""Produce anonymous, synthetic closed windows. Never reads external financial systems."""
import json
import os
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine import financial as fs
from cyberengine.stage import issue
from cyberengine.store import digest, now
from scripts.lab import Lab, require


def enrollment(country="NG", **overrides):
    keys = {k: Ed25519PrivateKey.generate() for k in fs.SOURCES}
    plan = dict(country=country, assets=sorted(fs.ASSETS), expires=now()+1800,
                institution={"NG": "deposit_bank", "GH": "regulated_institution"}.get(country, "payment_provider"),
                tier=2 if country == "GH" else None, max_age_seconds=600, review_limit_minor=50000,
                loss_low=1000000, loss_high=8000000, likelihood_bps=250,
                **{k+"_key": v.public_key().public_bytes_raw().hex() for k, v in keys.items()})
    return plan | overrides, keys


def sign(data, keys):
    for source in fs.SOURCES:
        data[source+"_signature"] = keys[source].sign(fs.message(data, source)).hex()
    return data


def window(enrolled, keys, stamp, country="NG", tenant="harbor", broken=False, **changes):
    rows = [dict(ref=i, amount_minor=amount, channel=channel, reversed=False)
            for i, (amount, channel) in enumerate([(51000, "mobile"), (31000, "ussd")], 1)]
    rail = [dict(r) for r in rows]
    if broken:
        rail[0]["amount_minor"] -= 100
        rail[1]["amount_minor"] += 100
    evidence = fs.FinancialEvidence(
        board_review=True, risk_register=True, response_drill=True, channel_auth=True,
        privileged_review=True, separated_approvals=True, supplier_access_review=True,
        supplier_exit_test=None if broken else True, cloud_baseline=True, api_access_review=True,
        recovery_seconds=45, data_loss_seconds=0, restored_ledger_match=True,
        model_validation=True, model_drift=True, model_bias=True, model_robustness=True,
        training_integrity=True, alert_review_complete=True).model_dump()
    for name in (["red", "internal", "external"] if country in fs.UMOA else ["red"]):
        evidence[name] = dict(completed=stamp-86400, authorized=True, independent=True,
                              report_ref=digest([name, stamp]), exercised=3, linked=3,
                              findings_open=0, central_bank_at=stamp-60 if name != "red" else None,
                              commission_at=stamp-60 if name != "red" else None)
    data = dict(tenant=tenant, enrollment=enrolled, sequence=1, revision=1,
                observed_at=stamp, currency=fs.CURRENCY[country],
                core=dict(complete=True, rows=rows), rail=dict(complete=True, rows=rail),
                assurance=evidence)
    return sign(data | changes, keys)


def call(lab, tenant, actor, op, body=None, status=200):
    r = lab.client.request("POST" if body is not None else "GET",
                           lab.api+"/v1/"+tenant+"/fs-"+op, json=body,
                           headers={"Authorization": "Bearer "+issue(lab.path, tenant, actor)})
    require(r.status_code == status, "finance "+op+" "+str(r.status_code))
    if status == 200:
        return r.json()["data"]


def seed(lab, tenant="summit", country="NG"):
    plan, keys = enrollment(country)
    ref = call(lab, tenant, "owner", "plan", plan)["enrollment"]
    packet = window(ref, keys, now(), country, tenant, broken=True)
    call(lab, tenant, "database", "batch", packet)
    return packet, keys


def correct(lab, packet, keys):
    while now() <= packet["observed_at"]:
        time.sleep(.05)
    updated = dict(packet, revision=2, observed_at=now(), rail=packet["core"],
                   assurance=dict(packet["assurance"], supplier_exit_test=True))
    return call(lab, updated["tenant"], "database", "batch", sign(updated, keys))


def exercise(lab):
    from scripts.financial_exchange import extract, assemble
    from cyberengine.stage import write_private
    lab.engine()
    cases = [("harbor", "GH"), ("summit", "SN")]
    issued = {}
    for t, country in cases:
        settings, keys = enrollment(country)
        key = call(lab, t, "owner", "plan", settings)["enrollment"]
        original = window(key, keys, now(), country, t, broken=True)
        paths = {name: lab.root/(t+"-"+name+".json") for name in fs.SOURCES}
        for source, path in paths.items():
            write_private(path, json.dumps(extract(original, source)).encode())
        packet = assemble(paths, t, key, fs.FinancialPlan.model_validate(settings),
                          lambda: call(lab, t, "owner", "status"))
        call(lab, t, "database", "batch", packet)
        replay = call(lab, t, "database", "batch", packet)
        require(replay["duplicate"], "unrecognized repeat")
        for path in paths.values():
            path.unlink()
        doc = call(lab, t, "analyst", "status")
        result = doc["latest"]
        require(result["settlement"]["net_difference_minor"] == 0 and
                result["settlement"]["mismatched"] == 2 and result["controls"]["payments"] == "fail"
                and result["controls"]["supplier"] == "unknown", "financial evidence")
        require(len(result["calendar"]) == (1 if t == "harbor" else 2), "country calendar")
        call(lab, "summit" if t == "harbor" else "harbor", "database", "batch", packet, 409 if t == "summit" else 403)
        corrected = correct(lab, packet, keys)
        binding = dict(enrollment=packet["enrollment"], finding=result["finding"], receipt=corrected["receipt"])
        call(lab, t, "owner", "close", binding, 409)
        call(lab, t, "reviewer", "verify", binding)
        issued[t] = binding
    lab.stop("engine")
    lab.engine()
    for t, binding in issued.items():
        doc = call(lab, t, "owner", "status")
        require(doc["oldest"]["state"] == "verified", "missing review after restart")
        call(lab, t, "owner", "close", binding)
        call(lab, t, "owner", "revoke", dict(enrollment=binding["enrollment"]))
        require(call(lab, t, "owner", "status")["state"] == "revoked", "revocation")
    return dict(scope="synthetic loopback TLS", tenants=2, countries=["GH", "SN"],
                signed_extracts=6, duplicate_retries=2, corrected_windows=2, restart_reviews=2, withdrawals=2, customer_acceptance="pending",
                external_actions=0, release="held")


if __name__ == "__main__":
    require(os.geteuid() != 0, "unprivileged account required")
    os.umask(0o077)
    os.environ.setdefault("SVC", str(Path.cwd()))
    with tempfile.TemporaryDirectory() as root:
        lab = Lab(Path(root))
        try:
            print(json.dumps(exercise(lab), sort_keys=True, indent=2))
        finally:
            lab.close()
