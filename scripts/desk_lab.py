"""A private, disposable Keycloak realm for local browser acceptance. No external identity data."""

import json
import os
import secrets
import shutil
import sys
import tempfile
import uuid
from pathlib import Path

from cyberengine.reports import POLICIES, project
from cyberengine.stage import issue, write_private
from cyberengine.store import canonical, now
from scripts.lab import BASE, Lab, address, require, wait
from scripts.rotation import ISSUER_JVM
from tests.test_assessment import fixtures
from tests.test_exports import exports
from tests.test_posture import extracts
from tests.test_service import ev


def start(lab):
    root = lab.root
    issuer = "https://" + address() + "/realms/assurance"
    origin = "https://" + address()
    kc = issuer.split("/realms")[0]
    require(kc != origin, "port collision")
    install = root / "keycloak"
    shutil.copytree(lab.home / "keycloak-26.4.7", install)
    realm = install / "data/import"
    realm.mkdir(parents=True, exist_ok=True)
    users = []
    accounts = {}
    creds = {}
    for name in ("admin", "owner", "member-1", "reviewer", "analyst"):
        uid = str(uuid.uuid4())
        password = secrets.token_urlsafe(32)
        code_key = secrets.token_hex(32)
        users.append(
            dict(
                id=uid,
                username=name,
                enabled=True,
                emailVerified=True,
                email=name + "@example.invalid",
                firstName="Staging",
                lastName=name,
                credentials=[dict(type="password", value=password, temporary=False)],
            )
        )
        assignments = {"harbor": "harbor-" + name}
        if name in ("owner", "reviewer"):
            assignments["summit"] = "summit-" + name
        accounts[uid] = dict(assignments=assignments, otp=code_key)
        creds[name] = (password, code_key)
    client = dict(
        clientId="assurance",
        publicClient=True,
        enabled=True,
        standardFlowEnabled=True,
        directAccessGrantsEnabled=False,
        implicitFlowEnabled=False,
        serviceAccountsEnabled=False,
        redirectUris=[origin + "/callback"],
        attributes={"pkce.code.challenge.method": "S256"},
    )
    (realm / "assurance-realm.json").write_text(
        canonical(
            dict(
                realm="assurance",
                enabled=True,
                registrationAllowed=False,
                bruteForceProtected=True,
                accessTokenLifespan=300,
                clients=[client],
                users=users,
            )
        )
    )
    lab.start(
        "keycloak",
        [
            install / "bin/kc.sh",
            "start-dev",
            "--import-realm",
            "--http-enabled=false",
            "--http-host=127.0.0.1",
            "--https-port=" + kc.split(":")[-1],
            "--hostname=" + kc,
            "--https-certificate-file=" + str(lab.ca),
            "--https-certificate-key-file=" + str(lab.key),
            "--cache=local",
        ],
        JAVA_OPTS_APPEND=ISSUER_JVM,
        JAVA_OPTS_KC_HEAP="-Xms128m -Xmx512m -XX:ActiveProcessorCount=3",
    )
    lab.ready(
        "keycloak", lambda: lab.client.get(issuer + "/.well-known/openid-configuration").is_success
    )
    keys = lab.client.get(issuer + "/protocol/openid-connect/certs").raise_for_status().json()["keys"]
    (signing,) = [k for k in keys if k["alg"] == "RS256" and k["use"] == "sig"]
    config = dict(origin=origin, issuer=issuer, key=signing, accounts=accounts)
    write_private(lab.path.parent / "desk.json", canonical(config).encode())
    lab.api = origin
    server(lab)
    return creds, kc


def server(lab):
    lab.start(
        "desk", [sys.executable, "-m", "assurance.portal", lab.path.parent], PYTHONPATH=str(BASE)
    )
    lab.ready("desk", lambda: lab.client.get(lab.api + "/session").is_success)


def request(lab, user, op, data=None):
    r = lab.client.request(
        "POST" if data is not None else "GET",
        lab.api + "/v1/harbor/" + op,
        json=data,
        headers={"Authorization": "Bearer " + issue(lab.path, "harbor", user)},
    )
    require(r.is_success, op + " " + str(r.status_code))
    return r.json()["data"]


def seed(lab):
    stamp = now() - 15
    inputs = fixtures(stamp) | exports(stamp) | extracts(stamp)
    inputs["workload-policy"][1]["results"][0]["result"] = "pass"
    inputs["backup-current"][1][0]["time"] = stamp
    plan = request(
        lab,
        "owner",
        "assessment-plan",
        dict(
            interval_seconds=300,
            expires=now() + 1800,
            bindings=[dict(control=k, asset=v["assets"][0]) for k, v in POLICIES.items()],
        ),
    )["enrollment"]
    for name, (asset, raw) in inputs.items():
        request(
            lab, POLICIES[name]["source"], "assessment-report", project(name, asset, raw, stamp, plan)
        )
    request(lab, "storage", "events", dict(events=[ev("share_change", "example", asset="backup")]))
    request(lab, "network", "events", dict(events=[ev("flow_ok", "link", asset="app", peer="db")]))
    request(lab, "owner", "assessment-command", dict(command="run", enrollment=plan))
    wait(
        lambda: request(lab, "owner", "assessment-overview")["coverage_percent"] >= 80, "evidence", 20
    )
    return plan


def interactive(lab, accounts):
    from assurance.portal import otp

    require(sys.stdin.isatty() and sys.stdout.isatty(), "private interactive terminal required")
    print("Synthetic staging only. Use a disposable browser profile and the lab TLS certificate.")
    print(lab.api, lab.ca)
    print("Available roles", ", ".join(accounts))
    while True:
        selection = input(
            "Select a synthetic role for a temporary password and code, or press Enter to exit > "
        ).strip()
        if not selection:
            break
        if selection in accounts:
            password, secret = accounts[selection]
            print("Temporary lab values", selection, password, otp(secret).generate(now()).decode())


def main():
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interactive", action="store_true")
    args = parser.parse_args()
    require(os.geteuid() != 0, "unprivileged staging only")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as folder:
        lab = Lab(Path(folder))
        try:
            credentials, kc = start(lab)
            plan = seed(lab)
            from scripts.agent_lab import seed_agent
            seed_agent(lab)
            from scripts.financial_lab import seed as seed_finance
            financial = seed_finance(lab)
            if args.interactive:
                return interactive(lab, credentials)
            from scripts.desk_browser import exercise

            result = exercise(lab, credentials, kc, plan, financial)
            print(json.dumps(result, indent=2, sort_keys=True))
        finally:
            lab.close()


if __name__ == "__main__":
    main()
