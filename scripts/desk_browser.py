"""Native Chromium and Keycloak exercise. Synthetic identities, pinned local TLS, no customer routes."""

import os
import time
from base64 import b64encode
from hashlib import sha256
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from playwright.sync_api import expect, sync_playwright

from assurance.portal import otp
from cyberengine.store import now
from scripts.lab import require, wait


def browser_for(p, lab):
    key = x509.load_pem_x509_certificate(lab.ca.read_bytes()).public_key()
    pin = b64encode(
        sha256(key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).digest()
    ).decode()
    return p.chromium.launch(
        executable_path=os.environ.get("DESK_CHROMIUM"),
        args=[
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-gpu",
            "--ignore-certificate-errors-spki-list=" + pin,
        ],
    )


def login(browser, lab, kc, user, credentials, negative=False):
    c = browser.new_context(service_workers="block")
    permitted = {lab.api, kc}

    def bound(route):
        u = urlsplit(route.request.url)
        if u.scheme + "://" + u.netloc in permitted:
            route.continue_()
        else:
            route.abort()

    c.route("**/*", bound)
    page = c.new_page()
    page.set_default_timeout(12000)
    page.goto(lab.api)
    page.get_by_text("Sign in with Keycloak").click()
    password, key = credentials[user]
    page.locator("#username").fill(user)
    page.locator("#password").fill(password)
    page.locator("#kc-login").click()
    code = page.locator("input[name=code]")
    code.wait_for()
    if now() % 30 >= 28:
        time.sleep(3)
    value = otp(key).generate(now()).decode()
    if negative:
        code.fill(str((int(value) + 1) % 1000000).zfill(6))
        with page.expect_response(lambda r: r.url == lab.api + "/desk") as denied:
            page.locator("#factor button").click()
        require(denied.value.status == 401, "invalid factor")
        expect(page.locator("#status")).to_contain_text("rejected")
    code.fill(value)
    page.locator("#factor button").click()
    page.locator("#org").wait_for()
    page.locator("h1").wait_for()
    return page


def click(page, label):
    page.get_by_role("button", name=label, exact=True).first.click()


def post(page, op, tenant, data):
    return page.evaluate(
        """async ([op,tenant,data])=>{
      const session=await (await fetch('/session')).json();
      const r=await fetch('/desk',{method:'POST',headers:{'X-CSRF':session.csrf,
        'Content-Type':'application/json'},body:JSON.stringify({op,tenant,data})});
      return [r.status,await r.json()]
    }""",
        [op, tenant, data],
    )


def grant_continuity(lab, owner):
    """Use the console and the HTTPS collector against one synthetic enrollment."""
    import secrets
    import ssl
    import httpx
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cyberengine import response_binding as rb
    from cyberengine.relay import confirm, response_data
    from cyberengine.stage import issue, write_private
    from cyberengine.store import canonical, digest, load, txn, verify
    from scripts import grant_history, queue_custody, signed_queue

    tenant = "summit"
    cfg = load(lab.path)
    token = issue(lab.path, tenant, "identity")

    def collect(expected=200):
        nonce = secrets.token_hex(32)
        response = lab.client.get(lab.api + "/v1/summit/assessment-grant",
                                  headers={"Authorization": "Bearer " + token, rb.REQUEST: nonce})
        require(response.status_code == expected, "collector access during console transition")
        if expected == 403:
            require("data" not in response.json(), "denied grant disclosed data")
            return
        data, tag = response_data(response, tenant)
        confirm(response, tenant, "assessment-grant", nonce, None, data, tag)
        require(data["bindings"] == [["access-policy", "app"]] and data["expires"] > now(),
                "unexpected console grant")
        return data, tag

    def window():
        rows = [collect() for _ in range(3)]
        data = rows[0][0]
        require(all(row == data for row, _ in rows), "grant changed during collection")
        return data, [tag for _, tag in rows]

    producer = Ed25519PrivateKey.generate()
    observer = Ed25519PrivateKey.generate()
    custodian = Ed25519PrivateKey.generate()
    public = producer.public_key().public_bytes_raw()
    owner.get_by_role("button", name="Pause", exact=True).wait_for()
    grant, prior = window()
    plan = grant["enrollment"]
    binding = (tenant, plan, "access-policy", "app")
    packet = canonical(dict(tenant=tenant, enrollment=plan, control="access-policy", asset="app",
                            sequence=1, previous=signed_queue.GENESIS, observed_at=now(),
                            report={"result": False})).encode()
    signature = producer.sign(packet)

    def attest(tags):
        return grant_history.attest(cfg, binding, public, observer, 1, signed_queue.GENESIS,
                                    packet, signature, grant["expires"], tags)

    original = attest(prior)
    click(owner, "Pause")
    owner.get_by_role("button", name="Resume", exact=True).wait_for()
    collect(403)
    click(owner, "Resume")
    owner.get_by_role("button", name="Pause", exact=True).wait_for()
    try:
        attest(prior)
    except grant_history.GrantMismatch:
        pass
    else:
        raise RuntimeError("previous grant survived console pause")
    renewed, tags = window()
    require(renewed == grant, "console resumed another enrollment")
    current = attest(tags)
    inbox = lab.root / "console-inbox"
    state = lab.root / "console-state"
    inbox.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    auth, pin = lab.root / "console-auth", lab.root / "console-pin"
    write_private(auth, token.encode())
    write_private(pin, public)
    write_private(inbox / "00000001.json", packet)
    write_private(inbox / "00000001.sig", signature)
    with httpx.Client(base_url=lab.api, verify=ssl.create_default_context(cafile=str(lab.ca)),
                      trust_env=False, timeout=10) as client:
        receipt = signed_queue.step(client, binding, auth, pin, inbox, state)
        require(receipt == dict(sequence=1, state="accepted"), "console grant delivery")
    auth.unlink()
    owner.once("dialog", lambda dialog: dialog.accept())
    click(owner, "Revoke")
    expect(owner.locator("#plan")).to_be_visible()
    collect(403)
    manifest = queue_custody.attest(binding, producer, [(packet, signature)])

    def history(document):
        return observer.public_key().public_bytes_raw(), [document], digest([document])

    try:
        queue_custody.seal(cfg, binding, public, manifest, state, custodian, grants=history(original))
    except grant_history.GrantMismatch:
        pass
    else:
        raise RuntimeError("interrupted grant accepted as continuous")
    grants = history(current)
    sealed = queue_custody.seal(cfg, binding, public, manifest, state, custodian, grants=grants)
    archive = (binding, public, custodian.public_key().public_bytes_raw(), sealed, digest(sealed))

    def after_restart():
        restored = load(lab.path)
        with txn(restored, tenant, False) as db:
            head = verify(db, restored, tenant)
            grant_history.owner_withdrawal(db, tenant, plan)
            require(db.execute("SELECT state FROM plan WHERE id=?", (plan,)).fetchone()[0] == "revoked",
                    "console withdrawal lost")
        rows = queue_custody.confirm(restored, *archive, ledger_head=head, grants=grants)
        require(len(rows) == 1, "missing console delivery")
        return dict(paused=403, revoked=403, prior_attestation_blocked=True, prior_seal_blocked=True,
                    matched_grants=sealed["body"]["grant_history"]["matched_grants"],
                    recovered_reports=len(rows))

    return after_restart


def exercise(lab, credentials, kc, plan, financial):
    from cyberengine.stakeholders import latest
    from cyberengine.store import load, txn, verify
    from scripts.desk_lab import request, server

    with sync_playwright() as p:
        browser = browser_for(p, lab)
        try:
            admin = login(browser, lab, kc, "admin", credentials, True)
            require(post(admin, "overview", "harbor", {})[0] == 403, "admin data boundary")
            require(post(admin, "stakeholder-status", "summit", {})[0] == 403, "tenant boundary")
            admin.locator('#invite-0 input[value="7"]').check()
            click(admin, "Invite")
            expect(admin.locator("section").first).to_contain_text("invited")
            owner = login(browser, lab, kc, "owner", credentials)
            csrf = owner.evaluate("""async ()=>(await fetch('/desk',{method:'POST',
                headers:{'Content-Type':'application/json'},body:'{}'})).status""")
            require(csrf == 403, "missing CSRF token")
            code, r = post(owner, "overview", "harbor", {})
            require(code == 200, "owner overview")
            doc = r["data"]
            require(
                doc["summary"]["score"] is not None
                and doc["benchmark"]["size"] == 24
                and len(doc["domains"]) == 16
                and len(doc["references"]) == 4,
                "scope",
            )
            click(owner, "Portfolio")
            expect(owner.locator("tbody tr")).to_have_count(2)
            expect(owner.locator("tbody tr").last).to_contain_text("disabled")
            click(owner, "Access")
            click(owner, "Approve")
            expect(owner.locator("section").first).to_contain_text("approved")
            member = login(browser, lab, kc, "member-1", credentials)
            click(member, "Accept")
            expect(member.locator("section").first).to_contain_text("active")
            click(member, "Assigned")
            expect(member.locator("section h2")).to_have_text("Identity and access")
            require(post(member, "overview", "harbor", {})[0] == 403, "member data boundary")
            admin.once("dialog", lambda dialog: dialog.accept())
            with admin.expect_response(lambda r: r.url == lab.api + "/desk") as rejected:
                click(admin, "Withdraw")
            require(rejected.value.status == 409, "stale invitation")
            # The nomination tag is stale after approval and acceptance.
            expect(admin.locator("#status")).to_contain_text("changed")
            click(admin, "Refresh")
            admin.once("dialog", lambda dialog: dialog.accept())
            click(admin, "Withdraw")
            expect(admin.locator("section").first).to_contain_text("revoked")
            require(post(member, "capability-board", "harbor", {})[0] == 403, "withdrawal")
            click(owner, "Impact")
            click(owner, "Save scenario")
            expect(owner.locator("#screen")).to_contain_text("$500.00")
            click(owner, "Controls")
            expect(owner.locator("details")).to_have_count(4)
            owner.locator("#org").select_option("summit")
            expect(owner.locator("#screen")).to_contain_text("disabled")
            click(owner, "Financial services")
            expect(owner.locator("#screen")).to_contain_text("CBN CSAT")
            expect(owner.locator("#screen")).to_contain_text("New evidence required")
            require(post(member, "fs-status", "harbor", {})[0] == 403, "member financial boundary")
            click(owner, "Français")
            expect(owner.locator("#screen")).to_contain_text("Rapprochement des écritures")
            click(owner, "Português")
            expect(owner.locator("#screen")).to_contain_text("Reconciliação de lançamentos")
            require(owner.pdf().startswith(b"%PDF"), "financial draft")
            click(owner, "English")
            expect(owner.locator("#screen")).to_contain_text("Posting comparison")
            click(owner, "Scope")
            owner.locator('input[value="access-policy|app"]').check()
            click(owner, "Authorize plan")
            confirm_grants = grant_continuity(lab, owner)
            owner.locator("#org").select_option("harbor")
            expect(owner.locator("#screen")).to_contain_text("Security posture")
            analyst = login(browser, lab, kc, "analyst", credentials)
            reviewer = login(browser, lab, kc, "reviewer", credentials)

            from scripts.financial_lab import correct, call as financial_call
            from scripts.financial_lab import enrollment, window, sign
            settings, keys = enrollment("SN")
            ref = financial_call(lab, "harbor", "owner", "plan", settings)["enrollment"]
            pending = window(ref, keys, now(), "SN")
            pending["assurance"]["external"]["commission_at"] = None
            financial_call(lab, "harbor", "database", "batch", sign(pending, keys))
            click(owner, "Financial services")
            expect(owner.locator("#screen")).to_contain_text("Delivery gaps across windows")
            expect(owner.locator("#screen")).to_contain_text("1.1 · External test · Banking commission · Pending")
            owner.once("dialog", lambda dialog: dialog.accept())
            click(owner, "Revoke financial mandate")
            expect(owner.locator("#screen")).to_contain_text("No active financial mandate")
            expect(owner.locator("#screen")).not_to_contain_text("Banking commission")
            click(owner, "Overview")
            expect(owner.locator("h1")).to_have_text("Security posture")
            correct(lab, *financial)
            reviewer.locator("#org").select_option("summit")
            expect(reviewer.locator("h1")).to_have_text("Security posture")
            click(reviewer, "Financial services")
            expect(reviewer.locator("#screen")).to_contain_text("Awaiting independent review")
            reviewer.once("dialog", lambda dialog: dialog.accept())
            click(reviewer, "Verify financial evidence")
            expect(reviewer.locator("#screen")).to_contain_text("Retest verified")
            owner.locator("#org").select_option("summit")
            expect(owner.locator("h1")).to_have_text("Security posture")
            click(owner, "Financial services")
            owner.once("dialog", lambda dialog: dialog.accept())
            click(owner, "Close financial window")
            expect(owner.locator("#screen")).to_contain_text("Closed")
            for actor in [reviewer, owner]:
                actor.locator("#org").select_option("harbor")
                expect(actor.locator("h1")).to_have_text("Security posture")
            click(reviewer, "AI agents")
            expect(reviewer.locator("#screen")).to_contain_text("prior observations pending")
            expect(reviewer.get_by_text("Approve local reads")).to_have_count(0)
            reviewer.once("dialog", lambda dialog: dialog.accept())
            click(reviewer, "Acknowledge observation")
            expect(reviewer.locator("#screen")).to_contain_text("awaiting review")
            expect(reviewer.locator("#screen section > .scroll tbody tr")).to_have_count(16)
            reviewer.locator("#screen summary").click()
            expect(reviewer.locator("#screen details")).to_contain_text("Observed tool manifest")
            reviewer.once("dialog", lambda dialog: dialog.accept())
            click(reviewer, "Approve local reads")
            expect(reviewer.locator("#screen")).to_contain_text("Local reads allowed")
            approved = request(lab, "analyst", "agent-status")[0]
            read = {key: approved[key] for key in ("asset", "enrollment", "observation", "approval")}
            receipt = request(lab, "analyst", "agent-read", dict(read, tool="case-counts"))
            require(receipt["remaining"] == 2 and receipt["counts"], "local summary")
            click(owner, "AI agents")
            expect(owner.locator("#screen")).to_contain_text("Local reads allowed")
            owner.once("dialog", lambda dialog: dialog.accept())
            click(owner, "Revoke enrollment")
            expect(owner.locator("#screen")).to_contain_text("revoked")
            require(post(member, "agent-status", "harbor", {})[0] == 403, "agent view scope")
            require(not request(lab, "analyst", "agent-status")[0]["allowed"], "revocation")

            def decision(page, action, expected):
                click(page, "Risks")
                item = page.locator("details").filter(has_text="Access policy decision")
                item.locator("summary").click()
                if action == "Close case":
                    page.once("dialog", lambda dialog: dialog.accept())
                item.get_by_role("button", name=action, exact=True).click()
                if expected:
                    expect(item).to_contain_text(expected)
                else:
                    expect(item).not_to_contain_text("verified · Due")
                    expect(item.locator("summary")).to_contain_text("pass")

            decision(analyst, "Acknowledge", "acknowledged")
            request(
                lab,
                "identity",
                "assessment-report",
                dict(
                    enrollment=plan,
                    control="access-policy",
                    asset="app",
                    observed_at=now()-1,
                    result="pass",
                ),
            )

            def resolved():
                status = request(lab, "reviewer", "assessment-status")
                return any(
                    x["control"] == "access-policy" and x["result"] == "pass"
                    for x in status["results"]
                )

            wait(resolved, "corrective observation", 15)
            decision(reviewer, "Verify evidence", "verified")
            # A different passing report arrives during owner review. The
            # previously verified evidence must be unusable even before a tick.
            def policy():
                controls=post(owner, "overview", "harbor", {})[1]["data"]["controls"]
                return next(i for i in controls if i["control"]=="access-policy")

            prior=policy()
            require(prior["state"]=="verified", "missing first verification")
            replacement=now()
            request(lab, "identity", "assessment-report", dict(
                enrollment=plan,control="access-policy",asset="app",observed_at=replacement,result="pass"))
            stale=dict(enrollment=plan,case=prior["case"],action="close",evidence=prior["evidence"])
            denied=post(owner, "work", "harbor", stale)[0]
            require(denied==409, "superseded closure accepted")

            def renewed():
                item=policy()
                return (item["observed_at"]==replacement and item["result"]=="pass"
                        and item["state"]=="acknowledged" and item["case"]==prior["case"]
                        and item["evidence"]!=prior["evidence"] and item["report_ref"]!=prior["report_ref"])

            wait(renewed, "replacement needs review", 15)
            require(post(owner, "work", "harbor", stale)[0]==409, "old evidence still closes case")
            click(reviewer, "Overview")
            decision(reviewer, "Verify evidence", "verified")
            decision(owner, "Close case", None)
            require(
                all(
                    i["control"] != "access-policy" or not i["case"]
                    for i in request(lab, "owner", "assessment-overview")["checks"]
                ),
                "case remains open",
            )

            def ready_report():
                doc = post(owner, "overview", "harbor", {})[1]["data"]
                return doc["report"] and doc["report"]["generation"] == doc["generation"]

            wait(ready_report, "current summary", 15)
            click(owner, "Report")
            expect(owner.locator("#screen")).to_contain_text("Audit receipt")
            require(owner.pdf().startswith(b"%PDF"), "print")
            details = post(owner, "overview", "harbor", {})[1]["data"]
            require(
                details["scenario"]["estimate"]["net_benefit_usd"] == 500
                and len(details["trend"]) >= 2
                and details["report"]["receipt"],
                "accountability",
            )
            require(
                post(owner, "portfolio", "harbor", {})[1]["data"]["tenant"] == "harbor", "portfolio"
            )
            click(owner, "Overview")
            expect(owner.locator("h1")).to_have_text("Security posture")
            owner.set_viewport_size({"width": 390, "height": 820})
            require(
                owner.evaluate("document.documentElement.scrollWidth<=innerWidth"), "narrow layout"
            )
            click(owner, "Sign out")
            expect(owner.locator('a[href="/login"]')).to_be_visible()
            require(post(owner, "overview", "harbor", {})[0] == 401, "logout")
            lab.stop("desk")
            server(lab)
            restart = post(reviewer, "overview", "harbor", {})[0]
            require(restart == 401, "restart did not invalidate browser session")
            require(request(lab, "analyst", "agent-status")[0]["state"] == "revoked",
                    "agent enrollment revived after restart")
            from cyberengine.stage import issue
            stale_read = lab.client.post(lab.api + "/v1/harbor/agent-read",
                headers={"Authorization": "Bearer " + issue(lab.path, "harbor", "analyst")},
                json=dict(read, tool="case-counts"))
            require(stale_read.status_code == 403 and "data" not in stale_read.json(), "stale agent read")
            fs = financial_call(lab, "summit", "reviewer", "status")
            require(fs["outstanding"] == 0 and fs["latest"]["state"] == "closed"
                    and fs["latest"]["original"]["payments"] == "fail" and len(fs["csat_draft"]) == 5
                    and fs["release"] == "held" and not fs["submitted"], "financial restart")
            cfg = load(lab.path)
            with txn(cfg, "harbor", False) as db:
                verify(db, cfg, "harbor")
                report = latest(db, "board_report")[plan]
                scenario = latest(db, "loss_model")[plan]
                require(
                    report["tag"] == details["report"]["receipt"]
                    and scenario["tag"] == details["scenario"]["tag"],
                    "restart receipts",
                )
            require(
                request(lab, "owner", "assessment-status")["enrollment"] == plan, "enrollment recovery"
            )
            return dict(
                financial=dict(country=fs["country"], domains=len(fs["csat_draft"]), languages=3,
                               gap_visible_then_revoked="SN", restart=fs["latest"]["state"], submitted=fs["submitted"], member_denied=403),
                restart_session=restart,
                receipts_recovered=2,
                grant_continuity=confirm_grants(),
                scope="isolated synthetic browser",
                identity="Keycloak 26.4.7",
                second_factor="TOTP",
                invalid_code=401,
                csrf=csrf,
                agent_review=dict(prior_gap_acknowledged=True,synthetic=True, controls=16, replay="duplicate", local_reads=1,
                                  revoked=True, restart_denial=403, member_denial=403, external_execution=False),
                accounts=5,
                tenant_denial=403,
                member_denial=403,
                withdrawal=403,
                stale_withdrawal=409,
                logout=401,
                packages=len(doc["references"]),
                capabilities=len(doc["domains"]),
                checks=len(doc["controls"]),
                coverage=doc["summary"]["coverage"],
                score=doc["summary"]["score"],
                synthetic_peers=doc["benchmark"]["size"],
                case="verified then closed",
                stale_closure=denied,
                replacement_reverified=True,
                report_printed=True,
                scenario_net_usd=details["scenario"]["estimate"]["net_benefit_usd"],
                production="held",
                customer_acceptance="pending",
            )
        finally:
            browser.close()
