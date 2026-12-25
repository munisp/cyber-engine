# Stakeholder onboarding and capability review

This procedure is for the isolated lab. Do not add real organizations, addresses or user credentials. The lab uses a synthetic issuer and simulated MFA. No registration email is sent. An invitation is a record in the tenant database. Each stakeholder can view only assigned capability summaries. A separate specialist account is required for operational work.

## Who does what

| Role | Responsibility | Access limit |
|---|---|---|
| Administrator | Nominate a registered identity, select capability numbers and expiry, revoke access | Cannot approve an invitation |
| Tenant owner | Confirm business need and scope, approve or revoke an invitation, submit retests | Cannot verify their own submission |
| Stakeholder | Inspect their assignment, accept or decline it, read scoped summaries | Cannot read events, cases, evidence, the full register or other assignments |
| Reviewer | Independently check local test evidence and confirm a pending retest | Cannot grant production acceptance |
| Analyst | Investigate incidents and request action | Separate from stakeholder access |
| Custodian | Inspect audit integrity and protected evidence | Uses a dedicated account |
| Collector and worker | Supply bound telemetry or perform permitted local workflow steps | Cannot nominate or approve a person |

Identify the responsible sponsor, operations team, security reviewer, continuity lead and data owner before an engagement. Assign the smallest required view. For example, an identity lead can review capability 7, a recovery lead 15 and an executive sponsor 16. A capability assignment never enrolls an asset, changes a customer system or starts collection.

## Rehearse an invitation

Start a fresh lab and its HTTPS server with the [README instructions](../README.md). The staging initializer pre-registers member-1 through member-4 in each tenant. Use separate sessions for each actor. The commands below combine them only for the synthetic demonstration. Tokens last ten minutes and should remain in the protected lab directory. The example assumes the default harbor tenant and a new directory. Use a fresh token filename on every reissue.

1. As the administrator, inspect the register and nominate a member for Identity and Governance. The first invitation has no previous tag.

```sh
umask 077
python3 -m cyberengine.stage token "$LAB" --subject admin --out "$LAB/admin.token"
python3 -m scripts.client "$LAB" "$LAB/admin.token" stakeholder-status
python3 -c 'import json,time; print(json.dumps(dict(subject="harbor-member-1",capabilities=[7,16],expires=int(time.time())+600)))' |
  python3 -m scripts.client "$LAB" "$LAB/admin.token" stakeholder-invite
```

2. As the tenant owner, check the sponsor, requested scope and expiry in `stakeholder-status`. Use the tag from that subject's row. The small helper below reads the latest matching status, verifies its scope and constructs a decision. It never reads an invitation from a different tenant.

```sh
member_decision() {
  python3 -m scripts.client "$LAB" "$1" stakeholder-status |
    python3 -c 'import json,sys
doc=json.load(sys.stdin)
row,=[v for v in doc["data"] if v["subject"]=="harbor-member-1"]
if doc["tenant"]!="harbor" or row["capabilities"]!=[7,16] or row["state"]!=sys.argv[1]:
    raise SystemExit("Assignment changed")
print(json.dumps(dict(subject=row["subject"],action=sys.argv[2],previous=row["tag"])))' "$2" "$3" |
    python3 -m scripts.client "$LAB" "$1" stakeholder-decision
}
python3 -m cyberengine.stage token "$LAB" --subject owner --out "$LAB/owner.token"
python3 -m scripts.client "$LAB" "$LAB/owner.token" stakeholder-status
member_decision "$LAB/owner.token" invited approve
```

3. As the member, start a fresh session **after** approval. The local issuer binds the session to the specific approval. Check the scope before accepting. Use `decline` instead of `accept` to refuse.

```sh
python3 -m cyberengine.stage token "$LAB" --subject member-1 --out "$LAB/member.token"
python3 -m scripts.client "$LAB" "$LAB/member.token" stakeholder-status
member_decision "$LAB/member.token" approved accept
python3 -m scripts.client "$LAB" "$LAB/member.token" capability-board |
  python3 -m scripts.stakeholder_view "$LAB/summary.html"
```

4. The owner or administrator revokes access. The final read must return HTTP 403. Expiry and scope changes also invalidate the view. Revocation cannot recall exported copies.

```sh
member_decision "$LAB/admin.token" active revoke
python3 -m scripts.client "$LAB" "$LAB/member.token" capability-board
```

For a new invitation after decline, revocation, scope change or expiry, include the last status tag as `previous`. The member needs a new session after the next approval. Only one grant can be current for each alias. The service rejects concurrent decisions against a stale tag. No grant lasts more than 24 hours or exceeds the relevant account lifetimes.

## Review a local retest

1. An owner reads `gaps` to obtain the task ID, scoped test, required evidence digest and last tag. The register has 32 entries, each assigned a primary capability in `cyberengine/stakeholders.py`. A primary assignment identifies responsibility. Several controls may rely on the same service.
2. The owner posts `gap` with the task, severity, in-scope owner group, future due time, state `retest`, the returned test as `retest`, the required digest as `evidence` and the prior tag as `previous` when present.
3. A different reviewer inspects the identified test and remaining acceptance condition. If satisfied, the reviewer sends the same fields with state `verified_local` and the owner's submission tag as `previous`. A mismatched test, changed deadline, stale receipt or unrelated event cannot verify the task.
4. To reopen work, the owner sends state `open` with the latest tag and no evidence. Scope and checkpoint changes supersede prior reviews. Retests expire after at most 24 hours. Production acceptance always remains pending.

The HTTPS exercise rehearses all roles automatically with synthetic accounts. A new tenant register starts open. The exercise proves the local workflow and cannot provide an independent human opinion. The board reads evidence from the bundled checkpoint. Run the offline inventory check on the exact source as well. Keep snapshots private.

## Upgrade and production boundary

Create fresh disposable lab state for this revision. Earlier unsealed task registers cannot support these reviews. The service preserves old records and fails closed on those views. Do not overwrite a database to migrate customer state. A production migration needs a reviewed evidence transfer and an independent anchor.

Before real onboarding, obtain signed scope, data handling terms and escalation contacts. Integrate the organization's identity provider, enforce real MFA, automate deprovisioning and review privileged roles independently. Prove availability, recovery, credential custody and provider isolation. Follow the [eight release conditions](release-hold.md). No action in this workflow can authorize a deployment.

For the separate browser exercise with a disposable Keycloak realm and application TOTP, follow the [console guide](assurance.md).
