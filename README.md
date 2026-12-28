# Cyber Engine · Continuous Cybersecurity Risk and Assurance

An Apache-2.0 defensive security service for isolated local staging. The project connects inventory, identity, runtime, storage and network events to scoped investigations, approval decisions and recovery evidence. All data used in the included exercise is synthetic or derived from local test files and package metadata. Production and customer acceptance are pending.

## Risk and assurance console

Use the [console guide](ops/assurance.md) for the local browser workflow. Review evidence coverage, five weighted dimensions, a scoped risk register, trends, four selected framework mappings and stakeholder assignments. Model an outage, compare with a synthetic peer group and print an executive report. A local advisory model suggests a review path. The risk owner retains control of scope and closure.

After preparing the isolated Keycloak distribution, run `make desk-demo` for interactive staging or `make desk` for the automated Chromium exercise. This is an optional local console. No hosted service, real accounts or customer data are required.

## Financial services

Run `make financial` for two synthetic tenants with Ghana and Senegal mandates followed by Nigerian bank and payment provider mandates. The [offline review](ops/financial-services.md#review-after-withdrawal) verifies historical corrections after withdrawal. Open **Financial services** in the Summit console for a Nigerian evidence review. The [financial services guide](ops/financial-services.md) covers signed inputs, regional calendars, separate reviewer and owner decisions, and the held release handoff. No live financial systems or actual customer data are supported.

## AI agent assurance

Open **AI agents** in the local console to review a synthetic OpenClaw clearance extract, compare artifact and MCP tool fingerprints, and inspect completed guardrail and usage evidence. A separate reviewer must authorize each new observation before an analyst can use the bounded count endpoint. Owners can revoke enrollment. No agent, skill, model or external service is invoked by this workflow.

See the [operator guide and source mapping](ops/agent-assurance.md) for signed file intake, tool limits and evidence freshness. Owners can [require an independent outcome witness](ops/agent-assurance.md#independent-model-review) for a public channel. Run `python -m scripts.model_review` to try the four-window synthetic HTTPS exercise. The 16 baseline agent checks and 10 optional checks are separate from the platform's 16 capabilities and 23 recurring checks.

## Stakeholder onboarding

Use the [onboarding and review guide](ops/stakeholders.md) with a fresh synthetic lab. A tenant administrator proposes a limited, time-bound view. An independent owner approves the scope and the member accepts it with a fresh session. The capability board separates local test records from outstanding acceptance work. The lab has no customer enrollment or external invitation service.

Before reusing an older local store, review the [workflow integrity stop](ops/runbook.md#workflow-integrity-stop). Databases containing approvals without an authenticated workflow history require quarantine. Use a fresh synthetic store for these staging exercises.

## Production release hold

Run `make release-review` for the offline inventory check. Run `make production-check` to test the release block. It must return a nonzero exit status. The [review guide](ops/release-hold.md) covers the two-person local review, invalidation, audit history and independent acceptance requirements. No local decision can approve production.

## MITRE alignment and exercise review

[Alignment and evidence guide](ops/mitre.md) · [Navigator layer](evidence/enterprise.layer.json) · [Framework exercise](evidence/frameworks.json) · [Rule engine regression](evidence/mitre.json)

The crosswalk references 32 Enterprise, seven Mobile and 12 ICS ATT&CK IDs, ten ATLAS IDs and 55 D3FEND candidates. It does not establish effectiveness or compliance. A local pySigma and YARA-X producer can flag a reported ARTEX-related header for review. Reviewers can compare selected techniques from completed exercises with tenant evidence. No offensive platform runs or receives credentials.

## Real services in isolated staging

[Reproduction guide and integration limits](ops/services.md) · [Service evidence](evidence/services.json) · [Kubernetes evidence](evidence/cluster.json) · [Provider evidence](evidence/providers.json)

Run `make full` on a provisioned disposable host for the base suite, detection tests and four real-service drills. The main drill connects a scoped NetBox site and Keycloak client to the API, exercises Coraza and OPA, sends a minimized receipt through Kafka and Temporal, and checks delivery, search, row security, monitoring and restore. The [standalone audit drill](ops/services.md#kubernetes-audit-exercise-on-a-smaller-host) checks two local Kubernetes denials through Falco audit files and recovers one signed batch per tenant after API interruption. The provider drill reads synthetic records from Wazuh Indexer, MISP Core with MISP Modules, OpenCTI and the Velero CLI on a disposable Kubernetes API server. A dedicated Wazuh Indexer exercises mutual TLS, tenant-specific document reads, restart and role withdrawal. The OpenCTI drill checks the same indicator across separate restarts of the GraphQL application and its TLS-protected Indexer. Both drills restrict evidence reads to one synthetic document and its permitted fields, then verify role withdrawal. MISP checks private attributes in two synthetic organizations, verifies withdrawals after reopening MariaDB with a fresh Redis cache and repeats its offline import after a Modules restart. All four provider paths compare the signed delivery archive and the scheduled assessment at [one tenant checkpoint](ops/signed-queue.md#match-deliveries-to-scheduled-assessments). The Velero drill checks two namespace readers across two API and etcd restarts. It rejects a changed revision and a same-name replacement, then checks that withdrawal persists. The restore outcome remains unknown. The [resilience drill](ops/resilience.md) measures PostgreSQL standby promotion, Kafka leader loss, pinned Keycloak collector rollover and local source-health monitoring. [Results](evidence/resilience.json) cover a single disposable host. Nothing contacts customer systems. A passing exercise keeps the release hold in place.

## Autonomous customer assessments

[Assessment guide and enrollment workflow](ops/assessments.md) · [Policy catalog](ops/policies.yaml) · [Regression results](evidence/regression.txt)

Owners can enroll specific assets for 23 recurring checks. Read the [enrollment upgrade instructions](ops/assessments.md#checking-enrollment-integrity) before reusing a lab with existing plans. Nineteen use existing security or inventory reports and four monitor evidence freshness. The service opens review cases, records follow-up evidence and pauses on scope changes. For report checks, a newer pass requires fresh verification before an open case can close. The worker records an intervening unknown result separately before evaluating recovery. No customer network is contacted. The scheduler runs with the service and defaults to disabled until enrollment.

All 19 completed-report formats support a detached signature. The [file producer upgrade](ops/assessments.md#upgrading-a-file-producer) requires an explicit enrollment even for plain files. Old files without that binding must stay out of new assessments.

The [signed queue](ops/signed-queue.md) supports ordered delivery and receipt recovery for 19 completed-report formats. The [local publisher](ops/signed-queue.md#stage-the-next-signed-report) stages signed files without replacing existing entries. A damaged receipt journal stops its own relay. The [offline restore drill](ops/signed-queue.md#recovering-both-stores-after-withdrawal) checks both stores after withdrawal without restarting collection. Older journals require [verified recovery](ops/signed-queue.md#if-the-relay-stops-after-a-journal-change) before resuming.

The [signed intake and dashboard guide](ops/posture.md) covers eight additional extract formats, including cloud, dependency, container and case-management reports. These are local file adapters. A tenant can review failed checks, evidence gaps, outstanding fixes and the last 12 evaluations. The interactive offline dashboard contains no credentials, external resources or network actions.

## Measurement integrity

The [paced ingestion exercise](evidence/stream.json) compares [signed collector manifests](ops/runbook.md#reconcile-a-stopped-passive-collector) with ordered API receipts and checks exact per-tenant event sets across two clean restarts and a forced API stop. [Timing evidence](ops/runbook.md#measure-delivery-across-restarts) separates request duration from delays while a sender waits for the service to restart. Read the [retention upgrade boundary](ops/runbook.md#event-retention-and-recovery) before opening a previously pruned lab. The [inventory](evidence/checkpoint.json) binds tracked inputs and evidence files. Run `python3 -m scripts.checkpoint` from the published Git checkout. See [provenance and limitations](ops/provenance.md).

## Start with a reproducible exercise

Use Linux, CPython 3.12 and Node.js 20 or later for the retained offline report test. Install the dependencies from a trusted index or an approved offline wheelhouse. Versions reflect the measured build environment. Run from the repository root.

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt
make verify
```

The exercise starts two local HTTPS listeners on ephemeral ports and disposes of the working directory when finished. It creates two synthetic tenants and a test issuer, delivers source records, detects a real change to a temporary file, checks tenant isolation, matches the four correlation rules, rehearses an approved local action, retries it, restores the case store into quarantine and reconciles a synthetic application backup. A failed check exits nonzero. No customer or external provider connection is required.

## Explore the service

Create a new private directory outside the checkout. Keep the process on its loopback listener. The test issuer must never be deployed.

```sh
umask 077
export LAB="$(mktemp -d)/stage"
python3 -m cyberengine.stage init "$LAB"
python3 -m cyberengine.stage token "$LAB" --subject analyst --out "$LAB/view.token"
python3 -m cyberengine.stage token "$LAB" --subject gateway --out "$LAB/feed.token"
python3 -m cyberengine.stage serve "$LAB" &
SERVER=$!
sleep 2
python3 -m scripts.client "$LAB" "$LAB/view.token" readiness
python3 -c 'import time,json,uuid; print(json.dumps({"events":[{"schema_version":"1.0","uid":uuid.uuid4().hex+uuid.uuid4().hex,"at":int(time.time()),"asset":"app","kind":"edge_alert"}]}))' | python3 -m scripts.client "$LAB" "$LAB/feed.token" events
python3 -m scripts.client "$LAB" "$LAB/view.token" cases
python3 -m scripts.client "$LAB" "$LAB/view.token" source-health
kill "$SERVER"
wait "$SERVER"
```

The human token lasts ten minutes and includes a simulated authentication claim. The default tenant is harbor. Supply `--tenant summit` when issuing and using a token for the second tenant. For the rest of the commands see [the API schema](ops/openapi.json) and [operator notes](ops/runbook.md). Each access response contains the tenant and a receipt tag. Never paste a token into a public issue.

## Evidence and scope

- [32 acceptance items](evidence/acceptance.csv) pair each scoped test with its remaining work. [Original backlog](pilot-backlog.csv) and [MITRE crosswalk](control-map.csv) preserve the design inputs.
- [16 capabilities](ops/capabilities.txt) distinguish implemented paths from vendor integrations. [Regression evidence](evidence/regression.txt) and [HTTPS drill](evidence/loopback.json) describe a measured run. Regenerate the offline report with `python3 -m scripts.scorecard /tmp/scorecard.html`.
- [Security limitations](SECURITY.md), [component provenance](ops/provenance.md), [CycloneDX dependency inventory](ops/sbom.json) and [license](LICENSE).
- The [original offline report](legacy/examples/clinic.html) is a standalone exercise. Its checklist does not write to the service. The service retains individual event cases when it also records a paired hypothesis, so counts differ.
- The application uses FastAPI, local SQLite and a Python policy implementation. The default HTTPS exercise uses a policy test double. The separate service suite launches real OPA and other upstream processes. Wazuh agent and manager delivery, feed governance and controller-driven Velero restores remain unverified. No container deployment, billable runner or public service is created.

## Contributing

Keep changes defensive and synthetic. Include a positive and negative example for every connector and check tenant boundaries in regression. Run tests locally. The repository contains no auto-deploy workflow.
