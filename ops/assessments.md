# Customer assessment workflows

The assessment worker runs inside the isolated Cyber Engine service. It evaluates approved event records and existing reports. It has no network-target field, discovery plugin, device login, shell command, remote change hook or vendor credentials. No tenant is enrolled by default. All bindings in this release reference the two synthetic test organizations. Do not use customer data in the public examples.

## Tenant progress during a stalled write

The isolated `make custody` exercise holds Harbor's SQLite writer through a due
assessment. After a full poll interval it submits a signed unknown report for
Summit over local HTTPS. It requires Summit's first automatic assessment before
five seconds from Harbor's due time, with the writer still held. It then releases
the writer, checks Harbor's original failure, withdraws both enrollments and
checks both report references after shutdown. The recorded times measure the
start of submission and confirmation by the reader relative to Harbor's due
time. This two-tenant check gives no multi-host availability guarantee.

## Case evidence across recurring evaluations

An unchanged assessment can reuse its event only within the same enrollment, for the same control, asset, reason, observation time and report or passive reference. A second failure with a different report stays on the existing open case and gets a separate event. Missing evidence followed by a report of unknown status also gets a new event. Neither status qualifies for closure. Acknowledgment requires the latest evidence. Maintenance preserves the previous pointer while the evaluation is deferred.

The local provider and two-tenant custody drills replay each case from the signed scheduler history. They reconstruct the opening event, subsequent updates and final binding, then compare those records with the quarantined copy. The public counts distinguish report events, missing evidence, repeated references and passes before a case opened. The opening event counts once. Only subsequent changes count as scheduler updates.

For a withdrawn, single-binding exercise with one open case and no human decisions, add `--case-history` to the offline `scripts.restore_delivery` command. This additional check requires the dedicated scheduler history and complete retained evidence. It accepts initial gaps, fresh reports, stale reports and maintenance deferrals. It rejects other profiles, including previously coalesced adverse reports without separate event witnesses. Preserve those archives for separate review. Never backfill events from the current case pointer. A successful comparison confers no approval.

### Case evidence after a report expires

The reviewer merges signed report receipts and maintenance instructions with the
case events and scheduler evaluations in tenant ledger order. It checks the
evaluation against the oldest waiting adverse report or the latest applicable
report. A maintenance window must apply to that source before the evaluation.
During the window the last case and evidence pointers must stay unchanged.
A deferred result does not consume a waiting report.

When the age exceeds the control limit, even a passing source report yields
an unknown assessment. A transition from a fresh unknown to a stale unknown
requires a separate case event. Further reads of the same stale proof reuse
that event. The reviewer counts fresh report events, missing evidence and
stale events separately. For histories with stale or deferred evaluations it
also returns `stale_events`, `stale_evaluations` and `deferred_evaluations`.
The source verdict remains part of the delivery history.

In the separate aging exercise in `make custody`, each synthetic tenant sends
one signed observation over loopback HTTPS. One producer reports a pass and
the other reports a failure. Both observations are already stale. The scheduler
evaluates each again during maintenance. After withdrawal and shutdown, the
drill compares each open case with a restore from an encrypted snapshot and
a signed delivery archive. A match grants no permission to resume or close a case.

## Reconcile maintenance after recovery

An administrator submits a scoped source and expiry in the maintenance body without query parameters. Each successful instruction retains those two fields in the tenant database, keyed by the authenticated API receipt. An earlier expiry replaces a longer window. The signed history, current source state and instruction commit together. Full verification and source operations check every retained instruction against the request and response digest, including after the audit prefix has been cached.

Reviewers replay instructions for the selected source in ledger order. At each scheduled evaluation, the most recent preceding instruction must expire strictly after the evaluation time for a deferral to count. A later instruction cannot justify a prior deferral. Deferred evidence stays queued. The report reviewer also checks the exact aggregate summary on every reference, including stale observations. A stale result remains unknown. Passive receipts cannot carry report summaries.

Preserve older archives separately. Disposable databases with earlier maintenance receipts but no corresponding history cannot prove which source was deferred. Verification stops there. Do not infer those instructions from the latest health row, re-sign old records or grant credit. Use fresh isolated fixtures for a new exercise. Keep the original pinned head for independent review.

## Exercise the complete path

Run `make verify` using the environment described in the README. The HTTPS exercise enrolls one tenant, verifies detached signatures on all nineteen synthetic reports, including eight extract formats, and checks four telemetry streams. Only the access policy arrives before the first scheduled evaluation. The other 18 bindings for signed reports must each open a distinct missing-evidence case. The lab waits for those cases before uploading the remaining reports. It checks the original case IDs, report references and evidence transitions. The eight late passes still require human review. The lab then submits an unknown result followed by a pass, and checks that the gap has its own assessment. After a reviewer verifies the pass, a replacement pass must block closure and require fresh review. The exercise then revokes the plan. It checks the other tenant remains disabled. Both listeners stop when the test ends. The controlled exercise is repeatable with `python3 -m scripts.exercise`.

## Operating model

1. A tenant owner chooses explicit pairs from `assessment-policies`. The owner sets one interval and an expiry. A plan cannot outlive the owner's configured access or exceed 30 days. Test identities expire after one day. The minimum interval is 60 seconds. Any change to scope or the policy bundle requires a new plan. One active or paused plan is allowed per tenant.
2. A local agent receives an already produced report for one asset and control. It checks its current source-specific grant before opening its one configured input. It forwards the enrollment, control ID, asset alias, original observation time and a constrained result. The eight extract profiles also forward a binding-specific fingerprint, coverage and aggregate counts. Raw reports stay local. Report producers must bind one authoritative source per pair. There is no device identity attestation in this staging release.
3. The service rechecks the enrollment and registered source during ingestion. An identical observation at the same time is idempotent. Each new observation has a journal entry bound to the tenant audit chain. A conflicting or older record is rejected. A new report advances the next evaluation to within two seconds plus worker polling time. When several reports arrive between runs, the worker takes the oldest unevaluated failure or unknown per control and asset, then the latest report. Intermediate passes can be superseded. Each adverse report gets a separate signed result linked to its exact observation. Repeated verdicts may share a case event. While a newer report waits, the worker schedules another run in two seconds. Maintenance, status reads and interrupted transactions leave the cursor unchanged. The tenant journal retains each accepted observation. Full raw history belongs in the source system.
4. Each configured tenant polls independently one second after its previous cycle finishes. Each process allows one outstanding cycle per tenant. Threads and CPU remain shared, so saturation can still delay work. Normal shutdown drains active cycles. A due run, findings, alerts and audit receipt commit together. A competing worker rechecks the generation under a tenant-local write lock. An interrupted run remains due. Errors delay that tenant for two seconds, doubling to one minute until success. The event loop measures the delay with a monotonic clock. The health view gives an estimated wall-clock retry time. Recovery resumes overdue work without replaying every missed interval.
5. A first failure or unknown result opens an owned case. Further changes attach evidence to that case. Priority-one failures create a local duty inbox receipt. A fresh passing result is eligible for review. A reviewer verifies the bound evidence and a separate owner closes the case. A replacement report immediately blocks closure against the old evidence, even if both reports pass. After evaluation the reviewer must verify the new pass. A repeated poll of the same passing report preserves verification. Closure requires the matching verification record and its tenant audit receipt. Event freshness checks continue to use the live freshness window. No remediation is executed from a report.
6. An owner can pause, resume, request a run or revoke the enrollment. Pause blocks the relay, so restart the relay after resuming. Expiry and revocation stop new collection and assessment. Prior history remains visible to authorized reviewers. A new enrollment cannot reuse the previous report records. A maintenance window defers evaluation for its source only.

## When authorization changes during a run

A due worker checks the enrollment after taking the tenant write lock.
After it writes the final plan receipt, it checks the current in-memory
policy again before leaving the transaction. An expired plan, lost owner
access, changed scope, missing tenant, loss of isolated mode or a finish
time earlier than the evaluation time cancels the entire generation.
The original report, pending failure and last committed generation remain
available for review. No provisional case, event or receipt survives.

The worker rechecks the plan on the next attempt. Continued loss of
authority records the applicable stopped state. A valid plan can run
again when due after a temporary clock error. This check uses the policy
loaded by the process. It cannot detect an external policy change the
process has not received or guarantee the exact time of disk commit.

## Reviewing passive telemetry

The four reporting checks cover network, database, gateway and storage events already in the tenant store. A pass means recent activity was visible for the approved source and asset. It cannot establish complete delivery or the effectiveness of a security control.

For a pass, the worker records a `signal_ref` in the signed assessment and in any new case evidence. It covers the enrollment, control, source, asset and latest eligible event second. All records tied at that second contribute their ID, body digest, classified kind and receipt time in ID order. This avoids choosing a single arbitrary row when sources have one-second resolution. The API verifies the tenant ledger before using these records. The reference contains no event payload. Normal retention still applies. A historical receipt alone cannot reconstruct retired events.

A new event at that second or a later eligible second makes the current pass unknown until the next evaluation. The previous assessment stays in history. An older arrival outside this set does not change the latest activity check. These checks follow the enrolled interval and do not count toward the completed-report backlog. A changed pass on an open case requires fresh reviewer verification before the owner can close it. An unchanged pass in the same enrollment keeps its verification. After upgrading, a historical pass without a reference requires reevaluation. Where an open case is linked, verify the new proof.

Run `python -m scripts.source_recovery` for a loopback drill. The second tenant opens a missing-telemetry case, receives a synthetic event and verifies the pass. After the API restarts, a second event with the same timestamp must block the old review. The drill checks fresh verification, an unchanged repeat, separate owner closure and revocation. The other tenant's source integrity stop remains in force during this review.

Before either delivery the synthetic sender signs the two batch digests. Each request saves its own response tag. After revocation the lab stops the API, seals the tenant ledger with a separate temporary key and checks the manifest, ordered receipts and both retained batches. Both keys are local to one staging account. Independent custody remains pending.

For historical review, `scripts.passive_review.replay` takes an isolated configuration, a tuple of tenant, enrollment, heartbeat control and asset, and the trusted ledger head. It opens a read-only transaction and matches ingestion and assessment records in audit order. At each run it recomputes the reference from events already received at the latest eligible second. The first pass can therefore include one event while two later evaluations include both. A missing source record, changed head or different binding stops replay. Retired rows cannot be reconstructed. Maintenance deferrals are counted separately using the recorded reason. This check neither renews an enrollment nor changes any decision.

### Locating gaps after retention

For a read-only diagnostic in isolated staging, supply a private checkpoint and the separately pinned custodian public key and receipt digest. Use the same tenant policy that authorized the plan.

```sh
python -m scripts.passive_review "$CONFIG" "$TENANT" "$ENROLLMENT" "$CONTROL" "$ASSET" "$PUBLIC_KEY" "$RECEIPT" --expected "$PIN"
```

The command checks the signature, tenant, checkpoint policy and exact audit head. It checks that head again inside the replay transaction. It returns only counts and inclusive generation ranges. Exit 2 means some evaluations could not be verified. Exit 0 means the review accounted for each evaluation, including any unknown and deferred results. Treat other failures as unusable evidence. An empty history establishes no coverage.

A retired digest alone cannot identify an event's asset or historical source. The diagnostic conservatively marks non-maintenance evaluations in this tenant from ingestion until the corresponding retirement as unverified. Overlapping records keep the gap open until the last retires. A later identical delivery cannot repair prior evidence. Maintenance windows can still be checked against their own receipts. Outside those gaps the reviewer rebuilds all ties from retained records. A signed unknown is counted separately from an unverifiable evaluation.

Strict replay still requires complete source retention. The diagnostic does not retain extra payloads, grant access, reopen plans or authorize closure. Completed-report review also checks the collector role, assigned source, enrollment period and collector expiry at the observation receipt, including queued reports after withdrawal. This establishes local attribution under the recorded policy. Independent custody and provider acceptance remain pending.

## Recovering a backlog

Each active binding resumes from its most recent signed result with a report reference. The worker checks the tenant journal before each run. Its pending failure marker stays set until the newest failure has been evaluated. A stale report yields unknown and keeps the original reference. Status, overview and metrics withhold a control's earlier pass as soon as a replacement arrives, even when both reports say pass. The same applies when newer passive telemetry awaits evaluation. During source maintenance a previous pass becomes deferred. After a deferred run, another completed pass is required. An overdue evaluation blocks verification, owner closure and use of a pass in a program review. Requesting a run does not extend the last completed generation's cadence. The signed history remains unchanged. Reviewers must wait for the latest pass. Revocation or expiry stops the queue for that enrollment. Unprocessed reports remain historical and never transfer to another plan.

Check the assessment history against the source journal before relying on a recovery. The API history shows only the latest 50 runs. A continuous burst of adverse evidence can exceed the processing rate and delay urgent findings. Monitor lag and route urgent alerts through an independently supervised channel. The short [two-tenant restart drill](signed-queue.md) measures a finite backlog. It does not establish a sustained delivery target. Earlier labs may already have coalesced reports before the last signed result. Review those gaps offline and retain the original history. Upgrading cannot reconstruct missing evaluations.

## Reviewing a recovered backlog offline

In isolated staging, pause writes or use a consistent copy. For a drained signed queue, use the [combined review](signed-queue.md#match-deliveries-to-scheduled-assessments) to check both delivery and evaluation at the same audit head. For a ledger-only review, reconcile delivery receipts separately. Use a signed tenant receipt from `scripts.anchor`, its separately trusted public key and the independently retained receipt digest. The following example reviews one historical binding.

```sh
python3 -m scripts.review_backlog "$CONFIG" harbor "$PLAN" access-policy app \
    "$AUDIT_PUBLIC" "$RECEIPT" --expected "$RECEIPT_DIGEST"
```

A valid signature covering only a prefix is insufficient. The command requires the exact current head and stops with exit code 2 if confirmation or replay fails. Exit code 0 means the history could be reviewed, even if reports are still outstanding. The review opens a query-only transaction, verifies the tenant ledger and requires the original policy and scope. It reconstructs report availability in audit order and checks each assessment against the oldest outstanding failure or unknown. A pass may supersede an earlier pass. A stale report must yield unknown. Maintenance consumes nothing.

Add `--quality` to include `history.quality` at the same signed checkpoint. The default output is unchanged. The four categories that account for every delivered report are distinct references, superseded passes with no reference, outstanding adverse reports and a possible latest pass awaiting evaluation. Repeated references are counted separately. Maintenance leaves the queue unchanged.

The `outcomes` and `reasons` totals count scheduler runs. For example, a failed report first evaluated after expiry has one original failure, one distinct reference and one unknown outcome with reason `stale`. A second stale evaluation adds another unknown and a repeated reference. An evaluation before any report adds an unknown with reason `missing` and no reference. The last evaluation describes the historical decision. It may be absent and does not establish present freshness or approval.

The counts describe original reports, so a failure evaluated after its freshness window increments the failure count even though the recorded result must be unknown. Repeated evaluations do not increase counts. A positive `outstanding_adverse` count identifies unevaluated failures or gaps. A false `latest_referenced` means the newest report lacks a matching evaluation or no report exists. Neither field grants pass credit. Review any discrepancy against retained records. Never reactivate a withdrawn enrollment to clear its backlog.

Add `--paused` to inspect work that active-only gauges omit. It requires a paused enrollment whose scope and authorization are still current. The read-only transaction checks the signed audit head and replays the selected binding. `history.paused_queue` shows outstanding failure and unknown counts and whether the latest pass remains pending. `next_report` gives the oldest waiting adverse verdict, then a pending pass if no adverse verdict remains, or null when drained. This describes the source report. Freshness is evaluated again by the scheduler. Neither review option resumes a plan or authorizes collection. Use the default historical review after expiry or revocation.

The two-tenant `make custody` drill compares those counts and the next verdict at a signed checkpoint before and after guarded API startup. It also uses a locally signed checkpoint after withdrawal. It demonstrates consistency under one operator. Independent checkpoint custody and external review remain open.

## Checking enrollment integrity

The service binds the ordered plan register, including previous enrollments, to the tenant audit chain. Each entry covers the approving account, scope digest, original targets, start, expiry, cadence, next evaluation, state and generation. The API writes a new digest in the same transaction as enrollment, owner commands and newly accepted reports. The scheduler does so when it advances a generation or ends a plan. A duplicate submission leaves the plan unchanged.

A valid revocation denies grants with HTTP 403 and rejects reports for that enrollment with HTTP 404. A mismatch between stored plans and the authenticated history makes the affected assessment endpoints unavailable (HTTP 503). Treat this as an integrity incident. Stop local relays, preserve the database and audit checkpoint, and investigate the last trusted copy offline. The scheduler cannot commit a due evaluation over inconsistent history. Other tenants have separate stores. Verification scans the ledger and projections, so measure cost with representative history before considering sustained use.

## Evidence deadlines during a run

While holding the tenant write lock, the scheduler checks whether its chosen evidence can change before the final receipt. A report or heartbeat stays fresh through the exact maximum age. Maintenance ends at its stated deadline. A passive event with small positive clock skew can replace an older signal as soon as its timestamp becomes eligible.

If a boundary passes during recording, the worker rolls back the entire generation, including case updates and report cursors. The next attempt evaluates the original queue again. A failure that has aged out still receives its own **unknown** result with the original report reference before a newer pass can advance. A retry never refreshes the observation time.

## Checking assessment cases

When the scheduler records a linked case, it commits a digest of the tenant's assessment cases, control and asset bindings, and ordered reviews in the same transaction. Every accepted assessment case decision refreshes that digest. The case register includes the original event references, latest evidence link, priority, owner, deadlines, case state and verifier. It retains earlier cases even after a later case takes over the binding. Non-assessment incidents remain outside this digest.

Acknowledge or reopen a case with its latest linked evidence. A stale reference or a request to reopen a superseded case returns HTTP 409. Reopening clears the verifier. A new independent verification must precede closure. If a stored review, case or binding disagrees with its audit receipt, the integrity check runs before the decision and returns HTTP 503, even if the same decision would otherwise have been rejected as stale. Case reads, assessment grants, report intake and snapshots also stop for that tenant. A rollback vote remains available for an existing local workflow. Do not try to clear an integrity incident by editing the store.

The API and browser console recheck the current tenant membership after writing provisional receipts. A grant requires the current owner and approved scope at that check. Verification and closure require the same case evidence to still have a current pass. A conflict rolls back the review. Refresh the status and review the next completed evaluation before retrying. The final check precedes database commit and cannot guarantee freshness through response delivery.

**Existing lab upgrade.** Databases created before the plan receipts or the assessment case receipts may contain unwitnessed records. The service refuses to trust those rows automatically, even when all plans appear revoked. Preserve that lab and its audit material offline for review. Start an empty isolated lab and obtain fresh owner authorization and new producer reports. Keep prior unknowns and unresolved cases in the historical record. Never manufacture missing receipts or import a previous enrollment as active. Independent checkpoints remain necessary to detect rollback of an entire matching database.

## Upgrading a file producer

All 19 completed-report formats use the same six outer fields shown below. Both file relays now require the producer to include the exact enrollment. This changes the eleven formats that previously omitted it. The eight extract formats and ordered queue already require it. Four heartbeat checks remain derived from passive events only.

Stop the old writer and relay, preserve existing reports under the retention policy, and configure the producer for its approved binding. Obtain a newly produced report for the active enrollment. Never attach the current enrollment to an old report or re-sign it under a replacement grant. Treat missing evidence as unknown until a valid observation arrives.

The relay checks the grant again after projecting the report. Each relay verifies [request-specific confirmations](signed-queue.md#matching-a-live-response-to-its-request) before trusting grants or delivery receipts. It requires an unexpired grant and a matching tenant receipt with an audit reference and exactly one true flag (`accepted` or `duplicate`). If the response is lost or malformed, retry the same unchanged file while authorized. Use the [ordered queue](signed-queue.md) when delivery must survive a restart or a producer publishes multiple reports between polls.

## Collector authorization deadlines

The `expires` field from `assessment-grant` is the earliest of the enrollment deadline, the collector account deadline, the token expiry and the end of any previous issuer key overlap. This can be earlier than the owner's enrollment expiry. The server derives the limit from verified credentials and its local configuration. A grant describes the current binding only. Recheck it before reading an authorized export and before forwarding the projection.

The bearer API rechecks the subject, role, source and effective deadline after acquiring the tenant write lock and again before committing the receipt. Report delivery also requires a current enrollment at the final check. A denial rolls back the report, its provisional receipt and any scheduling change together. A valid owner may still revoke an expired plan before the worker retires it.

On expiration, stop the relay. Keep the signed packet, public key pin and reservation together. If the enrollment, producer key and approved scope remain unchanged, use a renewed local collector identity for the same binding and resume at the reserved sequence. If the enrollment changed, preserve the original for offline review and obtain newly authorized input. Never copy the old observation into a new enrollment.

Run `python -m scripts.source_recovery` in a disposable stage to exercise this sequence. Four synthetic exports use the Wazuh SCA, OpenCTI indicator, MISP attribute and Velero restore formats. The drill delays each HTTPS submission until the synthetic token expires, verifies the pending journal and empty server history, then resumes after two API restarts. After acceptance the drill temporarily removes a detached signature, substitutes a confirmation from a different queue and removes another confirmation. Three reservations remain pending. The drill restores the original signature, retries under fresh grants, reconciles all four receipts, checks the scheduler outcomes and revokes the plan. No upstream provider runs during this drill.

## Local CLI demonstration

Use a fresh LAB and running loopback service from README, before stopping the server. Replace example report files atomically. Use only synthetic data. Never commit a LAB directory.

```sh
umask 077
python3 -m cyberengine.stage token "$LAB" --subject owner --out "$LAB/owner.token"
python3 -m cyberengine.stage token "$LAB" --subject identity --out "$LAB/identity.token"
python3 -c 'import json,time; print(json.dumps(dict(bindings=[dict(control="access-policy",asset="app")],interval_seconds=300,expires=int(time.time())+3600)))' |
  python3 -m scripts.client "$LAB" "$LAB/owner.token" assessment-plan > "$LAB/receipt.json"
PLAN=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["data"]["enrollment"])' "$LAB/receipt.json")
python3 -c 'import time,json,sys; print(json.dumps(dict(tenant="harbor",enrollment=sys.argv[1],control="access-policy",asset="app",observed_at=int(time.time()),report=dict(result=False))))' "$PLAN" > "$LAB/policy.json"
python3 -m cyberengine.relay harbor "$PLAN" access-policy app "$LAB/identity.token" "$LAB/policy.json" --ca "$LAB/tls.pem" --once
sleep 5
python3 -m scripts.client "$LAB" "$LAB/view.token" assessment-status
printf '{"command":"revoke","enrollment":"%s"}' "$PLAN" |
  python3 -m scripts.client "$LAB" "$LAB/owner.token" assessment-command
```

After the first grant both single-file relays sample device, inode, size, modification time and change time for the export. Signed intake includes the detached signature and public key. After projection and a fresh grant the relay checks the same files again before posting. A change discards that attempt. A later attempt must reacquire scope and validate the inputs from scratch. This protects the observed interval only. The plain path still relies on the local writer.

Both direct relays recheck metadata after submission, including on a lost response.
When a named input changes or disappears during the request, the command stops
with an unconfirmed receipt. The server may have committed the original report.
Do not infer failure, issue a replacement timestamp or advance to another export.
Preserve the evidence and compare the tenant history with the original projected
observation. If the same enrollment and producer are still authorized, revalidate
the retained original with its original timestamp under a fresh grant. A duplicate
can confirm delivery without creating a second observation. If the original is
unavailable or authority has ended, leave the outcome unresolved for review.
The check samples file metadata and cannot prevent changes after the last sample.
Use the [ordered queue](signed-queue.md) for durable reservations across process loss.

Omit `--once` to run the relay every 60 seconds. Override with `--every` between 10 and 3600 seconds. The relay rereads the private token on every iteration. It stops on access loss or five consecutive delivery errors. It cannot mint its own credentials. Use dedicated private files, trusted parent directories and one input file per approved binding. A producer must preserve the original timestamp. Backdated or stale inputs cannot establish current coverage. Rotate the test token before ten minutes or restart after expiry. Permanent identity lifecycle management remains outstanding.

## Evaluated formats

These are bounded subsets of existing producer outputs. The mapping tests do not certify native services, demonstrate provider deployment or establish overall compliance. The source credential is authoritative for the origin and must be constrained to the selected report upstream.

| Control | Source contract | Interpretation |
|---|---|---|
| endpoint-baseline | [osquery](https://osquery.readthedocs.io/en/stable/deployment/logging/) snapshot named approved_endpoint_baseline | An existing approved result exposes a compliant column with string values 1 or 0. Other values are unknown. |
| host-configuration | [Wazuh SCA](https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/how-it-works.html) | One preselected check for a bound host. The synthetic selector requires policy_id local_baseline and check.id 1001. An unexpected selector is rejected. No detailed configuration text leaves the relay. |
| restore-report | [Velero Restore](https://velero.io/docs/main/api-types/restore/) | A completed record must explicitly report zero errors and warnings and a completion time. A partial failure, reported hook failure or failed asynchronous operation fails the check. When present, creation, start and completion clocks must be ordered. Incomplete hook or operation counts and inconsistent item progress keep a completed report unknown. Status alone cannot verify recovery. |
| misp-attribute | [MISP attribute](https://www.misp-standard.org/rfc/misp-standard-core.html) | One Attribute envelope with a UUID and epoch string. Only explicit to_ids true and deleted false pass the metadata check. A missing flag cannot establish a pass. The [two-organization service drill](services.md#misp-reader-and-import) exports only the selected fixture. Organization visibility checks stay separate from the metadata verdict. |
| indicator-lifetime | [OpenCTI](https://docs.opencti.io/5.12.X/usage/indicators-lifecycle/) | One STIX 2.1 indicator. Verify identity format, version timestamps, explicit revocation state and sufficient validity through the freshness window. No pattern is evaluated. |
| workload-policy | [Kyverno](https://kyverno.io/docs/guides/reports/) | PolicyReport or ClusterPolicyReport results. Failure dominates. Empty, skipped, error and warning results cannot establish a pass. |
| access-policy | [OPA](https://www.openpolicyagent.org/docs/rest-api) | A boolean policy result whose positive sense means approved. An undefined decision is unknown. |
| backup-current | [restic](https://restic.readthedocs.io/en/stable/075_scripting.html) | Snapshot timestamps for an asset. Empty is a failure. Stale is unknown. Freshness alone does not establish recoverability. |
| sbom-inventory | [CycloneDX](https://cyclonedx.org/docs/1.6/json/) | Presence of component names and versions only. The exercise uses this repository's generated inventory. |
| cloud-compliance | [ASFF](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_Compliance.html) | One bound, active control result. A provider-neutral engine can accept this optional AWS export. |
| build-policy | [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) | An existing, dedicated policy report must show completed invocations. Any result requires review, including informational entries. |
| [Eight completed-report extracts](posture.md) | Dependency-Track, Trivy, Grype, Checkov, Prowler, ScoutSuite, DefectDojo and Greenbone | Scoped summaries only. Unknown when the extract cannot support a pass. |
| Four continuity checks | Network, database, gateway and storage event timestamps | A recent event confirms receipt only. Quiet services can appear unknown. |

## Observability and limits

The CLI exposes assessment-status and the latest 50 runs in assessment-history. GET assessment-metrics supports authenticated [Prometheus text exposition](https://prometheus.io/docs/instrumenting/exposition_formats/) with Accept text/plain. Require cyberengine_assessment_current equal to 1 before interpreting totals. The JSON client returns a scoped envelope. Counts contain no asset or tenant labels. A count of zero pending reports alone says nothing about approval, source availability or missing inputs. Inspect the state and individual results.

| Prometheus gauge | Status field | Meaning |
| --- | --- | --- |
| `cyberengine_assessment_pending_bindings` | `pending_bindings` | Number of active control and asset pairs whose latest accepted report has yet to be evaluated. Several replacement passes on one pair count once. |
| `cyberengine_assessment_pending_adverse` | `pending_adverse` | Number of accepted failures and unknowns still waiting for their own assessment, including those followed by a correction. |

These counts cover the tenant's active enrollment on the server. Files waiting at a relay and passive heartbeats are outside both totals. Reads do not drain the backlog. During maintenance the last assessment carrying a report reference remains the cursor. Paused and revoked plans show zero active work. Resume restores the paused counts. Review withdrawn evidence using the signed offline history. A backlog sets the current gauge to zero, including during the short interval before the next scheduled run. A current gauge of one can still accompany failures or missing evidence. It measures scheduler currency only.

The policy list is a reviewed local YAML artifact parsed with a SafeLoader subclass and validated with JSON Schema Draft 2020-12. Changes require a reviewed release and restart. The service uses durable SQLite state and the FastAPI application lifecycle. No vendor services or hosted workflow runners are activated. Data and key boundaries, permanent enrollment authority, report authenticity, external immutable audit storage, history retention, distributed scheduling, production monitoring and service-specific acceptance remain pending.

## Actual producer compatibility

The [restart check](services.md#recurring-review-after-restart) verifies two consecutive evaluations of the same completed report. The worker reads the approved tenant store. A new evaluation does not refresh the original observation time, contact a provider or close a case. Use the signed [combined review](signed-queue.md#verify-the-provider-grant-history) with `--quality` to separate missing evaluations, repeated evidence and distinct reports after withdrawal. The engineering runner starts disposable processes for this test and never enrolls a customer.

The [four-provider regression](services.md#running-the-four-providers-separately) requires repeated scoped grants during collection. A changed deadline, stale confirmation or withdrawal blocks handoff. The disposable fixture writers and service restarts are confined to this drill. They never run as part of recurring assessment.

The [native service suite](services.md) separately exercises six scheduled observations. It checks osquery against a single disposable file, accepts Kyverno OpenReports v1alpha1 Report and ClusterReport outputs, and excludes CycloneDX file references from package version checks. A file-only inventory still fails. The Gitleaks runner requires its isolated process to succeed before attaching a missing SARIF invocation status. An externally supplied SARIF file without completion evidence remains unknown. The assessment worker has no ability to run these executables.

## Report provenance and limits

A [signed relay](signed-queue.md) that detects a missing database or an unexpected receipt edit stops before opening the next report. This affects one source binding. The scheduler continues to evaluate evidence already accepted under the plan. A stopped relay does not immediately mark earlier reports unknown. Their ordinary freshness limits still apply.

The mapping tests use synthetic exports. The separate [provider exercise](services.md) reads four local reports, checks the Wazuh index identity around SCA reads through [a change of reader and observer](services.md#wazuh-indexer-access-checks), verifies the named synthetic backup around the Velero read, checks the active grant and sends each through the private file relay. The worker only evaluates stored observations. The Wazuh drill checks the active enrollment and authorized report binding before and after each signing attempt and each successful recovery. A checkpoint without a matching signed receipt cannot supply an observation. Two forced Indexer stops test the replacement assignments and their subsequent withdrawal. The enrollment must remain valid throughout. Setup verifies both retained revisions separately from the six denials. No setup result enters assessment. The receipt cannot enroll a tenant, extend an expired plan or authorize another collection. The separate [provider grant history](signed-queue.md#verify-the-provider-grant-history) checks the original collection authority after withdrawal. Use [completed backup verification](signed-queue.md#bind-the-completed-backup-to-the-observer) to retain the observer binding after receipt reconciliation. Use [interrupted grant recovery](signed-queue.md#recover-with-a-signed-grant-history) for a pending queue. Neither offline check can authorize another read. The Velero reader recovers a signed Backup and Restore identity pair in a fresh process after each control-plane restart. The parent must supply the original verification key and receipt digest and confirm the same active grant before and after recovery. The receipt grants no access. An absent Velero status keeps the original creation time and yields unknown. The [Velero continuity drill](services.md#velero-evidence-continuity) keeps the separate revision and replacement controls outside the signed queue. The local relay checks the grant before reading the bound file. It rejects provider timestamps later than collection and projects the original timestamp or the oldest result in a policy batch. A rejected file cannot replace an earlier observation. When the last accepted result ages out the worker reports unknown. The source account can still misreport the underlying data. An operator must verify selection and custody independently.

The sample intelligence checks consume preselected metadata only. In the OpenCTI lab any mismatch in the index identity, pinned document revisions or lifecycle observations across restarts stops delivery. Only the validated lifecycle leaves the reader. The local revision pins expire with the run. The earlier observation retains its original freshness deadline. An interrupted read never counts as a passing control. They do not evaluate an indicator or infer a match, threat or compromise. A passed restore record describes provider status only. The separate PostgreSQL recovery exercise compares restored rows and database permissions.

For ordered delivery across worker restarts, the [signed queue](signed-queue.md) accepts all 19 completed-report profiles. Its optional polling loop is separate from assessment evaluation. It never runs upstream tools or registers new assets.
