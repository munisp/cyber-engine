# Isolated operations

## Boundaries

Use the README setup on a disposable local account. The two built-in organizations share no tenant database or collector credentials. The test issuer and data services otherwise share one trust boundary. Separate them before any live use. API calls use loopback HTTPS. The optional [service regression](services.md) also uses private loopback service protocols in a dedicated disposable environment.

The API requires an RS256 bearer token with the configured issuer, exact audience cyber-engine, sub, tenant, jti, iat, exp and nbf. A trusted local configuration supplies role and organization membership. A tenant mismatch fails before database access. A collector role is valid only for its assigned source. The optional Keycloak service binding pins a separate RSA verification key, subject, tenant, client, source and collector role. It accepts a five-minute bearer with iat and optional nbf, verifies nbf when present and never grants a human role. Customer federation, a managed JWKS lifecycle and real MFA are outstanding.

Use the local CLI from README for requests. For POST operations pass one JSON document on standard input. For a GET with a case ID add --id with the ID of the case. The schema in ops/openapi.json records role gates and required parameters. All endpoints use /v1/{tenant}/{operation} except /healthz. Access and event times are integer Unix seconds, UTC.

## Ingestion

Send a batch of at most 200 normalized events and 131,072 bytes. Send empty arrays only as authenticated heartbeats. A batch is atomic. Duplicate IDs return 409 and roll back the entire batch. Keep an upstream checkpoint only after acknowledgement. Reconcile a timeout against the timeline with an authorized reviewer before retrying. A review account can paginate timeline and cases with --offset in steps of 200. These limits and manual reconciliation are for the exercise.

Fields admitted for every record are schema_version 1.0, uid (64 lowercase hex characters), at, asset and kind. The optional fields are principal, peer, version, advisory, component, count and change. Use only registered opaque aliases. Source comes from the credential. The engine validates identifiers and exact fields, rejects future times beyond 15 seconds and events older than seven days. Do not send patient names, payment details, email bodies, tokens, raw commands or raw database statements. Never configure a collector to receive an unbounded raw stream. Use short pages from a trusted local source.

The one-shot collector reads NDJSON from stdin or one bounded HTTPS page. Its --target must be the full local event endpoint, --ca the local TLS certificate, --token a private collector token file, --profile the format and --asset the local alias. Use --principal or --peer for an independently approved binding. For HTTPS input supply --source, --source-ca and --source-token. It does not persist raw failures. Record suspected lost events in the dropped field on the next batch. No real vendor service credentials belong in this lab.

The page and line readers reject duplicate JSON keys and nonstandard numeric constants before sending a batch. The Kubernetes input now requires an `audit.k8s.io/v1` Event at Metadata level
and ResponseComplete stage, a canonical nonzero UUID and ordered, timezone-aware
request and stage timestamps. Older compact rows must be re-exported from the
original completed audit record. Do not fill missing fields with guesses.
Codes 401 and 403 produce an alert. Only integer 200, 201 and 204 outcomes
without a contrary status can produce a positive observation. Ambiguous or
incomplete input stops normalization. Keep the earlier evidence and investigate
the gap. No successful clearance or new verdict is inferred from rejected data.
A Falco record labeled as Kubernetes audit cannot enter the process profile.

The supported test contracts are implemented in cyberengine/collect.py and illustrated in tests/test_providers.py. Each row is a limited field subset. Coraza uses a normalized timestamp. The ingress-review, pgaudit, restic and stix-match formats require upstream decision or result envelopes. Other provider versions may require adaptation. A network event must bind to the correct peer. The trusted-path decision is separate from an IDS verdict. The test Zeek or Suricata record alone does not establish compromise.

## Decision and recovery

1. Analyst uses cases, case and assist. An analyst records ack with an event ID. Escalation writes four role-addressed local inbox receipts. A correction records a suggested queue. No communications leave the exercise.
2. Analyst proposes a temporary_gate or ticket for a specific case and TTL. Copy the returned id into action_id and preserve the scope digest. The owner votes approve or reject. A different worker dispatches the same scope. No customer environment changes. A temporary gate only changes the result of policy-test for restricted synthetic traffic on that asset.
3. Retry a completed local dispatch using the same reference. A stored receipt prevents duplicate effects. If the result is uncertain, reconcile the receipt before considering another operation. The owner can roll back. A missing or failed external decision denies the operation. A sample Rego policy is supplied separately. Real provider acknowledgement and idempotency remain to be validated.
4. The reviewer verifies follow-up evidence or explicitly documents an approved change. The owner closes verified cases. A patch receipt alone is insufficient. A custodian can retrieve case evidence and audit receipts, place a tenant-wide hold or explicitly prune unreferenced events beyond the configured retention period.
5. For the encrypted recovery exercise, scripts/exercise.py calls snapshot with the tenant and new file path, then recover with the independent head value and a new quarantine directory. Preserve a trusted copy of the head and encryption keys separately. The restored database and policy are restricted local plaintext. Compare policy, reconcile outstanding actions, revalidate credentials and obtain release authority before resuming any service. No restored worker is started.

### Workflow integrity stop

Each proposal binds the tenant, scope revision, case, target asset, action, requester, operation ID and expiry. Before dispatch the API checks the authenticated history and checks the three distinct roles. It rechecks membership and expiry after the policy decision. Each change to the operation or local receipt commits together with a tenant audit entry covering the complete ordered register. A retry can reconcile an existing receipt only within its original authority.

If the register or audit chain cannot be verified, stop dispatch and keep the affected database, its keys and an independently retained audit head in quarantine. A 503 does not establish that the action failed. Compare against a separately verified snapshot before retrying. A case-only integrity fault still permits an owner to roll back a local action and a reviewer to check the local gate when the workflow and audit chain verify. Neither operation repairs the case.

Older databases containing workflow history without these receipts require independent review. Do not create replacement receipts, transfer old approvals or delete the affected rows to resume service. For this isolated exercise, preserve the old state separately and start a fresh synthetic tenant store with new proposals and approvals. A migration of historical approvals has not been qualified.

## Event retention and recovery

Only a custodian can set or clear a tenant hold with `POST /v1/{tenant}/hold`. Send `{"enabled":true}` to set it. Release requires an explicit false value. To prune eligible events, send `{"enabled":true}` to `POST /v1/{tenant}/expire` without query parameters. These commands are separate. Hold release never triggers automatic pruning. The per-tenant retention period must be a positive integer in days.

The cutoff uses server receipt time. An event exactly at the cutoff stays. The service excludes incident and review references, records each retired event's original ingestion digest and signs the batch count under the same custodian identity. Each transaction verifies the ledger before changes and again before commit. An interrupted transaction must leave both events and receipts unchanged. On a hold conflict, keep the hold in force. On an integrity failure, stop retention and preserve the original data for review.

**Upgrade boundary.** Previous versions recorded aggregate prune counts. A tenant that already pruned events can lack the individual receipts now required for verification. Historical hold or expiry requests that included query parameters may also lack a reproducible receipt. Keep the old database, keys and independently retained audit head offline. Restore a verified pre-prune copy in quarantine for review or start a new synthetic lab. Never invent receipts for missing events. Reconcile gaps with the custodian before resuming.

A verified snapshot covers the recorded history through its head. Retain an independent [signed checkpoint](resilience.md) to detect rollback. Keep decrypted recovery files private and offline. The lab does not prove physical erasure, legal retention, or independent custody.

## Software and reporting

Use python3 -m scripts.update_feed with an approved KEV JSON export and verified upstream blob SHA. Review the change and restart the disposable service to load the new ID set. The loader validates structure and monotonic release date. Source authenticity must be verified independently. Use make contracts to rebuild the dependency inventory and API schema in the selected environment.

Run python3 -m scripts.release stage /tmp/cyber.zip in a clean Git checkout to build an ephemeral test signature for tracked files. Run python3 -m scripts.release verify /tmp/cyber.zip with its .sig and .pub sidecars. Signature verification is local exercise evidence. An independent release authority must manage the signing identity and trust root before production.

To refresh evidence, run the commands below from the repository root, inspect the output and commit only synthetic results. Check that the Python suite finishes with OK. Never include local paths or real operational information in public evidence.

```sh
set -e
python3 -m unittest discover -v 2> /tmp/engine-tests.txt
sed -n '/^test_/,$p' /tmp/engine-tests.txt > evidence/regression.txt
node legacy/test_report.mjs legacy/examples/clinic.html
python3 -m scripts.exercise > evidence/loopback.json
python3 -m scripts.scorecard /tmp/scorecard.html
```

## Reconcile a stopped passive collector

Use this offline check for a complete sequence of synthetic event batches from one
configured collector. It makes no network request and grants no authority to
resume. Use only private files outside the checkout. Keep the sender and audit
public keys and the two expected digests in independently trusted custody.

1. Before delivery, call `scripts.event_review.manifest(cfg, tenant, source, batches, sender_key)`
   with the approved normalized API requests in order. Retain the canonical JSON
   privately and pin its `cyberengine.store.digest` separately. The manifest binds
   the tenant policy, collector identity, batch sizes and expected API receipt
   digests. A complete series can contain 1–1,000 nonempty batches of up to 200
   records each, with unique IDs and no reported drops. Do not omit a heartbeat
   or a dropped batch to fit this profile. Use a dedicated synthetic collector.
2. Upgrade the staging API before the collector. Use `cyberengine.collect.submit_batch`
   with a private, certificate-verifying loopback HTTPS client and the approved
   tenant URL. For each confirmed response, pass its second return value to
   `scripts.event_review.record_tag(path, tag)` with a new private path in
   manifest order. The helper creates one file per batch and syncs the file
   and directory. A missing response or a file error can follow a commit.
   Stop on uncertainty and retain the originals. Never retry blindly.
3. Stop intake and the local API. Have a separate audit signer seal the current
   tenant history using `scripts.anchor`. Preserve that receipt and its digest.
   Supply raw 32-byte public keys, never private keys, to the review command.
4. Run the following from the staging checkout with the private file references
   and pinned values set locally.

```sh
python3 -m scripts.event_review "$CONFIG" harbor inventory \
  "$MANIFEST" "$SENDER_PUBLIC" "$RECEIPT" "$AUDITOR_PUBLIC" \
  --expected "$MANIFEST_DIGEST" --checkpoint "$AUDIT_DIGEST"
```

The command above compares the signed histories only. To also compare the
returned audit tags, append `--tags "$FIRST_TAG" "$SECOND_TAG"` for two
batches, or supply one path per batch in order. Require `matched_receipts`
to equal the manifest length for this stronger check. A missing field means
the tags were never compared. A copy of a ledger tag alone cannot prove
that a particular client received it.

A match covers historical API acceptance of those normalized batches, including
order and batch boundaries. It does not prove that upstream collection was complete,
that retired payloads still exist or that the tenant may resume. On exit 2,
preserve both histories, check the source, scope, order and current audit head,
and request independent review. Never resend or close a case based on this check.

`make stream` writes each synthetic manifest before transmission. It stops the
API after acknowledgments and compares both histories before offline restoration.
One operator holds all temporary keys and pins. Independent custody, loss of the
sender's disk and failure of multiple hosts remain untested.

### Check what remains in storage

Append `--retention` and supply the saved tags as above. For each batch the
reviewer matches the ordered ingestion digests against live event records and
retirement entries at the same signed audit head. The command checks the role
of each hold and expiry actor against the pinned tenant policy. It reports
the tenant hold separately from the event counts for this one collector.

* `stored_events` and `retired_events` together account for the committed events.
* `reverified_batches` counts complete batches whose stored bodies reproduce
  the signed request and result digest in original ingestion order.
* `partially_retired_batches` and `fully_retired_batches` have missing bodies
  with verified retirement records. Neither count contributes to reverified
  batches. The surviving records in a partial batch have individual ledger
  witnesses only. A missing record without a retirement witness blocks review.

For an interrupted sender, only committed batches enter these totals. The
unresolved reply remains unknown even if every stored body matches. A hold
flag describes the checkpoint, without establishing the legal basis for past
decisions. Preserve the pinned policy and original ledger privately if roles
change. No review output permits pruning, replay, or resuming intake.

### Measure delivery across restarts

Run `make -s stream` alone on the disposable host. This synthetic exercise
uses a fixed monotonic schedule. Each tenant has one sequential sender and
a slot every 600 ms for 200 batches of 50 events. A slow tenant can fall
behind while its peer keeps submitting. Both finish their current windows
before the shared API stops after batches 66 and 133. The restart interval
includes the checkpoint, startup and integrity checks. The original schedule
continues throughout. No unresolved send is automatically retried.

Read the following measures together.

* Request time starts at dispatch and ends after validating the response and
  syncing its tag and parent directory. The published round-trip percentiles
  use milliseconds rounded to two decimals.
* Scheduled delivery time starts at the planned slot and ends at that same
  receipt. It includes waiting, guarded restarts and earlier delays. A receipt
  later than the next slot counts as late. Equality is on time. A late receipt
  can still represent a successful, correctly ordered delivery.
* The first on-time batch after each restart uses one-based numbering. A null
  means no receipt met the deadline before the next restart or end of the
  run. A first on-time receipt does not guarantee that later ones stayed on time.

The pacing evidence contains only relative integer microseconds for each
dispatch and receipt pair, both restart intervals and total elapsed time.
The release check recomputes the nearest-rank percentiles, worst delays,
late counts and recovery positions. It rejects overlapping sends within
one tenant and dispatch during a guarded restart. Separate signed histories
establish the committed batches. A local clock trace cannot independently
attest performance or establish a customer service target.

### Review a missing event receipt

For a sequential sender stopped at the first unresolved batch, keep the
original signed manifest and the tags already saved in order. Stop intake
and the API, preserve both histories and obtain the same independently
pinned audit checkpoint as above. Use the one-based position in the original
manifest. For an interruption at batch two, run the following command.

```sh
python3 -m scripts.event_review "$CONFIG" harbor inventory \
  "$MANIFEST" "$SENDER_PUBLIC" "$RECEIPT" "$AUDITOR_PUBLIC" \
  --expected "$MANIFEST_DIGEST" --checkpoint "$AUDIT_DIGEST" \
  --interrupted-at 2 --tags "$FIRST_TAG"
```

Supply exactly the receipts before that position. Omit the tags argument
only when reviewing batch one. The index describes the operator's question.
The reviewer verifies the manifest, earlier tags and exact signed ledger tip.
It cannot prove when the sender stopped or whether it received a reply.

| Exit | Interpretation | Operator action |
|---|---|---|
| 3, `committed` | The ledger contains the exact unresolved batch. | Preserve the evidence and flag the missing acknowledgement. Do not resend. |
| 3, `absent_at_checkpoint` | The collector history ends immediately before the batch. | Establish whether another copy or later commit exists before any recovery decision. |
| 2 | Evidence is inconsistent or unavailable. | Quarantine the records and request independent review. |

Both exit 3 results leave the receipt unknown. Neither authorizes a retry,
resume, case closure or release. Do not reconstruct a missing sender receipt
from a ledger tag. An extra later commit, skipped prior tag, altered batch
or stale checkpoint blocks the comparison. The complete-history check keeps
its original requirements.

The separate interruption drill in `make stream` stops one sender before
the second request leaves the client and another after HTTP 200 headers
arrive, before the response body is validated. It revokes both synthetic
tokens, interrupts the API, checks each ledger offline, then verifies the
stored event IDs and withdrawal after guarded restart. These small histories
are excluded from the paced event count and latency samples.

## Source health integrity stop

Each event batch, including an empty heartbeat, and each administrator maintenance change records a digest of the tenant's complete source register in the authenticated audit chain. The register covers the source alias, last receipt time, delay, cumulative reported drops and maintenance deadline. A heartbeat without events preserves the last measured delay. Maintenance may last up to one hour and must end by the administrator's access deadline.

Each source request rereads the entire tenant ledger in order. SQLite's JSON array function encodes all seven fields of each row, including the original tag. The API authenticates the previously observed bytes and the saved sequence, head, source reference and presence of source operations together. It verifies each new signature and compares the live register with the last signed source receipt. The 256-row read size limits working memory. Even a one-row tail is covered.

The checkpoint represents the last successfully verified **pre-write** snapshot in that API process. A rolled-back batch cannot poison it. It can detect replacement of an observed tail with a different, internally consistent history. It cannot detect loss of rows the process has never verified. Use [guarded startup](resilience.md#guarded-api-restart) with separately retained receipts to check continuity across process restarts. On restart each signature is checked individually. Compare restored stores with a separately held checkpoint before resuming. Full verification and recovery remain independent. Read cost still grows with ledger length.

On a mismatch the service rejects source reads, ingestion, maintenance changes, assessment writes and snapshot creation. Treat a 503 response as unavailable. It does not establish the cause. Keep the affected tenant offline for investigation, retain its database and journal together and compare against an independently held checkpoint. Do not create a receipt for an untrusted register. Local workflow rollback still requires an intact audit chain and verified operation state. Other tenant stores have separate receipts.

For older stores with existing source rows or prior event batch or maintenance receipts but no matching source register receipt, preserve the original for offline review. Start a fresh disposable stage, obtain new opt-in and replay only independently verified synthetic inputs. No automatic migration or production recovery is provided.

Run `python -m scripts.source_recovery` for a standalone exercise. It changes one synthetic maintenance deadline while the API is stopped, checks two refused writes and peer continuity after restart, then reverses just the test change and compares the original audit head before the second restart. It confirms two originally reported drops remain visible. The separate `make stream` drill changes drop counts, maintenance deadlines and row presence on quarantined copies for both tenants and requires six rejections. Neither drill establishes independent custody.
