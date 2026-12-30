# Recoverable signed report delivery

Use one private journal and one producer per synthetic tenant, enrollment, control, asset and pinned key. All 19 completed-report formats are eligible. Four heartbeat controls still use passive event streams. Enrollment and case closure remain separate owner and reviewer actions. This worker only reads already produced files and contacts the local HTTPS API.

## Matching a live response to its request

Upgrade the local API before upgrading the relay. The snapshot relays, queue and publisher require a bound reply to each grant request. Both snapshot and queue submission also require a bound reply before reporting success. Direct callers that omit the nonce still receive the existing JSON response. They do not get the extra confirmation.

Each request uses a new random 32-byte value encoded as 64 lowercase hexadecimal characters in `X-Collector-Nonce`. The API accepts one such header only on grant, report and event batch calls without query parameters. After the transaction commits it returns `X-Collector-Receipt`. This digest covers the protocol version, tenant, operation, nonce, audit reference and audit tag. The relay reconstructs the reference from the validated reply and its own normalized observation, including default fields. No report payload or token travels in the new headers.

For event batches the collector uses the canonical batch including defaults and requires both integer counts to agree. An unconfirmed event submission needs [offline reconciliation](runbook.md#reconcile-a-stopped-passive-collector). The signed queue retry rules below apply only to assessment reports.

A stale grant stops the relay before it opens the input. A missing, duplicate or mismatched confirmation on an otherwise successful submission leaves the queue reservation unresolved. The server might already have committed the observation. Keep the original packet and journal, check the API version and TLS configuration and retry the unchanged sequence under the same authorized binding. A confirmed duplicate after a lost reply can complete the reservation. Reconcile it against the tenant ledger before relying on the delivery history.

This comparison detects replies delivered to the wrong request. It depends on the authenticated local TLS channel. The response digest is unkeyed and cannot establish authenticity on its own. It does not replace the producer signature, independently held checkpoint or offline audit verification. The nonce is transient. The durable receipt remains the original tenant audit tag.

The recovery drill uses synthetic provider exports. After two API restarts, it substitutes a previously returned MISP confirmation for the OpenCTI confirmation and removes the Velero confirmation after real local API commits. The drill also moves the Wazuh signature aside after acceptance. All three reservations must remain pending until a verified retry returns a duplicate. Each observation must occur exactly once in the tenant history.

## File continuity during submission

For an inbox managed by the local publisher, start the relay with `--require-scope` on every invocation, including after recovery. Start the publisher first. A missing marker stops this mode even while the relay waits for the next packet. For a direct producer that never creates a marker, omit the flag. Without the flag the relay cannot distinguish a deleted marker between attempts from an intentionally unmarked inbox.

Under the journal lock, after renewing the grant, the relay compares any `.scope` with the digest derived from the configured tenant, enrollment, control, asset, pinned producer key and current policy before opening the next packet. Neither mode ignores a wrong marker. The relay checks the marker's presence and identity along with the packet, signature and pin across verification, reservation and the HTTPS request. It compares device, inode, size and nanosecond change and modification times. It also checks the journal identity and marker under the local writer lock. A new file with identical bytes still interrupts the current attempt. The check after the response uses metadata for producer files and opens no additional report.

If the marker is lost, stop the relay and retain the journal and remaining files. Verify the original binding with the producer and recover the original marker from trusted storage. When retiring a drained inbox, transfer the verified marker to its replacement before restarting. A marker records a binding and cannot authorize intake. Never remove the flag to resume a stopped publisher queue.

A change before submission stops the request. If a response has already arrived, the server may have committed the observation. Stop the affected relay, retain the journal, verify the original signed pair and compare it with the reservation and tenant ledger. Restore only verified evidence under the original binding. A fresh grant is required to retry. A duplicate receipt can complete reconciliation. After withdrawal, use offline review and keep the pending record. Never copy a receipt from a different attempt or reset the cursor.

These point-in-time checks depend on a trusted local filesystem. They cannot exclude a transient change between checks or establish independent custody.

## Operator procedure

1. Start the isolated API and enroll a single permitted binding as described in [assessments](assessments.md). Use a fresh enrollment with no previous report for this binding. Never run a second intake path for the same binding.
2. Keep the token, operator-pinned raw Ed25519 public key (32 bytes), producer inbox and journal outside the repository. Use different directories for inbox and state, private parent directories, mode 0700 on directories and 0600 on regular files. Only use synthetic credentials. Keep signing keys with the producer. The test harness signs locally and cannot establish independent provider identity.
3. Use the [local publisher](#stage-the-next-signed-report) below or a dedicated producer that installs the detached 64-byte signature first and makes the signed JSON file visible last without overwriting existing entries. Start with `00000001.sig` and `00000001.json`. Sign the complete UTF-8 JSON bytes including whitespace, up to 4 MiB. The only fields are `tenant`, `enrollment`, `control`, `asset`, `observed_at` (integer Unix seconds), `report` (the existing provider format), `sequence` (integer starting at 1) and `previous` (64 zeros initially, then lowercase SHA-256 of the exact preceding JSON bytes). Preserve original report timestamps. Effective observation time must strictly increase. Never replace a published entry.
4. For a synthetic Wazuh SCA report with a runtime collector token, run the following command. Omit `--every` for a single attempt.

```sh
python3 -m scripts.signed_queue harbor "$PLAN" host-configuration app \
  "$LAB/runtime.token" "$LAB/pin" "$LAB/inbox" "$LAB/journal" \
  --ca "$LAB/tls.pem" --require-scope --every 30
```

The worker checks the grant before opening input, renews after waiting for the journal lock and checks again before submission. The API enforces authorization at commit. The worker checks only the next filename. A gap waits without skipping. An invalid signature, changed binding, denied grant or missing pending file stops delivery. A stale report rejected by the server needs operator review. Never refresh its timestamp to bypass the rejection.

## Stage the next signed report

For an already produced synthetic export, the optional Linux publisher fills one slot under the relay journal lock. The publisher has no signing key. Supply the exact signed bytes, detached signature and SHA-256 of the JSON bytes retained independently at export. Never compute the expected digest from a file presented for recovery. Keep both source files outside the private inbox and journal directories. Use a fresh inbox for each binding. Use one journal for both commands.

```sh
python3 -m scripts.publish_report harbor "$PLAN" host-configuration app \
  "$LAB/runtime.token" "$LAB/pin" "$LAB/inbox" "$LAB/journal" \
  "$PACKET" "$SIGNATURE" --expected "$PACKET_SHA256" --ca "$LAB/tls.pem"
```

The publisher checks a loopback grant before opening source material, rechecks it after waiting for the lock, and verifies the producer key, exact digest, signature, scope, next sequence, predecessor and observation time. It checks the grant and key again before each new file becomes visible. It binds the inbox with a private `.scope` file, flushes each unnamed file, installs it without replacement and flushes the directory. This requires Linux `O_TMPFILE`, same-filesystem linking through the process's own descriptor and directory sync support. Use the disposable local filesystem. Do not mix publishers or copy files into an active inbox by hand.

The publisher rechecks both source files, the producer key pin, the scope marker, existing slot files and journal identity after grant requests. New files are tracked using the descriptor that created each link. A replacement with the same bytes still stops the current attempt. The report must remain inside the seven-day observation window at each check. If only the signature is present, preserve it and verify the original inputs before retrying. If JSON is already visible, check the journal before retrying. A change detected after linking cannot retract the file.

- `staged` means the pair is available to the relay. `unchanged` means identical bytes already occupied that waiting slot. Neither is a delivery receipt. The separate worker must obtain a fresh grant and submit the observation.
- After interruption with only the signature visible, the relay waits. Retry with the same packet, signature, digest, binding and journal. If the relay has advanced, check the recorded receipt before attempting another publication. A pending reservation accepts only the exact reserved packet.
- On exit 2 preserve all evidence and check the grant, key, storage, source and journal. Never remove or overwrite a conflicting entry. Revocation blocks subsequent grant checks. A local file installation and a remote grant decision cannot be atomic. The API rechecks authorization at delivery. Apply approved retention rules to copies left behind.

The two-tenant `make custody` drill terminates one publisher after signature publication and another after the complete pair, then retries through the command above. The later worker failures at sequence 33 test a separate delivery boundary. The 19-format tests use synthetic files. Separate native service results are documented in [services](services.md).

## If the relay stops after a journal change

Keep the private `journal.id` marker with `delivery.sqlite`. At creation the relay generates a random identifier, persists the marker and records the identifier in SQLite. A missing database beside an existing marker, a mismatched identifier or an unexpected schema stops the worker. The marker stays in the journal directory and contains no credentials.

SQLite triggers invalidate the stored cursor on any insert, update or deletion in the delivery table. Each authorized reservation and acknowledgement writes a new digest of the last row in the same transaction. The worker checks the expected schema and cursor under the writer lock before opening a report and again before submitting it. A rolled-back change leaves the previous cursor intact. This avoids reading every receipt on each poll. Use offline reconciliation to check the complete history against the tenant ledger.

1. Stop writers for this binding. Preserve the entire directory, original signed packets and last trusted backup. Do not delete the marker, recreate the database, edit receipts or skip a sequence.
2. Use the signed recovery procedure below with the independently retained digest. If the journal predates the marker, use the offline seal procedure with the original producer manifest and verified tenant history. Select pending mode only for a single open final reservation. Never initialize a marker manually. If initialization was interrupted before delivery, verify both the absence of a reservation and an empty server history before setting up a fresh directory.
3. Restore to a fresh directory and verify the matching ledger. Resume only under a current grant. If the expected records, keys or manifest are unavailable or inconsistent, keep the binding stopped for investigation. Other tenants can continue independently.

Local continuity checks cannot detect a coordinated rewrite, removal of the entire state directory, or replacement with an older matching database and marker. They do not establish producer identity or independent retention.

## Recovery and evidence

The SQLite journal reserves the packet and projection digests before submission, then commits the API receipt and duplicate flag together. The worker retries temporary transport and service errors with bounded backoff and stops after five consecutive failures. After interruption, resume with the same files, key, binding and journal while authorized. If the API already accepted the observation, its idempotency check permits reconciliation without a second history row. No later report can displace a pending entry. This relies on one producer and preserved local state.

### Offline review before signing

Stop the worker and leave the journal in its original private directory. Both reconciliation and sealing open a read-only SQLite transaction. They check the schema, transactional cursor, journal identity, private file metadata and SQLite consistency. They recheck the database and marker paths before accepting the result. A changed file or mismatched marker stops the review. Preserve the affected copy and restore from separately trusted evidence. A successful local check cannot exclude rollback of an entire matching directory.

Only signed migration can process an original eight-column journal without a marker. The database must contain exactly the original delivery table with no newer guard objects. It still requires the signed producer manifest, the pinned public key and verified tenant history. Normal reconciliation and live delivery reject that format. Preserve independent evidence of the legacy origin before migration.

Receipt review scans the verified tenant log in sequence order once for all expected acknowledgements. Each delivered observation requires exactly one original acceptance. A replay receipt must follow that acceptance, match the same normalized observation and carry the journal's tag. A pending backup cannot use an earlier audit anchor to cover a later receipt. The full tenant integrity check and observation matching still run. No source report is opened during review.

Retain original signed packets under producer custody through reconciliation. Keep a separate expected count and final file digest. After draining and stopping the relay, the local custodian can call `scripts.receipt_review.reconcile(cfg, binding, public, state, expected_count, expected_head)` with the staging configuration, four binding values in command order, raw public key bytes and journal directory Path. It checks the metadata chain, tenant audit integrity, exact observation history and each receipt reference including duplicate status. It opens no producer files. Independently verify retained signatures and hashes before archival. The journal alone cannot prove file contents, detect rollback of both stores and the external count, or enforce retention against a privileged operator. Retention policy, independent custody and provider signing authority remain pending.

Run `python3 -m unittest tests.test_signed_queue` for synthetic API checks and `make providers` with the [service prerequisites](services.md) for four actual disposable provider paths. The latter exits a child after HTTPS acceptance and before receipt commit, restarts the API and checks a single retained observation and reconciled duplicate. Provider state is disposable. These are local recovery tests with no production approval.

## Rebuild a drained journal in isolated staging

The three commands below show an ordinary version 1 archive. When an
observer recorded provider grants, use the [version 2 instructions](#bind-the-completed-backup-to-the-observer)
at seal time and keep those inputs for every recovery step.

Stop all writers for this binding. Finish any pending receipt using the original files and journal under a valid grant. If the original pending journal must be isolated, use the interrupted procedure below. An extra server observation or a stale checkpoint requires investigation. Never skip ahead. A revoked worker must remain stopped.

1. At publication the producer calls `scripts.queue_custody.attest(binding, signer, packets)` with its Ed25519 signing key and the full ordered prefix of original byte pairs `(packet, detached_signature)`. The function verifies each packet, projects its effective observation and signs the count, final hash, policy scope and rolling digest of every file and projection. Use `scripts.queue_custody.save(path, manifest)` to write that result to a new private file. Keep the producer key away from both the relay and custodian.
2. The custodian receives the manifest and pins the producer public key separately. Use a different Ed25519 key for custody. All key files contain 32 raw bytes. Use private files and directories as above. For the example below, set the configuration and binding to the exact synthetic enrollment. The seal command takes the custodian **private** key. It checks each journal entry against the producer chain, tenant audit chain, matching observation, receipt tag and duplicate flag.
3. Retain the printed digest in a separately controlled record along with the binding and key identities. Retain the sealed file outside worker storage. The check and restore commands take only **public** keys and the previously trusted digest. Never derive the expected digest from a backup presented for recovery.

```sh
python3 -m scripts.queue_custody seal "$CONFIG" harbor "$PLAN" access-policy app \
  "$PRODUCER_PUB" "$CUSTODIAN_PRIVATE" "$BACKUP" --manifest "$MANIFEST" --state "$JOURNAL"

python3 -m scripts.queue_custody check "$CONFIG" harbor "$PLAN" access-policy app \
  "$PRODUCER_PUB" "$CUSTODIAN_PUB" "$BACKUP" --expected "$TRUSTED_DIGEST"

python3 -m scripts.queue_custody restore "$CONFIG" harbor "$PLAN" access-policy app \
  "$PRODUCER_PUB" "$CUSTODIAN_PUB" "$BACKUP" --expected "$TRUSTED_DIGEST" --parent "$PRIVATE_DIR"
```

### Compare an existing journal to a trusted backup

Before switching to a restored directory, compare its exact ordered entries with the previously sealed archive. This check also works on an intact stopped journal after withdrawal. Supply the separately retained digest, both public keys and the private staging configuration. For a pending backup add `--pending`.

```sh
python3 -m scripts.review_delivery "$CONFIG" harbor "$PLAN" access-policy app \
  "$PRODUCER_PUB" "$CUSTODIAN_PUB" "$BACKUP" "$JOURNAL" --expected "$TRUSTED_DIGEST"
```

A successful comparison returns matched and acknowledged row counts, the pending sequence if applicable and a held release. A pending report with server acceptance but no local acknowledgement remains pending. The comparison reads no producer packets or delivery tokens and performs no network requests. Run it only with access to the protected local tenant store and configuration. It checks both signatures, the trusted archive digest, tenant audit and current journal. It rejects substitution of another genuine replay receipt, even one for the same observation. On rejection, retain both copies and investigate before restoring or resuming. A changed journal may simply have advanced since the backup. Never replace the trusted digest with one taken from an unverified archive.

### Match deliveries to scheduled assessments

Stop the relay and pause writes or use a consistent copy of the isolated lab. For a fully acknowledged journal, add the signed tenant checkpoint from `scripts.anchor`, its trusted audit public key and a separately retained receipt digest.

```sh
python3 -m scripts.review_delivery "$CONFIG" harbor "$PLAN" access-policy app \
  "$PRODUCER_PUB" "$CUSTODIAN_PUB" "$BACKUP" "$JOURNAL" --expected "$TRUSTED_DIGEST" \
  --audit-public "$AUDIT_PUB" --audit-receipt "$RECEIPT" --audit-expected "$RECEIPT_DIGEST"
```

All three public keys must be different. The command rejects partial audit inputs and cannot combine this mode with `--pending`. The signed checkpoint must cover the current ledger. Both the [assessment replay](assessments.md#reviewing-a-recovered-backlog-offline) and delivery comparison require that exact head. A commit between the reads blocks review. Reconcile changes against a new trusted checkpoint before retrying. Failure returns exit code 2 without a partial report.

Successful review reports the matched and acknowledged counts and a separate `history` object. All deliveries can be acknowledged while `outstanding_adverse` is positive or `latest_referenced` is false. Investigate those gaps before relying on any assessment. A stale report can be referenced yet yield unknown. The command cannot change a grant, clear a case or approve release.

### Owner commands during collection

The grant reviewer follows both API and browser console receipts in tenant audit order.
A pause followed by a resume breaks the prior window even in the same second.
Preserve interrupted packets for review. Start a fresh collection under the resumed
grant before claiming uninterrupted provenance. A successful transport receipt alone
cannot establish continuous permission. Earlier completed deliveries remain reviewable
after withdrawal. Only a unique withdrawal by the expected owner, matched to the
original API or console request format, counts in the provider recovery drill.

The cadence reviewer also checks both command streams between generations and
through the final status read. A manual evaluation cannot establish an automatic
recurrence even if it happens after the due time.

### Bind the completed backup to the observer

For a completed queue with [signed grant history](#verify-the-provider-grant-history),
use a fresh archive name. In Bash, prepare the observer inputs and seal
the stopped journal. Use separate keys for producer, custodian, observer
and audit reviewer.

```bash
proof=(--grant-public "$OBSERVER_PUB" --grant-history "$HISTORY" --grant-expected "$HISTORY_DIGEST")
python3 -m scripts.queue_custody seal "$CONFIG" harbor "$PLAN" restore-report backup \
  "$PRODUCER_PUB" "$CUSTODIAN_PRIVATE" "$BACKUP" --manifest "$MANIFEST" --state "$JOURNAL" "${proof[@]}"
```

Retain the printed digest independently as `TRUSTED_DIGEST`. Supply the
same three grant options to `check`, `restore`, `scripts.review_delivery`
and any encrypted snapshot rehearsal with `scripts.restore_delivery`.
Use `--pending` only for a queue with an unacknowledged final report.

```bash
inputs=("$CONFIG" harbor "$PLAN" restore-report backup "$PRODUCER_PUB" "$CUSTODIAN_PUB" "$BACKUP")
python3 -m scripts.queue_custody check "${inputs[@]}" --expected "$TRUSTED_DIGEST" "${proof[@]}"
RECOVERED=$(python3 -m scripts.queue_custody restore "${inputs[@]}" --expected "$TRUSTED_DIGEST" \
  --parent "$PRIVATE_DIR" "${proof[@]}") || exit 1
python3 -m scripts.review_delivery "${inputs[@]}" "$RECOVERED" --expected "$TRUSTED_DIGEST" "${proof[@]}"
```

The custodian signs the observer key and history digest together as a
purpose-specific commitment. The verifier compares the signed counts
with the grants and original observations in the same verified tenant
snapshot as the delivery receipts. It repeats that comparison after
writing the inactive journal. Omission, a different observer or a changed
history blocks restoration. After withdrawal the result supports offline
review only. An independently retained archive digest is still necessary
to detect replacement of the entire archive with an older one.

### Verify the provider grant history

The four native provider drills also retain a private signed history for each
completed report. A local observer keeps the ordered audit tags from the
confirmed entry, internal and exit grants. Before the packet enters the
inbox, `scripts.grant_history.attest` verifies the producer signature,
projects the signed report and checks the grants in a single tenant database
transaction. It binds the packet and observation digests to the sequence,
tenant configuration, producer, policy, enrollment and collector deadline.
Use a fourth, distinct Ed25519 key for this observer.

This option covers one collector and one control and asset pair per plan.
Serialize capture for that collector. Another grant between recorded checks,
a changed authorization epoch or a later grant before signing stops capture.
The tags must cover at least three and at most 6,600 checks per packet. The
drills use their own higher minimums. A newly collected packet cannot be
witnessed retroactively after the observation commits.

Keep one ordered JSON array of the signed statements for the drained batch
using `scripts.queue_custody.save` in a private directory. Retain the array
digest, observer public key and existing backup and checkpoint pins separately.
The archive limit is 32 MiB. Avoid including these private records in a support
bundle. The sample below uses an existing synthetic restore-report binding.

```sh
python3 -m scripts.review_delivery "$CONFIG" harbor "$PLAN" restore-report backup \
  "$PRODUCER_PUB" "$CUSTODIAN_PUB" "$BACKUP" "$JOURNAL" --expected "$TRUSTED_DIGEST" \
  --audit-public "$AUDIT_PUB" --audit-receipt "$RECEIPT" --audit-expected "$RECEIPT_DIGEST" \
  --grant-public "$OBSERVER_PUB" --grant-history "$HISTORY" --grant-expected "$HISTORY_DIGEST"
```

Require both `grant_bound: true` and the expected `grant_history` for a
version 2 completed backup. A legacy version 1 combined review can compare
a separately supplied history against the same signed audit head. It cannot
establish that custody originally bound the observer. Omitting the options
on version 1 makes no claim about provider authorization. It compares each signed
statement with the archived packet and original observation, even if the
queue receipt was issued on retry. Grants must be in order and distinct
across packets. The original observation must have committed before the
recorded deadline with no intervening plan command. Later withdrawal or
expiry permits historical review only. A mismatch blocks the review.
Preserve both copies and investigate the ordering, grant lifetime and pins.

Add `--quality` to the combined `scripts.review_delivery` command with all three audit arguments to include `history.quality`. A pending archive or missing audit checkpoint blocks this mode. Keep the grant arguments for a grant-bound archive. The review replays the assessment timeline at the same signed audit head as the delivery comparison. It reports distinct and repeated references, superseded and pending passes, evaluation outcomes, reasons and the final evaluation. Count an adverse report once when consumed. Repeated references and missing runs can increase the number of evaluations without increasing the number of reports. A stale report can yield an unknown result despite an earlier passing verdict. The summary cannot authorize another read or delivery.

The local ledger proves which grant records match the statement. A separate
reviewer still needs independent evidence for what the upstream service
returned and whether the observer recorded every read. The synthetic
operator controls every role. Grant counts do not establish control
effectiveness, customer authorization or release readiness.

### Restore boundaries

Restore validates the original tenant ledger and creates a new inactive journal in the printed directory. It never switches a running worker or reads the producer inbox. Preserve the old journal for review. Only after a successful restore, operator review and confirmation of active authorization may a single worker use the new directory. The normal worker repeats the grant check. Metadata review after revocation grants no collection rights.

This procedure requires intact tenant history, the original policy and a complete signed prefix of at most 65,536 entries in a backup up to 32 MiB. The archive contains digests, timestamps, receipt tags and flags. Treat it as sensitive metadata. It cannot recreate reports or recover the tenant database. A separately trusted latest digest is essential if both stores can roll back. The local exercise uses two ephemeral keys under one operator. Independent custody, producer identity assurance, immutable storage and retention approval remain open.

Run `make custody` as a non-root user for two concurrent synthetic queues. Each owner pauses its plan as soon as its first 32 reports have arrived and at least one adverse report has been evaluated. This keeps a faster tenant from draining while its peer finishes and the supervisor signs the backups. A fully drained queue at pause still fails the drill.

Both collectors must be denied while paused, before shutdown and after startup. The supervisor verifies graceful shutdown, signs each tenant ledger and checks the paused backlog against the signed history. Startup must refuse both an incomplete set and exchanged proofs. The normal API checks the complete set on restart. The supervisor reconciles both paused histories at the original signed heads before either owner resumes. Each tenant has ten failures and five unknowns at this point. Both the consumed and pending counts must be positive and add up to fifteen. After all 64 reports per tenant, the drill requires both backlog gauges to reach zero over authenticated loopback HTTPS before withdrawal. It restarts the API, isolates the old input and state, restores both journals, deletes receipt 16 in one restored journal and verifies that delivery and sealing stop at 32 observations. The other tenant completes all 64. The drill then restores the affected tenant from the signed checkpoint, interrupts the two workers at opposite sides of submission for report 33, recovers both pending journals, continues to 64 each, rejects earlier and other-tenant backups and reviews receipts after revocation. For each tenant the scheduler must preserve its committed prefix, link all 21 failures and 10 unknowns exactly once in observation order and reach the final pass at sequence 64. These are synthetic policy decisions. See [the measured record](../evidence/custody.json).

## Recover an interrupted journal

Use this only for a stopped synthetic queue with a readable journal, an intact tenant database, and exactly one final reservation without a receipt. Preserve the original signed packet and signature under producer custody. Obtain the producer manifest for the exact sequence through that final report. A gap, a missing earlier receipt, disagreement with tenant history or a different policy must stop recovery.

Use the same private paths and separately pinned keys as in the drained procedure. Choose a new backup file. All three commands require the explicit `--pending` option for this archive type. The ordinary drained procedure rejects these archives.

```sh
python3 -m scripts.queue_custody seal "$CONFIG" harbor "$PLAN" access-policy app \
  "$PRODUCER_PUB" "$CUSTODIAN_PRIVATE" "$PENDING_BACKUP" --manifest "$MANIFEST" --state "$JOURNAL" --pending
```

Retain the printed digest independently. At recovery, obtain that record as `TRUSTED_DIGEST` and verify the public keys before running the following commands.

```sh
python3 -m scripts.queue_custody check "$CONFIG" harbor "$PLAN" access-policy app \
  "$PRODUCER_PUB" "$CUSTODIAN_PUB" "$PENDING_BACKUP" --expected "$TRUSTED_DIGEST" --pending

python3 -m scripts.queue_custody restore "$CONFIG" harbor "$PLAN" access-policy app \
  "$PRODUCER_PUB" "$CUSTODIAN_PUB" "$PENDING_BACKUP" --expected "$TRUSTED_DIGEST" --pending --parent "$PRIVATE_DIR"
```

The check identifies the pending sequence separately from acknowledged rows. It verifies that the tenant audit chain still includes the checkpoint and that the latest matching acknowledgement has not changed. Unrelated audit entries may follow the checkpoint.

| Server state | Verified tenant history | Expected worker retry while authorized |
|---|---|---|
| `reserved` | Only the acknowledged prefix exists | First acceptance of the original packet |
| `committed` | The final observation and matching API acceptance also exist | Duplicate acknowledgement for the original packet |

Both paths create a fresh inactive journal with the last receipt **empty**. Quarantine the old journal and review the result before starting one worker. The worker must obtain a current grant and revalidate the original signed bytes. A changed or missing packet blocks submission. Revocation, pause and expiration still block delivery. After a successful retry, retire the pending checkpoint according to the retention policy and seal a new drained checkpoint. If the worker loses another response, repeat the evidence review with a new checkpoint. Never reuse a stale backup, change a timestamp, discard a reservation or manufacture a receipt.

### Recover with a signed grant history

Use this option when collection had a [separate grant observer](#verify-the-provider-grant-history).
Stop writers. Keep the current private history array, including its final
pending statement, and the observer public key and array digest under
independent control. Append all three options below to **each** pending
seal, check, restore and journal comparison command. Here is a complete
example for a synthetic Velero report. Never supply a customer credential.

```sh
python3 -m scripts.queue_custody seal "$CONFIG" harbor "$PLAN" restore-report backup \
  "$PRODUCER_PUB" "$CUSTODIAN_KEY" "$PENDING_BACKUP" --pending \
  --manifest "$MANIFEST" --state "$JOURNAL" --grant-public "$OBSERVER_PUB" \
  --grant-history "$HISTORY" --grant-expected "$HISTORY_DIGEST"
```

Retain the printed backup digest separately. Set `TRUSTED_DIGEST` from that
record. Use the public custodian key for the remaining commands.

```sh
python3 -m scripts.queue_custody check "$CONFIG" harbor "$PLAN" restore-report backup \
  "$PRODUCER_PUB" "$CUSTODIAN_PUB" "$PENDING_BACKUP" --pending \
  --expected "$TRUSTED_DIGEST" --grant-public "$OBSERVER_PUB" \
  --grant-history "$HISTORY" --grant-expected "$HISTORY_DIGEST"

python3 -m scripts.queue_custody restore "$CONFIG" harbor "$PLAN" restore-report backup \
  "$PRODUCER_PUB" "$CUSTODIAN_PUB" "$PENDING_BACKUP" --pending --parent "$PRIVATE_DIR" \
  --expected "$TRUSTED_DIGEST" --grant-public "$OBSERVER_PUB" \
  --grant-history "$HISTORY" --grant-expected "$HISTORY_DIGEST"
```

Set `RECOVERED` to the newly printed inactive directory. Compare its exact
rows before deciding whether to retain it for offline review or request a
new relay grant.

```sh
python3 -m scripts.review_delivery "$CONFIG" harbor "$PLAN" restore-report backup \
  "$PRODUCER_PUB" "$CUSTODIAN_PUB" "$PENDING_BACKUP" "$RECOVERED" --pending \
  --expected "$TRUSTED_DIGEST" --grant-public "$OBSERVER_PUB" \
  --grant-history "$HISTORY" --grant-expected "$HISTORY_DIGEST"
```

Version 2 binds the observer key and the history digest into the custodian
signature. Omitting the options cannot open that archive. Existing version 1
archives retain their original checks and cannot establish a grant history.
Require the separately retained version 2 digest where this policy applies.

| Pending state | Recovery rule |
| --- | --- |
| Reserved | Check the active plan, original deadline, uninterrupted authorization and absence of an accepted observation. Pause followed by resumption blocks recovery from this proof. Preserve the originals for review. |
| Committed | Check authority at the original acceptance. Later withdrawal or expiry allows historical evidence recovery only. The local receipt remains empty. |

Both paths verify the acknowledged prefix and every observer statement
in the same tenant snapshot as the interruption check. Recovery repeats
the check after writing the inactive journal and removes that new directory
on verification failure. The result is a point-in-time check. The operator
must still keep writers stopped during handoff. A restore never starts a
relay, changes a grant or authorizes resubmission.

## Recovering both stores after withdrawal

Use `make custody` to rehearse a stopped API and missing relay directories with two fictional tenants. The last phase moves both originals out of the way and starts separate offline processes. Each process restores a tenant snapshot and a drained journal in a temporary directory, checks the withdrawal and compares every delivery with scheduled assessments at the signed audit head. It returns counts and removes the temporary files. It cannot resume delivery, issue a grant or promote either copy.

A separate regression test uses 19 synthetic report formats in a single tenant image with separate journals. It checks every binding and rejects the adjacent binding's archive, even with a common producer key. The Wazuh, MISP, OpenCTI and Velero examples here use synthetic exports only. See [service evidence](services.md) for the separate native integration boundaries.

For an isolated review of one withdrawn binding, retain the following separately from the original stores.

- An encrypted `cyberengine.store.snapshot` taken after revocation and its separately recorded SHA-256. Use a stopped writer. The head returned by snapshot must match the signed audit receipt.
- The drained journal archive, producer and custodian public keys, audit receipt and auditor public key from the combined review. Retain both expected document digests independently. Pin three different keys.
- A private staging configuration with the original issuer and tenant policy, and the tenant's original audit and backup keys in its private subdirectory. The database, issuer private key, relay token and producer inbox are unnecessary.

Use private, single-link files. The encrypted snapshot limit is 64 MiB. Run as an unprivileged user on a disposable host with private scratch storage. The temporary directory holds plaintext and key copies during verification. Ordinary cleanup cannot guarantee secure erasure or cleanup after abrupt process termination.

```sh
python3 -m scripts.restore_delivery "$CONFIG" harbor "$PLAN" access-policy app \
  "$PRODUCER_PUBLIC" "$CUSTODIAN_PUBLIC" "$ARCHIVE" "$AUDIT_PUBLIC" "$RECEIPT" "$IMAGE" \
  --expected "$ARCHIVE_DIGEST" --audit-expected "$RECEIPT_DIGEST" --image-sha256 "$IMAGE_SHA256"
```

Exit 2 blocks the rehearsal. Preserve both archives and verify the independently held digests and policy. An active or paused enrollment, a pending journal, an earlier snapshot or another tenant's archive cannot be accepted. Exit 0 indicates consistency of the selected copies. Inspect outstanding adverse reports, unreferenced latest evidence and pending operations separately. A matching set of older inputs cannot reveal its own rollback. One operator controls the staging keys. Independent custody, off-host restoration and business approval remain pending.
