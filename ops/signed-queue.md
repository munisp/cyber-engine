# Recoverable signed report delivery

Use one private journal and one producer per synthetic tenant, enrollment, control, asset and pinned key. All 19 completed-report formats are eligible. Four heartbeat controls still use passive event streams. Enrollment and case closure remain separate owner and reviewer actions. This worker only reads already produced files and contacts the local HTTPS API.

## Operator procedure

1. Start the isolated API and enroll a single permitted binding as described in [assessments](assessments.md). Use a fresh enrollment with no previous report for this binding. Never run a second intake path for the same binding.
2. Keep the token, operator-pinned raw Ed25519 public key (32 bytes), producer inbox and journal outside the repository. Use different directories for inbox and state, private parent directories, mode 0700 on directories and 0600 on regular files. Only use synthetic credentials. Keep signing keys with the producer. The test harness signs locally and cannot establish independent provider identity.
3. Write the detached 64-byte signature first and publish the signed JSON file last by atomic rename. Start with `00000001.sig` and `00000001.json`. Sign the complete UTF-8 JSON bytes including whitespace, up to 4 MiB. The only fields are `tenant`, `enrollment`, `control`, `asset`, `observed_at` (integer Unix seconds), `report` (the existing provider format), `sequence` (integer starting at 1) and `previous` (64 zeros initially, then lowercase SHA-256 of the exact preceding JSON bytes). Preserve original report timestamps. Effective observation time must strictly increase. Never replace a published entry.
4. For a synthetic Wazuh SCA report with a runtime collector token, run the following command. Omit `--every` for a single attempt.

```sh
python3 -m scripts.signed_queue harbor "$PLAN" host-configuration app \
  "$LAB/runtime.token" "$LAB/pin" "$LAB/inbox" "$LAB/journal" \
  --ca "$LAB/tls.pem" --every 30
```

The worker checks the grant before opening input, renews after waiting for the journal lock and checks again before submission. The API enforces authorization at commit. The worker checks only the next filename. A gap waits without skipping. An invalid signature, changed binding, denied grant or missing pending file stops delivery. A stale report rejected by the server needs operator review. Never refresh its timestamp to bypass the rejection.

## Recovery and evidence

The SQLite journal reserves the packet and projection digests before submission, then commits the API receipt and duplicate flag together. The worker retries temporary transport and service errors with bounded backoff and stops after five consecutive failures. After interruption, resume with the same files, key, binding and journal while authorized. If the API already accepted the observation, its idempotency check permits reconciliation without a second history row. No later report can displace a pending entry. This relies on one producer and preserved local state.

Retain original signed packets under producer custody through reconciliation. Keep a separate expected count and final file digest. After draining and stopping the relay, the local custodian can call `scripts.receipt_review.reconcile(cfg, binding, public, state, expected_count, expected_head)` with the staging configuration, four binding values in command order, raw public key bytes and journal directory Path. It checks the metadata chain, tenant audit integrity, exact observation history and each receipt reference including duplicate status. It opens no producer files. Independently verify retained signatures and hashes before archival. The journal alone cannot prove file contents, detect rollback of both stores and the external count, or enforce retention against a privileged operator. Retention policy, independent custody and provider signing authority remain pending.

Run `python3 -m unittest tests.test_signed_queue` for synthetic API checks and `make providers` with the [service prerequisites](services.md) for four actual disposable provider paths. The latter exits a child after HTTPS acceptance and before receipt commit, restarts the API and checks a single retained observation and reconciled duplicate. Provider state is disposable. These are local recovery tests with no production approval.
