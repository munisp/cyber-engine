# Staging release review

The production decision is held. All eight requirements remain pending. This application has no production promotion action. These checks apply to the repository and its local staging service. They cannot enforce an unrelated external deployment pipeline.

## Offline checks

From the repository root, use the core environment in the README and run `make release-review`. This compares tracked files with the digest inventory and checks the local regression summary, all 32 backlog entries, both tenants, release conditions, passive detection boundaries, restoration, service isolation and recovery results. Exit zero means the staging evidence is consistent. It grants no production permission.

Review binds every acceptance row to its backlog owner and task notes. It checks the 23 synthetic verdicts independently of native service outcomes, both delivery routes, the six service observations, the audit-file alert and the private MISP reader results. It reconciles domain membership and D3FEND candidate counts with the local catalog. The three Navigator layers must remain context-only. Synthetic links and validated flow objects must agree with the exercise configuration. Reference membership, a compatible signal and independent effectiveness evidence are separate questions. Run the upstream reference and detection checks separately to reproduce those results. A matching inventory cannot prove the services ran.

Both Make checks, review packet commands, archive staging and independent archive verification also compare every fully qualified test result with declarations in the tracked Python test modules under `tests` and `legacy`. The check parses source without importing those modules. It rejects stale counts, duplicated names, omissions, skips and substitutions. The current suite uses statically declared methods on top-level test classes. Review the inventory logic before introducing generated or inherited tests. Matching names alone cannot establish which code ran. Rerun the suite against the exact reviewed tree and retain independent provenance.

The direct command `python3 -m scripts.preflight --require-production` returns 3 for a held snapshot passing its evidence checks and 2 for inconsistent evidence. Use the Make checks for the additional test inventory comparison. Treat every nonzero result as a stop. The Make wrapper `make production-check` propagates failure through Make's own exit status. No environment flag can approve this build. The staging archive command checks the exact in-memory files before signing. The standalone signature verifier establishes archive integrity under the supplied key only. A local key cannot establish publisher trust.

The loopback report must distinguish the local decision fixture from upstream service results. Preflight checks three workflow restores in order. The approved copy has one outstanding action and zero effects. The replayed copy has one receipt. The rolled-back copy retains that receipt with no remaining effect. The drill checks the actor history, edits each quarantined copy, rolls back the edit and rechecks the retained audit head. It also attempts to recover the older active copy using the later rollback head. An independent reviewer must still confirm external custody.

The staging archive contains UTF-8 source and reviewed synthetic summaries. Inventory and archive creation reject binary inputs, local state directories, common private key formats, provider credentials and private report structures. Checks cover every object in JSON record streams, including renamed multi-record exports, and each document in YAML policy files. Policy mappings require unique string keys and disallow aliases. Inspect the actual diff before publication. Arbitrary prose, logs pasted into source, unrecognized field names and encoded data still require human review.

## Two-person evidence review

Use only the synthetic tenants, scoped tokens and TLS client in the [runbook](runbook.md).

1. Read `GET /v1/{tenant}/release-status` for the current version, gate identifiers, local artifacts and last review. The service checks all 16 bundled evidence files against the checkpoint and verifies the tenant audit chain. The evidence inventory must exactly match the union of gate artifacts. The service rejects indirect checkpoints, duplicate JSON keys and changes to any listed artifact. The offline preflight additionally checks the tracked source. A changed source requires a new tested inventory.
2. An owner posts `gate`, `version` and `action` set to `submit` to `POST /v1/{tenant}/release-review`. After the first entry, include `previous` with the most recent gate-specific tag. Use the tag inside the response data for subsequent requests.
3. A different reviewer submits `examine` or `request_changes` with the same gate, version and the submission tag as `previous`. The original owner can withdraw an active record. A reviewer cannot approve production.
4. Read the status again. A stale tag, conflicting decision or scope change stops the update. Reviews expire after at most one day, bounded by the submitting owner's access. A different checkpoint or tenant configuration supersedes earlier evidence. A withdrawn, expired or superseded gate needs a fresh submission.
5. A custodian can check the audit chain. Changes or deletions in the review ledger fail verification. Encrypted snapshots include the ledger. Independent custody and protection against rollback of the whole database remain pending.

## Acceptance responsibilities

| Gate | Independent requirement |
|---|---|
| Customer scope | Signed scope and data agreement from the customer risk owner |
| Real sources | Vendor compatibility, source ownership, privacy and sustained delivery approval |
| Security review | Independent isolation, application and release review |
| Availability | Measured redundancy, failure recovery and sustained service targets |
| Operations | Staffed support, escalation exercises and operating costs |
| Continuity | Business owner approval of restore, reconciliation and rollback |
| Identity | Managed MFA, account lifecycle, key rotation and custody |
| Distribution | Trusted build chain, reviewed dependencies, licenses and images |

The local artifacts listed under each gate provide context only. Do not submit customer evidence or credentials to this staging service or public repository.

## Independent checks in isolated staging

The TLS exercise signs a local review for each gate and verifies rejection under the wrong tenant and a different gate. It withdraws each decision, checks rejection again, then repeats the owner and reviewer process for the same scope. The old packet must remain invalid after re-examination. Each replacement must verify even after the other gates change. The evidence records rejection counts only. Both signing keys are local and the release remains held.

The [recovery and evidence guide](resilience.md) covers signed review packets, rollback detection against a retained audit checkpoint, publisher pin verification and the new broker and database drills. Signed synthetic review packets do not change the eight pending decisions. A missing or failed service exercise must be rerun before refreshing the staging inventory.
