# NewWave Cyber Defense | offline correlation lab 0.1

Apache-2.0 example implementation. No integrations, network requests, agent installation, user authentication or actions against systems. Use invented identifiers and synthetic fixtures only. Every report embeds its complete input in plaintext. Never use production records, secrets, PHI or personal information. This lab cannot prove containment, provide tenant isolation or establish compliance.

## Try it

Open examples/clinic.html locally with JavaScript enabled. Select the first case. Compare the principal on both events. Rehearse each step and mark it rehearsed. Filter to Rehearsed, export your exercise record and reopen the exercise. A reload clears the checklist. Expand the timeline to see the patch receipt. The higher-priority portal case stays open. A missing network signal is a reason to verify source health.

## Reproduce (Python 3.10+, standard library)
From the extracted directory run
```
python3 -m unittest -v
python3 defense.py examples/clinic.ndjson --tenant harbor-demo --as-of 2026-12-20T10:00:00Z --out demo.html
python3 defense.py examples/clinic.ndjson --tenant harbor-demo --as-of 2026-12-20T10:00:00Z --out demo.json
```
The generator requires a new output path each time. The optional UI logic test uses Node 20+ and a minimal DOM. Run `node test_report.mjs demo.html`. TESTS.txt records local checks. No browser rendering or end-to-end connector tests are implied.

## Data contract and design limits
Use one JSON object per line, seven exact fields as shown in examples/clinic.ndjson. IDs (tenant, id, asset, principal) start with an ASCII letter or digit and may then include letters, digits, dot, underscore or hyphen up to 64 total. Use null principal only outside identity and repository events. Use exact UTC timestamps to seconds. Source and kind must match SIGNAL in defense.py. Never put any credential value in a field. A file must contain at most 4,000,000 bytes, 10,000 lines and 2,048 characters per line. A tenant mismatch, conflicting ID, unknown field or future time fails the batch. The tenant flag is a consistency assertion, never an access control.

The engine de-duplicates equal records by id, sorts on time and id, and pairs each second signal with its latest strictly earlier precursor in the same scope, within the inclusive window in PAIRS. Equal times do not match. One signal may support multiple hypotheses. The engine uses no machine learning. Unmatched signals stay visible as P2 leads except patch receipts, which are context. P1 means correlated review priority only. Tactic tags indicate context, not attribution. No active tests, raw logs, credential handling or automated operational action. The snapshot has no persistent store, real approval boundary, streaming watermark, asset inventory, suppression or coverage proof.

## Production roadmap
Read the companion blueprint. Start with three read-only source contracts and a customer-owned identity/asset mapping. Test source silence separately. Replace flags with authenticated scopes, enforce RBAC and audit every operation. Use a durable case store and a policy-controlled workflow service. Verify authorization, evidence integrity and recovery independently before any live use. Review all licenses and trademarks before distribution. Suggested contributions include synthetic tests, schema versioning and accessibility checks. Report security defects privately to the deploying organization's security contact without including live data.

## Planning files
control-map.csv links the video to candidate safeguards and verification evidence. pilot-backlog.csv contains 32 proposed implementation and acceptance items. It does not claim live completion.
