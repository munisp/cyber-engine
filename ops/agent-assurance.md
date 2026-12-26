# AI agent assurance

This opt-in workflow evaluates completed observations for an AI asset. The synthetic lab uses the asset alias `model`. A reviewer may authorize a narrowly bounded read of local counts. No route installs a skill, invokes a model, opens an MCP connection, fetches a URL, inspects host workloads or sends material outside the lab. The existing risk score, 23 recurring assessment controls and eight release gates keep their own meanings.

## Try it in the console

Use the [isolated console instructions](assurance.md). In `make desk-demo`, select Harbor and open **AI agents** as the reviewer. Acknowledge the earlier evidence gap before reviewing the replacement. Check the artifact, tool manifest and observation receipt in **Evidence fingerprints**. Inspect the 16 outcomes and requested read scope. Select **Approve local reads** or **Deny local reads**. The owner can withdraw the entire enrollment. Switching to Summit shows an independent disabled asset until explicitly enrolled.

The automated `make desk` exercise signs a synthetic observation, delivers it twice over loopback TLS, verifies the duplicate, reviews it under Keycloak and TOTP, reads one local aggregate, revokes the enrollment, restarts the service and requires the previous read to be denied. An invited stakeholder has no access to this view. The evidence is recorded in [desk.json](../evidence/desk.json).

## Recommendations implemented

| Reference | Cyber Engine behavior | Limits |
| --- | --- | --- |
| [ClawSecure capability list](https://github.com/ClawSecure/clawsecure-openclaw-security/tree/664374041862421ae1fbddf0d84cfca2d47235cc) | Compare exact skill identity, pinned provider hash, artifact bytes and tool definitions. Require review after each changed observation. | No access to proprietary scoring, hosted monitoring, malware signatures or a live clearance service. |
| [Clearance contract](https://www.clawsecure.ai/api/v1/clearance) | Use a signed extract of an already completed exchange. Only a SECURE status with MATCH and the approved provider hash can satisfy clearance. | The local producer vouches for the exchange. Its signature does not authenticate the vendor independently. |
| [Awesome LLM Security](https://github.com/beyefendi/awesome-llm-security/tree/edc3d5d42d1ea3977b9ecdc24c667e00682f4b41) | Check guardrail evidence, retrieval provenance, agent permissions, trace counters, budgets, human decisions and supply chain drift. | This catalog contains many independent projects. No untrusted agent, adversarial harness or third-party model runs here. |
| [MCP tool inventory](https://modelcontextprotocol.io/specification/2025-11-25/server/tools) | Fingerprint a single completed tools/list response. Reject incomplete, ambiguous or duplicate inventories. | Changes indicate a need for review. A stable manifest does not prove server behavior. |
| [OWASP excessive agency guidance](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/) | Permit only the named count operations after independent review. Enforce the enrollment budget in the same transaction as its audit receipt. | The local gate does not enforce policy in a third-party runtime. |

These references inform the design. Local control names do not claim official category mappings, MITRE effectiveness, compliance or independent acceptance.

## Roles and API

All paths are below `/v1/{tenant}/`. See the [request schemas](openapi.json) and [synthetic exercise](../scripts/agent_lab.py). Use the authenticated local client in the [runbook](runbook.md). The agent enrollment is separate from general assessment plans. Neither grants access to the other.

| Method and operation | Role | Purpose |
| --- | --- | --- |
| POST agent-plan | Owner | Select one in-scope AI asset, exact pins, producer public key, expiry, freshness and budgets. Only one active enrollment per asset. |
| GET agent-grant | Release collector | Obtain only active asset and enrollment bindings before reading a private packet. |
| POST agent-report | Release collector | Submit signed evidence for that exact tenant, asset and enrollment. |
| GET agent-status | Analyst, reviewer, owner, custodian | Read current verdict, reason, fingerprints, control results and bounded read scope. |
| POST agent-ack | Reviewer | Acknowledge the oldest outstanding failure or unknown by receipt under the current active enrollment. |
| POST agent-review | Reviewer | Approve the current passing observation or deny it. Denial cannot be reversed against the same observation. |
| POST agent-read | Analyst | Present enrollment, observation and approval receipts plus an allowed tool. Return only event totals or counts by case state. |
| POST agent-revoke | Owner | Retire the enrollment and invalidate prior access. Rotation requires a fresh enrollment and review. |

The local read endpoint demonstrates a policy decision under an existing human session. It does not issue agent credentials or expand data access through the ordinary analyst endpoints. Each successful read consumes one unit across the entire enrollment, including after subsequent reports. Each new report supersedes previous approval. A review decision never grants production approval.

## Producer contract

1. Establish the approved baseline independently. Use the SHA-256 of the exact inert artifact bytes, the digest of the exact case-sensitive trimmed skill identifier, the canonical digest of the complete tool definitions sorted by name and the provider's published content hash. Use the provider value from the recorded request, normalized to lower-case hex without a prefix. Never substitute a locally computed file hash for that value.
2. Use [fingerprints](../scripts/agent_material.py) with material already present in an authorized producer. It accepts up to 4 MiB of artifact bytes and 1 MiB of UTF-8 JSON for a single final JSON-RPC tools/list result with 1–128 unique definitions. It hashes descriptions, annotations and schemas without interpreting or resolving them. Non-final pages and extra result fields require prior producer review.
3. Use `from_completed_material` or [project](../scripts/agent_intake.py) with the recorded HTTP status, identifier, request hash and selected response columns normalized to `skill_identifier`, `status` and `integrity`. These are the local extract field names. A failed exchange or mismatched echo stops projection. Preserve the oldest contributing observation time. Never refresh timestamps by polling. A transport failure supplies no replacement evidence and a previous decision remains subject to its original expiry. Revoke immediately if trust is lost.
4. Supply the 12 named safeguard outcomes from the completed review. Use `unknown` for absent evidence. Include a bounded trace summary with run count, completeness, peak resource use and violation counts. An absent, partial or empty trace prevents a pass. A positive violation count or a peak above the owner limit overrides a conflicting pass. A failed report creates a model integrity case. A later pass does not close it. Missing or stale evidence keeps reads blocked.
5. The authorized producer signs `signed_bytes(evidence)` with its Ed25519 key. The signed bytes include the versioned purpose and the strict normalized model, including defaults. Store the packet, raw 32-byte public pin and short-lived release token separately in private files outside the checkout. Keep the private signing key with the producer. Packets are limited to 32 KiB. Archive review blocks recognized packet and pin documents.
6. Use one explicitly bound input file. For example, in a private synthetic lab with an active grant and local TLS certificate run the following command. Omit `--every` for one delivery.

```sh
python3 -m scripts.agent_intake harbor model "$ENROLLMENT" "$TOKEN_FILE" "$PACKET" "$PIN" \
  --ca "$LAB/tls.pem" --port 8443 --every 60
```

The relay rechecks grant and pin before submission. A failed read, signature check or delivery stops polling. Correct the problem and retry the same packet. Exact replay returns the prior receipt. Older or conflicting same-time evidence is refused. Polling reads the latest file, so keep each version until acknowledged. The relay cannot recover intermediate versions overwritten by a producer.

The API independently checks signatures, source, scope, enrollment and time. The authenticated tenant history retains signed observations and reviewer decisions. Backup recovery needs an independently retained audit head to detect wholesale rollback. The lab does not establish producer truth, runtime isolation, immutable external custody or customer acceptance.

## Prior observations

The status view reports the number of unresolved failed or unknown observations and the oldest outstanding receipt for each active tenant asset. Review follows ledger order, including earlier enrollments of the same asset. A newer pass cannot erase these records. Only the reviewer may post the current asset, enrollment and oldest observation receipt to `agent-ack`. Repeated, out-of-order and previous-enrollment requests are rejected.

Acknowledgment records that a reviewer examined the evidence. It cannot close the investigation, turn a finding into a pass or release data. After the queue clears, a current passing observation still needs its own approval. A historical approval that predates a required acknowledgment must be renewed. When inactive, the asset remains blocked. Restoring valid scope reveals any remaining backlog.

## Independent model review

A settlement analyst might receive an AI summary that a reconciliation window balanced. A reviewer needs evidence from the service that recorded the result. This optional profile compares two signed accounts of a completed window. It cannot verify the underlying source systems or modify a settlement. [Campaign research](https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/) and the [MITRE update](https://attack.mitre.org/resources/updates/updates-december-2026/) provide context. These checks do not detect or run an offensive framework.

1. The owner adds `assurance` to `agent-plan` with one public channel alias in this tenant's inventory, a separate Ed25519 witness public key and one to four unique approved model digest and hosting pairs. Pin an immutable local artifact or a canonical hosted provider, deployment and revision record. Keep these distinct from the skill provider hash. Hosting alone says nothing about the license, jurisdiction or privacy of a model. Changes to policy require revocation and a new enrollment.
2. In `agent-report`, the producer supplies the complete set of model routes used across the window including delegated work, the number of distinct runs covered, completeness, whether any work continued after a stop and the claimed outcome digest. Include a bounded trace. An unapproved pair or continuation after a stop fails even with other evidence missing. A partial report, empty inventory or run count discrepancy cannot pass.
3. The witness independently derives the observed outcome digest from an authorized closed record. Both parties must agree on a versioned canonical projection binding a unique window reference, channel, scope and result. Use synthetic inputs here. Do not send raw financial data, prompts, keys or identifiers. Hashing predictable personal data does not anonymize it. The witness checks inventory reconciliation, current patch evidence, MFA, resolution of exposed keys, least privilege, human change review and propagation of stop decisions. Use unknown for missing evidence. Neither party should infer a pass from silence.
4. The witness signs `witness_bytes(evidence, record)` from [model_assurance.py](../cyberengine/model_assurance.py). This binds the normalized observation without its witness field and the witness record under a separate purpose. Use the oldest contributing observation time for the shared evidence. Attach the record and signature, then have the producer sign the complete observation as usual. Existing v1 packets omit the absent extension when signing. Different keys alone cannot establish organizational independence. The owner must validate custody and separation of duties.
5. Review **AI agents** for both reported and approved routes and all 26 checks. Missing evidence remains unknown, a signed disagreement opens a case, and either blocks reads. Invalid signatures and out-of-scope records are rejected without replacing the prior observation. Revoke on loss of trust. A new valid observation requires fresh human approval even if the replacement model is already on the list. Existing enrollment budgets and pending findings survive the switch.

Run `python -m scripts.model_review` in the local test environment. The [exercise](../scripts/model_review.py) starts the actual staging API, signs synthetic fixtures in memory, tests replay across restart, superseded approval, conflicting outcomes and withdrawal, then removes the temporary tenant stores. Local and hosted labels are simulated. There are no model connections or runtime intervention. A successful review authorizes only bounded local counts. Independent service validation, organizational controls and customer acceptance remain pending.
