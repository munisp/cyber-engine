# Financial services assurance

This is an isolated, synthetic demonstration. It cannot move funds, submit a return, perform a security test, certify controls or authorize release. The two lab tenants and every identity are fictional. Never supply bank records, customer identifiers, real keys or actual assessment material. Never point a browser session or lab service at a customer network.

## Reproduce a review

1. From a disposable checkout, prepare the base test environment described in the README. Run `make financial` unprivileged. The lab creates a private HTTPS service, synthetic accounts and two successive pairs of mandates. Each mandate uses separate test keys for the ledger, payment rail and assurance extract. The Ghana and Senegal examples change individual postings by opposite amounts. The net difference stays zero while two records disagree. The supplier exit check lacks evidence.
2. The exercise retries the signed packet, submits a correction, rejects closure before verification and persists a separate reviewer decision. It restarts the API, checks both decisions, closes each window and withdraws both mandates. Only a successful run emits the aggregate. No live bank connector is involved.
3. For the console, use the [Keycloak setup](assurance.md) and run `make desk-demo`. Sign in as the synthetic owner, select Summit and open **Financial services**. Compare the payment exception and the unknown supplier review. Change the language of the printable draft. Technical identifiers and operator actions retain their source names. Use **Revoke financial mandate** to withdraw financial access separately from Scope. End the demo to destroy the temporary files.
4. Run `make desk` for the automated browser retest. The synthetic source supplies a corrected window, a separate reviewer verifies the exact receipt and the owner closes it. The test checks persistence after a console restart. A new window never closes an older one.
5. Run `python3 -m scripts.financial_readiness NG` in a verified checkout to view the local handoff. Replace NG with a country code below. The command checks the source inventory, preflight report and regression declarations. It lists eight release gates and five financial review tasks. None can be approved through the command.

## Scope and evidence

| Phase | Local workflow | Boundary |
| --- | --- | --- |
| P0 | Service posture, governance evidence, payment comparison, channel authentication, privileged access and transaction alert review | A large amount triggers a review flag. It cannot determine fraud. |
| P1 | Three private report inputs, supplier withdrawal, completed exercise results, recovery against service objectives and cloud/API controls | Generic staging contracts only. No provider account, customer connector, vendor certification, attack execution or claims about deployed controls. |
| P2 | Country calendars, five Nigerian preparation topics, printable language choices, local-currency loss range and five model checks | Risk estimates use owner assumptions. AI checks describe prior validation, drift, bias, robustness and training integrity reviews. Independent model performance is unknown. |
| P3 | Restart, withdrawal, two-person review, artifact checks, acceptance register and pilot handoff | Security assessment, operating capacity, local license, authorized pilot and bank acceptance still require external decisions. |

The [OpenAPI contract](openapi.json) describes six endpoints under the existing tenant prefix. The owner explicitly approves a separate `fs-plan` for one settlement service, all five named assets, one institution profile, source keys, a freshness limit, a threshold and a time window of at most 30 days. No financial mandate exists at bootstrap. Changing the scope invalidates it. In the browser exercise the fixture owner explicitly authorizes Summit only. The base assessment plan and financial mandate expire and revoke separately. Revoke both to stop both workflows.

The database collector submits a completed `fs-batch`. The three producers sign distinct parts using Ed25519. Every signature binds purpose, source, tenant, enrollment, increasing window number, revision, observation time and currency. The service stores signed inputs in the tenant audit history. The [exchange helper](../scripts/financial_exchange.py) reads only three named private regular files, rechecks authorization before every read and after assembly, verifies producer signatures and rejects mixed windows. The server performs its own checks. The lab runs all producers on one machine. Independent key custody remains unproven.

Each book contains at most 64 rows with window-local numeric references. Amounts are integer minor units, with 100 per NGN or GHS and one per XOF. Reversed rows contribute zero to the net. The comparison checks individual references, channel, reversal state and amount. Missing or incomplete input cannot yield a payment pass. The alert threshold is applied to active core postings. The declared review result is separate from the number flagged. No customer or payment identifiers belong in this protocol.

Use `fs-status` to inspect the newest window and the oldest open window. The summary covers the newest window only. Earlier open counts remain separate, including a redacted count from retired mandates. Prior mandate findings require separate historical reconciliation. A retest keeps the sequence, advances the revision by one and carries forward previously reported references. Review the oldest window first. A reviewer uses `fs-verify`, then the owner uses `fs-close`. Both require the original finding and latest receipt. New evidence invalidates the review. Expired passing results become unknown. A historical closure never grants continuing approval. Limit each mandate to 256 windows. Do not use the demonstration for unbounded ingestion.

### Revising a completed report

A report reference identifies one kind of completed exercise and one set of results throughout a mandate. Reusing it with a different date, authorization, reviewer independence, exercise count, signal count or open finding count fails. Use a new reference for a new result. A missing delivery timestamp can be supplied in a signed revision. A recorded timestamp cannot change or disappear on reuse. A payment provider cannot replace an internal or external report in a window with pending, overdue or late delivery evidence. Supply the original missing evidence first. A late delivery stays a historical failure requiring separate human resolution. A later test cannot repair its timing.

The desk lists receipt gaps across all windows, including the earliest affected window, revision and recipient. Counts represent missing or late evidence per window and recipient. A report reused in two windows can contribute twice. Each window requires its own signed correction and fresh review. The newest control summary remains separate. Revocation hides the register and stops further retries under that mandate.

### Interrupted acknowledgements

Keep the three original private files unchanged until delivery has been reconciled. Preserve a trusted digest of the normalized signed batch separately. Reassemble with that digest as the exchange helper's `pin` after a sender interruption. A different validly signed batch fails the pin check. Only an authenticated, identical packet in the active tenant and mandate can recover a historical receipt. This readback does not renew the observation time, reopen a closed window or override its latest review. A conflicting revision returns HTTP 409. Reconcile it manually before sending a new revision.

In `make financial` each sender exits with code 74 after first acceptance, before saving an acknowledgement. The Ghana and Senegal exercise retains the original digests in memory and private extracts on disk. The lab corrects both windows, restarts the API, verifies each original receipt and rejects conflicting submissions. It closes both periods and withdraws both mandates.

## Review after withdrawal

The same two fictional tenants enroll under fresh Nigerian deposit bank and payment service provider mandates. Each corrects the first window. The provider also sends a second window with a payment discrepancy and missing supplier evidence. The API restarts before closure. Both senders rebuild the original packet from three signed files under fresh scope checks and recover the original receipt. Each owner closes only the first period. After withdrawal, the API denies retries and stops disclosing financial details. Offline review is limited to a custodian with approved access to retained synthetic history.

1. Before stopping the lab, retain the ordered normalized sender packets for one mandate in memory. Exclude exact duplicate transport attempts. Call `scripts.financial_review.commitment(tenant, enrollment, settings, packets)` on the sender copies. Create a private JSON object with exactly three fields. Use `settlement-history-v1` as `purpose`, the mandate reference as `enrollment` and the commitment as `expected`. Store the object outside the checkout. Retain its `cyberengine.store.digest` separately from the file. Never reconstruct a missing sender record from the receiving ledger.
2. Stop the lab API. Use `scripts.anchor` to seal the current tenant audit history. Retain the receipt digest and auditor public key independently. The audit key must differ from all three producer keys. Use owner-only, single-link private files and raw 32-byte public keys.
3. With the private paths and separately trusted digests, run the following on the stopped lab. Use the correct fictional tenant name.

```sh
python3 -m scripts.financial_review "$CONFIG" "$SENDER_PIN" "$RECEIPT" "$AUDITOR_PUBLIC" harbor \
  --expected "$SENDER_DIGEST" --checkpoint "$AUDIT_DIGEST"
```

The command rechecks the exact signed head inside the read transaction. It checks producer signatures, ordered revisions, retention of transaction references and pending report obligations, recorded outcomes at historical times, reviewer and owner decisions, withdrawal and sender agreement. Counts of historical failures and unknowns are per control per revision. They remain visible after correction. A successful review can contain open periods. It grants no authority to resume, close, submit or certify. On exit 2, preserve both histories and investigate scope, custody or integrity independently.

The synthetic lab writes and flushes the private sender file before restart. It invokes a fresh review process per comparison with the API stopped. One operator retains all keys and digests. The exercise does not cover loss of the harness or disk, independent custody, approved retention periods or multi-host recovery. The aggregate in `evidence/financial.json` now separates `ghana_senegal` from `nigeria`. Earlier counts for the first two mandates are under `ghana_senegal`.

## Jurisdiction review

These are partial planning aids based on public material reviewed in December 2026. Verify applicability, local dates, exceptions, updated notices and official submission formats with each institution before any reliance.

- **NG** supports six institution categories from the [CBN CSAT notice](https://www.cbn.gov.ng/Out/2026/CD/Letter%20to%20all%20Banks%20and%20Select%20OFIs%20on%20the%20deployment%20of%20the%20CSAT%20-%20final.pdf). Five groupings organize evidence for discussion. They do not reproduce portal questions, submit a return or determine compliance. Validate the applicable banking or other financial institution framework and reporting period. The [banking framework](https://www.cbn.gov.ng/Out/2024/BSD/CBN%20Risk-Based%20Cybersecurity%20Framework%20for%20DMBs%20and%20PSBs_2024.pdf) has a narrower scope than the notice.
- **GH** uses an explicitly supplied tier. [Bank of Ghana 2026 directive](https://www.bog.gov.gh/wp-content/uploads/2020/06/Cyber-Information-Security-Directive-2026.pdf) sections 121–122 guide the calendar and model evidence. Select one, two or three calendar years for tiers 1–2, 3 or 4–5 respectively. Check supervisory directions and [service licensing](https://csa.gov.gh/services/licensing-of-cybersecurity-service-providers/) separately.
- **BJ, BF, CI, GW, ML, NE, SN and TG** use the payment provider profile under [BCEAO Instruction 001-01-2024](https://www.bceao.int/sites/default/files/inline-files/Instruction-No001-01-2024_relative_aux_services_de_paiement_dans_l-UMOA.pdf), articles 82–84. Track annual internal and external test records separately. Calculate a 30-calendar-day delivery date from each test with distinct Central Bank and Banking Commission receipts. Annual risk reporting and major incident notification require separate human review.
- **SL, LR, GM, GN and CV** are handoff-only. The readiness tool labels them unmapped. The assessment API rejects them until local rules are reviewed.

The calendar uses local dates, clamps a leap-day anniversary to February 28 and treats the due date as inclusive. A reported delivery date is a signed assertion, not an independently verified receipt. Authorization, independent review, signal linkage and findings are separate fields. Local review criteria can exceed the reference requirement. No automated attack or signal attribution is performed.

## Pilot and operating decisions

For a future approved pilot, name the bank sponsor, privacy officer, settlement owner, independent assessor and duty lead. Establish data location, deletion, processor terms and legal authority first. Agree on a single service, case volume, objectives and stop conditions. Rehearse with fictional records. Measure mismatches, unknowns, repeat delivery, independent review, restore and rollback. Stop if evidence crosses scope, a decision loses its source or a reported recovery cannot be reconciled. Preserve evidence within the approved boundary and require independent review before resumption.

The annual scenario multiplies a low and high single-event impact in whole local currency by one annual likelihood in basis points. No exchange rate, event correlation, loss history or capital model is assumed. A bank risk committee must calibrate any decision model. Obtain independent security, reliability, business recovery, staffing and distribution decisions before any production use.
