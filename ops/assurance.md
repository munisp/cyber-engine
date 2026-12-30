# Continuous cybersecurity risk and assurance

Cyber Engine helps a risk owner compare current, authorized evidence with expected controls. A measured change can trigger investigation, independent verification and owner closure. The console is an isolated engineering implementation. Production release is held. Both organizations, their business assumptions and all peer data are invented.

## Run the console locally

Use a disposable single-user workstation with the [service prerequisites](services.md). The console needs the core Python environment, Java 21 and the pinned Keycloak distribution. A complete service installation already has that distribution. For a smaller installation run the following in a clean checkout and fresh virtual environment. Connected preparation fetches public dependencies only.

```sh
umask 077
python3 -m pip install -r requirements.txt
export SVC="$(mktemp -d)"
python3 - <<'PY'
import json, os
from pathlib import Path
from scripts.provision import fetch,extract
root=Path(os.environ["SVC"])
item,=[i for i in json.loads(Path("ops/services.lock.json").read_text()) if "keycloak" in i["url"]]
archive=fetch(item,root)
extract(root,item,archive)
archive.unlink()
PY
make desk-demo
```

Use the displayed loopback address only in a private disposable browser profile. Trust only the short-lived lab certificate in that profile. Do not disable TLS verification or use this profile with other sites. The private terminal displays temporary values for a selected synthetic role. Request the role again for a fresh code every 30 seconds. A code can be used only once. Do not record or share terminal output. End the demo with Enter and destroy the profile. No invitations or reports are sent externally.

For the automated browser exercise install Playwright 1.62.0 in the test environment, then use `python3 -m playwright install chromium --only-shell` or set `DESK_CHROMIUM` to a reviewed local Chromium binary. Run `make -s desk` on Linux as an unprivileged user. Only a successful run emits the aggregate result. The browser pins the disposable certificate public key and allows page requests only to the local console and Keycloak. This test and `make verify` are separate. The unit suite does not require Java, Playwright or a browser.

The browser drill also exercises a second synthetic tenant with a single
access-policy binding. A console pause invalidates prior collection evidence.
After resume, the relay sends one signed synthetic report under three fresh
collector grants. The drill checks denial after withdrawal and replays the
completed receipt after restarting the console. This is an HTTPS delivery and
audit test. The policy result comes from a fixture.

## Work through an assessment

1. **Establish scope.** Harbor starts with 23 synthetic asset and control pairs selected by the fixture owner. Summit starts with the base assessment disabled and a separate [financial mandate](financial-services.md) for synthetic records. The demonstration owner and reviewer each have seats in both organizations. The portfolio retrieves a separate audited summary per grant. It never computes a combined customer score.
2. **Onboard a stakeholder.** In Access, the administrator nominates a pre-registered member with an explicit capability list and deadline. A separate owner approves it. The member signs in after approval to accept or decline. Use separate browser profiles. The member can read assigned capability summaries only. A new approval needs a fresh session. Withdrawal and expiry deny future reads. Printed copies cannot be withdrawn.
3. **Authorize a plan.** In Summit, use Scope to select individual pairs, cadence and expiry. Nothing is selected by default. Run, pause, resume or revoke the plan. The enrollment is for an existing synthetic organization. There is no public tenancy registration, discovery, probing or device access. The [signed queue](signed-queue.md) and [assessment scheduler](assessments.md) handle pre-existing evidence separately.
4. **Review the baseline.** Overview shows the current enrollment, number of policies selected, evaluated pairs, gaps and latest 12 evaluation-time snapshots. Historical scores describe what was known then. Pending, expired or stale passes earn no credit in the current view. A disabled scope has no score. Capability rows with no checks require a separate review.
5. **Resolve risks.** Risks shows ownership, due dates, priority, evidence references and suggested actions. An analyst acknowledges the issue. A newer passing observation allows a separate reviewer to verify it. The owner closes the case. If another report arrives before closure, refresh the case and have the reviewer inspect the replacement evidence. A stale decision returns HTTP 409. An owner cannot close an unverified replacement. Local actions never modify customer systems.
6. **Model an outage.** In Impact the owner can save one versioned scenario per enrollment. Loss per incident equals hourly cost times downtime plus recovery expense. The annual estimates multiply this by each assumed annual probability of one occurrence. Net benefit subtracts the residual estimate and annual control cost from the baseline estimate. Negative values are preserved. Inputs are whole USD, whole hours and whole percentages. No probability is inferred from the assessment score.
7. **Report to leadership.** A local worker checks active plans every five seconds. It records at most one summary per observed evaluation generation in the audited tenant ledger. Rapid intermediate evaluations can be coalesced. Report displays the latest stored summary, its timestamp, five priority actions and audit receipt. Print or save to PDF locally. The snapshot can predate a change in case status. Open the live register for current status. No background email, scheduled engineering runs or production delivery are involved.

## Interpretation and model limits

The percentage of selected pairs with a pass or fail is evidence coverage. High-criticality assets count twice in each dimension. A dimension earns the weighted share of its enrolled pairs that pass. Unknown and deferred pairs remain distinct and earn no points. The score is withheld below 80% measured coverage or if any dimension has no measured evidence. A score never represents the unselected estate.

| Dimension | Weight | Examples |
|---|---:|---|
| Preventive controls | 30% | Access decisions, server and workload configuration |
| Detection | 20% | Telemetry continuity and indicator lifecycle |
| Exposure management | 20% | Completed dependency, image and findings reports |
| Response and recovery evidence | 15% | Backup currency and restoration status |
| Governance evidence | 15% | Software inventory and cloud attestations |

The weights and minimum coverage are demonstration choices. Recovery evidence alone does not measure incident response quality. Evaluate response and governance processes independently. A passing telemetry check demonstrates reporting continuity only. The separately displayed 16 capabilities and 32 software retests describe platform scope. They are not customer control attestations.

[Reference mappings](assurance.csv) group evidence by selected NIST CSF 2.0 subcategories, CIS Controls v8.1 families, ISO/IEC 27001:2022 Annex A identifiers and HIPAA Security Rule sections. They show observations and unscoped requirements without declaring a framework pass. These mappings are illustrative and partial. Validate applicability and interpretation independently using the [NIST framework](https://www.nist.gov/cyberframework), [CIS controls](https://www.cisecurity.org/controls/cis-controls-list), [ISO standard](https://www.iso.org/standard/27001) and [HHS guidance](https://www.hhs.gov/hipaa/for-professionals/security/index.html). [MITRE reference validation](mitre.md) remains separate from observed effectiveness.

The local three-neighbor classifier uses nine labelled synthetic examples. It weighs missing evidence, urgency, criticality and overdue status. It returns a suggested review path and contributing factors. Votes are neither probabilities nor validation of accuracy. Recommendations cannot change a case. The benchmark uses 24 simulated peers per sector with a fixed portfolio. It computes an aggregate median, suppresses undersized or repeated-identity cohorts and returns no peer records. It cannot estimate a real industry percentile. Real comparison would require separate consent, a validated peer population and independent privacy review.

## Identity boundary

The browser uses a real disposable Keycloak authorization-code flow with PKCE and a separate application TOTP check. Pinned issuer, public key, audience, client, subject, nonce, role and organization assignments constrain access. The console retains session state in memory and rejects reused time steps in the private factor journal. Logout removes the local session. Restart requires sign-in again. The realm, browser, OTP seeds and test issuer are on one machine, with no independently held factors or managed identity lifecycle. The legacy staging API still uses simulated human claims for fixtures. Browser tests cannot establish enterprise MFA acceptance. See [security limitations](../SECURITY.md).
