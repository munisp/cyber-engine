# Signed report intake and remediation review

This workflow uses pre-existing, synthetic security reports. A tenant owner must explicitly enroll each asset and control. The scheduler reads tenant records only. It cannot run a producer, discover assets, contact customer systems or make changes. The [service drills](services.md) have separate evidence. The eight profiles below have synthetic format tests only.

## Workflow

1. Choose the control and asset from the policy table. Use the [enrollment procedure](assessments.md) with that specific binding, a cadence within the freshness limit and a fixed expiry. A policy change invalidates earlier grants. Review and re-enroll explicitly.
2. Prepare one synthetic extract per binding. Reduce the original output to the fields documented below. Do not include credentials, endpoints, source code or customer data. The original observation time must survive conversion. Never refresh an old report by changing a timestamp.
3. Pin an independently supplied Ed25519 public key for that source and enrollment. Keep the key outside the producer's write area. The detached 64-byte signature covers the exact bytes of the UTF-8 JSON envelope, including the tenant, control, asset and enrollment. The key file contains 32 raw public bytes. Provide private, single-link, owner-only regular files. Use a trusted parent directory.
4. The optional signed relay supports all 19 completed-report formats. It checks the current grant before opening the file and projects the verified bytes in memory. It rechecks the grant and the pinned key before sending the observation. The API checks enrollment again in the write transaction. A mismatched key, signature or binding stops delivery. The relay never evaluates code in a report.
5. The worker creates or updates one review case per asset and control. A matching replay has no additional effect. A same-time correction with different content is rejected. Submit a later genuine observation. The API keeps the minimized observation, digest and audit receipt. Original reports and signatures stay with the producer. Repeated evaluations do not create duplicate open cases.
6. An analyst acknowledges the case. A new passing observation can supply proof for independent review. A reviewer verifies the evidence and an owner closes the case. A new adverse result blocks closure. Re-enrollment requires fresh verification. Notifications stay inside the local inbox.

## Extract contract

These are Cyber Engine input conventions. An upstream export may require a trusted local conversion. For example, convert time values to UTC epoch **seconds** before signing. Never execute JavaScript from an exported report. The file must be at most 4 MiB. Use an integer in the range 0 through 10,000 for the assessed population and counts. A missing or zero population cannot support a pass. The population describes the approved work completed, independent of the number of findings.

| Control | Source and asset | Producer | Required payload subset |
|---|---|---|---|
| dependency-review | release / repo | dependency-track | Project metrics with components, vulnerabilities, critical, high, medium, low and unassigned totals. Components must match the assessed population. |
| image-inventory | kube / node | trivy | SchemaVersion 2, CreatedAt and package Results with Class and Target. Each vulnerability has PkgName, InstalledVersion, VulnerabilityID and Severity. Count repeated package matches once per target. |
| package-review | release / repo | grype | descriptor.name equal to grype and matches with artifact.id, vulnerability.id and severity. Ignored matches prevent a clean pass. |
| infrastructure-review | repository / repo | checkov | One results object with failed_checks, passed_checks and skipped_checks. Summary counts must reconcile. Skips and parsing errors prevent a clean pass. |
| cloud-controls | inventory / web | prowler | Array of selected OCSF status_code and normalized time fields, with severity for failures. Only explicit PASS or FAIL yields a definite result. |
| cloud-findings | inventory / web | scoutsuite | One service findings map with a nonblank identifier, checked_items, flagged_items and a normalized level of danger, warning or info per check. Supply JSON only. The assessed population is the sum of checked items. |
| findings-review | repository / app | defectdojo | One page with count, next, previous and results. Each record includes integer id, active, false_p and severity. A partial page cannot establish a pass. |
| exposure-review | runtime / app | greenbone | Selected Severity columns of a completed results CSV as a JSON array of objects. Log rows are informational. No live connection. |

The outer object includes tenant, enrollment, asset, control, observed_at and report. The report contains producer, complete, generated_at, assessed and payload. Use JSON booleans for flags. For a finished Grype extract the report portion might look like this.

```json
{
  "producer": "grype",
  "complete": true,
  "generated_at": 1700000000,
  "assessed": 1,
  "payload": {
    "descriptor": {"name": "grype"},
    "matches": [{"artifact": {"id": "example"}, "vulnerability": {"id": "example", "severity": "High"}}]
  }
}
```

The example time is historical. The [synthetic exercise](../scripts/exercise.py) generates current examples, a fresh test key per new control, an altered file rejection and an idempotent replay. No enrollment or signing key is committed.

## Local operator commands

Use the private LAB created by the README, an active plan, the correctly scoped local token and a pinned key. Omit the optional interval for a single delivery. In recurring mode a failure stops the process. Resolve the cause and restart with the authorized binding.

```sh
umask 077
python3 -m scripts.signed_intake harbor "$PLAN" package-review repo \
  "$LAB/release.token" "$LAB/extract.json" "$LAB/extract.sig" "$LAB/pinned.pub" \
  --ca "$LAB/tls.pem" --every 60
```

Use a separate shell for the read-only dashboard. The local operator client calls GET /v1/harbor/assessment-overview. The renderer refuses a disabled or withdrawn plan and never overwrites an existing output.

```sh
umask 077
python3 -m scripts.client "$LAB" "$LAB/view.token" assessment-overview |
  python3 -m scripts.dashboard "$LAB/overview.html"
```

To build a standalone demonstration without any enrollment inputs, run the isolated exercise with a fresh output path.

```sh
POSTURE_HTML="$LAB/example.html" make -s exercise
```

## Interpreting results

- **Coverage** is the percentage of enrolled checks with a current pass or fail. Unknown and deferred checks remain visible. Pending results do not earn passing credit.
- **Weighted failure rate** divides the weight of definite failures by the weight of all definite results. A high-criticality asset carries weight two and other assets weight one. With no definite results the rate is unavailable. The weights are an explicit staging assumption pending review by a risk owner. This local prioritization rule is not a compliance rating or a probability of compromise.
- **Priority** is raised for a high or critical finding or an adverse result on a high-impact asset in these profiles. Existing higher priorities are preserved. Provider counts refer to the selected report only. The system does not infer that findings across producers are identical.
- **History** shows the last 12 evaluations under the active plan. A saved snapshot can become stale. Revocation prevents new collection and hides active results. It cannot recall exported copies.
- **Trust** rests on local test identities. File verification protects this intake path. The underlying API still accepts authorized collector assertions directly and cannot independently guarantee original report completeness, signature custody or producer identity. Preserve evidence under an approved retention policy. Managed key distribution, independent verification, production scale and customer sign-off remain outstanding.
