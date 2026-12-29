# MITRE alignment and defensive review

Assessment date **25 December 2026**. The assessment covers the isolated Cyber Engine staging service. The 32 backlog items and 16 platform capabilities are project scope. No MITRE certification or universal compliance is claimed.

| Reference | What is implemented | What remains open |
|---|---|---|
| [Enterprise ATT&CK](https://attack.mitre.org/resources/versions/) 20.2 | 32 distinct active IDs. The release contains 227 parent techniques and 479 sub-techniques. | Define relevant threats and assets per organization. Independently test detection and prevention. Do not treat the fraction of IDs as a compliance score. |
| ATT&CK Mobile and ICS 20.2 | 125 and 104 active IDs inventoried respectively. Seven Mobile and 12 ICS IDs mapped. | Establish scope and domain-specific coverage separately. |
| [D3FEND](https://d3fend.mitre.org/resources/ontology/) 1.6.0 | All 55 candidate IDs exist in the 271-row reference CSV. | Assess each control design, operating evidence and exceptions. These associations are local interpretations. |
| [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator) | Import selected Enterprise, Mobile or ICS IDs and export a version 4.5 layer. No browser upload occurs. | Review the layer privately. Absence of a linked event has many possible causes. |
| [CTI Blueprints](https://ctid.mitre.org/projects/cti-blueprints/) | Four adapted JSON drafts cover executive, intrusion analysis, campaign and threat actor reporting. | Analysts must establish impact, confidence, relationships and attribution. No authoring server or formal template conformance. |
| [ATLAS](https://atlas.mitre.org/) 2026.12 | Ten IDs mapped from 240 references. A separate AI asset type constrains reviews. | Validate the model inventory and AI risk evidence. |
| [MITRE INFORM](https://ctid.mitre.org/inform/) | 81 reference options across 22 components. Eight components allow supporting context. | Review the entire maturity assessment independently. |
| [Engage](https://engage.mitre.org/) | 31 activity IDs. Four permit limited passive context. | No engagement operation is performed. Governance and scope remain unassessed. |
| [Attack Flow](https://ctid.mitre.org/projects/attack-flow/) | Offline schema checks on individual flow and action objects in three historical STIX 2.1 bundles. | No causality, execution, full STIX certification or external exchange is claimed. |

## Review a completed exercise

Use the local service and tokens in the [runbook](runbook.md). Read-only roles can request `GET /v1/{tenant}/mitre-coverage`. Its data includes a seven-day count of reported gateway markers, draft executive brief, versioned crosswalk and Navigator layer. The count includes authorized activity and false positives. It is never a compromise count.

A reviewer can use `POST /v1/{tenant}/exercise-comparison` with a closed time interval within the last seven days, one scoped asset alias, a release and up to 200 unique IDs for one domain. A normalized report may be labeled navigator, caldera, atomic-red-team, artex or internal. Labels describe analyst-supplied provenance. They do not authenticate an external tool or imply native report support.

The default domain is `enterprise`. Use `mobile` with the staging alias `phone`, `ics` with `plant`, or `atlas` with `model`. The release is `20.2` for ATT&CK and `2026.12` for ATLAS. The response contains four drafts. For an ATT&CK review with linked observations the flow export places each observation at a separate starting point. ATLAS never produces a Navigator layer or flow. No evidence identifier, payload or asset alias is included in the drafts.

Use `--domain mobile` or `--domain ics` with the [Mobile](../evidence/mobile.layer.json) and [ICS](../evidence/ics.layer.json) examples. Use the [sample layer](../evidence/enterprise.layer.json) or a private Enterprise v20 layer restricted to the reviewed exercise. The converter takes every enabled entry regardless of color, score or tactic. It deduplicates IDs and drops comments and links. It rejects custom data sources, foreign domains and unknown IDs. Keep exported files private.

```sh
umask 077
python3 -m scripts.layer < evidence/enterprise.layer.json > "$LAB/expected.json"
python3 -m cyberengine.stage token "$LAB" --subject reviewer --out "$LAB/review.token"
python3 - "$LAB/expected.json" <<'PY' | python3 -m scripts.client "$LAB" "$LAB/review.token" exercise-comparison > "$LAB/comparison.json"
import time,json,sys
end=int(time.time())
print(json.dumps(dict(origin='navigator',release='20.2',asset='web',start=end-3600,end=end,
                      expected=json.load(open(sys.argv[1])))))
PY
python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["data"]["navigator"]))' < "$LAB/comparison.json" > "$LAB/review.layer.json"
```

To record a link, add an existing event UID in an entry's optional `evidence` field before submitting the comparison. The service verifies event integrity, active case, kind, source, tenant, asset, interval and unique use inside the report. A reviewer still needs to substantiate relevance. The result is a point-in-time comparison. It writes an audit digest and changes no incidents, policies or approvals. Export the response privately for future review.

- **Linked** means a reviewer supplied a compatible event. A single alert does not establish successful prevention, detection quality or attribution.
- **No link** means no evidence was supplied for a mapped entry. This includes contextual mappings without an eligible event class.
- **Unmapped** means the selected ID exists outside the crosswalk. An unrecognized or retired ID fails validation.

## Program review and corrections

Reviewer-only `POST /v1/{tenant}/program-review` takes a framework name (`inform` or `engage`) and an `items` array of `reference` and `evidence` pairs. For example, an existing gateway alert can supply context for `DM.4.1` or `EAC0001`. The service checks the catalog, current tenant, asset, source, event class, ledger and seven-day window. Each event and component may be used once per request. Assessment events also require a matching active enrollment, current verdict and latest evidence. The output lists components still lacking context. INFORM option labels are never awarded as scores. The [implementation](../cyberengine/frameworks.py) defines the limited evidence classes.

The [additional crosswalk](defense-map.csv) is a local analyst interpretation. The [synthetic exercise](../evidence/frameworks.json) tests whether each compatible signal can reach a reviewer. T1590 remains context-only. A mapping alone cannot show detection, operating effectiveness or control deployment. The 13 additional alert classes require the specified collector and asset type. A later event with the same name plus `_cleared` must include `remediates` with the exact original event UID. A reviewer verifies it and a different owner closes the case. Report import cannot trigger remediation.

## Defensive ARTEX signal

[MITRE software S9069](https://attack.mitre.org/software/S9069/) is a software reference, not a technique ID. The [published defensive guidance](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) describes a gateway header that can appear during enrichment. Our two local rules check that same weak indicator. Spoofing, authorized exercises and incomplete visibility can all change the result. The service never contacts or installs ARTEX, CALDERA or Atomic Red Team.

Use Linux CPython 3.12 and a new isolated environment outside the checkout. The pySigma dependency set has a newer PyYAML requirement than the core service.

```sh
python3 -m venv "$LAB_PARENT/detection"
export DETECTION_PYTHON="$LAB_PARENT/detection/bin/python"
"$DETECTION_PYTHON" -m pip install -r requirements-detection.txt
"$DETECTION_PYTHON" -m pip check
make detection
```

The producer `scripts.gateway_indicators` reads a JSON array of 1 to 200 observations on stdin, at most 128 KiB. Each item has an opaque lowercase 64-hex uid, integer UTC at, cs-method and a bounded printable cs-user-agent. Use `--asset web` or `--asset app` only for the approved export. Feed matches through the existing gateway collector. No collector or scheduler is enabled automatically. The producer compiles only bundled rules, uses bound parameters in a temporary in-memory SQLite database and sends no raw header. A trusted collector can still misreport an observation. No raw report, command, tool configuration or third-party destination belongs in the API.

## Catalog reproduction

Use the [official ATT&CK data index](https://github.com/mitre-attack/attack-stix-data/blob/master/index.json) to obtain the three version 20.2 STIX releases as enterprise.json, mobile.json and ics.json. Obtain [d3.csv](https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend.csv) and [d3.json](https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend.json). Use a private reference folder. Run `python3 -m scripts.mitre_catalog <folder>` to verify pinned hashes and rebuild the identifier snapshot. Catalog updates require a reviewed release. The generator excludes revoked and deprecated techniques. See the [upstream ATT&CK license](ATTACK-LICENSE.txt). MITRE has not reviewed or endorsed this implementation.

The same folder must also contain these pinned public reference files. A moving upstream file that no longer matches the recorded digest requires a reviewed snapshot update.

| Local filename | Source |
|---|---|
| atlas.yaml | [ATLAS data](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.12.yaml) |
| activities.json | [Engage activities](https://raw.githubusercontent.com/mitre/engage/main/Data/json/activities.json) |
| inform-data.json | [INFORM](https://raw.githubusercontent.com/center-for-threat-informed-defense/inform/main/docs/extra/inform-component-all-data.json) |
| flow-schema.json | [Attack Flow schema](https://raw.githubusercontent.com/center-for-threat-informed-defense/attack-flow/main/stix/attack-flow-schema-2.0.0.json) |
| stix.tgz | [OASIS STIX schema archive](https://codeload.github.com/oasis-open/cti-stix2-json-schemas/tar.gz/refs/heads/stix2.1) |

Run `python3 -m scripts.validate_frameworks "$REFERENCE_DIR"` from the repository root in the core Python environment. This validates the catalog, compares all three reference layers, starts a disposable HTTPS service, exercises all four domains and checks both valid and malformed objects against the local schemas. No reference retrieval occurs at runtime.

## Passive gateway correlation

A reviewer can send only an existing event identifier as the `evidence` field of `POST /v1/{tenant}/gateway-review`. The event must be a recorded gateway marker from an open or acknowledged case in the last seven days. The service verifies the tenant ledger and counts open identity, runtime and network alerts for the same asset within 15 minutes on either side. It excludes dismissed cases. An unavailable or paused source yields a null count. Zero means there were no qualifying local records. Neither result establishes safety. The time window flag only describes the interval available for review.

The service returns counts without raw headers or identifiers. No target, command, credentials, execution option or external callback is accepted. The marker and nearby alerts cannot identify an actor or prove whether activity was authorized. The operation cannot launch an exercise, change a policy or modify a case.

A program review can link an assessment pass only while it remains current for the active plan. Pending replacement, maintenance, or an overdue evaluation prevents using that pass. Reference validity, linked context, exercised controls and independent acceptance remain separate.
