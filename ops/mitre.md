# MITRE alignment and defensive review

Assessment date **25 December 2026**. The assessment covers the isolated Cyber Engine staging service. The 32 backlog items and 16 platform capabilities are project scope. No MITRE certification or universal compliance is claimed.

| Reference | What is implemented | What remains open |
|---|---|---|
| [Enterprise ATT&CK](https://attack.mitre.org/resources/versions/) 20.2 | 10 distinct active IDs across nine crosswalk rows. The release contains 227 parent techniques and 479 sub-techniques. | Define relevant threats and assets per organization. Independently test detection and prevention. Do not treat the fraction of IDs as a compliance score. |
| ATT&CK Mobile and ICS 20.2 | 125 and 104 active IDs inventoried respectively. Zero mapped in these domains. | Establish scope and domain-specific coverage separately. |
| [D3FEND](https://d3fend.mitre.org/resources/ontology/) 1.6.0 | All 19 candidate IDs exist in the 271-row reference CSV. | Assess each control design, operating evidence and exceptions. These associations are local interpretations. |
| [ATT&CK Navigator](https://github.com/mitre-attack/attack-navigator) | Import selected Enterprise IDs and export a version 4.5 layer. No browser upload occurs. | Review the layer privately. Absence of a linked event has many possible causes. |
| [CTI Blueprints](https://ctid.mitre.org/projects/cti-blueprints/) | A draft executive briefing in the coverage response uses selected concepts from the executive template. | An analyst must verify scope, baseline, confidence and business impact. No authoring server, full template set or conformance validation. |
| [MITRE INFORM](https://ctid.mitre.org/inform/), [Engage](https://engage.mitre.org/), [ATLAS](https://atlas.mitre.org/) and [Attack Flow](https://ctid.mitre.org/projects/attack-flow/) | No formal assessments. | Assess program maturity, engagement governance and AI risk. Validate any future structured flow exchange separately. |

## Review a completed exercise

Use the local service and tokens in the [runbook](runbook.md). Read-only roles can request `GET /v1/{tenant}/mitre-coverage`. Its data includes a seven-day count of reported gateway markers, draft executive brief, versioned crosswalk and Navigator layer. The count includes authorized activity and false positives. It is never a compromise count.

A reviewer can use `POST /v1/{tenant}/exercise-comparison` with a closed time interval within the last seven days, one scoped asset alias, a release and up to 200 unique Enterprise IDs. A normalized report may be labeled navigator, caldera, atomic-red-team, artex or internal. Labels describe analyst-supplied provenance. They do not authenticate an external tool or imply native report support.

Use the [sample layer](../evidence/enterprise.layer.json) or a private Enterprise v20 layer restricted to the reviewed exercise. The converter takes every enabled entry regardless of color, score or tactic. It deduplicates IDs and drops comments and links. It rejects custom data sources, foreign domains and unknown IDs. Keep exported files private.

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
- **Unmapped** means the Enterprise ID exists outside the crosswalk. An unrecognized or retired ID fails validation.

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

Use the [official ATT&CK data index](https://github.com/mitre-attack/attack-stix-data/blob/master/index.json) to obtain the three version 20.2 STIX releases as enterprise.json, mobile.json and ics.json. Obtain [d3.csv](https://d3fend.mitre.org/ontologies/d3fend.csv) and [d3.json](https://d3fend.mitre.org/ontologies/d3fend.json). Use a private reference folder. Run `python3 -m scripts.mitre_catalog <folder>` to verify pinned hashes and rebuild the identifier snapshot. Catalog updates require a reviewed release. The generator excludes revoked and deprecated techniques. See the [upstream ATT&CK license](ATTACK-LICENSE.txt). MITRE has not reviewed or endorsed this implementation.
