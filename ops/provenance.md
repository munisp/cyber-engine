# Provenance and scope

- Application, four behavioral correlations, test fixtures and offline report derive from the NewWave Apache-2.0 starter and this repository. The starter is retained in legacy. No proprietary endpoint agents, vulnerability testing harnesses, customer data or vendor images are bundled.
- The Python bill in sbom.json lists installed Linux CPython 3.12 dependencies for this exercise, including build tooling. Version pins are in requirements.txt. License labels come from installed distribution metadata. They have not undergone final review. Neither packages nor native libraries are vendored. Resolve artifacts against a trusted internal index, add hash pins and run an independent review before distributing any image.
- config/kev.json is an ID-only derivation of the [CISA KEV mirror](https://github.com/cisagov/kev-data/blob/develop/known_exploited_vulnerabilities.json). Recorded blob, date and count are in the file. These identifiers tag already reported findings only. No real asset-to-advisory relationship is inferred. The demo advisory DEMO-1 is intentionally fictitious.
- The ATT&CK and D3FEND context in control-map.csv is an engineering interpretation. See [ATT&CK](https://attack.mitre.org/) and [D3FEND](https://d3fend.mitre.org/). No MITRE endorsement is implied.
- The optional Rego policy is local sample source. A contract double provides the policy response in the TLS drill. The separate native suite starts OPA with this policy and verifies the TLS response through the application.
- The test signer uses an ephemeral Ed25519 key and performs a signed artifact rollback drill. A key attached to an archive does not establish publisher identity. Establish a separately trusted release key, provenance policy, patch process, dependency and image checks before deployment.

- The assessment engine loads the bundled policy set with PyYAML, jsonschema and its validation dependencies. Report inputs are mapped using the published contracts linked in [assessments.md](assessments.md). Format support does not install or redistribute any of those producers. The native suite uses synthetic data and actual upstream programs. The smaller fixture suite remains available independently.

- [Service manifest](services.lock.json) records the exact URLs and SHA-256 digests used for native inputs. Debian packages were checked against a signed trixie package index. Go dependencies are in gateway/go.mod and gateway/go.sum. Python extras and the isolated NetBox environment are pinned separately. No upstream distributions are bundled. Review license choices, release support and dependency provenance before redistribution.

- The [provider manifest](providers.lock.json) pins 54 downloads. The Debian inputs use signed trixie and bookworm indexes. The Wazuh Indexer checksum came from the signed Wazuh repository. The same verified package supplies the security plugin and its administration tool. The provisioner stages the plugin separately. Each SCA and OpenCTI drill copies it into a fresh private installation. The pinned OpenCTI archive also supplies bcryptjs for hashing the disposable search account password. Velero, VersityGW and OpenCTI use release digests. MISP Core 3.0.2 uses application layers 13 through 15 (zero-based) of the amd64 GHCR manifest sha256:20710e17274214f4ec0375eaf86148eb79dce74f2cd5534f3f04565b9704b68d. Only the application, schema and version are needed. The provisioner verifies each selected layer and skips container entrypoints. Separate [MISP](misp-wheels.txt) and [OpenCTI](opencti-wheels.txt) wheel lists pin the tested builds by SHA-256. Distribution checks establish byte identity. Independent signature, licensing and deployment reviews remain pending.

## Measurement inventory

From a Git checkout of the published revision, run `python3 -m scripts.checkpoint` to verify the exact bytes of tracked files. The inventory binds source paths and file digests through canonical sorted JSON. It records separate SHA-256 digests for each measurement artifact and excludes the inventory itself. A missing, edited or extra tracked report invalidates the check. This local consistency check does not establish who ran a test, protect against replacement of the entire checkout or confer release approval. Verify the commit independently. Untracked files are outside the inventory.

The release review pins the generated reference catalog digest in `scripts/preflight.py`. For an intentional catalog change, independently reproduce the catalog from the pinned references, inspect changes to mappings, rerun the framework and detection suites and review the digest update alongside those results. Rebuilding the inventory alone cannot authorize changed reference data.

For a new checkpoint, first regenerate the API contract, dependency bill, reference catalog and layers. Run the regression, native, provider, detection, framework and paced ingestion suites on the same source files. Preserve their sanitized outputs under evidence. Check the results and rebuild the acceptance table using the scorecard. Stage all reviewed changes and inspect the output of `python3 -m scripts.checkpoint --inventory` before updating the tracked inventory. Regenerating digests alone is never test evidence.

The staging packager rejects redirected source paths, the local journal marker, SQLite files, numbered packet and signature names, recognizable single-report envelopes including older files without an enrollment, recognizable provider credentials, audit checkpoints, review packets and signed queue backups. It checks nested JSON values and rejects duplicate keys in JSON documents. These checks also run for files force-added to Git. Keep all queue material outside the checkout and review the complete file list before publication. Filename and format checks cannot detect every renamed, malformed or encoded artifact.

The packager signs an in-memory snapshot of the reviewed files. The local activation helper copies the verified bytes into a private directory without reopening the input. It flushes a temporary file, publishes by digest without overwriting a prior artifact, checks the bytes and replaces the active marker atomically. A retry after interruption can reuse a complete matching artifact. These operations assume a trusted local directory and a filesystem supporting hard links and directory synchronization. The tests inject failures before publication. They do not establish power-loss durability, independent key custody or approval to deploy.

### Passive collector reconciliation update

The scoped change from revision `3ec82027bbdfd8a87a6a2ed52f4b88a29b8d3ba8`
adds offline sender verification, the paced ingestion drill and evidence checks.
Use the new stream report, regression record, loopback exercise and acceptance
table for this change. The other native provider, service, cluster, resilience,
console and reference results describe earlier runs. Their recorded bytes and
the corresponding runtime implementations are unchanged. The inventory covers
the combined files. It does not turn earlier results into fresh measurements.
Repeat the complete native matrix on a provisioned host before release review.

### Withdrawn financial mandates

The change from revision `d0490ea24e9f10db20f91800c5b3ad2b18bfb26d`
adds offline review after withdrawal and a Nigerian bank and payment provider
drill. The financial report, regression record, loopback exercise and acceptance
table describe this run. The four mandates reuse two synthetic tenants.
A single local operator held the keys and sender commitments. The other
provider, service, cluster, stream, custody, resilience, console and reference
reports remain historical. Repeat the native matrix and obtain independent
custody and acceptance evidence before release.

### Offline recovery of both stores

The change from `b02fcd048ee5666f5cb3e9b951e06059226507a0` extends
the two-tenant custody drill with a stopped API and fresh recovery processes.
The custody report, regression record, loopback exercise and acceptance table
cover this change. The earlier service, provider, cluster, resilience,
stream, financial, console and reference measurements remain historical.
The drill uses a single host and operator. No customer scope or production
acceptance follows from matching local copies.

### Signed report publication

The change from `19eb57f12ae6772da00c63e9945bd7e6f4a0eb88` adds a
publisher for completed synthetic reports. The custody drill stages 64
reports per tenant and interrupts publication before the first API restart.
Only the custody report, regression record, loopback exercise and acceptance
table are refreshed here. The service, provider, cluster, resilience, stream,
financial, console and reference results are historical. The 19 synthetic file
formats exercise the handoff without connecting to upstream provider servers.
The same operator controls the producer keys, expected digests and local API.

### Request-specific provider grants

The change from `c5ca43de9920a07762bf12bb5d405fc30bbbcfe3` uses a provider-only
runtime to rerun MISP, OpenCTI, Wazuh Indexer and the Velero CLI. The provider
inputs were fetched in groups with the repository's digest checks, extracted
with the existing unpackers and installed with the two hashed wheel lists.
The 12 general runtime inputs were also staged in a separate directory and
compared to the reduced provisioner's output before the drill. Their files
matched. The reduced directory carries its own marker. It cannot stand in for
the full general lab.

The local provider report counts request-specific grant checks, including
the checks bracketing each export. Its results concern the synthetic records
only. A failed policy is an expected test observation. An unreported restore
remains unknown. See the [service limits](services.md#provider-assessment-drill)
for each connection. All fixture keys, processes and evidence checks share
one lab operator.

The regression record, HTTPS exercise, provider results and acceptance
register were refreshed. The separate Kubernetes audit-file, detection and
framework checks reproduced their existing aggregates. The other service,
resilience, stream, custody, financial and browser measurements are historical.
No exercise measures customer acceptance or independent control effectiveness.

### Coupled broker and database recovery

The change from `92ee540cd7c8e7465ed65a70f74f68fe1ec73848` adds an
[interrupted delivery exercise](resilience.md#resuming-kafka-delivery-after-postgresql-promotion)
to the native resilience suite. This run used a subset of the general
distribution manifest, including Kafka 4.0.0, PostgreSQL 17.12, pgAudit
17.1 and Keycloak 26.4.7. Downloads were checked against the repository
hashes before extraction. All test identities and records were synthetic.
PostgreSQL ran two separate primary and standby pairs in succession.
The standalone promotion time excludes Kafka recovery. The broker write
measurement excludes database promotion and catch-up.

The resilience, stream, loopback and regression records and acceptance
table were refreshed. The standalone detection environment reproduced
the existing aggregate. Other measurements, including the four-provider
and full service reports, remain historical. The two-tenant stream test
measures the HTTPS API separately from Kafka. Its throughput does not
describe the PostgreSQL inbox.

### Tenant ingestion and observed history

The baseline was the published tree at `8edd0517448e2eba59f71a4ed83b4087bd39271a`.
A fresh baseline run of `make stream` on the same host measured 135.49 ms
at the 95th percentile. The prior 363.08 ms observation did not recur.
After changing source verification, the corresponding result was 70.01 ms.
Both runs took 120 seconds for 400 batches. The revised run records six
[latency windows](services.md) across two tenants and two API restarts.
No batch exceeded the 600 ms interval. Each tenant recovered 10,000
synthetic events and matched 200 sender receipts after forced termination.
One tenant's post-recovery assessment remained unknown and opened a case.
The maximum time for a loaded metrics read was 2,141.33 ms. These are
single paired observations under variable host load, including dependency
preparation during the revised run. They establish no production capacity.

The cluster audit-file exercise and separate detection suite reproduced
their retained aggregates. The cluster contained no workloads. The
financial recovery drill reproduced the synthetic Nigeria, Ghana and
Senegal results. At the custody restart, both tenants had consumed nine
of the first fifteen adverse reports and had six pending. Each verified
64 receipts after recovery. The general service, resilience, browser
and framework measurements remain historical.

The source checkpoint is local to a running API process.
See the [source health procedure](runbook.md#source-health-integrity-stop)
for independent recovery checks and the limits of this evidence.

For the provider comparison, the reduced runtime uses the 12 pinned
general inputs, the 54 provider distributions and both sets of 25 hashed
wheels. Require a successful four-service run and byte comparison with
`evidence/providers.json` before counting that report as reproduced.
The MISP Core and Modules, OpenCTI, Wazuh Indexer and Velero CLI checks
use synthetic records. The Wazuh manager, endpoint agents, managed feeds
and a controller-driven Velero restore remain outside this evidence.

### Guarded tenant restart

The baseline is `cf62e893bb004d731d009c25983628139e3de9ab`. The stream drill
checked two signed positions at each of two clean restarts and once after
forced termination. The service rejected two earlier checkpoint sets before
listening. After the hold was acknowledged, the lab captured the signed
positions before stopping the process. The separate post-stop reconciliation
matched 200 batches per tenant. The signing keys and simulated custodian
were under the same operator.

The 400 requests took 120.02 seconds including clean restarts. The pooled
batch p95 was 161.52 ms, up from the historical 70.01 ms. The slowest batch
took 217.78 ms. This shared host also ran dependency preparation and other
local checks. These measurements cannot isolate the cost of the additional
transaction check or demonstrate sustained production capacity.

Both custody journals recovered 64 receipts. Each had ten adverse reports
processed and five pending at restart. The synthetic financial recovery,
Kubernetes audit-file and standalone detection results matched the earlier
aggregates. The general service, resilience, browser and framework reports
remain historical. No host workload monitoring or controller-driven restore
was involved.

The reduced native provider environment used 12 pinned runtime inputs,
54 provider distributions and two sets of hashed wheels. The local MISP
Core and Modules, OpenCTI, Wazuh Indexer and Velero CLI drills completed
eight guarded API restarts and four refusals of the earlier valid set.
Each guarded restart verified both tenants. The 192 grant checks included
repeated confirmations around reads. The observations were two expected
failures, one pass and an unknown restore outcome. The pending Velero
object was read through the CLI. The Wazuh manager and agents were not run.

### Renewal of signed restart positions

The starting tree came from `64b92a47aa2f018430a8fb58f9c3bb0b2fdeb23f`.
The stream exercise issued a baseline for both tenants. Both advanced
at the second clean restart and again before termination. After recovery,
200 batches and 10,000 events per tenant matched the sender records. The
paced interval lasted 120 seconds. Batch p95 was 152.03 ms and the slowest
batch took 333.97 ms. Other processes shared this host. The earlier
161.52 ms observation is insufficient to establish a performance trend.

The separate queue drill processed eleven of the first fifteen adverse
reports per tenant before restart. Each journal recovered 64 receipts.
The financial recovery drill reproduced the synthetic results for Nigeria,
Ghana and Senegal. The Kubernetes exercise used a Falco audit-file input
with zero workloads. The standalone detection and framework suites matched
the retained aggregates. Ten public reference files matched pinned hashes.
Across the four domains, 60 of 61 mapped techniques had synthetic links.
The remaining mapping supplies context only. The 55 D3FEND references
identify candidates. Control effectiveness and acceptance remain open.

The reduced runtime and provider manifests were used for fresh MISP Core
and Modules, OpenCTI, Wazuh Indexer and Velero CLI exercises. All four
renewals linked the active tenant to its previous receipt and reused the
unchanged peer receipt. Each API refused the earlier pair before restart.
The 192 grant checks included repeated checks around individual reads.
The exercise produced one pass, two intended failures and one unknown.
The same local operator controlled the keys and simulated the review.
The review digest cannot substitute for independent approval or external
custody of the latest pins.

The general service, resilience and browser reports remain historical.
Wazuh manager and agent delivery, monitored host workloads and Velero
controller recovery were outside these tests.

### Separate reviewer signatures on checkpoint renewal

The parent was `832d1189318dec74bfbcca48fcebad6f49b72adc`. The isolated
stream run sent 400 batches over 120 seconds. Each tenant recovered 10,000
events with its 200 signed sender records. Batch p95 was 55.94 ms and the
slowest batch took 79.01 ms. The maximum time for a separate metrics read
under load was 1,668.97 ms. These single-host timings include concurrent
work and establish no service objective.

Both tenants renewed twice. At the second clean restart and after forced
termination the API rejected stale positions and a substituted reviewer
key in separate attempts. Both refusals returned exit code 3. The stored
signatures were checked again before serving. One operator controlled all
disposable keys. Human independence, trusted clock enforcement and external
retention of the latest digest remain unverified.

The separate queue drill consumed nine of the first fifteen adverse reports
per tenant before restart. Each tenant finished with 64 receipts. The
financial recovery run reproduced the synthetic Nigeria, Ghana and Senegal
results. A local PostgreSQL promotion preserved 32 receipts per tenant and
took 243 ms by the drill's recovery measure. Kafka verified 36 records per
tenant with two redeliveries each and measured 9,354 ms to write recovery.
Neither exercise found missing or duplicate records. The local Keycloak
rollover and monitor recovery checks passed.

The Kubernetes exercise used only an isolated API server and etcd. Falco
read an audit file with one alert and no workloads. The separate detection
and framework checks reproduced the retained outputs. Ten public inputs
matched the pinned hashes. Synthetic signals linked 60 of 61 mapped IDs
across four domains. The remaining mapping provides context. The 55 D3FEND
references identify candidates. Control effectiveness remains unassessed.

Fresh MISP Core and Modules, OpenCTI, Wazuh Indexer and Velero CLI runs
exercised 192 grant checks including repeated checks around reads.
Each active queue resumed with one observation after a signed renewal.
Each idle peer retained its original receipt. Each service drill rejected
both stale positions and a substituted reviewer key before restart.
MISP and Wazuh produced deliberate failures, OpenCTI produced a pass and
Velero retained an unknown result for incomplete synthetic restore evidence.

The combined general services report is historical. This environment had
less scratch space and memory than the documented full lab. The targeted
runs exclude Wazuh manager and agent delivery, host runtime monitoring,
Velero controller recovery and cross-host failover. Independent review,
operations and customer acceptance remain pending.

The local Chromium and Keycloak exercise initially stopped at the assigned
capability view while evidence hashes were stale. After the inventory was
rebuilt, the complete browser exercise matched the retained report. The
browser came from the Debian 13 package index verified against signed
release metadata. No desktop, customer identity or external tenant was used.

### Provider grant reconciliation after withdrawal

The starting revision was `15c76fa901185b9c94f2f9abb8662e19f65b3131`.
The separate queue recovery drill consumed nine of fifteen adverse reports
per tenant before restart. Each queue recovered 64 receipts. The synthetic
financial recovery checks reproduced the Nigeria, Ghana and Senegal results.

The paced run covered 400 batches over 120 seconds. Both tenants recovered
10,000 events each with no extra or missing rows. Batch p95 was 77.02 ms
and the slowest batch took 142.83 ms. The separate concurrent metrics reads
took up to 2,184.39 ms. These timings reflect one shared machine and do
not establish an availability objective.

The standalone detection and framework runs reproduced the existing
aggregates. Ten public reference inputs matched their pinned hashes.
Signals linked 60 of the 61 mapped IDs across the four domains. One
mapping supplied context only. The 55 D3FEND references are candidates.
Effectiveness remains unassessed. Falco ingested a Kubernetes audit file
with one alert and zero workloads.

In the resilience run, PostgreSQL preserved 32 receipts per tenant
at promotion with a recovery measurement of 252 ms. Kafka verified 36
records per tenant and measured 13,019 ms to write recovery. Neither drill
found missing or duplicate records. Keycloak rollover and monitor
recovery also ran locally.

The four provider drills matched all 192 grant receipts to four original
observations after withdrawal and queue recovery. MISP Core and Modules
accounted for 113, OpenCTI for 18, Wazuh Indexer for 12 and the Velero CLI
for 49. Each rejected all three signed control copies, for 12 rejections
in total. MISP and Wazuh reported deliberate failures, OpenCTI reported
a pass and Velero remained unknown. These outcomes describe synthetic
inputs. The four signing roles were held by one operator.

The combined general service suite remains historical. The available
scratch space and memory were below its documented lab requirements.
No Wazuh manager or agent, host workload monitoring, Velero controller
restore, cross-host failover or customer acceptance was exercised.

The browser exercise reproduced the retained result for five synthetic
accounts across 16 capabilities. It used the pinned Keycloak distribution
and Chromium Headless Shell from the signed Debian 13 package index.

### Grant history during interrupted delivery

This change builds on `11c8909958ba700d4294160cff4d61ea8a146a1e`.
The isolated two-minute stream run recovered 10,000 events per tenant,
with no missing or extra rows and a batch p95 of 82.18 ms for 400 batches.
The separate custody run verified 64 receipts per tenant. Both financial
recovery exercises used synthetic extracts and made no external changes.

The single-host resilience run preserved 32 PostgreSQL receipts per tenant
through promotion (254 ms recovery). Kafka verified 36 records per tenant
through leader loss and rejoin (14,351 ms write recovery). Both drills
recorded zero missing or duplicate records. Keycloak key rollover, disabled
access denial and local monitor recovery also ran. These timings do not
establish an availability target or cross-host recovery.

The detection and reference runs reproduced the retained reports. There
were 61 mapped IDs across four domains, 60 synthetic signal links and 55
D3FEND reference IDs. Effectiveness remains unassessed. The local Kubernetes
API and etcd exercise processed one Falco audit-file alert with zero workloads.

MISP Core and Modules, OpenCTI, Wazuh Indexer and the Velero CLI matched
113, 18, 12 and 49 grant receipts respectively. Each provider reused its
one signed observation across two simulated sender crashes. The eight
recoveries preserved the empty local receipt. Sixteen restores with omitted
proof or a changed digest were refused before publishing a directory.
The 192 grants are counted once across both interruption points and final
review. One lab operator controlled the separate signing keys. Independent
custody remains pending.

MISP and Wazuh produced the intended synthetic failures, OpenCTI produced
a pass and Velero stayed unknown. No Velero controller restored data.
The Wazuh manager and agent and host workload monitoring were out of scope.
The general service report is historical. The combined lab still requires
more scratch space and memory and the specified Go toolchain.

The browser exercise used local Keycloak and Chromium Headless Shell for
five synthetic accounts across 16 capabilities. Its output matched the
retained report. Release remains held and customer acceptance is pending.

### Velero Backup identity and Restore read consistency

This change builds on `0b78cd4a1b06d7e75553f6a934a514b2017ce0f2`.
The local control plane ran without nodes, pods or a Velero controller.
The initializer provided the pins and administered the reader certificates.
Only the fixed namespace and resource names were eligible for each reader.
The reader requested partial metadata for the Backup, with a grant check
before and after each read. Kubernetes get permission covers the full named
object. This application behavior does not enforce field-level access.

The two-minute stream drill recovered 20,000 events across two synthetic
tenants with no extra or missing rows. The 400 batches of 50 had a p95 of
99.36 ms. The custody drill verified 64 receipts per tenant. The financial
drills recovered four synthetic receipts and made no external changes.

Single-host PostgreSQL promotion took 301 ms to recover with 32 receipts
per tenant. Kafka verified 36 records per tenant and measured 10,444 ms
to write recovery after leader loss. Neither drill found missing or duplicate
records. Local Keycloak rollover and monitor recovery also ran.

The Kubernetes and Falco run read an audit file, produced one alert and
used zero workloads. The detection and framework runs reproduced the
retained reports. The reference check counted 61 mapped IDs across four
domains and 55 D3FEND IDs. Synthetic signals linked to 60 mapped IDs.
Control effectiveness remains unassessed.

The general service report remains historical. The combined lab requires
more scratch space and memory and a compatible Go toolchain. No host
monitoring, Wazuh manager or agent, cross-host failover, independent key
custody or customer acceptance was exercised.

The standalone Velero drill and the four-provider suite matched on all
Velero results. Five paired reads passed across two API and etcd restarts.
A Backup revision change between the CLI response and the final metadata
read blocked the projection. A stale revision and same-name replacement
were refused. The Backup checks counted 15 name, namespace and list
denials plus three withdrawal denials. The restore outcome stayed unknown.

MISP and Wazuh Indexer returned the intended synthetic failures. OpenCTI
reported a pass. The four observations matched 261 grant receipts (113
MISP, 18 OpenCTI, 12 Wazuh, 118 Velero). Both interruption points per
provider preserved the empty local receipt. Sixteen recovery attempts
with missing or incorrect proof were refused. The grant counts measure
authorization checks, not distinct observations or additional coverage.

The local browser drill reproduced the retained results for five synthetic
accounts and 16 capabilities using the pinned Keycloak release and Chromium
Headless Shell verified against the signed Debian package index.
Release remains held.

### Wazuh Indexer identity during SCA reads

This checkpoint builds on `43ce24e93c6aba802487a4b3097c65e8d23bcb55`.
The local stream run recovered 10,000 events per synthetic tenant across
two minutes with no missing or extra rows. The 400 batches of 50 had a
p95 latency of 92.65 ms. Four mixed batches were refused. The separate
custody drill verified 64 receipts per tenant. Four financial receipts
were recovered using synthetic extracts with no external actions.

The isolated detection and framework checks reproduced the retained
evidence. Sixty of 61 mapped IDs had synthetic signal links. The reference
check also counted 55 D3FEND IDs. Effectiveness remains unassessed. The
local Kubernetes exercise used no workloads. Falco processed one alert
from an audit file. No host runtime monitoring took place.

Single-host PostgreSQL promotion recovered in 253 ms with 32 receipts per
tenant. Kafka verified 36 records per tenant and measured 10,263 ms to
write recovery after leader loss. Neither check reported missing or
duplicate records. The Keycloak rollover and local monitor drills ran too.

The standalone Wazuh Indexer exercise completed eight reads with observer
checks on both sides. Setup recreated the unassessed control index while
retaining the six projected fields, document ID, version, sequence number
and primary term. The observer rejected the changed UUID during the read
and again before a subsequent read. Each of three access boundaries
produced four denials. Observers could read neither the selected document
nor another tenant's settings. Document readers could not read settings.
The withdrawn observer was refused both before and after restart.
Only the authorized synthetic Harbor report entered assessment.

The lab used separate temporary certificates under one operator. Index
settings permission extends beyond the requested UUID. Independent
identity custody, host monitoring, Wazuh manager and agent operation,
Velero controller restores and cross-host recovery remain open.
The combined general service report is historical. This host lacks the
documented scratch space, RAM and compatible Go toolchain for that suite.

The four-provider suite reproduced the standalone Wazuh checks. It
matched 307 grant receipts to four original observations (113 MISP, 18
OpenCTI, 58 Wazuh and 118 Velero). MISP and Wazuh reported deliberate
synthetic failures. OpenCTI reported a pass and Velero remained unknown.
Eight interrupted deliveries preserved the empty local receipt. Sixteen
restores with omitted proof or the wrong digest were rejected. Grant
counts describe authorization checks for the same four observations.

The local browser exercise reproduced the retained results for five
synthetic accounts across 16 capabilities. It used the pinned Keycloak
release and Chromium Headless Shell verified against the signed Debian
package index. Release remains held and customer acceptance pending.

### Per-request metrics evidence and Kafka metadata propagation

Starting from [acb117c](https://github.com/munisp/cyber-engine/commit/acb117c1be6b12feab1d3558b36da92e34613fd4),
the local HTTPS drills reconcile each metrics response with its own new
tenant audit record. The summary retains counts and the five slowest
durations per tenant. Review can reconstruct both tenant percentiles and
the pooled percentile. The private ledger and request IDs are discarded.
The summary alone cannot authenticate the original observations.

For a separate read comparison, the earlier code created one synthetic
Harbor ledger with 200 batches of 50 inventory events for app. Event age
in seconds was the zero-based batch number modulo 60 at fixture creation.
Eight pairs of fresh Python processes used the same ledger, reversing
order each pair. Each process timed full verification followed by metrics
in one read transaction with a monotonic clock. All 16 digests over the
verified head and metrics agreed. Median verification time went from
253.070 to 240.438 ms and median metrics time from 14.820 to 8.433 ms.
Median combined time went from 267.979 to 250.995 ms. The host was shared
with other staging work. These measurements exclude HTTP and scheduling.

The first stream assertion expected both totals to stay at 10,000 after
assessment. Summit's missing decision adds a review event. The revised
check requires the exact event types in each ledger and compares the
resulting counts and case states with each response.

The initial Kafka run stopped on an unknown topic during description
after creation. The recovery drill now counts bounded read attempts before
the first write. Separate synthetic tests cover partial results, changing
identities and exhaustion. They do not establish whether a live run
needed a retry.

The three-broker rerun took two topic setup rounds and three initial
metadata reads. It verified 36 distinct receipts per tenant through
leader loss and rejoin. Writes recovered in 10,752 ms. The separate
PostgreSQL promotion exercise verified 32 committed receipts per tenant
and new writes in 252 ms. Neither drill reported missing or duplicate
records. These are single-host observations.

The paced API run recovered all 20,000 inventory events after two clean
restarts and one stop after acknowledgment. Over 120 seconds, 400
batch requests had a pooled p95 of 102.05 ms. The subsequent 16 metrics
responses matched eight new receipts per tenant. The longest took
1,857.76 ms. Both cross-tenant requests and both revoked sessions were
denied. The two signed assessments stayed distinct after recovery.
Harbor passed and Summit remained unknown with a review case.

The separate Keycloak and headless Chromium exercise reproduced the
browser record for five synthetic accounts and 16 capabilities. The
isolated Kubernetes API and Falco audit file produced one alert and ran
zero workloads. The detection and reference exercises reproduced 60
synthetic links across 61 mapped identifiers and 55 D3FEND references.
One mapping supplied context only. Control effectiveness remains
unassessed. The combined general services record is historical. This
host lacks the documented 12 GiB each of scratch space and RAM and
the specified Go toolchain. Customer acceptance is pending and the
release remains held.

The provider rerun reproduced 307 grant checks for four original
observations. MISP Core and Wazuh Indexer returned the intended adverse
synthetic results. OpenCTI passed. Velero remained unknown on the
disposable Kubernetes API. The drill used Velero resources without a
controller or restored data. Wazuh used no manager or host agent.
Eight interrupted deliveries preserved pending state. Sixteen recovery
attempts with missing or incorrectly pinned inputs were rejected.

### Completed provider backups and offline review

Starting from [15be6be](https://github.com/munisp/cyber-engine/commit/15be6be9c1d6e919128855f08921cc6db7c5e26e),
the version 2 completed backup commits to the grant observer and ordered
statement digest. Custody recomputes the signed summary against the original
tenant ledger before signing and during recovery. The archive digest,
observer key and history digest must be independently retained. Separate
keys on one host do not demonstrate independent custody. Version 1 can
still be compared with a separate history. It cannot prove that the
custodian bound that history when sealing the journal.

The local CLI exercise covered sealing, checking, inactive reconstruction,
journal comparison and encrypted snapshot rehearsal. A separate test
removed the original journal and live database before restoring a two-report
snapshot with eight grant receipts. Withdrawal and expiration did not
authorize new collection. A modified proof during the directory write
blocked publication of that journal.

The two-tenant custody drill verified 64 receipts per tenant. The separate
paced ingestion drill recovered 20,000 events across two clean restarts
and an abrupt stop after acknowledgment. The 400 requests took 120 seconds
at the configured pace with a batch p95 of 84.47 ms. These are single-host
measurements. Financial drills for Nigeria, Ghana and Senegal recovered
four synthetic receipts and rejected four revoked retries without external
actions.

The reference and detection exercises reproduced 60 synthetic signal links
across 61 mapped IDs and checked 55 D3FEND references. Effectiveness remains
unassessed. Falco processed an audit file with one alert and zero workloads.
The combined general services, browser and broker resilience records are
historical for this change. This host has less than the documented 12 GiB
each of scratch space and memory for the combined setup. Release remains
held and customer acceptance pending.

All four native provider exercises recovered the completed journal after
withdrawal. The observer histories matched 307 checks for four observations
(113 MISP Core, 18 OpenCTI, 58 Wazuh Indexer and 118 Velero). Twelve
recovery attempts with omitted proofs, wrong digests or replacement
observers left no new journal. Twelve additional comparisons rejected
altered statements even with matching replacement custody signatures.
The eight interrupted queue cases retained their missing receipts until
reconciliation. MISP and Wazuh carried adverse synthetic reports. OpenCTI
passed and Velero remained unknown. The Velero CLI and Kubernetes API
exercised metadata only. No controller restored data. No Wazuh manager
or endpoint agent was run.

### Tenant permissions during Kafka failover

Starting from [5c60edf](https://github.com/munisp/cyber-engine/commit/5c60edff2056e92ab48830d4cad4b1ceb7839120),
the three-node recovery exercise uses separate client identities and
mutual TLS on loopback. The first local attempt showed that manual
assignment still performs a coordinator lookup. Each identity now has
describe permission for its own named group only. A second attempt
stopped before publishing because rule creation and visibility differed.
The drill checks bounded propagation without allowing additional rules.
A third attempt showed that a consumer may keep waiting when topic
metadata is denied. The drill now checks the broker's explicit reply
to a metadata request. It never counts a timeout as a denial.

Both the focused run and the full resilience run verified 36 distinct
signed receipts per tenant. Each run checked 24 denials across the initial,
leader-loss and rejoined phases. After removing Harbor's topic read
permission, a fresh client could no longer read its topic metadata. A
fresh Summit reader still authenticated its first receipt. These checks
use one disposable host and one operator.

The retained full run took one setup round and one initial topic
description. Kafka writes resumed in 12,709 ms. The two tenant consumers
resumed at positions 7 and 10 after database promotion and later at 24.
Four deliberate redeliveries produced no duplicate stored receipts.
The separate PostgreSQL promotion check took 282 ms. Keycloak rollover
and outage monitoring ran locally. These timings are observations from a
single exercise.

The standalone detection and pinned reference checks reproduced 60
synthetic signal links across 61 mapped IDs and 55 D3FEND references.
Control effectiveness is unassessed. The general services, four providers,
stream, browser, custody, financial and cluster reports are historical for
this change. The general single-broker suite does not use this transport
configuration. Independent review and customer acceptance remain open.

### PostgreSQL recovery transport and Kafka withdrawal convergence

Starting from [7cb7d56](https://github.com/munisp/cyber-engine/commit/7cb7d567fea914af79f3b9213204d21a3d3e7d5f),
both disposable PostgreSQL 17 recovery pairs used TLS 1.3 with distinct
server and role certificates. The focused exercise initially stopped on
the textual network mask in the session address. The verifier now reads
the address using PostgreSQL's host function. Each pair verified two
synchronous sender sessions separated by a confirmed disconnect, checked
the standby replay position, and checked access rules before and after
promotion. The standalone promotion and reconciliation took 307 ms and
preserved 64 receipts.

The first combined run stopped when a new Harbor reader still saw topic
metadata after ACL deletion. A focused local run showed that a bootstrap
address did not identify the replying broker. The revised drill records the
actual responding brokers and their decisions. In the retained run, brokers
three and one each returned a visible reply after deletion. This is a
measured delay in enforcement. The drill observed explicit denials from
all three brokers by the eighth reply and then required a separate fresh
denial. Summit still read its signed receipt. This does not demonstrate
immediate revocation or termination of existing sessions.

The retained resilience run verified 72 Kafka receipts, 24 tenant and role
denials and four intentional redeliveries. Degraded writes completed in
9,601 ms. The consumers resumed at positions 7 and 10 after promotion,
then at 24. Local Keycloak rollover and the outage journal ran in the same
suite. These are single-host observations. Independent security, operations,
availability and customer reviews remain open.

The standalone detection exercise and comparison against pinned references
reproduced the stored reports. The 61 mapped IDs include 60 synthetic
signal links. The 55 D3FEND references do not establish operating
effectiveness. The general service, four-provider, cluster, stream,
financial, browser and custody measurements remain historical.

### Velero confirmation after the final Backup read

Starting from [fa86766](https://github.com/munisp/cyber-engine/commit/fa867660d3d619e1bf77e8ef955e116682ccb452),
the Velero reader checks both resource pins before contacting its local
provider. It verifies Restore metadata again after the second Backup read.
A focused exercise used the actual CLI, Kubernetes API and etcd. The full
provider run also required a current Cyber Engine grant around each of the
four operations. Five reads completed across two API and etcd restarts.
In separate control reads the initializer revised the Restore, recreated
the name or withdrew access after the second Backup read. The reader
discarded all three stale observations. The withdrawal test required an
explicit 403 at the final read after setup confirmed denial. It did not
measure instantaneous enforcement.

The four-provider run used the provider-only runtime and verified the
pinned distributions before unpacking. MISP Core, OpenCTI, Wazuh Indexer
and the Velero CLI each supplied one synthetic observation. Each delivery
survived interruptions before submission and after acceptance and matched
one signed receipt. The two adverse fixtures and the unknown restore
outcome opened three review cases. No controller, workload, backup contents,
Wazuh manager or endpoint agent participated. The missing restore status
establishes no recovery outcome.

The standalone detection and framework checks matched the existing
reports using the pinned public references. Synthetic signal links covered
60 of 61 mapped IDs and the comparison verified 55 D3FEND identifiers.
Effectiveness remains unassessed. General services, cluster audit-file,
browser, financial, stream, custody and broker recovery reports are
historical here. Production and customer acceptance remain pending.

### Grouped read authority and recovery after acknowledgement

The staging change builds on [3b61081](https://github.com/munisp/cyber-engine/commit/3b610810e9ee8bb45b73122c02f64cc4c2b82f4c).
The focused tests use a controlled clock and real SQLite transactions to
expire permissions during receipt creation. One test advances the clock
twice during the same group. Another interrupts the rebuild. A signed
API request that expires after the provisional write returns no data
and leaves the prior receipt history unchanged.

The new loopback stream delivered 400 batches of 50 synthetic events in
120 seconds. Batch p95 was 52.84 ms. The two signed assessments produced
one pass and one unknown with a review case. Both rejected withdrawn
grants. The slowest of 16 authorized reads took 1926.04 ms. After those
reads the lab signed both positions and killed the API. The stale pair
failed startup. The current pair allowed restart. All 16 pre-stop reads
still matched their original receipts. The API again denied two logged-out
tokens and two cross-tenant requests. One new read per tenant brought the
verified total to 18. Both reviewers were simulated by one operator.

The stream, core regression and isolated exercise are the scope of this
checkpoint. Other service and reference measurements above remain historical.
The provider runtime was unavailable and dependency and reference downloads
were blocked. The stream does not measure host loss, independent custody,
live monitoring, detection effectiveness or a production latency objective.
Release and customer acceptance remain pending.

### Delivery continuity during HTTPS acknowledgement

This checkpoint builds on [cce4091](https://github.com/munisp/cyber-engine/commit/cce4091de94480b1baf4c645395c53c2e83c52f2).
The relay samples the named input files and checks the journal marker
across reservation and submission. Focused tests change the packet during
the final grant, remove the signature after acceptance, replace identical
files, change inbox permissions and withdraw the enrollment before retry.
Local file metadata cannot establish independent retention.

The synthetic HTTPS exercise expired four collectors and restarted the
API twice. After renewal, one signature went missing and two replies
lost their correct confirmations. The relay held three reservations.
Verified retries produced three duplicates. All four queues reconciled.
The separate custody exercise checked 64 ordered receipts per tenant.
One journal stopped at 32 while its peer reached 64.

The provider runs used the four individual exercise functions from the
provider suite in separate disposable directories, with pinned packages
verified before extraction. The Velero and Wazuh runs started as their
dependencies became available. OpenCTI and MISP ran after full provider
preparation. The same service checks and release validation apply to the
combined report. All four replaced a signature with an identical file
during a duplicate reply. The journal stayed pending. Each retry matched
one stored observation. The two deliberate failures and the unknown
restore status opened three review cases. Wazuh used the Indexer only.
Velero used a node-free local control plane with no backup contents or
controller. No host workloads or customer sources participated.

The two-minute synthetic stream reconciled 20,000 events. Other drills
shared the host, so timings cannot establish service targets. Pinned public
references reproduced the catalog. The standalone detection and framework
reports matched the tracked files. Of 61 mapped identifiers, 60 have
synthetic signal links. The 55 D3FEND identifiers are references only.
Effectiveness remains unassessed. The general service, cluster audit-file,
broker failover, browser and financial reports are historical here.
Production release remains held and customer acceptance is pending.

### Signed publisher handoff for native reports

This checkpoint builds on [302abad](https://github.com/munisp/cyber-engine/commit/302abad8c1b4b22e99bacc478b611d7a01da8244).
The publisher rechecks file identity, the expected producer key, journal
continuity and observation age at each link. Synthetic tests replace
equal files, remove a signature, replace a complete slot during retry
and advance the clock across the report age limit. These checks sample
a trusted filesystem. They do not guarantee immutable custody.

The four native exercises ran separately in disposable directories
using the provider suite's individual entry points and pinned packages.
Velero and Wazuh ran when their respective runtime inputs were ready.
OpenCTI and MISP ran after provider preparation finished. Every exercise
used a signed packet containing its own local service export. The lab
replaced the detached signature during the last publisher grant. All four
stopped before JSON visibility. A fresh attempt preserved the signature,
and repeat publication preserved the pair. Neither publication nor retry
created a delivery reservation or tenant observation. The separate relay
recovered one observation per service after interrupted delivery.

Two adverse fixtures and an unknown restore opened three review cases.
The Wazuh Indexer ran without a manager or endpoint agents. Velero read
metadata on a disposable API server with no nodes, workloads, controller
or backup contents. The operator controlled the synthetic tenants and keys.

The separate custody drill reconciled 64 ordered receipts per tenant.
The stream and HTTPS timings describe a shared staging host. The pinned
references reproduced the catalog and the standalone detection and framework
checks matched the tracked reports. Synthetic signal mappings cover 60 of
61 mapped IDs. The 55 D3FEND IDs are references. Effectiveness remains
unassessed. General services, cluster audit files, broker recovery, browser
and financial reports remain historical. Release remains held.

### Publisher scope through relay recovery

This checkpoint follows [680d705](https://github.com/munisp/cyber-engine/commit/680d7056d81a41c5d38a8ae9c0f8a047c8c163e7).
The ordered relay can require a local publisher marker even when there
is no packet at the next sequence. Direct producers retain an unmarked
mode. Neither mode can ignore an inconsistent marker. Marker checks
sample a trusted local filesystem and convey no independent authority.

The two-tenant HTTPS custody drill retained each original marker while
retiring the drained files. Both restored queues stopped on a missing
marker and on the other tenant's marker. Each resumed at sequence 33
with its own marker and reconciled 64 reports. A separate command-line
exercise with the marker required blocked two attempts on one queue,
accepted the peer's report, accepted the first report after recovery
and returned waiting at sequence two for both queues.

Four individual provider exercises used the pinned distributions in
separate disposable directories. Velero and Wazuh Indexer started
as their respective packages became available. MISP and OpenCTI ran
after dependency preparation. Each service exported one synthetic report.
The relay rejected missing and mismatched markers before reservation.
Replacing a signature and then a marker on separate duplicate replies
left the receipt pending. The next attempt reconciled one observation.
Two adverse reports and one unknown restore opened review cases.
The lab used no endpoint agents, Wazuh manager, workloads, backup
contents or actual restore. Local keys and custody share one operator.

The paced stream shared the staging host with provider exercises.
The separate detection environment and pinned reference checks reproduced
the tracked reports. Of 61 mapped identifiers, 60 had synthetic links and
one was contextual. The 55 D3FEND references are separate. Effectiveness
remains unassessed. The general services, Falco audit file, broker
resilience, browser and financial reports are historical. The complete
service lab exceeds the available scratch and memory budget. Customer
acceptance is pending and release remains held.

### Metadata receipts across an interrupted API

This checkpoint follows [f157a21](https://github.com/munisp/cyber-engine/commit/f157a21963830fd1abce9b691d4c1befa5e38134).
The small cluster provisioner retrieved four pinned distributions and
reproduced the initial independently staged binaries byte for byte.
The restricted Kubernetes observers each received a distinct denial.
Each rejected peer receipt stayed out of the selected Falco input.
Two audit-file alerts led to one case per tenant. After forced API
termination each signed batch matched its own tenant history. Guarded
restart rejected duplicate delivery and cross-tenant requests. These
checks establish local recovery with one operator, without workloads,
host monitoring, admission enforcement or independent custody.

The collector rejects conflicting JSON keys and incomplete or
inconclusive Kubernetes records before submitting a batch. Five
synthetic two-row command-line batches each included an invalid second
record. The HTTPS destination retained zero rows until a valid pair
arrived. The peer remained empty. The release checker rejected omissions,
wrong types and changed values for all 30 cluster evidence fields.

The four provider exercises use the pinned provider runtime and
individual disposable service directories. Only the final collector
revision is used for the published checks. Wazuh Indexer excludes
manager and endpoint collection. Velero uses metadata without backup
contents or a restore controller. Stream timings describe shared local
resources. The standalone detection and framework checks reproduced
the reports from pinned inputs. Of 61 mapped IDs, 60 have synthetic
signal links and one supplies context only. The 55 D3FEND references
are separate. Effectiveness remains unassessed.

The general service, broker resilience, custody, browser and financial
reports are historical. The combined service lab exceeds the available
scratch space and memory. All production gates remain held.

### Event receipts across an interrupted API

This revision follows bd36d4a. The collector checks the TLS response
against a fresh nonce, tenant, canonical request, exact counts and audit
tag. After API interruption the stream checked 400 private tag files
against the ordered audit entries and two separately signed sender
manifests. The two-minute run delivered 20,000 events. Timings include
saving each tag and syncing its directory on temporary storage. This
measures local process recovery on a shared host. Power failure, storage
loss, independent key custody and sustained service targets remain open.

The separate Kubernetes and Falco audit-file drill checked two original
tags and rejected both peer substitutions. No workload or runtime sensor
was involved. The standalone detection and pinned framework runs kept
signal linkage, identifiers and effectiveness separate. One early HTTPS
exercise stopped at the evidence gate while the updated cluster report
and previous checkpoint differed. Regenerate the inventory with matching
reports before running the full verification. Never disable that check.

Provider results cover separate disposable service paths as described
in [the service guide](services.md#provider-assessment-drill). The combined
general service report is historical. Broker resilience and the browser
exercise use a separate subset of the pinned service dependencies.
The release remains held for independent review and customer acceptance.

### Interrupted event senders and Kafka reader readiness

This revision follows 4bd42ae. In a separate loopback exercise each
synthetic sender had three planned batches. Both persisted the first tag.
One stopped before sending batch two. The other stopped after receiving
HTTP 200 headers and before validating the body. Offline review found
one and two committed events respectively. Neither review reconstructed a
receipt or granted permission to resume. After forced API interruption,
guarded restart preserved the exact event IDs and rejected both withdrawn
tokens. The paced 20,000-event run excludes these three events.

Two initial resilience attempts stopped at the broker identity check.
A diagnostic run observed a response from a bootstrap connection with
ID -1. The revised reader waits for a named connection before requesting
metadata. Only the response establishes the decision, with the original
cluster, TLS endpoint, topic and replica checks. A timeout or unverified
origin still blocks the drill. The recovery timings describe one shared
machine and do not establish multi-host availability.

Local keys, processes and temporary storage remain under one operator.
Audit-file signals provide no host runtime coverage. Synthetic detection
links do not establish effectiveness. Release and customer approval remain
pending independent review.
