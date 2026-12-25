# Real service regression

These are short-lived local service tests with two invented tenants. The native suite uses the actual upstream binaries and libraries. None of the commands require customer addresses, accounts, mounts, cluster access or API keys. The loaded test issuer, development servers and plaintext internal listeners are unsuitable for shared machines.

## Reproduce

Use a disposable, single-user Debian 13 amd64 VM with CPython 3.12, OpenJDK 21, Go 1.27.5, Node 20+, GNU Make, curl, tar, unzip, dpkg-deb and normal Debian runtime libraries. Reserve at least 8 GiB of scratch space and 10 GiB of RAM for this setup. Use an unprivileged account. Review the distribution manifest, Go modules and Python pins before enabling package downloads. Keep the scratch path short, private and outside the repository.

```sh
umask 077
export LAB_PARENT="$(mktemp -d)"
export SVC="$LAB_PARENT/services"
python3 -m venv "$LAB_PARENT/env"
. "$LAB_PARENT/env/bin/activate"
python3 -m pip install -r requirements-services.txt
python3 -m scripts.provision "$SVC"
```

Provisioning is the connected step. It fetches 81 archives or binaries, checks SHA-256 before extracting, installs the separate NetBox dependencies and builds the local Coraza executable. It fails on a hash mismatch. If an upstream distribution disappears, use an approved archive with the same hash or review and retest a version update. Python pins lack artifact hashes. The measured lab used staged downloads from the same sources. Keep all runtime data outside Git.

Disconnect external networking for validation, leave loopback enabled and run from the repository root. Allow several minutes for NetBox to initialize a fresh database.

```sh
make verify
make -s services > "$LAB_PARENT/services.json"
make -s cluster > "$LAB_PARENT/cluster.json"
```

The [detection suite](mitre.md) uses a separate environment. Configure DETECTION_PYTHON as described there before using `make full` to run all four suites. A missing binary or failed assertion stops the affected suite. Only accept the final JSON after a zero exit. The first Temporal activity intentionally raises a staging interruption after commit. The activity executor may print the expected exception to stderr. A second attempt and one replay must complete. No failed service is replaced with a fixture. The test processes terminate and disposable data directories are removed on normal completion and handled failures. Destroy the VM after an interrupted process or after reviewing the results.

## Evidence boundaries

| Components | Live exercise | Limit |
|---|---|---|
| OpenBao 2.7.4, Keycloak 26.4.7 | A versioned secret is read under a scoped policy and used for a gateway service account. Check stale write, token revocation, denied tenant, analyst access and wrong credentials. | Single-node initialization, disposable keys, no human federation or online signing-key rollover. |
| OWASP Coraza 3.9.0, OPA 1.10.1 | A real Go HTTPS handler returns 204 or 403. The blocked marker generates the scoped event. A separate Rego service gates the approved local receipt. Replay and rollback are checked. Stopping OPA must prevent a new dispatch. | Static marker rule. The workflow does not change deployed WAF configuration. |
| Apache Kafka 4.0.0, Temporal Server 1.29.1 | Two authenticated copies of a minimal case receipt traverse a single broker. The first consumer exits after committing PostgreSQL and before acknowledging Kafka. A replacement checks offsets zero and one. A Temporal worker exits after reading the receipt. Its replacement reloads the row by key on the next attempt. Kafka checkpoints only after workflow success. | Single broker, disposable local queues and one tenant delivery path. No broker failover, host-loss simulation or sustained delivery guarantee. |
| PostgreSQL 17.12, pgAudit 17.1, OpenSearch 3.3.0, Redis 8.0.2 | One receipt survives both deliveries. A separate restricted role sees zero rows and cannot insert across tenants. Audit records include reads and writes. Search returns one document. A marker expires by TTL. | The case system of record is SQLite. Redis checks cover key names and TTL. Search checks cover a projection. Neither establishes service-wide tenant authorization. |
| NetBox 4.4.7 | Migrate a clean PostgreSQL database. Seed two sites, read one through a restricted API token, reject anonymous access and writes, and ingest an opaque inventory event. | No live asset discovery or reconciliation of customer inventories. |
| Suricata 7.0.10, Zeek 8.0.12 | Parse the same generated single-datagram file. Check EVE and connection log artifacts and send normalized records to the API. | No packets transmitted or captured, no production sensor or packet-loss test. |
| osquery 5.24.1, Kyverno 1.20.0, Gitleaks 8.30.1, Syft 1.58.0 | Check permissions on a generated file, evaluate one pod manifest, flag an inert marker, and produce a CycloneDX inventory from local version pins. | CLI execution only. No device agent, live admission webhook, real secret or remote repository. |
| restic 0.18.0, Prometheus 3.7.3 | Read all backup data, restore the PostgreSQL table into another database, verify exact rows and row security. Scrape the authenticated HTTPS metrics endpoint and query freshness and failure counts. | Disposable repository on the same host. The short-lived metrics token uses the synthetic reviewer profile. |
| Kubernetes 1.34.3, etcd 3.6.6, Falco 0.45.2 | Start a standalone API server, authenticate a restricted observer, read a single metadata event with the Falco k8saudit 0.18.0 plugin, normalize the audit event from an RBAC denial and open a case. Reject replay and cross-tenant delivery. | No kubelet, running workloads, runtime monitor, controller manager or cluster backup. |

The assessment run expects two failed control observations. A self-approved decision is denied and the synthetic build marker is detected. Both must open cases. The fixture regression exercises the broader catalog separately. A missing result never counts as passing evidence.

## Release hold

Wazuh, MISP, OpenCTI and Velero have synthetic report tests only. No connection to those services is established by the fixtures. Falco syscall and workload monitoring remain untested. MISP and OpenCTI lack accepted server pipelines. Velero restoration, deployed policy enforcement, human MFA, source verification, immutable backups, independent review, sustained load, network partition testing and customer acceptance are outstanding. AWS ASFF is an input format only. The readiness endpoint continues to report all eight release conditions. Never use the demonstrations as customer service credentials or production approval.

## Producer documentation

The test boundaries use [Keycloak realm import](https://www.keycloak.org/server/importExport), [OpenBao KV versioning](https://openbao.org/api-docs/secret/kv/kv-v2/), [PostgreSQL row policies](https://www.postgresql.org/docs/17/ddl-rowsecurity.html), [NetBox REST](https://netbox.readthedocs.io/en/stable/integrations/rest-api/), [OPA decisions](https://www.openpolicyagent.org/docs/rest-api), [Kubernetes audit metadata](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/), [Falco audit events](https://falco.org/docs/concepts/event-sources/plugins/kubernetes-audit/) and [Kyverno validation](https://kyverno.io/docs/policy-types/validating-policy/). Use the pinned distribution list when comparing versions. The download step for the Falco plugin obtains an anonymous read token for the public registry and verifies the layer digest.

## Paced API regression

Run `make stream` in the core environment. This sends two concurrent synthetic inventory streams over loopback HTTPS for one minute. It restarts the API cleanly halfway through, checks both per-tenant row counts, submits batches containing both a new and a duplicate record, attempts a cross-tenant submission for each tenant, compares every returned event ID to the expected set and verifies both ledgers. The batch latency includes the client round trip. This measures a short paced SQLite exercise. It cannot establish peak throughput or replicated durability.

Run `make frameworks REFERENCE_DIR="$REFERENCE_DIR"` with the offline inputs in [the reference guide](mitre.md). These two additional exercises are separate from `make full`.
