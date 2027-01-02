# Real service regression

These are short-lived local service tests with two invented tenants. The native suite uses the actual upstream binaries and libraries. None of the commands require customer addresses, accounts, mounts, cluster access or API keys. The loaded test issuer, development servers and plaintext internal listeners are unsuitable for shared machines.

## Restoring the synthetic Kubernetes metadata store

Rebuild the local runtime with the current provisioner before running
`make providers`. Both provisioning modes extract etcdctl and etcdutl from
the same hash-checked etcd 3.6.6 archive as the server. The Velero drill checks
the extracted files before each use and after shutdown. No external endpoint,
kubeconfig, backup location or storage plugin is required.

The drill first completes the four original API lifetimes. After both reader
bindings have been removed it rechecks the signed default object pair and
keeps the final replacement revisions for the separate control namespace.
It stops the API server, checks the exact running etcd child and its loopback
listener, saves a snapshot with etcdctl, verifies its SHA-256 trailer and stops
the source. All snapshot files stay inside the disposable lab.

The negative control changes one checksum byte in a private copy. The drill
requires etcdutl to report a checksum error and never starts the resulting
partial directory. It checks the original file identity and digest before and
after restoring into another new directory. The supervisor checks the recovered
database digest, revision and parent identities again before launch. This is
local continuity under one operator. Independent custody remains unverified.

A fifth API server uses only the restored member. The initializer verifies
that there are no nodes or pods and checks four named Backup and Restore
revisions through the metadata API. The two withdrawn readers must each
receive two denials. The four response IDs must match the closed Metadata
audit file in order, including actor, namespace, resource, name and status.
This file is checked separately from the original four signed traces. These
requests cannot contribute another assessment or authorize resumed delivery.

The scorecard separates snapshot export, restore and copy startup through
shutdown and audit review. Each duration includes the associated local
verification work. They exclude the damaged-copy exercise and do not measure
a production recovery objective. This demonstrates recovery of Kubernetes
metadata using etcd. The Velero controller, workload data and volume
restoration remain untested. The assessed restore remains unknown.

## Indexer continuity during recovery

The Wazuh and OpenCTI drills run separate disposable Indexers. Each supervisor
records the cluster UUID from its own TLS service root at first readiness and
compares it on every subsequent start and immediately before each stop, including
teardown. Each read requires a fresh scoped grant before and after it. The
setup client checks local service metadata only. Reader permissions stay unchanged.
The supervisor checks that the same child is still running in its own process
group on both sides of each read. Missing, ambiguous or changed identity stops
the run before a report can be submitted.

The five Wazuh processes and three OpenCTI search processes each contribute
two identity checks. Only the rotated and withdrawn Wazuh phases require a
forced exit (-9). Planned stops require the pinned JVM's TERM status (143).
A timeout followed by forced cleanup cannot count as a planned stop. These
statuses do not prove a clean flush. Data continuity still requires the separate
index and document checks. The published record contains phase names, exit
statuses and counts. Cluster UUIDs and process IDs stay private. A copied
cluster retaining its UUID cannot be distinguished by this check alone.

## Recovery and ingestion checks

After the interrupted signer publishes its pair, the Wazuh Indexer drill takes
a local snapshot of the receipt, checkpoint and six certificate file revisions
and their private parent directories. The supervisor compares these identities
before and after each of four fresh verifier runs and the closing read. A
byte-identical replacement invalidates the run. The five completed checks count
separately from signature, scope and revision checks. These samples cover this
supervisor's lifetime only. Independent custody and manager or agent operation
remain unverified.

Within one tenant write transaction, ingestion now reads the last audit tag once
for the event group. Each accepted event still has its own timestamp, ordered
witness and chained tag. A short insert aborts the transaction before recording
source health. The source and request receipts still use fresh head reads. The
restart verifier continues to check individual rows.

## Provider grant connections

The four native observers use a separate HTTPS client for the local assessment
grant. Each read opens a new connection to the disposable API with its own
request nonce. A request hook limits the client to the exact synthetic grant
route. A response hook checks the loopback peer and TLS stream identity.
Preflight requires the distinct stream count to match the number of confirmed
grant responses for each adapter. Multiple connections do not establish
independent identities.

A disconnected or otherwise uncertain grant read stops the exercise. Never
repeat it within the run or publish a partial grant history. Discard the
disposable state and start a new exercise. This costs additional TLS setup
time and does not extend the plan or collector deadline.

## Rechecking extracted inputs during local restarts

Use the existing pinned provisioners in new private directories. The cluster and provider
drills compare selected Linux amd64 files against [reviewed sizes and SHA-256
digests](../scripts/native_pins.py). The pins were measured after extraction from the
hash-checked distributions and wheels. Both Kubernetes installations must match the
same etcd and API server digests. The drills invoke those executables and Falco by
absolute path. After the first successful check a different file identity stops the
run even if the replacement has the same bytes.

| Local drill | Files checked |
| --- | --- |
| Kubernetes audit | etcd, API server, Falco, k8saudit plugin and local rule |
| Velero | etcd and API server at five starts, etcdctl once, etcdutl twice, Velero CLI for dry-run CRDs and 16 reads |
| Wazuh Indexer | Launcher, engine JAR and security plugin JAR at each start, administration script before each role update |
| OpenCTI | The same Indexer checks plus the GraphQL bundle and loopback preload before each platform start |
| MISP | MariaDB server, PHP interpreter, initialization script, web entry point, attribute and event controllers, and offline JSON import module |

The reports publish digests and counts only. Each input needs the exact number of
pre-use checks and one successful reread after shutdown. Release review checks
these counts, the digests, both distribution manifests, both provider wheel locks,
the audit rule and the loopback preload. If a check fails, discard the run. Compare
the upstream package with the reviewed manifest and rebuild in a fresh directory.
For an intentional upgrade, review the archive and extracted files separately,
update the pins and rerun both suites. Never regenerate pins from a failed installation.

These samples leave time between verification and use. They cover selected files,
not all transitive libraries, interpreters, generated configuration or process memory.
They cannot establish publisher identity, independent custody or continuous integrity.
The Velero CLI reads synthetic resource status. No controller or workload restore runs.
The Wazuh drill uses the Indexer only. Falco reads completed audit files only.

## Verify the Kafka distribution across restarts

Use a fresh private service directory. The default provisioner checks the Kafka archive against the service lock. To supply the exact compressed Linux amd64 layer listed below, set `KAFKA_LAYER` to its local file outside the repository and replace the base provisioning command with `python3 -m scripts.provision --kafka-layer "$KAFKA_LAYER" "$SVC"`. This option only replaces the Kafka download. It takes one layer blob and rejects a whole image, an unpacked directory or any different digest. It never launches a container or switches sources automatically.

Allow an additional 192 MiB for the retained compressed input. Rebuild older service directories which lack this input. The installer selects regular files in the three Kafka subdirectories listed below and sets private permissions. Each drill rebuilds its expected inventory from the pinned bytes, checks the installed files before formatting and every broker start, then checks the source digest and installed files at shutdown. This includes the fourth start when broker 1 rejoins. Release review requires the two reports to agree on the source, file count and inventory digest. The layer also has a fixed inventory pin. For the archive the verifier compares the two reported inventories without a separately pinned file list.

During [the original installer trial](https://github.com/munisp/cyber-engine/commit/fbd1f777a34f57f2e400e86de7af0f231d086142) the archive again returned HTTP 503. The restart receipt drill explicitly reused the pinned layer selection and checked a fresh download against its registry index and manifest. The lab used the layer installer directly during staged provisioning. Only the layer ran native brokers in this round. These checks sample files on one host and leave gaps between checks. Independent custody, publisher verification and production approval remain open.

## Kafka provenance for the 29 December replay comparison

The Apache archive returned HTTP 503 during dependency setup. For [the replay comparison](https://github.com/munisp/cyber-engine/commit/842a500a0c48545dc6bd9c62ff4857e9742097e9) the service and resilience drills used the native Kafka 4.0.0 distribution extracted from the public `apache/kafka:4.0.0` Linux amd64 image. No image or container was started. The lab verified the manifest and layer digests against the registry index. It retained only regular files under `opt/kafka/bin`, `opt/kafka/config` and `opt/kafka/libs` for local execution. The default archive pin in the repository is unchanged.

| Source or inventory | SHA-256 |
| --- | --- |
| Image index | `3f7b939115cd4872e9cee9369d80bd69712fde55f9902f46d793f64848dedc75` |
| Linux amd64 manifest | `01b9a4030e54c6068e66eb3ba4cb82c0d89238629ef1c30d79b86036bf89b1b7` |
| Kafka layer | `b42f712acf6d10d563f5d08f37f126c68f3cbbb44d108d3757ccb0029a48640b` |
| 199 regular files | `1d89176a69be4cf083a76eb71717fcb7c7de6cdadb36e9a90b264c88e5b7645b` |

The inventory hash covers the output of `find bin config libs -type f | LC_ALL=C sort | xargs sha256sum` from the extracted Kafka directory. The three launch scripts matched the Apache Kafka 4.0.0 source tag. All 20 Kafka 4.0.0 JARs differed in archive bytes from Maven Central. The entry names and every uncompressed entry matched. This comparison does not establish archive identity, publisher signature verification or independent distribution approval.

## Kafka reader recovery before publishing

In `make resilience`, the two publishers wait until both read-only consumers have verified the retained receipts against the original signed messages and ordered commitments. Each phase expects 0, 12 or 24 prior receipts per tenant. Consumers start at offset zero, make uncached range requests before and after replay and never store or commit offsets. The supervisor checks the cluster and both topic generations before every attempt and again before publication.

After broker rejoin the lab deliberately closes Summit's consumer after verification of its twelfth retained receipt. Harbor has already verified 24. Neither result permits a write. Fresh consumers must verify all 24 receipts for each tenant from zero. This is a controlled close of a disposable reader. It does not establish recovery from a host outage.

A destroyed local broker handle during an opening or closing range request permits one additional replay per phase. During the controlled leader transfer only, a broker returning `NOT_LEADER_FOR_PARTITION` to either range read uses that same retry allowance. The reader records `leader_changed`, closes both histories and checks the original topic identities before reading both prefixes again from zero. No write or acknowledgement is retried. A second loss of either kind stops publication. The planned close neither consumes nor renews this allowance. Retries preserve each reader's original 30-second deadline. Permission errors, changed topics, invalid signatures, offsets out of order, polling failures and changed ranges stop publication.

In `evidence/resilience.json`, each entry of `kafka.write_checks` includes an ordered `readers` list. Each row names a synthetic tenant, counts verified messages and successful range reads, and records the outcome. A lost handle with zero range reads means the opening check failed. One range read and a fully verified prefix mean the closing check failed. Only the planned retirement may end with a partially verified prefix. Review requires a final uninterrupted pair in Harbor then Summit order. Replayed records never count as new deliveries.

## Reproduce

Use a disposable, single-user Debian 13 amd64 VM with CPython 3.12, OpenJDK 21, Go 1.27.5, Node 20+, GNU Make, curl, tar, unzip, dpkg-deb and normal Debian runtime libraries. For all suites reserve at least 12 GiB of scratch space and 12 GiB of RAM for this setup. Use an unprivileged account. Review the distribution manifest, Go modules and Python pins before enabling package downloads. Keep the scratch path short, private and outside the repository.

```sh
umask 077
export LAB_PARENT="$(mktemp -d)"
export SVC="$LAB_PARENT/services"
export PROVIDERS="$LAB_PARENT/providers"
python3 -m venv "$LAB_PARENT/env"
. "$LAB_PARENT/env/bin/activate"
python3 -m pip install -r requirements-services.txt
python3 -m scripts.provision "$SVC"
python3 -m scripts.provision_providers "$PROVIDERS"
```

Provisioning is the connected step. The base provisioner fetches 81 archives or binaries, checks SHA-256 before extracting, installs the separate NetBox dependencies and builds the local Coraza executable. It fails on a hash mismatch. If an upstream distribution disappears, use an approved archive with the same hash or review and retest a version update. Python pins lack artifact hashes. The measured lab used staged downloads from the same sources. Keep all runtime data outside Git.

The provider provisioner fetches 54 additional pinned archives and installs two isolated sets of 25 pinned wheels. It requires Node 24, Python 3.12 and the base lab dependencies. See [provenance](provenance.md) for distribution scope. Rebuild older provider directories without the separate `indexer-security` directory from the pinned inputs. Each Indexer drill requires that plugin and will stop if it is missing. Run the suites sequentially on a private host.

Disconnect external networking for validation, leave loopback enabled and run from the repository root. Allow several minutes for NetBox to initialize a fresh database. The single OpenBao initialization PUT has a 45-second read timeout for cold Raft startup. Other requests keep the standard limits. An uncertain write stops the exercise. Discard the lab and start fresh instead of replaying that write.

```sh
make verify
make -s services > "$LAB_PARENT/services.json"
make -s cluster > "$LAB_PARENT/cluster.json"
make -s providers > "$LAB_PARENT/providers.json"
```

The [detection suite](mitre.md) uses a separate environment. Configure DETECTION_PYTHON as described there before using `make full` to run all five suites. OpenSearch must answer the local HTTP check and the Kafka and Temporal listeners must be available both before NetBox migration and at identity handoff. The subsequent delivery drill checks actual data flow. A missing binary or failed assertion stops the affected suite. Only accept the final JSON after a zero exit. Each tenant has its own Kafka topic, group, signing secret, Temporal queues and PostgreSQL role. One disposable consumer exits after the database commit and one worker exits during the first activity. The activity executor may print the expected exception to stderr. A second attempt and one replay must complete. No failed service is replaced with a fixture. The test processes terminate and disposable data directories are removed on normal completion and handled failures. Destroy the VM after an interrupted process or after reviewing the results.

## OpenSearch receipt recovery

The lab saves the local cluster UUID, stops the idle search process for the NetBox migration and opens the same data directory on a new loopback listener. An unexpected exit before the stop or a different cluster identity stops the run. The planned pause reduces resource use. It does not explain the earlier unexpected process exit.

After Kafka replay and Temporal worker replacement, each PostgreSQL role reads its own projection. The lab compares both with the original case receipts before using them to verify search recovery. Each tenant index must have its own UUID, one exact hit, no failed shards, no timeout and the same original revision on direct read and search. A second controlled stop and startup must preserve the cluster, both index UUIDs, document keys, bodies, versions, sequence numbers and primary terms. The recovery duration starts before shutdown and ends after both post-start readbacks. It excludes the earlier migration pause and subsequent replays.

Both indexes must pass before any replay. Create-only replay of each original must return 409 and match the stored record. A different priority at the same key must conflict. A final read verifies neither document changed. The public output contains aggregate checks and elapsed time only. PostgreSQL enforces role isolation. The local search process has no tenant authorization layer, and this exercise establishes neither search permissions nor multi-node availability.

## Kubernetes audit exercise on a smaller host

Use a new private directory outside the checkout and the core Python dependencies.
The connected preparation step downloads only the pinned etcd, Kubernetes API server,
Falco binary and k8saudit plugin. It requires all four entries exactly once. The
partial directory has a `cluster-only` marker and cannot serve as the full lab.

```sh
umask 077
export LAB_PARENT="$(mktemp -d)"
export SVC="$LAB_PARENT/audit"
python3 -m scripts.provision --cluster-only "$SVC"
```

After preparation, leave only loopback available. Run
`make -s cluster > "$LAB_PARENT/cluster.json"` and use the report only after exit zero.
Dispose of the private staging directory after review.

Two synthetic observers have separate client certificates on the same disposable
API server. Each makes a local read of the same synthetic namespace. The lab
stops the writer and reads a closed metadata log of at most 4 MiB. It requires
one completed denial per response ID and checks the configured observer, verb and
path before passing that single record to the Falco audit plugin. A peer receipt
must fail selection. Only the normalized Kubernetes event reaches Cyber Engine.

Each source signs a batch manifest before sending. After both acknowledgements,
the exercise stops the Cyber Engine API abruptly, reconciles each signed history
against a tenant ledger and checks each saved response tag against the same
ordered history. Swapping just the peer manifest or just the peer tag must
fail independently. Restart requires both
tenant checkpoints. Duplicate and cross-tenant submissions must leave one original
event and one case per tenant. All keys remain under one lab operator. The
exercise covers local process recovery and has no independent key custody.

## Running the four providers separately

For a provider regression alone, use the same private Debian host, non-root account, Java 21, Node 24, Python 3.12 and system tools described above. Prepare two new private directories outside the checkout. The shortened setup omits the unrelated general service distributions, Go build and NetBox environment. It uses the same provider packages and exercises all four services sequentially.

```sh
umask 077
export LAB_PARENT="$(mktemp -d)"
export SVC="$LAB_PARENT/runtime"
export PROVIDERS="$LAB_PARENT/providers"
python3 -m venv "$LAB_PARENT/env"
. "$LAB_PARENT/env/bin/activate"
python3 -m pip install -r requirements.txt
python3 -m scripts.provision_providers --runtime "$SVC"
python3 -m scripts.provision_providers "$PROVIDERS"
```

The runtime selects exactly 12 entries from the general manifest. It checks for missing or duplicate entries before creating the directory and verifies each download before extraction. The `providers-only` marker indicates a partial runtime. Keep it separate from a full service lab. No full lab completion marker is created there.

Once preparation succeeds, isolate the service processes to loopback and run `make -s providers > "$LAB_PARENT/providers.json"`. Inspect only a complete zero-exit result. A failure in one service blocks the combined report. Discard the private staging directories after review. Keep the larger setup for the general service, cluster, browser and resilience drills.

## Evidence boundaries

| Components | Live exercise | Limit |
|---|---|---|
| OpenBao 2.7.4, Keycloak 26.4.7 | A versioned secret is read under a scoped policy and used for a gateway service account. Check stale write, token revocation, denied tenant, analyst access and wrong credentials. | Single-node initialization, disposable keys, no human federation or online signing-key rollover. |
| OWASP Coraza 3.9.0, OPA 1.10.1 | A real Go HTTPS handler returns 204 or 403. The blocked marker generates the scoped event. A separate Rego service gates the approved local receipt. Replay and rollback are checked. Stopping OPA must prevent a new dispatch. | Static marker rule. The workflow does not change deployed WAF configuration. |
| Apache Kafka 4.0.0, Temporal Server 1.29.1 | For each tenant two authenticated copies of a minimal case receipt traverse a single broker. The first consumer exits after committing PostgreSQL and before acknowledging Kafka. A replacement checks offsets zero and one. A Temporal worker exits after reading the receipt. Its replacement reloads the row by key on the next attempt. Kafka checkpoints only after workflow success. | Single broker, disposable local queues and sequential tenants. Broker ACL enforcement remains pending. No broker failover, host-loss simulation or sustained delivery guarantee. |
| PostgreSQL 17.12, pgAudit 17.1, OpenSearch 3.3.0, Redis 8.0.2 | Each role sees its own single receipt, sees zero rows belonging to the other tenant and cannot insert across tenants. Audit records include reads and writes. Each index returns one document. A marker expires by TTL. | The case system of record is SQLite. Redis checks cover key names and TTL. Search checks cover a projection. Neither establishes service-wide tenant authorization. |
| NetBox 4.4.7 | Migrate a clean PostgreSQL database. Seed two sites, read one through a restricted API token, reject anonymous access and writes, and ingest an opaque inventory event. | No live asset discovery or reconciliation of customer inventories. |
| Suricata 7.0.10, Zeek 8.0.12 | Parse the same generated single-datagram file. Check EVE and connection log artifacts and send normalized records to the API. | No packets transmitted or captured, no production sensor or packet-loss test. |
| osquery 5.24.1, Kyverno 1.20.0, Gitleaks 8.30.1, Syft 1.58.0 | Check permissions on a generated file, evaluate one pod manifest, flag an inert marker, and produce a CycloneDX inventory from local version pins. | CLI execution only. No device agent, live admission webhook, real secret or remote repository. |
| restic 0.18.0, Prometheus 3.7.3 | Read all backup data, restore the PostgreSQL table into another database, verify exact rows and row security. Scrape the authenticated HTTPS metrics endpoint and query freshness and failure counts. | Disposable repository on the same host. The short-lived metrics token uses the synthetic reviewer profile. |
| Kubernetes 1.34.3, etcd 3.6.6, Falco 0.45.2 | Match two observer denials with the Falco k8saudit 0.18.0 plugin. Reconcile one signed batch per tenant and reject replay and cross-tenant delivery after API recovery. | No kubelet, running workloads, runtime monitor, controller manager or cluster backup. |

The assessment run expects two failed control observations. A self-approved decision is denied and the synthetic build marker is detected. Both must open cases. The fixture regression exercises the broader catalog separately. A missing result never counts as passing evidence.

## Provider assessment drill

The provider drill creates a separate, expiring plan per integration. Each owner authorizes a single asset and control. The source must obtain the matching grant before the service exercise and again before the file relay reads its private export. Each fixture writer seeds only the disposable service. None is part of the recurring scheduler.

#### Recurring review after restart

The four initial synthetic plans have a 60-second cadence. A slow service can leave the worker with no report for several runs. Count each such evaluation as missing, including the deliberately requested initial OpenCTI gap. The first eligible report can advance the next evaluation. Wait for the worker to reference that report before measuring recurrence.

After checking case recovery, stop the disposable API before the scheduled deadline. The drill reads the stored plan and signs a tenant audit checkpoint. It waits until at least three seconds past the deadline and repeats both steps while the API remains stopped. Both checks require the same active plan, generation, expiration, cadence, due time and audit head. A separate temporary signing key witnesses these two reads. Keep the private receipts and their pins outside the public summary.

Keep the queue's original per-tenant trust policy through both fault drills and the missed deadline. The active tenant requires a reviewer-signed continuation. The idle tenant keeps its exact receipt. Before the overdue restart, try the prior set, omit the peer and change the reviewer in separate startup attempts. Each must exit with code 3 before serving. The supervisor uses `confirm_restart` to replay both ledgers and compare the active tenant’s reviewed sequence and head with the second deadline witness. The witness must use a key separate from every tenant custodian and reviewer. The supervisor check installs no worker guards. The new API process must repeat startup validation and report two guarded tenants. See `cadence.guard` in the provider evidence.

One operator controls these synthetic keys. A signed local continuation cannot establish independent approval, prove the clock accurate or replace an externally retained trust policy. The checks do not grant a new enrollment or extend an existing one.

Restart the API and wait for one overdue evaluation. Then wait for the next scheduled evaluation, due 60 seconds after the recovered evaluation. Both must reuse the original report, observation time, verdict, evidence and open case. Neither may add a new observation. After withdrawal, the reviewer verifies both signed checkpoints against the retained public key and the tenant ledger. The checkpoint position must follow or equal the original scheduler receipt and precede the recovered one. Three consecutive scheduler receipts must match the persisted generations. Any intervening command, enrollment, observation or extra evaluation invalidates the measurement.

#### Proving which status replies the analyst received

For each provider, the lab records four analyst reads with distinct request IDs. The first follows the baseline evaluation and precedes the first stopped checkpoint. The second follows recovery and precedes the next scheduled evaluation. The third follows that evaluation and precedes owner withdrawal. The last follows withdrawal, before a replacement enrollment. Other readiness polls do not count.

After withdrawal, save the signed schedule archive with `scripts.review_cadence.retain`. Keep its digest and the two trusted public keys separately. Version 2 retains the request ID, receipt tag and worker timing for each selected reply alongside the two checkpoints, terminal receipt and observation digests. Keep all these records, the encrypted tenant snapshot, its policy and audit key private. The disposable drill discards them on teardown. A version 1 archive lacks the status receipts. Preserve it as historical evidence and use a fresh exercise for the new check.

A separate process reconstructs the four responses using the quarantined history, the scoped binding and the retained worker timing. It recomputes each request and response digest and matches the analyst, audit tag and position in the tenant ledger. It requires an owner withdrawal receipt. A revoked view has no next deadline and masks a previous pass as unknown while preserving the historical assessment. The synthetic reviewer also checks a newly signed copy with the last two receipts exchanged. That copy must fail even with its own matching digest.

For the three active generations, the scheduler receipt must fall between the evaluation start and the analyst receipt, inclusive. The analyst receipt must precede both the next deadline and enrollment expiry. The first read cannot postdate the stopped checkpoint. The final active read, withdrawal, revoked read and terminal checkpoint must also agree in time order. Ties within a second are resolved by ledger sequence. A recorded worker check cannot postdate its read. Missing worker data remains missing.

The three `active_read_lag_seconds` values measure elapsed whole clock seconds from evaluation start to each active read receipt. The offline reviewer recomputes them from the signed history. Clock agreement on one host cannot establish trusted time, continuous worker health or a service objective.

The public count `cadence.matched_status_reads` covers only these four reads. Three generations still reference one report. A worker timestamp or a successful analyst read cannot establish continuous availability or independent approval.

Both offline commands below require a closed standalone SQLite backup of at
most 64 MiB in a private tenant directory. Use the backup procedure on a stopped
lab with the reviewed audit key, private policy (up to 1 MiB), and independently
retained pins. Never remove a WAL, shared-memory file or rollback journal to
make a copy eligible. Preserve the whole source and obtain a consistent backup.

The commands open SQLite only on a disposable copy. They check the original
file revisions and directory identities before copying, after copying the
database and key, and after replay. A change to the tenant directory during
review also blocks the result. Keep temporary storage outside that directory.
The schedule command checks six files (policy, database, audit key, archive
and two public keys). The bundle command checks four (policy, database,
audit key and bundle). The native drill also compares the three shared
inputs across both commands. Replayed generations can reference the same
observation. File checks do not add observations or establish independent
custody, and cannot detect a complete rollback before the initial sample.

For the isolated Wazuh fixture, run the following against a private copy of the recovered ledger with the original tenant policy and audit key.

```sh
python -m scripts.review_cadence "$CONFIG" harbor "$PLAN" host-configuration app "$AUDIT_PUBLIC" "$CLOCK_PUBLIC" "$ARCHIVE" --expected "$PIN"
```

The reviewer requires the exact final audit head, one withdrawn enrollment with a single target, one report and three matching consecutive evaluations. It needs neither the original inbox nor a relay token. The provider drill checks that a changed enrollment, transposed keys and a different digest each cause a refusal. Keep the restored copy quarantined. A refusal calls for investigation of the retained inputs. Never replace the expected digest from an unverified archive. This local check supplies no independent witness and cannot promote a backup or reopen an enrollment.

#### Reconcile authorization, delivery and scheduling after withdrawal

The provider drill also retains one private recovery bundle for each enrollment. It supports a single drained delivery. The producer manifest, custodian backup, grant observer record, auditor schedule and clock checkpoints require five distinct public keys. The staging operator controls all five roles. This exercise cannot demonstrate independent custody.

Before removing the original inputs, pass the three signed records and their previously retained digests to `scripts.review_provider.retain`. It verifies the records and publishes one canonical file without replacing an existing copy. Keep the returned digest separately from the bundle. Treat both as private. Never derive a replacement trusted digest from a recovered file.

On a private, quarantined copy with the original synthetic tenant policy and audit key, use the original binding and the separately retained digest.

```sh
python -m scripts.review_provider "$CONFIG" harbor "$PLAN" host-configuration app "$BUNDLE" --expected "$BUNDLE_PIN"
```

The reviewer checks that all grant receipts form one ordered authorization window, that the signed delivery matches the stored observation and acknowledgement, and that the four analyst responses match the three evaluations and withdrawal. Both reviews must agree on the exact terminal audit head. A newer ledger requires a separately reviewed checkpoint. No live journal, relay token, provider connection or original inbox is needed. A successful review leaves the enrollment revoked and release held. On exit 2, preserve the private files for review.

In the native drill a fresh process must reject missing grants, transposed status reads, a real grant receipt substituted for a delivery acknowledgement, and a reordered grant trail signed again by the observer and custodian. Each negative case has a recomputed bundle digest. Only counts and rejection categories enter public evidence. The laboratory destroys its temporary recovery files after the exercise. Long-term retention policy and external key custody remain open.

#### Review directly from an encrypted provider snapshot

For a single synthetic Harbor observation, stop writes after withdrawal and
preserve the original provider bundle and digest. At backup time, keep the
SHA-256 digest of the encrypted snapshot. Use
`scripts.provider_image.retain(path, cfg, binding, bundle, pin, image, image_sha256, signer)`
with a sixth Ed25519 key distinct from the five bundle keys. This verifies
the recovered ledger and the signed bundle before publishing the private
pairing receipt once. Retain its returned digest and the trusted raw public
key separately. Do not regenerate a trusted digest from an unverified copy.

The isolated policy must still name the assessed asset and retain pending
acceptance in the loopback region. A recovered operation awaiting approval
reconciliation or an uncertain outcome blocks publication and review.
Each native drill separately removes the asset and changes the acceptance
field on private policy copies. Both trials must stop without a report.

The reviewer needs the original isolated policy and tenant audit and backup
keys. It needs no original database, queue, issuer, provider or relay token.
For the Wazuh fixture run the following in the isolated environment.

```sh
python -m scripts.provider_image "$CONFIG" harbor "$PLAN" host-configuration app \
  "$BUNDLE" "$IMAGE" "$PAIR_RECEIPT" "$PAIR_PUBLIC" \
  --bundle-pin "$BUNDLE_PIN" --expected "$PAIR_PIN"
```

Keep all inputs in private directories. Before publishing the pairing
receipt, the writer rechecks the original bundle, ciphertext and both tenant
keys. The offline command compares those four files plus the policy,
verification key and pairing receipt before and after replay. It checks
parent directory identities and file identities, sizes and change times.
Even a byte-identical replacement during review can invalidate the result.
These checks sample local metadata. Stop concurrent writers throughout
review and publication. No check locks the files against subsequent writes.

The reviewer decrypts only the pinned bytes into a temporary directory.
It checks the original policy, terminal audit position, grants, delivery and
recurring evaluations. Every enrollment in this dedicated copy must have a
single owner withdrawal receipt, including any replacement plan. A paused
plan blocks review. The result preserves the observation verdict, including
unknown. Pending operations require separate investigation. Exit 2 means
review was blocked. Preserve all inputs and do not retry delivery. Success
authorizes neither promotion nor resumption. One lab operator holds all keys.
The exercise does not establish independent custody or recovery after key loss.

The report uses integer seconds on one local clock. `late_seconds` includes both the deliberate delay through the second checkpoint (`offline_past_due_seconds`) and the subsequent wait for the recovered evaluation (`recovery_seconds`). `following_seconds` measures the interval from recovery to the next committed evaluation. Checkpoint times bound two observations of the same audit head. They cannot independently prove continuous downtime or wall-clock accuracy. No independent custody or production availability claim follows. The Velero result stays unknown without restore evidence.

| Local connection | Observed synthetic evidence | Boundary |
|---|---|---|
| Wazuh Indexer 4.14.12, engine 2.19.8 | Read one of two synthetic SCA documents per tenant through separate certificate roles. Check the original revisions after restart, replace the isolation control, withdraw its roles and restart again. Force a stop after reassignment and again after withdrawal. Verify data retention and permissions after each recovery. The authorized failed report opens a case. | The dedicated node loads the security, job scheduler and index management plugins. No manager or endpoint agent. |
| MISP Core 3.0.2, MariaDB, Redis and MISP Modules 3.1.10 | Seed two private events in separate synthetic organizations. Check each reader's access and the other organization's exclusion across a PHP restart, then retire each key and check the result across a database restart with an empty cache. The isolated mispjson module recovers an encrypted export after a planned restart and an interrupted response. | Only the JSON importer is loaded. The test uses the PHP development server, no sharing, jobs or feed synchronization. |
| OpenCTI 7.261224.0, RabbitMQ, Redis, Wazuh Indexer and VersityGW | Create two synthetic indicators through GraphQL. Verify one lifecycle and document revision across a planned application restart, forced process loss and two Indexer restarts. Exclude the other indicator from reader access. Require TLS, field filtering and reader withdrawal. | An administrator seeds and checks fixtures. The assessment reader uses a dedicated Indexer role. No claim of GraphQL marking or sharing-policy enforcement. The Node startup guard restricts TCP listeners and destinations. No enrichment, detection or threat attribution. |
| Velero CLI 1.19.0, Kubernetes API server and etcd | Install 13 Velero CRDs. Check two named readers across API and etcd restarts. Deny other names, other namespaces and lists. Reject a revised record and a same-name replacement. Check that withdrawal persists and the other reader keeps access. | No nodes or workloads. No controller was launched in this check. The status cannot demonstrate recovery. |

Each adapter now checks a request-specific grant at entry, during its work and before handing the export to the relay. The API must confirm the new nonce, tenant, operation, audit reference and tag over authenticated local HTTPS. The harness requires exactly the enrolled pair and the original collector deadline. Losing authorization before the final confirmation discards the export. Scope changes between checks may still interrupt ongoing local work. The relay independently obtains its own grant before opening the file and before delivery.

The aggregate `bound_grants` counts confirmed checks at the provider boundary. Polling can change this count. It cannot measure coverage or prove that an upstream source is trustworthy. The release check requires the two outer confirmations and a minimum number of internal checks derived from the fixed operations in each drill.

Each adapter now records a [signed grant history](signed-queue.md#verify-the-provider-grant-history) before queue publication. Once both enrollments have been withdrawn, the drill compares every recorded grant to the original committed observation, the recovered journal and a separately signed tenant position. It removes the raw packet before review. Three freshly signed control copies omit an interior grant, reverse the order or change the deadline. Each must fail even with a matching document digest. The release check requires the matched count to equal `bound_grants` and all three rejections for each provider. Public results contain only aggregate outcomes.

### Wazuh Indexer access checks

A disposable issuer signs short-lived certificates for a node, a setup identity, two readers, two index observers, a replacement reader and observer for Harbor and an unassigned identity. Setup seeds two indexes with the same document ID but different agent IDs and results. No default user database or password is imported. Before reading any assessment evidence the drill checks the reader's mapped role. An administrator's successful health request alone can precede role initialization.

Each reader has only `indices:data/read/get` on its own exact index. Document-level security selects the fixed synthetic ID. Field-level security permits only timestamp, agent ID, SCA type, policy ID, check ID and result. Setup waits for the second write to refresh before testing the document filter. A real-time administrative read alone can succeed before a filtered read sees the document. Setup verifies the second document and extra fields are present before each round. The reader must receive 404 without a source for the second document and exactly the approved projection for the first. The application also checks the index, ID, agent, policy and check ID. Search, cross-index access and the unassigned certificate must all return 403. A client with no certificate must fail its TLS handshake and the disposable node must record the missing certificate.

Setup pins the two index UUIDs and each selected write receipt. The reader checks the tenant, document ID, version, sequence number and primary term. It rejects duplicate keys, unexpected fields and ambiguous exclusion responses. Only Harbor has an assessment plan. Its grant is checked immediately before and after every scoped read. Setup keeps the unassessed Summit pins in memory. After the first filtered Harbor read, a separate process signs the Harbor index UUID and document revision for a private, write-once receipt. A digest binds the exact enrollment, expiration, control and asset, projected fields and report, issuer and node certificates, and ordered reader and observer certificates for both phases. The signing key is discarded. The verifier rejects an observer substituted for a reader and a replacement reader substituted for the original.

The drill interrupts two single-use signing processes. Each generates an ephemeral signing key, stores the public key and expected receipt digest in a write-once checkpoint in a separate private directory, and returns only an intent digest over its output pipe before writing any receipt. The digest binds the checkpoint contents, its file revision, the expected filename and the ordered certificate revisions and private directories. The first process exits with code 73 before publishing a receipt. The supervisor verifies the checkpoint and confirms that the receipt is absent. The incomplete attempt stays quarantined. The second process uses a different key and path. It exits with code 74 after syncing the signed receipt and its directory, without sending a completion acknowledgement. The supervisor checks the recovered document against the original grant, certificate identities, projection and revision. It rejects the first attempt's checkpoint digest for the second attempt. Neither process sends a private key to the supervisor.

After each shutdown the lab removes both Harbor pins from the working dictionaries. The supervisor reloads the verification key and receipt digest from the checkpoint using the trusted digest. A fresh offline Python process reads the private receipt, checks the original digest, signature, binding and revision types, and returns the signed record. The parent checks the returned digest and requires the same active grant and certificate identities before and after verification. A missing or invalid receipt stops recovery. No current index state can supply a replacement pin. Setup checks the recovered UUID on startup, and the reader checks the recovered revision against the selected document. After withdrawing the final roles, the lab verifies the receipt against the report once more before delivery.

Only counts and process exit codes describe receipt recovery in the public evidence. The temporary files are destroyed with the lab. The parent combines the intent with its first observation of the local files after the signer exits, before rechecking authorization. A digest of the checkpoint contents alone cannot resume recovery. The parent keeps the combined digest in memory. It cannot establish the identity of the receipt before that first observation. This exercise covers signer interruption, verifier process replacement and Indexer restart. Recovery after loss of the parent, independent key custody and a second host remain open.

Each observer can read settings for only its own exact index. The collector requests only the UUID and rejects extra settings, other indexes and malformed replies. A 403, missing index or unavailable observer stops the read. The document reader cannot read settings. The observer cannot read documents or the other tenant's settings. These certificate roles are separate under one lab operator. They do not establish independent custody.

The observer checks the pinned UUID before and after each successful selected read. The collector checks the active grant on both sides of each observation. A change invalidates the result even when every document revision field matches. The paired checks cannot detect all intervening operations or guarantee atomic reads.

Only the initializer replaces the disposable Summit control index. It recreates the original document and the hidden control under the same names between the two UUID reads. The projected fields, document ID, version, sequence number and primary term must match. The exercise requires rejection during the read and again before the next read. Only the unassessed control gets a new pin. The drill never updates Harbor's pin. Setup withdraws both Summit mappings together and the observer must remain denied after restart.

After the first restart, setup waits for each index to recover and checks both UUIDs. Both readers repeat their checks. Setup then rewrites the identical Summit isolation fixture using the original write preconditions. The old revision must fail even though every visible field still matches. A separate control read confirms the new revision before setup withdraws the Summit role. The existing client must receive 403.

The drill checks both roles immediately and again after a second restart without reinstalling mappings. Setup confirms that the replacement and the excluded Harbor document exist. A fresh Summit client must still receive 403. Harbor must still read the original revision, see no excluded document and be denied access to Summit. The drill reads Harbor again with the original clients and verifies that the replacement pair is denied. Setup removes all SCA mappings. Each of the three pairs must receive two explicit 403 responses, one for document access and one for index settings. A timeout, missing document or failed TLS connection stops the drill. Only then does setup map the two Harbor roles to the replacement certificates. The same client objects are reused through this change. The transport may reconnect.

The lab sends SIGKILL to its own running Indexer group and requires exit status -9. The third restart loads the saved assignments without reinstalling them. Before and after this restart, both retired pairs must remain denied. Each time the replacement pair must return the original six fields at the original revision and index UUID. Five permission checks cover search, cross-tenant reads and separation of the two roles. The excluded document must remain hidden. Setup then removes the last two grants and checks all three pairs again.

The lab repeats the forced stop with all roles withdrawn. On the fourth startup, the administrator can be ready before certificate authorization. A separate unmapped certificate must receive 403 on the service root. The lab waits through initialization responses on that readiness check only. It then requires both primary shards and the original index identities. Setup confirms the approved Harbor revision and the rewritten Summit revision. Fresh clients must receive six explicit 403 responses. Missing data or service unavailability cannot satisfy this check. Neither forced stop models a disk or host failure.

The initializer keeps the original full synthetic source digest and both
document revisions per tenant. Both records in an index deliberately share
a body. The selected and excluded IDs and revisions must therefore match
separately. Only the rewritten Summit record uses its confirmed replacement
revision. The recreated control index must reproduce the excluded revision.

With every reader withdrawn, the initializer checks four fixed IDs before
the last forced stop, on recovery and after the six final denials. Each pass
compares the full source and revision in real-time and non-real-time GETs
without requesting a refresh. A UUID check brackets each tenant pair. Each
GET, including settings, requires a fresh grant before and after the request.
A missing or changed record stops the drill. The checks cover 24 document
responses across four records, under the same operator. They cannot prove
continuous custody or detect changes between samples. No initializer payload
enters assessment or the public report. Reader permissions are unchanged.

The scorecard reports the reassignment time and the elapsed time from each forced interruption through verification. These measurements include scope checks. These single-node timings do not establish an availability target. The signed grant trail includes 248 confirmations for one report. The retention checks account for 72 of them. The engine's enrollment stays active during the source role change. Only Harbor's original report proceeds to the signed queue. Certificate revocation, independent pin custody and recovery on another host remain untested. One staging account owns the temporary keys and destroys them with the lab.

### OpenCTI evidence access

A separate disposable node authenticates the application over TLS using a generated password and a private issuer. The service can manage `opencti_*` and has cluster privileges for startup, including template and pipeline administration. The lab verifies anonymous denial, rejection of an unrelated issuer and denial of an existing unrelated index. The administrator creates two synthetic indicators once. The lab reads the selected indicator through GraphQL on three occasions. The first follows creation. The second follows a planned process restart. The third follows forced loss of the running OpenCTI process group. Only the lab's own child group is eligible. Each launch uses the same backing services, configuration and two original fixtures. Every launch and read requires current local authorization. An anonymous read must fail each time. All three authenticated reads must agree on internal and STIX IDs, effective revocation and four UTC timestamps. The version, creation and read responses must contain the requested GraphQL result. A partial response or duplicate JSON key stops delivery.

The application phase uses two short-lived client certificates. One can request settings on the exact index and the adapter selects only its UUID. The other can get one document by ID with only its internal identifier exposed in the source. This role cannot search or read settings. Before each of three authenticated GraphQL reads the drill confirms this field restriction with a direct get, checks that the excluded document is hidden, and verifies that the settings role and the later lifecycle reader cannot retrieve the selected document. Each request requires current collector authorization. The position of the field-limited result must match the next metadata read.

This pair retrieves only revision metadata and the index UUID immediately before and after each authenticated GraphQL read. It checks the concrete index UUID on both sides of each metadata lookup and requires a fresh closing grant. The original UUID, document version, sequence number and primary term must survive all six checks. The first check after the application stops must still match this position before a certificate reader role can be configured. A changed document with the same visible lifecycle cannot satisfy this comparison.

After the first GraphQL comparison the lab starts two disposable signers
on the same authorized observation. Each writes a separate signed receipt
binding tenant, enrollment, asset, control, deadline and indicator identities
to the index UUID, document revision and minimal STIX lifecycle. Only the
checkpoint digest travels back over the private pipe. The signing key dies
with its process.

The first signer exits after persisting its receipt and announcing the digest,
before publishing its checkpoint. That receipt remains unusable. The second
exits after syncing a private checkpoint containing the public key, receipt
digest and file identity. The supervisor compares the recovered signed body
with the authorized observation, discards that observation and retains the
trusted checkpoint digest and file revisions in memory. A new reader must
reconstruct the reference from the second checkpoint at all four phases.
Losing the supervisor still requires separate review. Never infer trust from
a checkpoint found on disk or include either private file in a release archive.

A fresh process recovers the reference after the planned restart, after forced
application loss, at the certificate handoff and after the Indexer reader is
withdrawn. The child receives the selected identities, current collector grant
and verification inputs. It reconstructs the position and lifecycle from the
signed file. The parent independently verifies the bytes. Creation and each
recovery require fresh collector authorization before and after the operation.
A changed enrollment or deadline, an expired grant, a replaced file or an
inconsistent result stops the export. The final comparison reads the local
receipt while the collector grant is active. It never reopens access to the
retired Indexer reader. This check covers application and reader continuity
under a single local operator. It cannot establish upstream trust or
independent custody, or authorize a future assessment.

The drill requests one evaluation before OpenCTI starts. A slow initial load can span the one-minute assessment interval. The worker must record missing evidence as unknown. The later passing observation must carry a new evidence reference on the original open case. The drill checks both generations again in the recovered tenant database. The other three provider observations each have a review case for their failure or unknown result.

The launch measurements run from process creation to a validated version response. The initial setup poll has a 180-second budget. Each restart poll retains its 90-second budget. Neither extends the original collector authorization. The separate recovery interval starts immediately before forced termination and ends after the third lifecycle read and its closing revision check. It includes the last launch. This interval excludes downstream delivery, sign-off and the later Indexer restarts. A startup failure stops the drill. Diagnostics identify the phase and the exit codes of stopped lab children. Keep process logs private. An exit code alone cannot establish the cause. The drill does not silently retry an unexpected process exit.

The lab then stops OpenCTI and withdraws its service identity. The same credentials must return 401. The two application certificates must each receive 403 at five checkpoints. The first is before granting access to the lifecycle reader. The next two cover that reader before and after an Indexer restart. The last two follow that reader's withdrawal and a second restart. The original pair must stay disabled even when the new roles are active. After retirement, the service authentication check waits up to 15 seconds for a 401 while the security index starts. A 503 can delay this readiness check. Unexpected success stops the drill immediately. Certificate checks must return 403 on the first request. Unavailability or a missing document cannot establish withdrawal. Only aggregate counts enter public evidence. The 127 required collector checks include 21 for application isolation, two around the policy change, 15 for the five withdrawal checks and ten for the lifecycle receipt.

Setup verifies that two distinct indicators with names and patterns exist. The grant is checked before provisioning read access and again before the approved read. A different client certificate can fetch one exact internal ID in the pinned first-generation domain-object index. A second ID must be hidden and search forbidden. The eight fields are internal and standard IDs, entity type, creation and modification times, validity bounds and revocation. The drill checks those values against the seeded GraphQL record. Only the STIX 2.1 lifecycle projection enters the signed queue. A missing field, different generation or unexpected field stops the exercise. With the application still stopped, the lab restarts the Indexer on a new loopback endpoint using the same storage, issuer and security configuration. It does not reinstall the reader role. Setup waits for available primary shards and verifies that both unfiltered fixtures exist before each reader check. An unavailable index cannot count as exclusion. Before and after restart the dedicated reader must retrieve the same projection, receive 404 for the excluded ID and 403 for search. The retired application account must remain denied. Reader role removal must then produce 403 on the previously successful read. Only the final validated projection is eligible for delivery. These sequential process restarts do not test availability during an outage.

The lab records the concrete index UUID and each fixture’s version, sequence number and primary term once the application has stopped. A separate certificate role can read settings for that one index. For each scoped read it checks the UUID before and after the projection with a fresh collector grant around each check. The reader must lack settings access. The observer must lack document access and access to unrelated settings. A second Indexer restart after role removal must preserve both records and keep the application, observer and reader denied. Setup then rewrites only the excluded synthetic control with identical content, conditional on its observed revision. Its old revision must fail while the selected indicator stays at its original position. The control never enters a signed report.

This is an isolated compatibility check with one operator. Customer ingestion remains unapproved. Direct Indexer access does not evaluate GraphQL sharing restrictions. A governed feed, independent operator review, permission rotation and longer recovery testing remain pending.

### MISP reader and import

The disposable MariaDB setup seeds a non-admin API role and two users in distinct local organizations. A setup account creates two synthetic events through MISP Core. Local fixture setup assigns each event to its organization and confirms the owner, creator and private distribution through the API. No customer endpoints, tenants or reports are involved.

Each user receives a separate advanced key with a five-minute lifetime. The drill checks its user binding, read-only flag, loopback restriction and distinct key material. Requests clear cookies and check the local assessment grant before and after each exchange. Before and after restarting PHP, each reader must retrieve its own attribute and confirm its existence. The peer's private attribute must return the pinned MISP invalid-attribute response for GET and 404 for HEAD. A generic error cannot count as exclusion. Anonymous reads must fail. The selected UUID, source time, flags and import fields must survive restart. MariaDB and Redis stay running for this first restart.

After each withdrawal, the drill stops PHP and Redis, then forcibly interrupts the running disposable MariaDB child before a planned shutdown can flush changes. The process arguments must match the lab server and its private data directory. The supervisor requires a confirmed SIGKILL exit and reopens the same storage without initialization SQL. After verifying recovery it repeats the checks with a clean MariaDB shutdown and requires exit code zero. The two interruption timings each include stopping the front end, reopening storage, checking the signed receipt and verifying both organizations before expiry. These single-host tests leave the data directory intact and cannot establish recovery from disk loss. It starts Redis in a new empty directory and restarts PHP. Setup checks the identity, private distribution and organization of both events, then retrieves the original attributes. The retired key must return a 403 error before its expiry, both immediately and after restart. Following both restarts for the first withdrawal, the second reader must still read its own record while the other organization's attribute remains hidden for GET and HEAD. After the second withdrawal and restart, both keys must still be denied. The drill verifies the read-only configuration without attempting writes. Only the first fixture goes to Modules and the Harbor assessment. The other fixture stays in the disposable isolation check.

Each successful direct attribute read is bracketed by two setup reads of the private event. The event must contain exactly the selected standalone attribute. Both owner and creator must match the local organization ID and the UUID generated at setup. The event and attribute timestamps, database row IDs, distribution and selected fields must match the initial event view. Inherited distribution is allowed only under the private event. These checks detect differences between observations. They cannot detect an intervening change that has already been reversed.

After both withdrawals, fixture setup changes only the excluded record in the disposable database. It moves the event timestamp back one second, then the attribute timestamp back one second, then changes the local attribute row ID while preserving its UUID. Each comparison checks that exactly the intended field changed and that the preceding revision fails. The row change is checked after a fifth database restart with another empty cache. Both readers must remain denied before expiry. A final check confirms that the selected record still matches its first read. This drill records 36 event checks around 18 reads and requires 249 local grant confirmations.

After the first paired read, the supervisor signs one private receipt with a disposable Ed25519 key. The receipt binds the selected organization, private event and attribute UUIDs, the exact synthetic projection and the expiring tenant, enrollment and asset grant to the event and row revisions. The supervisor keeps the expected digest and public key separately. It discards the selected revision before each of six Core restarts. A fresh process reads the receipt and verifies the signature and binding before the next comparison. The seal and each recovery require a fresh grant before and after the operation.

For the importer, the supervisor encrypts the selected synthetic attribute once with an ephemeral AES-GCM key. Authenticated context includes the source, signed receipt digest, verification key and exact grant. The supervisor holds the decryption key and archive digest separately and drops the original projection. Each of three import attempts starts with a fresh verifier process that receives private inputs over a pipe. It checks the ciphertext and signed receipt before returning the attribute. The parent checks the grant, receipt and archive again. Each accepted response requires another verified reopen, for five in total. Both the encrypted file and its recovery material are private and disposable.

The MISP supervisor records the local file and parent directory identities when
it saves the signed receipt and encrypted export. The supervisor and each new
reader recheck those identities, ownership, permissions, length and revision
timestamps around recovery. Replacing either file with identical bytes stops
the handoff. A copy in another directory requires separate review. Keep the
originals for the duration of the isolated exercise. The local identity checks
supplement signature and ciphertext verification. They cannot establish
continuous or independent custody.

Only aggregate counts enter public evidence. Missing, changed or expired evidence stops the drill. Replaying the import cannot create another observation or change the assessment result. The receipt is local to this disposable run. One operator controls fixture setup and the supervisor. Independent source attestation, external custody and recovery after losing the supervisor remain untested.

Only the five fields required by the isolated JSON importer reach that module. All three launches must return an empty list for the empty input. After the first successful import, restart Modules. On the second launch discard the selected response after HTTP headers and stop the disposable process group. A third launch must reproduce the original import from the retained export. Only the local JSON conversion is repeated. The two verified results refer to one observation. A discarded response cannot establish whether the importer finished or justify repeating a customer action. The signed report contains UUID, timestamp, deletion and detection flags. The API receives the assessment projection. The disabled detection flag opens a review.

### Velero evidence continuity

The initializer creates two pending Restore objects and two Backup objects in each of two local namespaces. These are disposable API records without backup contents. Each reader has a separate certificate and CLI configuration. A role grants only named get access to Restore `review` and Backup `synthetic-backup` in its own namespace. The initializer confirms that excluded objects exist. Each reader must retrieve its own record through the CLI, receive 403 for the other name and namespace and be unable to list records. The drill repeats these checks after an API and etcd restart. The collector rejects ambiguous, paginated or duplicate-key CLI results.

Before sealing identities the initializer sets the named control Restore to `Failed` with one error and synthetic detail. It checks authorization on both sides of that write and requires the original UID and a new revision. The control reader checks the expected phase, count, detail and timestamps. It passes only the kind, API version, creation time, phase, count and start and completion times to the restore classifier. The local result must be a failure at the original time once before and once after the first restart. No control report is emitted. The default reader continues to require an empty status. The drill measures how an existing report is read and classified. It does not run a restore job.

The initializer records each namespace's Backup and Restore identities in a separate private receipt. Only the object name, namespace, UID, resource version and creation timestamp are retained for each object. The signature binds both objects to one synthetic grant and a local reader identity. The reader checks the CA, reader certificate and CLI configuration by content. It checks those files and the reader key by device, inode, size, modification time and change time. The check excludes key bytes. Files must be private, owned by the lab user, regular and singly linked. A second metadata snapshot must match the first. The signed identity is local to these files. A copied directory requires fresh authorization and sealing. The grant includes the tenant, enrollment, control, asset and expiration. The initializer publishes each complete file without overwriting earlier evidence, syncs the directory and discards the signing key. The parent retains the public key and a separate content digest and file
revision for each receipt. Both the new reader and the parent check the
original file and parent directory identities around verification. The parent
checks fresh authorization and the reader binding before independently
verifying the signed bytes returned by the child. After the plane stops the
lab verifies the original receipt offline, replaces it with an identical copy
and requires rejection without another Kubernetes request.

At all three control-plane restarts, the lab clears its cached object identities. A new offline Python process verifies each needed receipt against the original key and digest. Two readers recover after the first restart and only the remaining authorized reader recovers after the second and third. Each restart read requires matching authorization and source identity before and after verification. Each of the six completed observations checks its signed pair again before reading and before release. A swapped namespace or a different reader configuration must fail even with an authentic receipt. Missing or damaged receipts stop the drill. Never adopt the current object found by name as a replacement pin.

The drill tests loss of the reader's cached identity state while the parent retains trusted inputs. It does not establish independent custody or recovery after loss of the parent or host. Immediately before and after each of the 16 named CLI reads, including negative controls, the reader verifies its original receipt against current authorization and file identity. After withdrawing the control binding, setup replaces its configuration with identical bytes. An offline receipt check must reject it before any further CLI use. These checks detect changes at observation time. The shared local account remains a trust assumption. The local files are destroyed with the lab. The public report includes counts only.

The original delivery drill writes a separate blocking Metadata audit file on each of four starts. The snapshot copy uses a fifth file for its own denial checks. The policy selects Velero Backup and Restore GET and LIST operations for the two synthetic readers. Before each start the lab checks the original policy and all previously closed files. It records each new file's identity before launch and pins its revision after both processes exit, including after the forced shutdown. The lab rechecks those revisions and policy before and after reconciling all four files. These samples cannot prove continuous custody.

After both local processes exit at each stop, the observer writes one private,
signed trace exclusively. Each trace binds the client requests and receipt
windows to the closed server file digest, boot number, previous trace,
audit policy, original reader receipt pins and collector grant. The observer
keeps the last digest and original file revisions separately. If publication
is incomplete, preserve the stopped files for review. Never infer a missing
trace or rebuild a trusted digest from the files under review.

After the fourth stop the observer signs a private checkpoint binding the
original file revisions, trace head, scoped source, verification key and
aggregate result digest. It then drops its signing key. Fresh offline
interpreters must reject the preceding digest and a different scope for the
specific expected reasons. A third process verifies the complete chain and
reconciles the four files against the signed client traces. Its counts must
match the live observer's independent reconciliation. The observer checks
the grant and file revisions at each boundary. The public `audit_replay`
counts describe the same reads, not additional successful observations.
The traces stay in the disposable lab. This tests process separation on
one host. It provides no independent custody, authorization to resume,
controller execution or proof of restored data.

#### Interrupted review publication

The supervisor retains the expected checkpoint digest before sending the
signed packet to an offline reviewer. That process verifies the signatures
and reconciles all four server files before exclusively writing and syncing
the receipt. It returns only a file revision digest and exits abruptly with
code 86 before returning a review result. Any other exit, missing witness
or disagreement with the supervisor's file sample stops recovery.

The lab discards the recorder and in-memory audit sequence. A replacement
process receives the two retained digests and the current scope binding.
It checks file identity and exact bytes before trusting the embedded key,
then rebuilds the result from the original signed evidence. The supervisor
requires the same result digest and a current grant on both sides of review.
A byte-identical receipt substitution must produce the specific revision
refusal. A missing receipt or a failed worker cannot satisfy this check.

The supervisor and its retained digests must survive. If they are lost,
preserve the evidence privately and stop. No process may reconstruct trust
from the receipt alone. This drill covers a stopped reviewer on one host.
It grants no permission to resume collection or restore a workload.

Every reader HTTP response, including readiness retries and negative controls, must match the server audit ID, authenticated reader, exact path, status and order within its boot. The lab also places all 16 synchronous CLI calls in that sequence. The CLI supplies no response ID to the parent, so the lab checks its position, client label, authenticated reader, resource, namespace and status together. Each of six completed sequences starts with four named exclusion denials and two namespace collection denials. All 12 LIST operations must return 403. Exactly one CLI Restore GET must fall between the first two Backup reads, followed by Restore confirmation and a third Backup read.

The lab obtains a fresh scoped grant before and after every completed reader call, including the CLI and expected denials. Loss of grant service cannot count as the intended API server interruption. The interrupted GET requires an opening grant and produces no HTTP receipt. Preflight requires 96 matched HTTP receipts plus any polling retries, two additional grant checks per receipt and CLI call, and one for that interrupted GET. The fixed sequence includes six readiness responses, 73 responses in the named windows and 17 other control responses. Nine further CLI calls accompany those control responses. The inner Restore confirmation counts once in the partial withdrawal window. The outer confirmation must be denied after withdrawal. Only counts and checks enter public evidence. This trace covers the selected reader operations, excluding initializer traffic and CLI discovery of API versions.

During partial withdrawal, two Backup denials must surround a successful Restore confirmation. Full withdrawal must produce eight matched denials across the two readers and restarts, with no later successful reads by a retired reader. The server loss file must end at the second Backup read of the interrupted sequence. Its three reads do not count as a completed pair. Missing, repeated or reordered receipts stop the drill. Raw events and receipt identifiers stay in the disposable lab. The public counts corroborate API access only. They cannot establish response contents, independent log custody, controller execution or restored data.

The initializer retains identities from the creation responses and the control status update. The collector requests Kubernetes PartialObjectMetadata for the pinned Backup before and after the named Restore CLI read. It checks the active grant around each operation, rejects full Backup responses and verifies both pins including namespace, name, UID, resource version and creation time. The backup name comes from fixed lab configuration. The Restore must reference it. A deleted object, a changed revision, an unauthorized read or a mismatch stops collection. No Backup metadata enters the report. Before any read the collector validates both pinned identities and namespace assignments. After the second Backup check it retrieves only PartialObjectMetadata for the same Restore through the named reader. A third Backup metadata read must still match the same identity and revision after Restore confirmation. The reader checks the grant before and after every read. The six successful pairs account for 18 Backup metadata reads, excluding negative controls and setup. Missing metadata, a different revision, deletion, a full-object response or a denied request stops collection. The original CLI result cannot substitute for confirmation. The two observation windows overlap, but the checks cannot establish an atomic snapshot or the existence of recoverable data.

In the control namespace, the initializer revises the Backup between the CLI read and the second metadata read. The unchanged Restore must be discarded. A reread with the old pin and a same-name replacement must also be refused. The lab checks the original and excluded Backup names, namespace, listing and withdrawal separately from Restore access.

The initializer changes an annotation on the control Restore using the pinned resource version. The CLI must show a new revision with the same UID and the collector must refuse it. Setup then deletes the control with UID and revision preconditions and recreates the same name. The replacement must fail the UID check. Neither control record is eligible for assessment.

The drill injects the Restore revision and same-name replacement separately after the second Backup read and before Restore confirmation. Two overlapping control reads then exercise withdrawal. While the first awaits Restore confirmation, the second completes its CLI and second Backup reads. The initializer removes only the Backup rule from the control Role and waits for denial. It checks that the Backup still exists with the same revision. The reader must confirm the original Restore metadata but receive 403 on its own third named Backup GET. Setup then deletes the entire control binding. The first read must receive 403 on its own Restore confirmation. Neither result may enter the queue. Setup uses the newly issued control pins only to exercise later failures. The assessment always retains the original default pins.

After confirming denial the drill restarts both processes again. The first read with the withdrawn identity must still return 403. The default reader must retain access to its unchanged record while exclusions continue to hold.

The lab then interrupts a new default read after the CLI returns and the second Backup check succeeds. It forcibly stops both child servers before the named Restore confirmation. Both exits must show SIGKILL and that exact metadata request must fail in transport. The collector discards the partial observation. The recovery timer runs from interruption through restart with the same etcd data, two renewed denials for the retired reader, fresh verification of the signed pair and a complete reread matching the original projection. These timings measure a local metadata check only.

Setup then withdraws the remaining binding and verifies denial. Setup checks retained object identities after withdrawal and checks that no nodes or pods exist at each boot. Only the original default record's kind, API version and creation time go to the signed queue. An unreported outcome stays unknown and opens a review case.

The local pin lasts for this exercise and has no independent custody. No controller, node, pod or restored data participates.

### Delivery and review

For each of the four native reports, the drill replaces the plain export during its second grant. Separate signed attempts replace the export, detached signature and pinned key at the same boundary. Each replacement uses identical bytes. Only grant reads are allowed during these attempts. No report POST may be issued. The subsequent queue delivery and direct replays must still reconcile to one stored observation.

Each provider passes its signed packet and independent expected digest to the publisher. During the last grant request the lab replaces the visible signature with an identical copy. The publisher must stop before JSON visibility. A fresh grant and verification permit staging without overwriting the signature. Repeating the operation must preserve both files. The lab checks for an empty journal and zero server observations after the interruption and again after staging. The relay then obtains its own authorization. The same lab operator controls the expected digest, key and files.

Before reserving a slot, the relay runs with the publisher marker required. Each exercise removes that marker and then supplies a different digest. Both attempts must stop with a binding error and an empty journal. The original marker is restored for delivery.

On separate retries, each provider drill replaces the detached signature, scope marker, signed packet, pinned producer key and journal identity marker one at a time with identical copies after the API returns a duplicate for the recovered reservation. The relay must detect the new file identity, leave the receipt and duplicate flag unset and stop. A separate read-only connection must verify journal integrity and find precisely the original pending sequence. A fresh attempt revalidates the producer signature and renewed grant, confirms the duplicate and checks the sole stored observation against its original projection. This is a local custody test. The disposable lab operator controls both the signing key and the filesystem.

Each provider also replays its observation through the signed single-file path. After revocation the owner authorizes a new plan for the same asset and control. Both the original plain export and its correctly signed counterpart must fail the enrollment check and leave the new history empty. The drill revokes the replacement grant and verifies denial before file access. The evidence records these checks under `enrollment_check`.

Each provider drill freezes its completed export before local delivery. One private file read must match those bytes before either signature is issued. The direct signature covers the snapshot. The queued signature covers that same snapshot with sequence and prior digest added. A later change to the file cannot change the bytes used to construct the queued packet. A mismatched direct file still fails signature verification.

All four deliveries pass through the [signed HTTPS queue](signed-queue.md). For each completed upstream export a child exits before submission (73), then a second exits after API acceptance but before local receipt commit (74). After each exit the lab stops the API, checks the history count, seals a pending archive, restores the journal with its receipt still empty and restarts the API. An authorized retry verifies the duplicate receipt against the audit reference and one stored observation. The drill then rebuilds the journal from signed metadata and tenant history without the original queue files, checks the receipt and next sequence, and repeats the idempotency check through the original file relay. Each run checks tenant denial, an API restart followed by duplicate recognition, the scheduled observation, the review count, revocation before a second file read and the audit chain. While each grant remains active, six damaged copies exercise loss of a reservation, an invented receipt, a changed duplicate flag, a deleted database, an invalidated cursor and a changed identity. The last two retain the original receipt values. Delivery and backup signing must reject all six. Offline reconciliation checks the four drained copies and must reject each. Authorization failures cannot satisfy those tests. Review the [sanitized results](../evidence/providers.json). A successful run includes two failed policy checks and one unknown. Repeating the exercise starts from empty service state. It does not prove provider high availability or customer acceptance.

Both interruption checkpoints use [grant history recovery](signed-queue.md#recover-with-a-signed-grant-history). The lab first attempts a restore with the observer proof omitted and another with the wrong history digest. Each must fail without leaving a new journal. A successful restore must match the grant count and server state while showing zero acknowledged rows. These are repeat checks of the same grants. Do not add them to the grant total.

The two interruption restarts for each provider use [guarded startup](resilience.md#guarded-api-restart). The lab signs both tenant ledgers at the first stop. At the second stop, [checkpoint renewal](resilience.md#renewing-a-signed-position) must link the active tenant to the earlier signed position and preserve the idle peer's receipt unchanged. After the second interruption, it first supplies the earlier set. The process must exit with code 3 before serving. A fresh set must match both ledgers before the journal can resume. These checks concern the local API and its delivery ledger. They are separate from upstream storage restarts and the deliberate case and scope fault exercises below, which use ordinary diagnostic startup.

### Assessment cases after restart

After each native observation has been evaluated and before withdrawal, the drill stops the local API. It advances the signed checkpoint set and makes a separate disposable copy without the test issuer signing directory. In the copy it marks an open review case closed. For the passing OpenCTI observation it adds a spurious case binding instead. It asks the worker to evaluate at the scheduled due time. The worker must reject the inconsistent case state. Guarded startup of the altered copy must exit with code 3. Only the disposable copy then runs without startup proofs for a separate check. Its API must return 503 for grant, report replay, case list, overview and run command. The peer must still return its own disabled status.

With the API stopped, the harness reverses only the test edit. It verifies that the original ledger head and single report remain intact. The harness discards that copy and restarts the untouched stores with both proofs. The same enrollment must authorize the reader, the case list must match its original contents and the report must replay as a duplicate. See `case_fault` in the provider evidence. These changes are restricted to the synthetic Cyber Engine store. They do not touch provider records or recover customer data.

### Enrollment after restart

For each provider, the drill first checks the encrypted offline copy described below. It then stops the disposable API, changes the state and due time of one revoked plan in a separate disposable copy of the stopped synthetic stores and asks the scheduler to evaluate it. The scheduler must reject the inconsistent plan. Guarded startup of that copy must exit with code 3. A separate run on the copy without startup proofs must return 503 for the source grant, report, owner run command and overview. An authenticated request for the peer tenant must still show that assessments are disabled. With the API stopped again, the drill reverses only its two test edits and checks the original audit head and observation count. Discard the copy. A restart of the originals under both signed checkpoints must preserve the revocation denials. These results are under `scope_fault`. This is a controlled consistency test. Operators must preserve actual suspect stores for independent review.

### Recover a completed provider delivery

After an interrupted submission is reconciled, each provider drill seals
the completed receipt with the [observer binding](signed-queue.md#bind-the-completed-backup-to-the-observer).
It removes the original packet and signature, reconstructs the receipt
journal and verifies the duplicate acknowledgment. After both enrollments
have been withdrawn, it reconstructs another inactive journal. The two
reviews must agree at the same signed tenant audit head. A missing history,
wrong history digest or replacement observer signing the original statements
must leave no new journal. The drill also checks altered grant statements
against the tenant ledger using fresh synthetic custody signatures and
matching replacement digests. These tests measure local receipt recovery.
They do not restore an upstream application or resume a collector.

### Quarantined provider evidence

After both grants are revoked, the drill encrypts the tenant database and attempts recovery under the other tenant. The wrong tenant must fail authentication before any restore directory appears. The authorized offline copy must match the saved audit head, both withdrawal receipts, the minimized observation and the exact duplicate receipt from the recovered queue. The latest signed assessment for the original plan must reference that exact observation and preserve the verdict and timestamp. In this single-report lab, a failure or unknown must retain the corresponding case and evidence link. The OpenCTI pass must preserve the original missing-evidence case for review. The drill separately substitutes a receipt, reactivates a plan and changes the case evidence or inserts a spurious case. Each edit must fail verification in quarantine. The drill rolls the changes back and checks the restored state again. The restored database never starts a worker. This checks Cyber Engine evidence recovery, including the unknown Velero observation. It gives no assurance about upstream backup contents or workload recovery.

## Release hold

The native results cover disposable services with invented data. Wazuh manager and agent collection, production index security, identity federation and intelligence feed governance remain unverified. Falco syscall and workload monitoring remain untested. MISP and OpenCTI lack accepted server pipelines. Velero restoration, deployed policy enforcement, human MFA, source verification, immutable backups, independent review, sustained load, network partition testing and customer acceptance are outstanding. AWS ASFF is an input format only. The readiness endpoint continues to report all eight release conditions. Never use the demonstrations as customer service credentials or production approval.

## Producer documentation

The test boundaries use [Keycloak realm import](https://www.keycloak.org/server/importExport), [OpenBao KV versioning](https://openbao.org/api-docs/secret/kv/kv-v2/), [PostgreSQL row policies](https://www.postgresql.org/docs/17/ddl-rowsecurity.html), [NetBox REST](https://netbox.readthedocs.io/en/stable/integrations/rest-api/), [OPA decisions](https://www.openpolicyagent.org/docs/rest-api), [Kubernetes audit metadata](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/), [Falco audit events](https://falco.org/docs/concepts/event-sources/plugins/kubernetes-audit/) and [Kyverno validation](https://kyverno.io/docs/policy-types/validating-policy/). Use the pinned distribution list when comparing versions. The download step for the Falco plugin obtains an anonymous read token for the public registry and verifies the layer digest.

## Concurrent metrics reads

The bearer API groups up to 16 waiting metrics calls for the same tenant in one transaction. Each group verifies the full history and computes a fresh result. The API authenticates and rate limits each caller before admission. Inside the tenant writer transaction it checks logout, tenant, token and signing key deadlines, role, source and membership expiry. It repeats the time and scope checks after verification and again after writing provisional receipts. Losing a caller rolls back those provisional writes. The API rebuilds the chain for surviving callers in the same transaction. Each retry drops at least one caller. Each successful caller gets a separate audit tag binding the caller, query and result. A write or verification failure withholds all results from that group. This grouping runs within one process and retains no shared snapshot between transactions. Event volume and audit history still affect latency.

After recovery, the stream exercise runs 16 authorized reads with eight concurrent clients across two tenants. It matches every response to the corresponding tenant audit row, checks distinct tags, and expects a denial for each logged-out token and each cross-tenant request. The lab advances the two signed checkpoints, forcibly stops its own API, rejects the stale checkpoint pair and restarts with the new pair. It reconciles the same 16 responses against the recovered tenant histories, repeats all four denials before the logged-out tokens expire, then appends one read per tenant. Matching the complete set of 18 receipts checks for extra entries as well as missing ones. A single operator controls the synthetic reviewers. The recorded maximum covers the initial 16 authorized requests only. Compare it separately from the lighter 80-request exercise. Neither measurement establishes a production latency objective.

### Checking latency against receipts

Both the 80-read HTTPS exercise and the post-recovery stream sample use a
fresh random query ID per authorized metrics request. The ordinary API
audit entry binds this parameter to the response data. The verifier records
each tenant’s authenticated audit position before sampling, verifies that
prefix again afterwards, and compares all subsequent metrics receipts
with the expected actor, response digest and tag for every request.
Swapping two tags for equal response bodies must fail. An unrelated metrics
read during the sample also invalidates the run. Use an isolated process.
Only aggregate results and the five slowest rounded timings per tenant
are published. Query IDs, tags, identities and response bodies stay local.

The 80 reads alternate between two tenants using eight worker threads.
Durations include the HTTPS request and JSON parsing. They exclude token
preparation and offline reconciliation. The nearest-rank p95 of 40 reads
is the third slowest. The pooled p95 of 80 reads is the fifth slowest.
The release review recomputes both ranks from the two sorted tails.
This checks consistency. Independent review still requires access to the
private ledger and sampling records. A small latency sample cannot prove
a production service level. Earlier exercises used different timing
boundaries and did not perform this request-specific comparison.

### Same-host read comparison

The comparison used the unmodified exercise from [69ab04e](https://github.com/munisp/cyber-engine/commit/69ab04ee3a9372369a4c9e2a64d7ebc929d1d4d4) in two disposable copies. The second copy changed only `api.py`, `store.py`, `workflow.py` and the new `metric_reads.py` in `cyberengine`. Run `make exercise` in the previous and updated copies, reverse the order for the second pair and use the initial order for the third. Each trial makes 80 requests using eight threads across two tenants. All 480 requests succeeded.

| Code | First p95 (ms) | Second p95 (ms) | Third p95 (ms) | Median of p95s (ms) |
| --- | ---: | ---: | ---: | ---: |
| Previous revision | 243.94 | 248.57 | 354.46 | 248.57 |
| Updated implementation | 82.13 | 91.72 | 75.91 | 82.13 |

Other staging processes shared the host. The medians summarize three small runs per version. Neither the gain nor the absolute latency should be extrapolated to a production workload. The current exercise and the larger stream drill record their own measurements separately.

## Paced API regression

Run `make stream` in the core environment. This sends two concurrent synthetic inventory streams over loopback HTTPS for two minutes. It restarts the API cleanly after 3,300 and 6,650 events per tenant, checks both per-tenant row counts and ledgers at each restart, submits batches containing both a new and a duplicate record, attempts a cross-tenant submission for each tenant, compares every returned event ID to the expected set and verifies both ledgers. The batch latency includes rereading the saved request, reserving its position, the client round trip and saving the receipt. Both the scorecard and release review require 400 batches of 50, at least 120 seconds, finite positive latency, exact restart counts and the isolated synthetic scope. This measures a short paced SQLite exercise. It cannot establish peak throughput or replicated durability.

### Inventory capture during restarts

Each tenant starts with a frozen synthetic export and a separately signed manifest. A writer persists one batch every 600 ms in a private directory, even while the sender waits for the API to restart. The schedule begins after export preparation. A capture completes after the batch and its separate digest file have each been synced along with their directories. Count a capture as late if that takes it past the next slot. Peak unconfirmed depth counts stored batches still awaiting a saved API receipt, including any request in progress. The release check reconstructs these measures from both timelines.

The single sender verifies each saved batch against its signed manifest. A second key signs a numbered journal. Record zero binds the manifest. Before making a request the writer publishes a signed intent and records the claim. After the API confirms the exact request it stores the tag, then publishes the signed receipt. Each entry binds the prior digest. Publication uses exclusive private files and a separate directory of retained digests. A crash between the two writes stops recovery. A missing claim cannot erase an outstanding signed intent.

The lab reconstructs progress after 66, 133 and 200 batches per tenant. The separate interruption drill saves two of three planned batches, then stops the first sender immediately after saving the first receipt. A fresh process receives the original trust inputs and lab authorization. It reconstructs delivery from the signed journal and capture progress from the saved batches and separate digests. It checks the entire frozen export before appending the third batch. Neither position is passed into the replacement. On a disposable copy, the parent removes the unsent batch and its digest together and checks that the surviving signature blocks recovery without any refill. On the original, the parent checks that both batches, digests and signatures kept their file identities and change times. One replacement stops before its second request and the other immediately after response headers. The API can have committed in the latter case. Both outcomes require review and neither permits automatic retry.

#### Preserve the original delivery files

In the paced drill the supervisor starts with an empty sender and retains the manifest revisions, directory identities and first signed journal pair in memory. Each completed delivery adds the original intent and claim revisions, the provisional receipt tag revision and the newly published receipt witness and pin. The supervisor checks the receipt pair against the signed journal tip before recording it. Reopening the sender cannot initialize a new origin history.

At 66 and 133 confirmed batches the supervisor compares the entire delivery history with the stopped boundary before authorizing checkpoint review. The producer separately accounts for capture files, including any signed but unsent suffix. At 200 batches the comparison runs before and after reopening the sender, then again after the API recovery and loaded checks. Replacing an anchored file with identical bytes stops the drill. Directory enumeration reads names directly while every covered file still receives a fresh no-follow metadata check.

Only counts leave the private lab. Repeated comparisons cover the same files. These in-memory observations cannot survive loss of the supervisor or establish independent custody. The signed archive and separate offline review remain necessary.

#### Recover a partially captured inventory export

Use a dedicated private directory per tenant for capture digests. For new journals with capture digests, the witness signs the requirement for both capture digests and signatures in every journal entry. Capture writes the validated canonical batch with exclusive creation, then publishes its SHA-256 digest in the separate directory. The witness signs the manifest digest, zero-based index and exact batch file digest under the purpose `cyber-engine/inventory-capture/v1`. It stores the 64-byte signature as `N.seal` beside delivery pins, using exclusive creation. The writer signals readiness only after syncing the file and directory. This key is separate from the producer key but remains under the same lab operator.

Capture can run ahead of delivery. Delivery restart verifies confirmed batches while the capture writer may still be active. The sender checks the selected batch, digest and signature before signing intent and again before claiming the send. Interrupted writes can leave incomplete evidence. Stop and preserve all stores for review in that case.

Stop capture and delivery before calling `resume_capture` on a freshly reopened `WitnessedOutbox` with the original `captures` directory. Supply the complete, unchanged synthetic export in its original order. Recovery checks the signed manifest, confirmed prefix, exact filenames, stored batches, capture digests and signatures, including every unsent batch. Gaps, extra files, changed input or an unresolved signed intent block recovery. A valid prefix can include unsent batches. Recovery leaves them in place and writes only the remaining suffix. It returns the number of previously captured batches and never submits an event. Delivery still requires current authorization.

Retain the witness store independently. A surviving signature detects paired loss of a batch and its capture digest, even before the first send. Each new signed capture journal starts with `capture_floor` set to zero. At send intent and receipt, the sender records how many consecutive batches it has verified, including sealed batches ahead of delivery. It stops counting at an absent or unfinished signature. It reopens the selected batch, digest and signature after signing intent and requires the same verified bytes before reserving a send.

The signed count cannot decrease, fall behind the attempted batch or exceed the manifest length. If the count is two and only one batch has a receipt, recovery must preserve both batches. Even losing the second batch, its digest and its signature together cannot authorize its replacement. Keep the journal and its pins separately. A rollback that also removes the journal evidence can still hide loss, as can loss of an entire suffix captured since the last signed observation. Signatures establish neither independent custody nor API delivery. Use independent retention before relying on this outside staging. No external store or production custody is demonstrated.

#### Review a stopped inventory sender

Stop capture and delivery before review. Use a verified offline copy of the isolated tenant database. Supply the original enrollment configuration, the signed sender manifest, a signed audit checkpoint and three distinct raw Ed25519 public keys. Obtain both expected digests and the pin directory from their retained copies. Never infer a trusted digest from the files under review. The default and unresolved-send modes require a fully captured export.

```sh
python -m scripts.inventory_review "$CONFIG" "$TENANT" "$MANIFEST" "$PRODUCER_PUBLIC" \
  "$CHECKPOINT" "$AUDITOR_PUBLIC" "$OUTBOX" "$JOURNAL" "$PINS" "$WITNESS_PUBLIC" --capture-pins "$CAPTURE_PINS" \
  --expected "$MANIFEST_DIGEST" --checkpoint "$CHECKPOINT_DIGEST"
```

If the sender saved a response tag and stopped before signing its receipt, add
`--provisional-at N --witness-tip "$INTENT_DIGEST"` to the command above.
N is the one-based batch number. Use the last signed intent digest retained
independently before delivery. The stopped files must match its signed capture
count, including any sealed batches ahead of the send. Both a complete capture
and a partial capture are supported. Keep the original files unchanged.

The reviewer checks the signed intent, claim, earlier receipts and exact tag
against the corresponding inventory commit in this tenant's pinned ledger.
It checks file revisions across both passes and confirms the checkpoint again.
A missing commit, changed tag, extra receipt, changed ledger or changed file
blocks the comparison with exit 2. A matching tag yields exit 3 for manual
review. The result includes `provisional_tag_matched=true`, `receipt_status=unknown`
and `resume_authorized=false`. Only the earlier signed receipts count.
A ledger match cannot show who saved the tag or recover an expired payload.
Never use this result to sign a replacement receipt or retry a send.

The isolated `make stream` exercise stops a separate sender process for each
synthetic tenant after its second tag reaches disk. It checks the two commits
and one signed receipt per tenant, refuses automatic replay, and verifies that
withdrawal still applies after the API restarts at the reviewed checkpoint.

For a completed sender, add all three options
`--image "$IMAGE" --image-sha256 "$IMAGE_DIGEST" --final-tip "$FINAL_TIP"`
to verify a private encrypted snapshot in quarantine. Use a version 3 checkpoint
with the original reviewer policy. Retain the snapshot digest and the digest of
the final signed receipt separately before interruption. Keep the capture pins,
original journal and producer manifest. Omit both partial stop options and
`--witness-tip`. An incomplete set of image arguments blocks the check.

For a lost reply with **all planned batches already captured**, keep the image
and digest options and replace `--final-tip` with
`--interrupted-at "$BATCH_NUMBER" --intent-tip "$INTENT_DIGEST"`.
Count batches from one. Supply the separately retained digest of the last
signed intent. Preserve the capture pins and seals even for unsent batches.
This mode requires an open claim without a saved tag. A partially captured
journal or a provisional tag needs its own review procedure.

Exit 3 reports a verified interruption requiring manual review. Check
`ledger_status` for `committed` or `absent_at_checkpoint`. In both cases
`receipt_status` remains `unknown`. The second state describes only the
pinned snapshot. Neither outcome permits replay. Missing or inconsistent
proof blocks the review with exit 2 and no report. The reader compares file
identities and revisions across the review, including the encrypted copy,
keys, configuration, signed checkpoint, unsent captures and witness files.
These local checks cannot establish independent custody.

The reviewer needs the tenant audit and backup keys beside the private
configuration. It opens the verified copy in a temporary directory without
using the original database. It checks the pinned receipt or intent against the
signed journal and reconciles each attempt with the restored ledger
and its retention history. Pending operation counts require separate review.
No sender resumes and no database is promoted. The paced drill runs this check
in a separate process per tenant and compares the results with the stopped
database after forced API loss. This exercises local recovery with surviving
sender files and keys. It does not test loss of the host or independent custody.

For a stop immediately after a receipt, before capture finishes, add `--stopped-after N --witness-tip "$TIP"` and supply `--capture-pins`. N is the positive number of acknowledged batches. TIP is the digest of the last signed receipt record, retained by the supervisor at that stop. Never calculate it from the stopped journal during review. Keep it private. This mode cannot be combined with `--interrupted-at`.

The signed count must account for every saved batch and be smaller than the planned total. Both passes check the exact receipt tip, each capture signature and every stored batch including unsent ones. The signed tenant ledger must contain exactly the acknowledged prefix for that collector. Extra files, missing evidence, an open intent, an older journal format or a later commit block review. The unverified suffix may contain lost work. A consistent partial review returns exit 3 with counts only and leaves release held. Exit 2 indicates blocked review. Neither authorizes writes, reenrollment or replay.

For a partial capture with one unresolved send, use `--interrupted-at N --witness-tip "$TIP"` with `--capture-pins`. N identifies the attempted batch starting at one. Retain TIP separately at reservation, before submitting anything. Use the digest of the last signed intent, never the digest of the preceding receipt. The complete capture mode still requires every batch and omits `--witness-tip`.

The reviewer requires N minus one acknowledged batches followed by one claimed batch with no tag. The ledger may end immediately before the claim or include exactly that commit. The receipt remains unknown in both cases. The reviewer counts verified captures beyond the claim as `captured_not_attempted` and the remaining planned suffix as `unverified_batches`. Preserve the original files. Exit 3 requires independent review and exit 2 means the evidence could not be reconciled. Neither permits retry.

A second isolated drill uses four planned batches per tenant. The replacement captures the third batch and reserves the second. One process exits before sending and the other after response headers. After the API stops, review verifies the saved intent, three signed captures, one earlier receipt and the signed ledger. The fourth batch remains unverified. The lab checks both timelines and revoked grants after restart.

The two-tenant drill seals the audit position after the first sender exits, restores an encrypted snapshot to a temporary offline directory and verifies the stopped export against that copy before the second sender starts. The supervisor retains the receipt digest separately. One lab operator controls these inputs. The replacement receives no review decision or position.

The reviewer checks the count independently on both passes and returns the last signed lower bound in `witnessed_capture_floor`. Signed capture journals created before this count was introduced are for offline review only. Their count is null, even when all signatures verify. Do not backfill the count or change formats within a journal.

Offline review of a legacy digest-only journal reports zero verified capture signatures. Such a journal cannot resume in the new signed capture mode. Preserve its originals for review. For older journals created without capture digests omit `--capture-pins`. A journal that requires capture digests cannot be reviewed in that mode. The reviewer checks every saved batch against its digest before and after the ledger comparison, including unsent batches. For a single unresolved send add `--interrupted-at N` using the one-based batch number. Exit 0 means the entire captured history matched. Exit 3 means the unresolved claim was reconciled to the stated checkpoint and still needs human review. Exit 2 blocks review on invalid or incomplete evidence. Preserve all files. Neither command authorizes delivery. The verifier checks the transcript before and after the ledger comparison. It emits counts and states only.

The lab operator controls all keys and directories. Loss of every copy, coordinated rollback, power failure and independent custody remain untested. A sender still needs current API authorization. These signatures attest to local observations only. Keep all artifacts private and dispose of the lab after review.

### Checking the files behind an inventory delivery

The witnessed sender checks the original manifest, its local markers and the current batch across the signed intent and claim. For sealed captures this includes the capture digest and signature. The paced sender checks the intent, its separate pin and the claim again immediately before submitting the batch. A replacement with identical bytes still changes the file revision. An independent producer may continue sealing later batches.

After a reply, the sender checks those files again before writing the tag. A tag on disk is provisional until the receipt is witnessed. After checking for newly completed captures, the sender checks the pending files, the tag bytes and the tag revision before signing. If any check fails, preserve the stopped stores and reconcile them against the tenant ledger. Never resend on the strength of an intent, a lone tag or a missing response. A tag without a signed receipt needs separate review and does not qualify for the no-tag recovery path.

The file checks sample device, inode, size and timestamps at specific points. They cannot establish custody or exclude every change between samples. On reopen the sender still checks every signature, batch, claim and receipt. It encodes each normalized request once for both the manifest comparison and the stored envelope check. No validation result is reused across restarts.

### When one inventory sender loses a reply

In the two-tenant stream exercise, a read timeout, read error or closed response
during submission leaves the signed intent open. The sender checks the original
capture and reservation again. If both still match, only the affected sender
stops immediately. The peer can finish the current window under its own scope.
The supervisor waits for both workers and fails the window. It never schedules
the next window or retries the ambiguous request. A changed capture, invalid
receipt, rejected request or other unexpected error signals both senders to
stop and drains outstanding work. Joint restart checks still apply to both.

The separate `lost_replies` trials repeat the interruption in each direction
with six sealed four-event batches per tenant. After both first receipts, the
client closes the affected second response after successful HTTPS headers and
before reading the body. The peer completes five more batches. Each trial
withdraws both identities, advances both checkpoints with separate reviewer
signatures and compares both stopped histories to encrypted copies in fresh
processes. It checks retained event IDs and withdrawal after guarded restart.
The interrupted sender has one receipt, one unresolved attempt and four unsent
captures. A committed ledger entry cannot turn the missing receipt into an
acknowledgement or authorize resumption. Preserve the stores for offline review.
These trials are excluded from paced throughput and availability measurements.

### Audit continuity within one transaction

On the first ledger check or append, the local store reads the tenant’s private audit key. The transaction reuses that material for the batch and checks the file again immediately before commit. This compares its identity, modification and change timestamps, and bytes. A new file with identical content still causes rollback. After a failure, preserve the original evidence and reconcile the tenant ledger before authorizing a retry. Do not rotate files while the service is running.

The audit and backup readers require 32-byte owner-only regular files with one link. The audit comparison is local to a single transaction. It cannot prove who held the key, prevent changes after the final read or detect every change between samples. Snapshot and recovery have separate checks at publication. The staging operator controls all test keys.

The stream drill uses separately restored one-event copies for both interrupted sender scenarios. For each tenant it inserts 50 provisional inventory events and a reported drop, checks that the ledger and health changed, then replaces only the copy’s audit file before commit. It repeats the test with identical content in a fresh file. Both attempts must abort and leave the original head, one retained event and the original health digest. The two `key_rollback` results per tenant are outside the paced delivery totals. They do not authorize resubmission or demonstrate independent key custody.

### Publishing and recovering a tenant backup

Use a trusted private parent directory on a local Linux filesystem supporting directory sync and atomic no-replace rename. Keep the expected tenant and latest verified audit head separately. The encrypted archive must be an owner-only, single-link regular file of at most 64 MiB including the nonce and authentication tag. The limit applies to the encoded archive, so the SQLite database must be smaller. Plan storage before reaching the limit. Large histories still need a separate retention and capacity review.

Snapshot and recovery record the versions of both tenant key files before processing and compare them again before publication. Both operations sync and read back private staged files. Recovery authenticates the tenant and head, checks SQLite integrity and metadata, and replays the audit ledger before publishing the directory. A policy mismatch remains visible as `policy_matches=false`. Every copy stays quarantined, even after a policy match. Reconcile outstanding operations and grants with an independent reviewer. Never substitute this output for an active store.

An existing destination, even an empty directory, blocks publication. An error after rename can leave a complete copy with uncertain durability. Preserve it, compare it to the independent checkpoint, and use a fresh name for any authorized retry. A hard stop can also leave a private staging directory containing plaintext. Restrict access to the entire parent and account for remnants under the approved retention procedure. The checks do not protect against a compromised local operator or prove survival of host or disk loss.

In each interrupted sender exercise, both tenants use a separate copy of the verified prefix. The lab checks that reusing the archive fails, an unrelated audit key leaves no visible recovery target, and a preexisting empty directory survives unchanged. It then recovers one retained event with the original material. These checks exclude the unverified suffix and do not restart a sender.

### How to read a restart

The previous lab could count a forced stop as clean when an idle HTTPS connection held the server open past the 15-second drain limit. Treat historical counts as restart attempts. During a planned stop the lab now waits for both senders, closes its local client, requests termination and checks the pinned server's shutdown completion and process ID in its private output. The server must exit by the expected signal. A timeout, missing completion, wrong process or premature exit fails the drill. The next client uses the same test CA and starts with an empty session pool. Recheck the completion format when changing the server version. Deliberate crash drills still kill a running API before closing the client and require the corresponding exit status.

Each provider run records six planned API stops. Two follow sender interruptions. The other four bracket the case and enrollment fault exercises. These are Cyber Engine lifecycle checks. The underlying upstream services have their own recovery evidence.

After batches 66 and 133 the supervisor joins both delivery threads. It requires
both durable receipt histories to reach the same boundary and starts the planned
checks immediately. It can use the rest of the preceding slot without sending a
batch early. Capture and delivery still follow the original monotonic schedule.
The final wait keeps the full 120-second observation window even if both last
receipts arrive early. An unresolved response still prevents entry to the next
window.

For each restart, `pacing.restart_schedule` records the later receipt time and
the gap until checks begin. Three non-overlapping durations divide the pause
into time before the next batch is due, time inside that batch’s 600 ms slot
and time beyond its deadline. A delayed previous delivery can exhaust the slot
before checks start. Only the overlap with the pause counts in this breakdown.
Preflight independently checks both receipt histories, reconstructed durations,
scheduled capture times and actual delivery times. These measurements do not
establish an availability objective.

During a planned pause the supervisor retains a private snapshot of the tenant, manifest digest, signed journal tip, delivery position, signed capture count and file identities. This includes unsent batches already covered by the last signed receipt. The capture writer may continue adding later batches. No delivery claims or receipts may be added while paused.

The lab keeps the original file identities, revisions and digests of both
checkpoint receipts and their public keys between renewals. Use the exact
previous set. Replacing a file with identical bytes also stops the run.
A renewal reviews both ledgers before requesting either approval. The lab
rechecks the policy, audit keys and predecessor files through publication.
It rereads both outputs before returning them together. Preserve any
incomplete directory for investigation. Only a complete returned set is
eligible for the next step. These checks cannot make two databases atomic
or give one operator independent custody.

During the second delivery window two additional interpreters load the restart checks while the API still runs. They wait for separate private signed handoffs and neither reads the store until shutdown. Each handoff binds the specific trial, process challenge, configuration, both proof digests and both stopped sender positions. The stale trial uses the prior receipts and requires an audit tail mismatch. Before the reviewer trial the supervisor screens both current receipts with the trusted policy. Only the Harbor reviewer key then changes. The trial requires a signature rejection. Each process must reproduce the refusal through the staging startup path with exit code 3. An invalid handoff, a missing file or an unrelated refusal cannot satisfy these checks. The supervisor restores and checks the original policy before resuming.

The public `refusal_checks` retain the two reasons and import intervals relative to the stream start. Both launches precede batch 67 and both imports must finish by the second pause. Imports can overlap delivery and one another. The schedule continues to count any resulting delays. The two successful startup handoffs are counted separately.

At both planned stops, before shutdown, the supervisor compares each original
producer stamp with the file revisions in the stopped sender boundary. This
covers each delivered batch and any additional captures in the signed lower
bound. A byte-identical replacement of a batch, pin or seal between delivery
and the stop now blocks both senders before checkpoint signing. No second
directory scan supplies the comparison. The existing later checks still
require that same boundary before delivery can resume.

For each tenant, `matched_prefix.original_deliveries` counts the delivered
batches matched to producer stamps at that stop. The counts of 66 and 133
are cumulative. A later capture is checked separately in backlog review.
Keep stamps in the running supervisor only. They cannot establish independent
custody or authorize a retry after supervisor loss.

The inventory outbox serializes validated events in sorted field order using
the pinned Pydantic encoder. The schema allows scalar values and ASCII
identifiers. Tests compare the bytes against the standard canonical encoder,
including defaults, every optional field and a full batch. Revisit this
encoding if the schema permits nested values or other character sets. Every
replay still checks the complete saved envelope, signed manifest reference
and capture signature.

After both senders pause, the supervisor checks the expected private configuration
and pins its file revision. Two workers can replay signed sender files during
API shutdown. Both workers must finish replay before checkpoint preparation. They cannot query the ledger or
resume delivery at this stage. The supervisor verifies shutdown, checks the
same configuration and file revision at shutdown, after both file checks and
after signing. Both original sender positions and file revisions are checked
together after replay. A failed replay or changed prefix blocks signing
for both senders. A separate worker runs the stale checkpoint trial so two waiting
senders cannot block it. The workers share a lock for local file replay and ledger comparison. Each releases the lock while waiting for the supervisor to confirm the same configuration again after the reviewer trial. Before ledger access each worker compares the file identities and signed position with the retained boundary again. A mismatch blocks resumption for both tenants. Capture and normal delivery still run concurrently.

Before releasing either inventory sender, the supervisor reconstructs every
acknowledged batch for each tenant in the same read-only snapshot as the ledger
replay. Each authenticated inventory ingestion reference has one position in
the collector's sequence. The corresponding receipt must have the exact
manifest count, digest and saved response tag. The last receipt must end at
the signed checkpoint. The verifier locates the canonical event bodies by their
authenticated references, then rebuilds the request and zero-drop result in
ingestion order. Moving rows in storage does not change that order.

The private working set includes one prefix of retained bodies per replay.
No body or identifier enters the timing report. The two planned pauses check
66 batches and then 133 batches per tenant. The second check includes the first
66 again. The scorecard reports each separately. The counts in
`matched_prefix.rebuilt` measure reconstructed payloads, not new deliveries.
If even one required body has been retired, keep both senders stopped and
use offline retention review. A verified retirement can explain a missing
body but cannot reconstruct it or authorize a retry.

The shutdown interval includes scheduling the two file workers and draining
the old API. The report measures how much actual file replay falls inside
that interval and how much remains after shutdown. The file join interval
covers any remaining replay, scheduling and scope checks. The total replay
time before launch (`review_overlap_us`) excludes waits for a turn or
approval. Release review recomputes the split from raw timestamps and
requires file replay to end before checkpoint preparation. Overlap measures
concurrent work and cannot establish a reduction in downtime.

The sender timings record when each worker joins the queue (`queued_us`), begins file replay (`first_us`), finishes replay (`replayed_us`), obtains review clearance (`permitted_us`), begins ledger comparison (`joining_us`) and finishes (`last_us`). The two waits for the shared lock include scheduling delay. Their sum (`turn_wait_us`) excludes time waiting for review. Release review recomputes the sum and checks that none of the four working intervals intersect.

Both workers must complete before live validation. Review failure cancels the wait and drains both workers. Only a complete pair of proofs permits the ledger comparisons during guarded API startup. Each worker replays signatures and checks every acknowledged batch and each extra capture covered by the retained count. A worker cannot publish. Each worker reads its own tenant database in a query-only transaction and verifies its ledger. It compares the complete ordered inventory receipt list with the signed manifest references and local acknowledgements. The final acknowledgement must be at the exact sequence and head of the retained checkpoint. The guarded API separately verifies the checkpoint signatures and reviewer policy.

Once both workers and the API are ready, each tenant's first audit read requests the final row at the retained position. The lab schedules the two live checks one tenant at a time to limit contention during full ledger reads. Capture continues for both tenants. Normal publishing remains concurrent. Each response must show just that row and match the sequence, actor, operation, batch reference and tag. The supervisor waits for both checks even when one fails. This controlled test has no other traffic at the restart boundary. A later legitimate write would also stop it and require reconciliation. The public counts cover overlapping prefixes of 66 and 133 batches per tenant. Do not add them to estimate distinct deliveries.

After both API ledger checks and mixed-batch denials, the supervisor compares both sets of files again before releasing either sender. A changed file, failed worker or mismatched tenant stops delivery. Each worker starts a query-only replay of its full ledger after that tenant’s final metrics response. The first replay may overlap the other tenant’s HTTPS checks. Both workers must finish before the final joint review. Starting immediately after the signed checkpoint, it requires exactly three consecutive receipts for the custodian audit page and two analyst metrics reads. Each metrics request has a fresh opaque identifier. The supervisor compares the response digests, tags, actors, operations, positions and previous tags with the stored rows. Both event counts must match the acknowledged prefix. The intervening rejected mixed batch must leave no extra receipt. A missing, duplicated, reordered or additional read stops both senders even if the ledger is internally consistent.

A separate read-only SQLite connection for each tenant samples the commit
version and terminal position before and after replay. It stays in autocommit
mode so an old read transaction cannot hide changes. The supervisor keeps the
same connections through the decision. Every review pass, including a pass
triggered by another capture deadline, rechecks both versions, ledger heads,
database and audit key file revisions, signed handoff and saved read receipts.
A change blocks both senders. Preserve the stopped inputs for offline review.
Do not retry on the strength of an earlier read.

The supervisor records each private read receipt's file revision and parent
identity on first publication. It retains these original revisions across
both cuts. The second cut must verify the first pair before writing either new
receipt. The supervisor checks the joint set again on every release pass.
The five counts in the read_file_checks field cover all four files before and after
archival, before and after recovery startup, and after the final metrics drill.
These are samples, so they cannot guarantee continuous custody between checks.

The `ledger_us` intervals begin after each tenant’s own live checks and end
before the joint review. `guarded_passes` counts the first decision plus all
deadline extensions. Compare elapsed time directly because overlapping work
cannot be added. Version sampling cannot rule out changes after the final
check or establish independent custody.

The scorecard partitions the time from each missed deadline until local
receipt storage. For a single batch, unfinished capture takes precedence
over waiting for the previous receipt. The remaining queue time is split
between restart up to readiness, validation after readiness and other waiting.
Reservation, request and storage contribute only their overdue portions.
Each batch has its own clock, so overlapping delays across batches add up.
Do not use this sum as a measure of downtime or a cause of delay.

The public `release_checks` in `evidence/stream.json` report counts and monotonic intervals relative to the original start. The intervals cover both live checks and final ledger and handoff review. They are already included in validation time. Offline review checks the order against startup, both ledger replays and the next delivery window. It cannot independently authenticate private receipts from public timings. Each tenant is checked at a point in time. This drill assumes a single supervisor with no other writers and does not provide a cross-database transaction. Preserve stopped state for review. Never use in-memory comparisons for recovery after supervisor loss.

For the two planned stops only, a new interpreter imports the API and server modules during the preceding delivery window. It has no configuration input, database connection, worker or listening socket at that point. It returns a fresh random challenge and the import completion time over a private pipe. If the interpreter is late, the trial fails before stopping the active API. The original delivery clock keeps running. The scorecard reports preparation separately from the time delivery is paused. An unplanned crash still requires a cold start.

After verified shutdown the supervisor signs a private handoff that binds the challenge, configuration digest, loopback port, checkpoint folder, both checkpoint digests and the two stopped sender states. Each sender digest covers its tenant, manifest, witness tip, acknowledged position, signed capture floor, directories and file revisions. The supervisor publishes the record once and passes its location, digest and verification key through the parent pipe. The replacement validates the record and then runs the normal guarded startup with the two signed checkpoints. Invalid audit proofs block startup even with a valid handoff. Before resuming either sender, the supervisor checks the handoff, configuration, both custodian keys, receipt digests and sender states again.

The supervisor compares both proof pairs to the file identities recorded
at publication. A fourth field in the private pipe message binds the current
configuration, handoff, public keys and receipts to their file revisions and
parent directories. The child checks these inputs around verification and
again before notifying the parent or confirming a refusal. The parent repeats
the comparison before accepting either outcome. Even an identical copy at
one of these paths requires a new review.

After full replay and application startup, the prepared child checks that its only server is listening on the signed loopback port. It sends a single private notification bound to its process ID and the signed handoff digest, then closes the pipe. The parent allows 90 seconds for the complete message and closure. Extra bytes, silence, a different handoff or an exited child stop recovery. This local pipe identifies a launch within the exercise. It does not attest to the host.

The parent then rechecks the signed files and requires one successful HTTPS health response with the exact isolated state and two guarded tenants. It still verifies the live ledger reads and saved backlog before either sender resumes. The two public `listener_notified_us` values record when the supervisor received the complete notification, relative to the stream origin. Each must fall strictly between the launch and validated readiness of its own restart. The `startup_checks` timestamps also record the return from dispatch and completion of the signed file recheck. The scorecard separates dispatch, listener wait, recheck and HTTPS confirmation without adding them to the pause twice. These are supervisor wall times on a monotonic clock, including scheduling delays. Neither the process ID nor the notification is published.

Keep handoffs inside private lab storage. The supervisor holds the trusted digest and signing key in memory. These checks do not authorize retries, establish independent custody or recover a lost supervisor. Preserve the existing offline reconciliation process if it exits. Successful validation demonstrates only the sampled states. All processes share one staging account.

After the second shutdown, initial review of both predecessor receipts can
run while the stale trial checks the old positions. Approval waits for
both full reviews and the specific refusal. An error drains the worker and
stops renewal. A changed tenant still requires its own fresh approval and
a further ledger check under the writer lock. A late write can therefore
block the whole handoff. No sender runs during these checks.

The two `renewal.review_us` offsets cover loading the inputs and reviewing
both tenants. The `approval_us` offset records when both prerequisites
finished, before any signature request. All three use the stream clock.
The stale phase ends when the worker confirms refusal. The signing phase
includes any remaining review time. Never add overlapping durations to
the pause or interpret the overlap as a measured speedup.

The stream records elapsed microseconds for the initial snapshot, client drain and shutdown, stale checkpoint refusal, checkpoint signing and review, changed reviewer refusal, guarded startup and validation of both tenants. Both refusal durations must be zero on the initial checkpoint and positive on renewal. The seven durations must sum to the observed pause. Each worker records the start and finish of file replay and the start and finish of ledger reconciliation. Offline review rejects replay before checkpoint signing completes or ledger access before checkpoint review ends. It recomputes the intersection of these intervals with the reviewer refusal and startup separately. Time spent waiting between file replay and reconciliation contributes to the total pause only. Validation includes any wait for unfinished workers. Overlapping checks count once in elapsed time. The senders keep the original 600 ms schedule throughout. A late receipt includes time spent waiting to send and storing the acknowledgement. The full pause includes deliberate refusals and post-start validation, so it cannot establish a service outage objective.

#### Replacing a stopped inventory sender

In both interruption drills the supervisor freezes the sender after its first
receipt, with a second batch captured but unsent. It keeps a digest of the
tenant, manifest, journal tip, signed capture count, positions, directories
and file revisions before the offline ledger review. It compares the same
digest again afterwards. The replacement receives only that digest in
addition to the original inputs. It rebuilds its own position from signed
records and refuses a different prefix before opening the client.

Use this check only with exclusive access to a stopped capture writer. The
initial file inventory must match the signed count exactly. A full refill
checks it again after validating the frozen export. After appending, both
drills check the original prefix before reserving the next batch. A copy
with identical contents has different local file identities. The copy
trial requires exit 75 and no file changes. The digest stays private.

The delivery comparison requires a surviving supervisor and a stable filesystem.
It cannot approve delivery, resolve an outstanding intent or make the
file checks and the next write atomic. Preserve changed stores for review.
A deliberate relocation needs a separate recovery decision.

Saved batches use strict JSON schema decoding and a full comparison against
the canonical envelope reconstructed with the expected manifest and index.
The signature, capture digest, asset scope and request digest checks remain
mandatory on witnessed replay. Duplicate fields do not round-trip.

#### Rechecking a stopped sender after the signing process exits

Use this verification-only path for a stopped, partly captured synthetic
inventory with at least one acknowledged batch, a signed capture count
below the planned total and no unresolved intent. It requires the original
sender directories on the same filesystem. Keep an open intent under the
separate interrupted-delivery review. Never infer a retry from this check.

Before releasing the stopped files, retain the original manifest digest,
receipt tip, confirmed count, sender prefix digest, version 1 audit
checkpoint and its digest, encrypted snapshot digest and offline report.
Use `scripts.inventory_stop.retain` with these inputs and a fourth signing
key separate from the producer, witness and audit signers. It checks
the signed history and snapshot in quarantine before writing a private
receipt once. Keep the returned digest and the trusted raw public key
separately from the receipt. Never derive either trust input from the
copy awaiting review.

In a fresh process use the original isolated policy and only the tenant
audit and backup keys in a separate private configuration directory.
The verifier needs no sender signing keys, original database or running
service. The trusted public key and expected digest must identify the
specific review being checked.

```sh
python -m scripts.inventory_stop "$CONFIG" harbor "$MANIFEST" "$OUTBOX" "$JOURNAL" \
  "$PINS" "$CAPTURES" "$SNAPSHOT" "$RECEIPT" "$REVIEW_PUBLIC" --expected "$EXPECTED"
```

Exit 3 with aggregate counts means the evidence matched and review is
still required. Exit 2 blocks the comparison. Preserve both histories.
Neither exit approves a refill, delivery, promotion or enrollment.
The receipt records one historical cut and cannot establish freshness
after later writes, host loss or loss of the independently held digest.

#### Recovering the review after the handoff supervisor exits

Use a new supervisor key and a separate private trust directory per review.
Before starting the reviewer, construct the expected body from the supervisor's
original inputs with `scripts.inventory_stop.request_body`. Call
`register(trusted, supervisor, body)` and keep its returned digest until
publication completes. Protect the request file separately from the evidence.
It pins the supervisor public key and a digest covering the scope, original
signers, manifest, confirmed count, witness tip, prefix, audit checkpoint,
encrypted image and expected review result.

The reviewer sends its public key and receipt digest over a dedicated pipe,
then exits with code 76. The supervisor checks both against the signed receipt
and registered request using `endorse(target, supervisor, trusted, registered,
path, expected, public)`. It exits with code 77 immediately after persisting
the signed endorsement. Both publications are exclusive and sync the file
and containing directory. A new process reads only files.

```sh
python -m scripts.inventory_stop "$CONFIG" harbor "$MANIFEST" "$OUTBOX" "$JOURNAL" \
  "$PINS" "$CAPTURES" "$SNAPSHOT" "$RECEIPT" "$TRUSTED_REQUEST" --handoff "$ENDORSEMENT"
```

Use the original, independently selected request. Do not select it from the
restored bundle. A missing or partial endorsement, changed digest, different
authority, peer tenant or different encryption must block review. Keep
incomplete attempts for investigation. Never create a replacement endorsement
from the restored evidence. Exit 3 still requires review.

The lab driver stays alive and removes the disposable files afterwards.
All roles run under one account. The directory separation cannot detect
rollback of the entire trust store and evidence together. Host loss,
independent custody and authorization to restart delivery remain open.

#### Comparing full ledger replay

Ingestion and recurring assessment now serialize each event once for its
stored body, body digest and ingestion receipt. The classified event kind
can differ from the original report. Both remain covered by the receipt.
Retirement and offline verification continue to reconstruct that receipt
independently.

The audit writer still signs canonical JSON. Replay encodes the fixed field
order with the standard JSON string encoder and checks every predecessor,
sequence number and authentication tag. The integer and text columns must
have their original types. No verified rows are cached across full replays.
Malformed rows block verification. Preserve the source ledger for review
instead of converting a value to make a record pass.

For timing comparisons run the same two-tenant stream on both revisions
and keep the complete output for each. Compare the two restart intervals,
the number of missed 600 ms slots, and both scheduled and send-to-receipt
latency. A faster local verification step alone cannot establish service
availability.

For each tenant, `delivery_phases.submit_and_reply_us` records the
monotonic time before calling the local batch client and the time it
returns a validated response. Pair those points by batch index with
`pacing.send_and_receipt_us`. The three intervals cover reservation and
local checks, the client request, and final verification and receipt
storage. Scheduled waiting and capture precede all three. Preflight
checks all 400 ordered pairs and recomputes each phase's nearest-rank
95th percentile independently. The intervals describe client observations.
They cannot isolate server processing time or prove the cause of a delay.

#### Retaining the restart reads through recovery

Each time the stream stops after 66 or 133 accepted batches per tenant,
the supervisor verifies the next three read receipts against the live ledger.
It then signs a separate private receipt for each tenant and cut, persists it
without overwriting an earlier file and keeps its digest outside the API.
A failed write stops resumption. The four operation end times in
`release_checks.completed_us` cover the audit request, metrics before,
rejected mixed batch and metrics after. They use the original monotonic
clock. The final time must equal the end of that tenant's live window.

After interrupting the API, the supervisor opens the recovered database in
quarantine. In one read transaction it verifies the complete ledger, finds
both cuts by counting inventory acknowledgements, then reconstructs the
signed statements from the ordered reads. A missing or extra read, changed
response digest, misplaced actor, wrong tenant, pin or signature stops the
drill. The scorecard reports counts and elapsed times. Keep receipts, keys,
request contents and ledger images private. The supervisor remains available during the API interruption.

Before that interruption, the supervisor saves a separate encrypted copy
and two read receipts per tenant. A signed manifest binds the tenant, scope,
ledger head, ciphertext digest and ordered receipt digests. The final trust
record pins the manifest and verification key in a different private directory
with that tenant's synthetic audit and backup keys. A partial copy without
this record cannot be reviewed. Never re-create a missing pin from a copy.

Version 2 embeds the original producer-signed inventory plan, producer public
key, plan digest and ordered delivery tags in the private signed manifest.
The producer and archive reviewer must use different keys. The original
anchor digest commits to the entire package. The reviewer opens a read-only
snapshot of the recovered copy and reconstructs every batch in ingestion
order. It checks every response tag and the complete ledger head, including
reads or hold changes after the final batch. A retired body blocks this full
reconstruction. An older version 1 archive can still confirm restart reads
under its own original pin. It returns no rebuilt counts and cannot satisfy
the current staging check. A missing sender record in version 2 blocks review.

Version 3 also retains the sender's signed journal, witness public key,
final digest observed by the supervisor and capture signatures inside the
private manifest. The witness must be distinct from both the producer and
reviewer. The exporter checks the original journal pins and captured requests.
After exit the reader rebuilds the beginning, intent and receipt positions
from the plan and delivery tags. It verifies the signature and previous digest
at each position, enforces nondecreasing capture counts, and requires the
final digest to match. It reconstructs the captured requests from recovered
events and checks each capture signature again. The 401 records and 200
captures per tenant cover the same 200 batches. The anchor still depends on
the local supervisor. Prior formats remain readable under their original pins
and provide no signed sender history for the current gate.

After the remaining live checks and API shutdown the worker persists its
summary, sends its digest and the two original anchor digests to the parent
over a separate pipe and exits with code 75 without
running Python finalizers. The harness removes the original working directory.
Separate offline processes then run the equivalent of

```sh
python -m scripts.stream_archive "$COPIES" "$TRUST" harbor --anchor-pin "$HARBOR_PIN"
python -m scripts.stream_archive "$COPIES" "$TRUST" summit --anchor-pin "$SUMMIT_PIN"
```

The required anchor pin is the original digest returned by
`stream_archive.retain`. Keep it outside both trees. If that digest is lost,
stop review. Never calculate a substitute from the archive being reviewed.
Even another valid backup of the same ledger has a different anchor.
The reviewer needs no live ledger, supervisor memory, summary or Ed25519
signing key. It rechecks eight files per tenant across quarantine recovery.
The harness separately withholds the tenant anchor, substitutes a valid peer
receipt and manifest in separate trials and supplies the peer's anchor digest. It then checks each intact
archive. All replays cover the same 12 reads. The reviewer authorizes no resumption.
Keep both directories private and quiescent. One lab operator controls
both. This exercises process loss after a completed handoff. Host loss,
independent custody and loss of power remain unproven.

#### Interrupted publication of the final trust record

On Linux the writer opens an unnamed private file and publishes it with
a single link that cannot overwrite a previous record. Before the first
write, the optional `prepared` callback receives a separate digest covering
the tenant, ordered restart counts, file revisions, new file identity and
expected anchor digest. Retain this digest outside both trees before returning
from the callback. Stop on failure. After an uncertain writer exit, keep the
original directories private and quiescent. Use the original publication
digest only for read-only confirmation on the same filesystem.

```sh
python -m scripts.stream_archive "$COPIES" "$TRUST" harbor --publication-pin "$PUBLICATION_PIN"
```

This option excludes journal operations. It requires the original linked
record and a full version 2 replay. It cannot repair an incomplete export,
authorize resumption or substitute for the normal anchor pin. Never derive a
missing digest from local files. Preserve incomplete copies for investigation.

The stream drill uses four extra exports per tenant. The parent acknowledges
the digest before each final writer starts writing. A process exit during the
write or after file sync leaves no named record. An exit after linking but
before directory sync permits confirmation of the surviving record. The fourth writer stops after directory sync but before
returning the anchor digest. The same checks apply to both records. Replacing
that record with an identical copy blocks confirmation. The counts describe
the same deliveries. File identities cannot rule out inode reuse, coordinated
rollback or every transient change. The parent retains the digest in memory
under the same operator. This drill does not cover loss of that parent.

Audit replay starts a fresh HMAC context for each tenant and verification.
Every link copies the tenant prefix and authenticates the complete row.
Only JSON quoting of consecutive identical actor and verb strings is reused.
The writer still signs the canonical tuple independently.

#### Recovering an interrupted offline review

Both `scripts.provider_image` and `scripts.stream_archive` support a private
review journal. Use the same pinned inputs and one new, empty, owner-only
directory for each review. Keep that directory separate from the inputs.
Omitting both options runs a direct read-only review. To record a review,
append the following options to the corresponding command in this guide
in order. Run one writer at a time with the source files quiescent.

| Options | Evidence after a successful command |
| --- | --- |
| `--journal "$REVIEW" --phase prepare` | The verified request and result digests are bound in `intent.pin`. No findings are confirmed. |
| `--journal "$REVIEW" --phase record` | A fresh review matched the intent and wrote `result.receipt` exclusively. Confirmation remains pending. |
| `--journal "$REVIEW" --phase confirm` | Another full review matched both files byte for byte. The command returns the findings without rewriting either file. |

For a new review that must detect a later in-place rewrite of the result,
use the same prepare step and choose the following pair instead of the ordinary
record and confirm steps. Set ACK to an unused filename in a separate private
directory outside the journal and input directories. Keep the acknowledgement
with the local witness. The commands only read completed evidence.

| Options after prepare | What the reviewer checks |
| --- | --- |
| --journal "$REVIEW" --phase record-pinned --journal-ack "$ACK" | The writer publishes a version 3 result and then exclusively creates the acknowledgement after syncing the journal. No findings are released. |
| --journal "$REVIEW" --phase confirm-pinned --journal-ack "$ACK" | The reviewer checks the request, original input revisions, both journal files and the acknowledgement before decrypting a copy. It returns findings only after a fresh replay matches and the files are checked again. |

The acknowledgement binds both journal files by content and file revision,
plus its own directory and file identity. It stays private. The ordinary
confirm step rejects a version 3 result. If the acknowledgement is missing
after the result appears, preserve the evidence for investigation. Do not
derive a replacement from local files or fall back to an unpinned review.
A valid acknowledgement permits repeated read-only confirmation. It never
authorizes delivery, release or changes to an assessment.

The native drills interrupt the pinned writer after publication, before the
caller receives a response (exit 86). Each drill recovers the findings, rejects
ordinary confirmation and rejects a byte-identical in-place result rewrite.
The unit suite also interrupts after linking the acknowledgement but before
syncing its directory. Survival after process loss does not prove durability
through host failure. One local operator controls both directories.

Version 2 binds the intent to a digest of the source file revisions and
parent directory identities. Each publication also binds its private
directory and file identity. The result records the revision of the intent
it used. Replacing a source with an identical copy, moving the pair to a
different directory or substituting a copied result blocks confirmation.
These checks depend on local filesystem metadata. They cannot establish
independent custody, prevent inode reuse or detect rollback of the whole
environment.

Preserve version 1 journals as historical evidence. This reviewer does not
upgrade them in place. For an older journal or a deliberately copied
archive, verify the original independent pins and start a separate review
in a fresh directory. Keep the prior journal and investigate any unexpected
change before starting again.

For ordinary version 2 reviews, after loss of a response retain both files and try confirmation.
If only the original intent survives and the result is known never to have
been published, run the record step before confirmation. A missing result
alone cannot distinguish an interrupted write from later deletion. Preserve
ambiguous, altered or partial state for investigation. Never repair an intent
or reissue a missing trust pin from the files under review.

Journal publication requires Linux, a private filesystem supporting
`O_TMPFILE`, hard links and directory sync, and access to the process's
own `/proc/self/fd` descriptors. Unsupported storage blocks publication.
Direct read-only reviews still work without those facilities.

The writer stages each document in an unnamed file inside the journal
directory. It syncs the file, rechecks the input revisions, existing journal
files and directory identity, then links the open file under its final name.
It syncs the directory and checks the original inputs, journal membership
and published revision again before responding. A late mismatch withholds
acknowledgement and leaves visible evidence intact. A competing publication cannot
replace a receipt. Keep one writer per journal. After an uncertain outcome,
inspect retained state as described above.

Each disposable reviewer exercises the following process exits.

| Interruption | Prepare exit | Record exit | Required observation |
| --- | --- | --- | --- |
| Half the encoded bytes written | 80 | 81 | No new directory entry and confirmation blocked |
| File synced before link | 82 | 83 | Same prior files and confirmation blocked |
| Linked before directory sync | 84 | 85 | Intent alone withholds findings. Both original files confirm read-only. A byte-for-byte replacement result is refused. |
| Directory synced before acknowledgement | 78 | 79 | Intent alone withholds findings, completed pair confirms without rewriting |

The harness only retries the pre-link trials because it controls the exact
exit point. A separate synthetic journal exercises both exits just after
linking, without reissuing either publication. The eight exits per review
test process loss. Machine power loss,
storage failure and rollback of every copy remain unverified. Local
journal files provide no independent timestamp, approval or authority to
resume delivery.

#### Live receipt checks on 29 December 2026

The lab compared [the prior report](https://github.com/munisp/cyber-engine/blob/fbd1f777a34f57f2e400e86de7af0f231d086142/evidence/stream.json) with a new run that serialized the live checks and reverified three read receipts per tenant at each restart. Both runs delivered 20,000 synthetic events in 400 batches with no missing or extra rows. The new run matched all 12 reads. Both runs kept the original 600 ms schedule.

| Observation | Prior run | New run |
| --- | ---: | ---: |
| Combined planned pauses (s) | 11.526 | 6.690 |
| Validation within those pauses (s) | 6.204 | 3.719 |
| Late receipts | 44 | 29 |
| Peak unconfirmed batches per tenant | 14 | 7 |
| Late captures | 1 | 0 |
| Send to receipt p95 (ms) | 192.85 | 254.64 |
| Due to receipt p95 for Harbor (ms) | 3321.76 | 1247.56 |
| Due to receipt p95 for Summit (ms) | 3324.65 | 1323.75 |

Send to receipt excludes waiting for the sender to resume. It increased while scheduled delivery delays fell. Both tenants still missed deadlines. These are single observations under variable host load. They do not establish causation, availability or a production service level. The [second historical observation](https://github.com/munisp/cyber-engine/blob/cd2008cd14427bc907a7081aa59021abeb9ed8a4/evidence/stream.json) has SHA-256 `9a21b59a9a979aa9f6df29b908982c76a87861b32a4c48f31ac3886d7dff9c12`.

#### Sender replay during checkpoint review on 29 December 2026

The same isolated host ran `make -s stream` first on [the baseline](https://github.com/munisp/cyber-engine/commit/6ece451a20bfb4ba86e537745388fac525000ab5) then with both file replays overlapping checkpoint review and finally on the replay comparison revision with replay deferred until signing completed. All three runs kept the 600 ms schedule and reconciled all 20,000 synthetic events across 400 batches and two planned stops per run. Each digest covers the original JSON output. The last row refers to [the historical stream report](https://github.com/munisp/cyber-engine/blob/842a500a0c48545dc6bd9c62ff4857e9742097e9/evidence/stream.json).

| Trial | Late receipts | Send to receipt p95 (ms) | Combined pause (s) | SHA-256 |
| --- | ---: | ---: | ---: | --- |
| Baseline | 26 | 193.18 | 7.072 | `cd9893d9dc9a005df60ca60854ede2b3eb6074c516731154ca12fab279b7ed06` |
| Concurrent review and file replay | 30 | 169.90 | 8.470 | `03989157f6cbe20d98bc078990e060c3e78e8380aaeb1ea6c6bf90df00a17b5f` |
| Replay after signing | 32 | 169.44 | 7.970 | `35d679e8bf4fc264722209eaabd8fe976eb7b5282b46d19561339320731de872` |

The deadline starts at the scheduled slot. The batch percentile starts when sending begins. These are single observations on a shared host. Kafka dependency verification ran during part of the baseline trial, so the comparison cannot isolate the effect of the change. The two workers can overlap each other, so adding their overlaps would overstate any savings. The supervisor still holds private state in memory. Loss of that state requires independent reconciliation.

#### Planned restart comparison on 29 December 2026

The lab ran `make -s stream` on [the previous source](https://github.com/munisp/cyber-engine/commit/da390b791e826c60c5ebf3cdd1932081cd4fc9a6) and [the signed handoff revision](https://github.com/munisp/cyber-engine/commit/ac955bba1cf4353e89fcf5c3d37ac892315b6b96) sequentially after dependency setup. Each trial used two synthetic tenants, a 600 ms interval, two planned stops, 400 batches and 20,000 events. Both ledgers reconciled in each trial. That historical trial is recorded in the signed handoff revision. The first row summarizes the separate control trial. Digests identify the original JSON output for each trial.

| Trial | Late receipts | Send to receipt p95 (ms) | Combined startup (s) | Combined pause (s) | SHA-256 |
| --- | ---: | ---: | ---: | ---: | --- |
| Previous commit | 44 | 196.62 | 4.808 | 11.148 | `99e6848c6467138f75698f92a2b264ac32318ecec8ddc0c6ac0886f74f6ca220` |
| Signed handoff | 32 | 188.71 | 1.525 | 8.861 | `a264bf51b729804811dc89b6354f2961b6a0d49937b597abd9200f571d92d02d` |

The scheduled deadline includes time waiting to send. The batch percentile starts at send. Startup excludes interpreter preparation and ends before live validation. The pause includes shutdown, signing, startup and all validation. One pair of trials cannot isolate the effect of preparation, establish capacity or prove an availability target.

The scorecard separates the next 67 batches after each planned restart into two groups by deadline. The first group was already overdue when restart checks finished. Saved counts how many of those batches had reached local storage by then. Drain time measures the wait from the end of checks to the final stored receipt for that group, or zero for an empty group. Later misses count late receipts whose deadlines fell at or after resumption. A deadline exactly at resumption belongs to the second group. Even a pause longer than 67 intervals cannot charge a batch to two windows. The first 66 batches precede both windows and still count in the overall total. The offline review reconstructs each split from the raw capture, pause and receipt times. This measures timing and cannot establish why a batch was late.

At a guarded restart the API replays both signed ledgers in read-only transactions. After the full replay it reads the audit pages again in the same snapshot to prepare a small in-memory summary for each tenant. The sequence and tail must agree with the signed position. Neither summary is installed until all stores pass and their transactions close. Preliminary screening, workflow checks and writable transactions cannot initialize this state. A normal startup begins with empty summaries.

The source reader requests ordered pages of at most 256 rows. SQLite now
encodes each row before grouping it and returns the page as bytes. The reader
preserves the trailing newline and converts UTF-16 pages to UTF-8. Regression
checks compare the transcript byte for byte with individual ordered SQLite JSON
rows, including control characters and multibyte text across page boundaries.
The change leaves the signed row format and checkpoint boundaries intact.

This moves work into startup. The first source request still authenticates every byte of the retained audit prefix, verifies each subsequent link and checks source health and maintenance history. Compare the time to start and the first mixed-batch rejection together. Restart review, API startup, live reads and queued delivery all contribute to missed deadlines.

After ledger replay, source requests and collector grants and reports recheck the current role, source and effective expiration before processing. For event batches, source health reads and maintenance updates the API also compares the entire tenant configuration at lock acquisition and before commit. A change at those boundaries cancels the transaction, including any provisional receipt. Even an unrelated configuration edit can require a retry. These checks do not provide a distributed configuration lock or evidence of continuous external authorization.

Source checks read ordered pages of at most 256 audit rows. The verifier authenticates the original page bytes and decodes each new suffix page in one JSON operation. It checks row framing, field counts, sequence numbers and every individual chained tag before advancing the remembered position. Each page ends at or before the prior authenticated position until that position is reached. The byte stream retains the newline after each JSON row, including at a partial page. Every check still authenticates the entire observed prefix and verifies new links. Full replay independently checks each signed event. Consecutive rows with the same timestamp, asset and principal can reuse a canonical body pattern only when substituting one unambiguous ASCII alphanumeric identifier reproduces the whole stored body exactly. Other shapes go through JSON decoding and canonical comparison. Every row still needs its own body hash and matching signed ingestion reference. The pattern is discarded after each replay.

The scorecard also uses the verified microsecond samples to count the highest number of overdue batches per tenant awaiting receipts at once. The calculation stops adding deadlines after batch 200. A batch received exactly at deadline counts as on time. The scorecard separates late batches that started at or after deadline from those that started earlier. These are timing observations. They cannot identify the cause of a delay or measure the server queue. Check the final consecutive on-time count for renewed delays after the first recovery.

The end-of-schedule table accounts for every batch at 120 seconds. It uses the last client milestone reached at or before the cutoff. Each batch is waiting for capture, saved locally and waiting for send, sent and waiting for a stored receipt, or confirmed. Drain time ends at the final stored receipt and is zero when the sender finishes within the schedule. A late batch may already be confirmed by the cutoff. These counts describe client progress and do not establish the server commit time or a production recovery target.

The scorecard separates each tenant's 200 requests into groups of 66, 67 and 67 batches at the API restarts. Each group records the nearest-rank 95th percentile, the maximum and the count above the 600 ms scheduling interval. Compare rounded milliseconds at two decimal places. The pooled percentile uses all 400 requests. It must fall within the six group percentiles for these group sizes. At most three observations in each group and twenty in the pooled sample can exceed the interval if the corresponding percentile is within it. Release review checks these relationships and requires all six groups even on slow runs. These aggregates cannot reconstruct individual request timings. Startup, restarts and validation between batches affect elapsed time separately from request latency.

Both clean restarts require signed positions for both tenants. The second must reject the first set. After the timed ingestion phase, the lab sets a hold for one tenant, signs both committed positions and abruptly terminates its own API child. The next startup must reject the last clean restart's receipts and accept the pair retained before interruption. It encrypts and restores each tenant database into a separate quarantine, deletes one unreferenced event and changes the hold flag in independent transactions. Each change must fail verification. Both transactions are rolled back. After restart the original hold must survive a denied cross-tenant release. The second tenant can still request retention. Neither tenant has expired events in this exercise. The API then checks every expected event ID and both ledgers. Timing excludes this recovery phase. A process stop after acknowledged writes does not simulate power loss or a storage outage.

After the exact event comparison, each owner enrolls one synthetic access policy. The lab times one signed file delivery per tenant with 10,000 events already stored. It includes two grant reads, verification and submission through a local TLS client. It excludes fixture creation, retry and the later scheduler run. Each replay must return a duplicate. A reported pass must stay separate from an absent decision, which must remain unknown and open a review case. The drill revokes each plan and checks for denial. These two samples do not establish sustained report throughput.

Run `make frameworks REFERENCE_DIR="$REFERENCE_DIR"` with the offline inputs in [the reference guide](mitre.md). These two additional exercises are separate from `make full`.

## Additional failure testing

Provision a new private service directory when upgrading from a lab without an issuer build receipt. After checking the archive against the pinned Keycloak distribution, provisioning runs `kc.sh build --db=dev-file` once before creating any realm. It records the archive digest, build time and a digest of file names, modes and contents in that directory. Keep this directory under the staging account alone. This check detects changes relative to its local receipt. The same operator controls both, so it gives no independent attestation.

Each service, browser and rollover launch checks that receipt and verifies a separate copy before adding its own synthetic realm. An existing data directory, linked files, unexpected ownership or writable group or public permissions on image files stop the run. The disposable issuer uses `start --optimized`, a local cache, loopback HTTPS and the development file database. The JVM uses `-XX:TieredStopAtLevel=1` for these short runs. No realm database is reused. This profile is only for isolated staging.

The report separates the one-time build, verified copy and startup times. The 90-second startup budget runs from launch through validation of the exact issuer, authorization, token and public key URLs and the single public RS256 signing key for this fixture. The lab constructs the URLs locally and refuses redirects. The rotation report also measures each handoff from setup through the first valid collector token, including the copy. After each expected pin or disablement denial it verifies signature, scope and lifetime against the original key. Expiry, an unexpected identity or a lifetime above 300 seconds invalidates the run. These samples do not establish a production startup target or human MFA.

The [single-host recovery drill](resilience.md) uses the existing pinned PostgreSQL, Kafka and Keycloak distributions. Run `make resilience` separately or as the fourth service drill in `make full`. Keep independent heavy service suites on separate hosts or run them in sequence. Compare the results with [the recovery record](../evidence/resilience.json).
