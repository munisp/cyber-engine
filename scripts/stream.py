"""Paced synthetic batches through two loopback TLS sessions and two clean API restarts."""
from concurrent.futures import Future, ThreadPoolExecutor, wait
from threading import Event, Lock
from contextlib import closing, ExitStack
import json
import sqlite3
import subprocess
import sys
from hashlib import sha256
import ssl
import httpx
import os
from pathlib import Path
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from scripts.signed_intake import deliver
from scripts.anchor import save, seal
from cyberengine.collect import submit_batch
from scripts.event_review import manifest, reconcile, record_tag, read_tags
from scripts.inventory_review import review as review_inventory
from cyberengine.relay import read_file
from cyberengine.private_files import versions
from legacy.defense import unique_keys
from cyberengine.stage import issue
from cyberengine.store import verify_inventory_cut
from cyberengine.store import canonical,digest,now,load,snapshot,recover,verify,txn
from scripts.lab import Lab,require
from scripts import metric_evidence, stream_restart, stream_archive, review_journal
from scripts.event_spool import CaptureStamp, DeliveryOrigins, WitnessedOutbox, ReviewRequired, capture_windows

TENANTS = ('harbor','summit')
SIZE = 50
ROUNDS = 200
INTERVAL_MS = 600
RESTARTS = (ROUNDS//3, 2*ROUNDS//3)


def latency_summary(timings):
    """Nearest-rank p95, grouped by tenant and process lifetime."""
    def p95(samples):
        return sorted(samples)[(95*len(samples)+99)//100-1]

    windows = {}
    pooled = []
    require(set(timings)==set(TENANTS),'timing coverage')
    for tenant, samples in timings.items():
        require(len(samples)==ROUNDS,'incomplete latency sample')
        values = [round(s*1000,2) for s in samples]
        pooled.extend(values)
        windows[tenant] = []
        start = 0
        for end in (*RESTARTS, ROUNDS):
            group = values[start:end]
            windows[tenant].append(dict(first_batch=start+1, batches=len(group),
                p95_ms=p95(group), max_ms=max(group),
                above_interval=sum(v>INTERVAL_MS for v in group)))
            start = end
    return dict(batches=len(pooled), p95_batch_ms=p95(pooled),
                interval_ms=INTERVAL_MS, latency_windows=windows)


class LostReply(ReviewRequired):
    """A single witnessed attempt needs offline review. Never retry it."""
    def __init__(self, tenant, index):
        super().__init__('Unconfirmed inventory submission. Stop for review.')
        self.tenant = tenant
        self.index = index


def deliver_capture(box, index, stamp, submit, *, origins=None):
    """A changed file after intent leaves an unresolved send for offline review."""
    if origins is not None:
        origins.ready(box, index)
    box.confirm_capture(index, stamp)
    events = box.reserve(index)
    box.confirm_capture(index, stamp)
    box.confirm_reservation(index)
    try:
        result, tag = submit(events)
    except (httpx.StreamClosed, httpx.ReadError, httpx.ReadTimeout) as exc:
        # Only a response loss with the same signed input and intact intent
        # is local to this sender. A file or reservation change stops both.
        box.confirm_capture(index, stamp)
        box.confirm_reservation(index)
        raise LostReply(box.tenant, index) from exc
    require(result == dict(accepted=len(events), dropped=0), 'batch delivery')
    box.confirm_capture(index, stamp)
    box.record(index, tag, origins=origins)


def publish_window(pool, publish, first, end, clock, interval_us, ready=None):
    """Each tenant has a sequential sender. Only the restart boundary joins them."""
    stop = Event()

    def send(tenant):
        samples = []
        try:
            for n in range(first, end):
                due = n * interval_us
                while (remaining := due - clock()) > 0:
                    if stop.wait(remaining / 1_000_000):
                        return samples
                if stop.is_set():
                    return samples
                if ready is not None:
                    ready[tenant][n].result(timeout=30)
                if stop.is_set():
                    return samples
                start = clock()
                try:
                    publish(tenant, n)
                except LostReply as exc:
                    if exc.tenant != tenant or type(exc.index) is not int or exc.index != n:
                        raise ValueError('wrong pending delivery') from exc
                    # End this sender without cancelling an independent peer.
                    # The supervisor still fails the entire window after drain.
                    return exc
                samples.append([start, clock()])
        except BaseException:
            stop.set()
            raise
        return samples

    jobs = {}
    try:
        for t in TENANTS:
            jobs[t] = pool.submit(send, t)
    except BaseException:
        stop.set()
        raise
    finally:
        wait(jobs.values())
    results = {t: job.result() for t, job in jobs.items()}
    lost = [row for row in results.values() if isinstance(row, LostReply)]
    if len(lost) == 1:
        raise lost[0]
    if lost:
        raise ExceptionGroup('Unconfirmed inventory submissions', lost)
    return results


def pause_senders(boxes, first):
    """Retain only private comparison data while the delivery threads are idle."""
    require(set(boxes) == set(TENANTS), 'incomplete sender set')
    require(all(boxes[t].tenant == t and boxes[t].position[0] == first for t in TENANTS),
            'wrong tenant or restart position')
    return {t: boxes[t].restart_boundary() for t in TENANTS}


def verified_prefix(cfg, tenant, proof, entries, tags):
    """Join the reopened sender to the same ledger the guarded API must serve.

    The supervisor retained the checkpoint digest and the sender boundary.
    The API separately verifies signatures and policy at guarded startup.
    This drill has one inventory writer and no other traffic at the cut.
    """
    name, _, path, pin = proof
    doc = json.loads(read_file(path, 4096), object_pairs_hook=unique_keys)
    require(name == tenant and digest(doc) == pin and doc['body']['tenant'] == tenant,
            'different checkpoint')
    seq, head = doc['body']['seq'], doc['body']['head']
    require(type(seq) is int and seq > 0 and 0 < len(tags) == len(entries)
            and tags[-1] == head, 'sender did not stop at checkpoint')
    actor = tenant + '-inventory'
    profile = cfg['tenants'][tenant]['access'].get(actor, {})
    require(profile.get('role') == 'collector' and profile.get('source') == 'inventory'
            and 'inventory' in cfg['tenants'][tenant]['sources'], 'inactive inventory source')
    with txn(cfg, tenant, False) as db:
        db.execute('PRAGMA query_only=ON')
        try:
            actual, rebuilt = verify_inventory_cut(db, cfg, tenant, seq, entries, tags)
        except ValueError as exc:
            raise RuntimeError('inventory prefix could not be verified') from exc
        require(actual == head, 'ledger changed after shutdown')
    return dict(seq=seq, actor=actor, verb='events', ref=entries[-1][1], tag=head), rebuilt


def match_prefix(cfg, tenant, proof, entries, tags):
    return verified_prefix(cfg, tenant, proof, entries, tags)[0]


def match_live_tail(expected, data):
    """The first audited request after startup must see only the pinned final row."""
    rows = data['audit']
    require(data['head'] == expected['tag'] and type(rows) is list and len(rows) == 1
            and type(rows[0].get('seq')) is int
            and all(rows[0].get(k) == v for k,v in expected.items()), 'different live receipt')


def verify_restart_reads(config, tenant, tail, samples):
    """Only the checkpoint read and two distinct metrics reads may extend the cut."""
    require(len(samples) == 3 and len({tag for tag, ref in samples}) == 3
            and len({ref for tag, ref in samples}) == 3, 'reused restart read')
    with txn(config, tenant, False) as db:
        db.execute('PRAGMA query_only=ON')
        head = verify(db, config, tenant)
        actual = [tuple(row) for row in db.execute(
            'SELECT seq,prev,actor,verb,tag,ref FROM audit WHERE seq>? ORDER BY seq LIMIT 4',
            (tail['seq'],))]
    expected = []
    previous = tail['tag']
    roles = [('custodian','audit'), ('analyst','metrics'), ('analyst','metrics')]
    for i, ((role, verb), (tag, ref)) in enumerate(zip(roles, samples, strict=True), 1):
        expected.append((tail['seq']+i, previous, tenant+'-'+role, verb, tag, ref))
        previous = tag
    require(actual == expected and head == previous, 'unmatched restart reads')
    return len(actual)


def watch_reads(stack, config, tenant, tail, samples):
    """Watch a verified cut for commits while the other tenant finishes.

    A dedicated read-only connection observes data_version in autocommit
    mode. Never compare versions from different connections or keep an open
    read transaction that would hide a later commit. Only the supervisor
    uses the observer after both validation workers have drained.
    """
    require(config.get('mode') == 'isolated' and tenant in TENANTS
            and tenant in config['tenants'] and len(samples) == 3, 'invalid read scope')
    folder = config['_root']/tenant
    path = folder/'state.db'
    files = (path, folder/'audit.key')
    original = versions(*files)
    db = stack.enter_context(closing(sqlite3.connect(
        path.as_uri()+'?mode=ro', uri=True, isolation_level=None, check_same_thread=False)))
    db.execute('PRAGMA query_only=ON')
    version = db.execute('PRAGMA data_version').fetchone()
    expected = (tail['seq']+3, samples[-1][0])

    def check():
        require(not db.in_transaction and versions(*files) == original, 'restart files changed')
        head = db.execute('SELECT seq,tag FROM audit ORDER BY seq DESC LIMIT 1').fetchone()
        require(head == expected and db.execute('PRAGMA data_version').fetchone() == version
                and versions(*files) == original, 'restart ledger advanced')
    check()
    return check


def check_seals(receipts, original):
    """Recheck all retained read receipts, including the preceding restart."""
    paths = [path for t in TENANTS for path, _ in receipts[t]]
    require(versions(*paths) == original, 'changed read receipt files')
    for t in TENANTS:
        for path, pin in receipts[t]:
            require(sha256(read_file(path,4096)).hexdigest() == pin, 'changed read receipt')
    require(versions(*paths) == original, 'changed read receipt files')


class ReadHistory:
    """Keep each publication's original identity until the recovery drill ends."""

    phases = ('before_archive', 'after_archive', 'before_recovery_start',
              'after_recovery_start', 'closing')

    def __init__(self):
        self.receipts = {t: [] for t in TENANTS}
        self.revisions = {}
        self.parent = None
        self.evidence = {}

    def check(self):
        if self.parent is None:
            return 0
        ordered = tuple(self.revisions[path] for t in TENANTS for path, _ in self.receipts[t])
        check_seals(self.receipts, (self.parent, ordered))
        return len(ordered)

    def publish(self, root, signer, count, tails, reads):
        index = len(self.revisions) // len(TENANTS)
        require(index < len(RESTARTS) and type(count) is int and count == RESTARTS[index]
                and self.check() == index * len(TENANTS), 'unexpected read receipt cut')
        for tenant in TENANTS:
            path = root / f'{tenant}.{count}.reads.receipt'
            pin = retain_reads(path, signer, tenant, count, tails[tenant], reads[tenant])
            parent, (revision,) = versions(path)
            if self.parent is None:
                self.parent = parent
            require(parent == self.parent, 'changed read receipt directory')
            self.revisions[path] = revision
            self.receipts[tenant].append((path, pin))
        self.check()

    def confirm(self, phase):
        step = len(self.evidence)
        require(len(self.revisions) == len(RESTARTS) * len(TENANTS)
                and step < len(self.phases) and self.phases[step] == phase,
                'incomplete or reordered recovery check')
        self.evidence[phase] = self.check()

    def records(self, tenant):
        require(tenant in TENANTS and len(self.receipts[tenant]) == len(RESTARTS),
                'incomplete read history')
        return list(self.receipts[tenant])


def retain_reads(path, signer, tenant, batches, tail, samples):
    """Seal a successful live comparison before allowing delivery to resume."""
    require(len(samples) == 3 and type(batches) is int and batches > 0, 'incomplete read proof')
    body = dict(purpose='stream-restart-reads-v1', tenant=tenant, batches=batches,
                seq=tail['seq'], head=tail['tag'], reads=samples)
    return save(path, dict(body=body, signature=signer.sign(canonical(body).encode()).hex()))


def recovered_reads(db, tenant, public, cuts, receipts):
    """Match independently pinned response digests against the verified recovery image.

    The drill has one inventory writer per tenant. Locate each cut by counting
    accepted batches in ledger order, without using positions from the sidecars.
    """
    require(len(receipts) == len(cuts) > 0 and tuple(sorted(set(cuts))) == cuts,
            'incomplete read retention')
    anchors = list(db.execute(
        "SELECT seq,tag FROM audit WHERE actor=? AND verb='events' ORDER BY seq",
        (tenant+'-inventory',)))
    observed = iter(db.execute(
        "SELECT seq,prev,actor,verb,tag,ref FROM audit WHERE verb IN ('audit','metrics') ORDER BY seq"))
    roles = (('custodian','audit'), ('analyst','metrics'), ('analyst','metrics'))
    windows = []
    for count, (path, pin) in zip(cuts, receipts, strict=True):
        require(type(count) is int and 0 < count <= len(anchors), 'missing restart cut')
        seq, head = anchors[count-1]
        previous = head
        samples = []
        for offset, (role, op) in enumerate(roles, 1):
            row = next(observed, None)
            require(row is not None and tuple(row[:4]) == (seq+offset, previous, tenant+'-'+role, op),
                    'misplaced recovered read')
            previous = row[4]
            samples.append((row[4], row[5]))
        raw = read_file(path, 4096)
        require(sha256(raw).hexdigest() == pin, 'changed read proof')
        packet = json.loads(raw, object_pairs_hook=unique_keys)
        body = dict(purpose='stream-restart-reads-v1', tenant=tenant, batches=count,
                    seq=seq, head=head, reads=samples)
        signature = bytes.fromhex(packet['signature'])
        require(raw == canonical(dict(body=body, signature=signature.hex())).encode(),
                'unmatched recovered response')
        public.verify(signature, canonical(body).encode())
        windows.append(dict(after_batch=count, verified_reads=len(samples)))
    require(next(observed, None) is None, 'unaccounted recovered read')
    return windows


def renew_after_refusal(pool, lab, previous, refuse, clock):
    """Overlap read-only renewal work with the stale launch. Always drain it."""
    def trial():
        code = refuse('stale', previous)
        require(type(code) is int and code == 3, 'missing stale refusal')
        return code, clock()

    job = pool.submit(trial)
    marks = {}
    started = clock()

    def barrier():
        finished = clock()
        code, refused = job.result()
        marks.update(review_us=[started,finished], approval_us=clock(), refused=refused, code=code)

    try:
        proofs, continuity = lab.checkpoints(previous, before_sign=barrier)
    finally:
        wait([job])
    return proofs, continuity, marks.pop('code'), marks.pop('refused'), marks


def stopped_config(lab, expected):
    """Read only the expected private configuration, without opening either ledger."""
    raw = read_file(lab.path, 1_048_576)
    require(raw == canonical(expected).encode(), 'different stopped configuration')
    return json.loads(raw, object_pairs_hook=unique_keys) | {'_root': lab.path.parent}


def freeze_sender_scope(lab, expected):
    """No live ledger access. Bind the sender plan across the entire API drain."""
    revision = versions(lab.path)
    config = stopped_config(lab, expected)

    def unchanged():
        require(versions(lab.path) == revision and stopped_config(lab, expected) == config
                and versions(lab.path) == revision, 'sender scope changed during shutdown')

    unchanged()
    return config, unchanged


def restart_senders(pool, expected, first, reopen, start_api, check_api, clock, *,
                    review=None, confirm=None, drain=None):
    """With a planned drain, join both local replays before signing. Never publish here."""
    require(set(expected) == set(TENANTS), 'incomplete restart boundary')
    gate = Future()

    # Keep competing file scans and SQLite replays off each other's path.
    # Never hold the turn while waiting for checkpoint review.
    turn = Lock()

    prepared = {t: Future() for t in TENANTS}

    def replay(t):
        queued = clock()
        with turn:
            start = clock()
            box = reopen(t)
            require(box.tenant == t and box.position[0] == first, 'outbox progress mismatch')
            box.confirm_restart(expected[t])
            replayed = clock()
        return box, queued, start, replayed

    def rebuild(t):
        try:
            box, queued, start, replayed = replay(t)
        except BaseException as exc:
            prepared[t].set_exception(exc)
            raise
        prepared[t].set_result(box)
        reconcile = gate.result()
        permitted = clock()
        with turn:
            joining = clock()
            require(box.restart_boundary() == expected[t], 'sender changed before ledger comparison')
            reconcile(t, box)
            return box, queued, start, replayed, permitted, joining, clock()

    jobs = {}
    try:
        for tenant in TENANTS:
            jobs[tenant] = pool.submit(rebuild, tenant)
        if drain is not None:
            drain()
            # Avoid competing with checkpoint signing for file and CPU time.
            # Failure here must also prevent signing a new checkpoint pair.
            pair = {t: prepared[t].result(timeout=60) for t in TENANTS}
            require(pause_senders(pair, first) == expected, 'sender changed before signing')
        if review is not None:
            launch, reconcile = review()
            require(callable(reconcile), 'missing restart reconciliation')
        else:
            launch, reconcile = clock(), lambda t, box: None
        gate.set_result(reconcile)
        checked = start_api()
        ready = clock()
        require(type(checked) is int and checked == len(TENANTS), 'incomplete checkpoint startup')
    finally:
        # A failed checkpoint or worker submission must not strand a peer
        # waiting for permission to open the ledger.
        gate.cancel()
        wait(jobs.values())
    results = {t: job.result() for t,job in jobs.items()}
    # Always drain both checks, even if one raises. No worker may be
    # using the shared client when the supervisor shuts down the API.
    checks = []
    try:
        for tenant in TENANTS:
            checks.append(pool.submit(check_api, tenant))
    finally:
        wait(checks)
    for check in checks:
        check.result()
    restored, timings, observed = {}, {}, {}
    for tenant, (box, queued, start, replayed, permitted, joining, finish) in results.items():
        # A successful replay may have finished before the server started.
        # Recheck after both tenant API checks and before returning either sender.
        observed[tenant] = box.restart_boundary()
        require(observed[tenant] == expected[tenant], 'sender changed during restart')
        restored[tenant] = box
        timings[tenant] = dict(queued_us=queued, first_us=start, replayed_us=replayed,
                               permitted_us=permitted, joining_us=joining,
                               turn_wait_us=start-queued+joining-permitted,
                               last_us=finish, records=box.sequence,
                               review_overlap_us=max(0, min(launch, replayed)-start),
                               overlap_us=max(0, min(ready, replayed)-max(launch, start))
                                          + max(0, min(ready, finish)-joining))
    if confirm is not None:
        confirm(observed, restored)
    return restored, checked, ready, timings


def review_backlog(boxes, staged, observed, first, cutoff, review):
    """Check both due queues before resuming either sender. Never reserve or acknowledge."""
    require(set(boxes) == set(staged) == set(observed) == set(TENANTS), 'incomplete capture review')
    require(type(first) is int and type(cutoff) is int and cutoff >= 0 and 0 <= first <= ROUNDS,
            'invalid capture window')
    stop = min(ROUNDS, max(first, 1 + cutoff // (INTERVAL_MS * 1000)))
    # Freeze the due range, not the producers. Later captures may safely append.
    for t in TENANTS:
        box = boxes[t]
        require(box.tenant == t and box.position[0] == first and box.captures is not None
                and box.box.seals is not None and len(staged[t]) >= stop, 'wrong capture source')
        if stop > first:
            # The single writer sets futures in order. Propagate producer errors.
            staged[t][stop-1].result(timeout=30)

    def revisions():
        return {t: b.backlog_revisions(stop) for t,b in boxes.items()}

    before = revisions()
    checked = {}
    for t in TENANTS:
        box = boxes[t]
        events = 0
        for i in range(first, stop):
            box.confirm_capture(i, staged[t][i].result(timeout=30))
            events += len(box.box.read(i, captures=box.captures))
        checked[t] = dict(batches=stop-first, events=events)
    review()
    require(pause_senders(boxes, first) == observed and revisions() == before,
            'capture changed during review')
    return checked


def review_through_release(boxes, staged, observed, first, clock, finalize, *, recheck=None):
    """Recheck the whole due range if a new slot opens during either review.

    Each additional pass covers at least one more batch, up to ROUNDS.
    Only the initial pass can seal live receipts. No pass starts delivery.
    """
    start = cutoff = clock()
    extensions = []

    def stop(at):
        require(type(at) is int and at >= 0, 'invalid release clock')
        return min(ROUNDS, max(first, 1 + at // (INTERVAL_MS * 1000)))

    while True:
        checked = review_backlog(boxes, staged, observed, first, cutoff,
                                 finalize if not extensions else lambda: None)
        if recheck is not None:
            recheck()
        end = clock()
        limit = stop(end)
        require(end >= cutoff and end > start, 'release clock regressed')
        if limit == stop(cutoff):
            return dict(review_us=[start, end], extensions_us=extensions, verified_backlog=checked)
        extensions.append(end)
        cutoff = end


def delivery_phases(timings, calls):
    """Split client latency at the actual submission and validated response."""
    require(set(calls) == set(timings) == set(TENANTS), 'wrong sender timelines')
    report = {}
    for tenant in TENANTS:
        points = calls[tenant]
        require(len(points) == len(timings[tenant]) == ROUNDS, 'missing submission')
        reserve, request, record = [], [], []
        for (start, end), (sent, replied) in zip(timings[tenant], points, strict=True):
            require(all(type(v) is int for v in (start, sent, replied, end))
                    and 0 <= start < sent < replied < end, 'invalid delivery timeline')
            reserve.append(sent - start)
            request.append(replied - sent)
            record.append(end - replied)
        report[tenant] = dict(submit_and_reply_us=points, p95_us=dict(
            reserve=sorted(reserve)[189], request=sorted(request)[189], record=sorted(record)[189]))
    return report


def finish_window(tracks, count, clock, sleep):
    """Join both durable receipt histories before restart. Only wait at the final boundary."""
    require(type(count) is int and count in (*RESTARTS, ROUNDS) and set(tracks) == set(TENANTS),
            'wrong delivery boundary')
    now_us = clock()
    due = (count-1) * INTERVAL_MS * 1000
    for rows in tracks.values():
        require(len(rows) == count, 'incomplete delivery window')
        start, finish = rows[-1]
        require(type(start) is int and type(finish) is int and due <= start < finish <= now_us,
                'invalid terminal receipt timing')
    if count == ROUNDS:
        deadline = ROUNDS * INTERVAL_MS * 1000
        while now_us < deadline:
            sleep((deadline - now_us) / 1_000_000)
            now_us = clock()


def restart_schedule(samples, pauses):
    """Account for the pause relative to the next unchanged capture and receipt deadline."""
    interval = INTERVAL_MS * 1000
    rows = []
    for count, (begin, end) in zip(RESTARTS, pauses, strict=True):
        last = max(samples[t][count-1][1] for t in TENANTS)
        require(last <= begin < end, 'restart before both receipts')
        due = count * interval
        before = max(0, min(end, due) - begin)
        after = max(0, end - max(begin, due + interval))
        rows.append(dict(last_receipt_us=last, gap_us=begin-last, before_due_us=before,
                         first_slot_us=end-begin-before-after, beyond_first_slot_us=after))
    return rows


def pacing_summary(samples, pauses, elapsed, phases, replays):
    """All times are relative microseconds. A deadline is the next scheduled slot."""
    interval = INTERVAL_MS * 1000
    stats = {}
    durations = {}
    for tenant in TENANTS:
        pairs = samples[tenant]
        require(len(pairs) == ROUNDS, 'missing receipt timing')
        durations[tenant] = [(finish-start)/1_000_000 for start, finish in pairs]
        ages = [finish-i*interval for i, (_, finish) in enumerate(pairs)]
        after = []
        for first, end in zip(RESTARTS, (*RESTARTS[1:], ROUNDS), strict=True):
            on_time = next((i+1 for i in range(first, end) if ages[i] <= interval), None)
            after.append(on_time)
        stats[tenant] = dict(p95_due_to_receipt_us=sorted(ages)[(95*ROUNDS+99)//100-1],
                             worst_due_to_receipt_us=max(ages),
                             missed_slots=sum(v > interval for v in ages),
                             first_on_time_after_restart=after)
    # Split the pre-launch interval without counting time blocked at the
    # approval gate as replay. Keep the raw clock samples for offline review.
    for (begin, end), phase, group in zip(pauses, phases, replays, strict=True):
        drain = begin + phase['pinning']
        closed = drain + phase['shutdown']
        joined = closed + phase['file_join']
        for row in group.values():
            first, last = row['first_us'], row['replayed_us']
            row['drain_overlap_us'] = max(0, min(last, closed) - max(first, drain))
            row['post_shutdown_us'] = max(0, min(last, joined) - max(first, closed))
    return dict(**latency_summary(durations), duration_seconds=round(elapsed/1_000_000, 2),
                pacing=dict(elapsed_us=elapsed, restart_schedule=restart_schedule(samples, pauses),
                            restart_checks_us=pauses, restart_phases_us=phases, sender_replay=replays,
                            send_and_receipt_us=samples, tenants=stats))


def capture_summary(captured, samples, pauses):
    """Separate scheduled local persistence from confirmation by the API."""
    result = {}
    for tenant, times in captured.items():
        ages = [at-i*INTERVAL_MS*1000 for i,at in enumerate(times)]
        track = samples[tenant]
        pending = peak = 0
        for i,at in enumerate(times):
            while pending < i and track[pending][1] <= at:
                pending += 1
            peak = max(peak, i+1-pending)
        windows = []
        interval = INTERVAL_MS * 1000
        for first, stop, (_, resume) in zip(RESTARTS, (*RESTARTS[1:], ROUNDS), pauses, strict=True):
            # Only charge the current group. A long pause can run beyond
            # the next scheduled stop without that group having started.
            split = min(stop, max(first, (resume - 1) // interval))
            windows.append(dict(
                overdue=split-first,
                saved=sum(stamp <= resume for stamp in times[first:split]),
                drain_us=track[split-1][1]-resume if split > first else 0,
                later_misses=sum(track[j][1] > (j+1)*interval for j in range(split, stop))))
        result[tenant] = dict(captured_us=times, resume_windows=windows, late=sum(age>INTERVAL_MS*1000 for age in ages),
            p95_due_to_disk_us=sorted(ages)[189], peak_unconfirmed=peak,
            during_restart=[sum(start<=at<end for at in times) for start,end in pauses])
    return result


def prepare(lab,tenant,batches):
    cfg=load(lab.path)
    producer=Ed25519PrivateKey.generate()
    packet=manifest(cfg,tenant,'inventory',batches,producer)
    path=lab.root/(tenant+'.manifest')
    pin=save(path,packet)
    return path,producer.public_key(),pin


def state_paths(root, tenant, *, create=False):
    paths = (root/tenant, root/(tenant+'.journal'), root/(tenant+'.pins'))
    if create:
        for path in (*paths, root/(tenant+'.captures')):
            path.mkdir(mode=0o700)
    return paths


def interrupted_sender(api, ca, tenant, token, paths, config, source, pin, witness, batches, stage, partial, reviewed):
    """Stop a disposable sender without saving a second acknowledgement."""
    def before(request):
        if stage == 'before_send':
            os._exit(73)

    def after(response):
        if stage == 'after_headers' and response.status_code == 200:
            os._exit(74)

    sender = (source[0], Ed25519PublicKey.from_public_bytes(source[1]), pin)
    box = WitnessedOutbox(*paths, load(config), tenant, sender,
                          Ed25519PrivateKey.from_private_bytes(witness),
                          captures=paths[0].parent/(tenant+'.captures'))
    if stage != 'after_receipt':
        # Only the digest crosses the private supervisor channel. Reconstruct
        # the position independently before touching the suffix or using TLS.
        try:
            box.check_prefix(reviewed, stopped=True)
        except ReviewRequired:
            os._exit(75)
        require(stage != 'copy_check', 'accepted a copied sender')
    url = f'{api}/v1/{tenant}/events'
    context = ssl.create_default_context(cafile=str(ca))
    with httpx.Client(verify=context, trust_env=False, timeout=10) as client:
        if stage == 'after_receipt':
            box.capture(0, batches[0])
            box.capture(1, batches[1])
            _, tag = submit_batch(client, url, token, box.reserve(0))
            box.record(0, tag)
            # The supervisor keeps this receipt pin away from the four sender stores.
            record_tag(paths[0].parent/(tenant+'.receipt.pin'), box.tip)
            os._exit(72)
        require(box.position[0] == 1, 'wrong recovered position')
        if partial:
            # Resume the producer for one more batch only, leaving one unverified.
            box.capture(2, batches[2])
        else:
            require(box.resume_capture(batches, reviewed=reviewed) == 2, 'wrong captured prefix')
        require(box.position[0] == 1, 'capture changed the acknowledged prefix')
        client.event_hooks = {'request': [before], 'response': [after]}
        box.check_prefix(reviewed, stopped=False)
        pending = box.reserve(1)
        if partial:
            record_tag(paths[0].parent/(tenant+'.intent.pin'), box.tip)
        submit_batch(client, url, token, pending)
        raise RuntimeError('sender did not stop at the requested boundary')


def check_key_rollback(cfg, tenant, head):
    """Exercise a real write on a quarantined copy only, outside the paced run."""
    from cyberengine.engine import ingest
    from cyberengine.stage import write_private
    from cyberengine.store import AuditKeyChanged, key, source_digest, verify_sources
    from cyberengine.types import Batch

    path = cfg['_root']/tenant/'audit.key'
    original = key(cfg, tenant, 'audit')
    with txn(cfg, tenant, False) as db:
        require(verify(db, cfg, tenant) == head, 'unexpected copied ledger')
        health = source_digest(db)
    batch = Batch(dropped=1, events=[dict(schema_version='1.0', uid=digest([tenant,'rollback',i]),
                               asset='app', at=now(), kind='inventory') for i in range(SIZE)])
    blocked = []
    for label, material in [('different', os.urandom(32)), ('identical', original)]:
        replacement = path.with_suffix('.replacement')
        write_private(replacement, material)
        try:
            with txn(cfg, tenant) as db:
                verify_sources(db, cfg, tenant)
                result = ingest(db, cfg, tenant, tenant+'-inventory', 'inventory', batch, set())
                require(result['accepted'] == SIZE and source_digest(db) != health
                        and verify(db, cfg, tenant) != head, 'missing provisional batch')
                replacement.replace(path)
        except AuditKeyChanged:
            blocked.append(label)
        else:
            raise RuntimeError('audit file replacement committed')
        if label == 'different':
            write_private(replacement, original)
            replacement.replace(path)
        with txn(cfg, tenant, False) as db:
            require(verify(db, cfg, tenant) == head and source_digest(db) == health
                    and db.execute('SELECT count(*) FROM event').fetchone()[0] == 1,
                    'quarantine rollback changed the retained evidence')
    return dict(blocked=blocked, events_per_attempt=SIZE, retained_events=1,
                unchanged_head=True, unchanged_health=True)


def check_archive(cfg, tenant, head):
    """Rehearse failed and successful publication on a disposable prefix only."""
    from cyberengine.stage import write_private
    from cyberengine.store import key
    root = cfg['_root']
    directory = root / tenant
    write_private(directory / 'backup.key', os.urandom(32))
    archive = root / 'prefix.backup'
    require(snapshot(cfg, tenant, archive) == head, 'prefix changed')
    before = archive.read_bytes()
    try:
        snapshot(cfg, tenant, archive)
    except FileExistsError:
        require(archive.read_bytes() == before, 'replaced backup')
    else:
        raise RuntimeError('backup reuse')

    target = root / 'validated'
    # The archive authenticates, but its ledger must fail under unrelated material.
    audit = directory / 'audit.key'
    original = key(cfg, tenant, 'audit')
    audit.write_bytes(os.urandom(32))
    try:
        recover(cfg, tenant, archive, head, target)
    except ValueError as exc:
        require(str(exc) == 'audit integrity' and not target.exists(), 'unexpected ledger rejection')
    else:
        raise RuntimeError('accepted unrelated audit material')
    finally:
        audit.write_bytes(original)

    target.mkdir(mode=0o700)
    identity = target.stat()
    try:
        recover(cfg, tenant, archive, head, target)
    except FileExistsError:
        require(os.path.samestat(target.stat(), identity) and not list(target.iterdir()), 'replaced empty directory')
    else:
        raise RuntimeError('quarantine reuse')
    target.rmdir()
    result = recover(cfg, tenant, archive, head, target)
    require(result['event'] == 1 and result['policy_matches'] and archive.read_bytes() == before,
            'failed recovery retry')
    return dict(archive_preserved=True, empty_target_preserved=True, invalid_ledger_hidden=True,
                restored_events=result['event'], promoted=False)


def issue_stopped_review(pipe, settings, tenant, manifest_path, producer, manifest_pin,
                         paths, captures, witness, point, auditor, tip, archive, image_pin,
                         prefix, report, output):
    """Disposable reviewer. Exit immediately after sending the two trust inputs."""
    from scripts.inventory_stop import retain
    signer = Ed25519PrivateKey.generate()
    public = Ed25519PublicKey.from_public_bytes
    pin = retain(output, signer, cfg=load(settings), tenant=tenant,
                 sender=(manifest_path, public(producer), manifest_pin), paths=paths,
                 captures=captures, witness=public(witness), receipt=point,
                 auditor=public(auditor), checkpoint=digest(point), stopped_after=1,
                 witness_tip=tip, image=archive, image_sha256=image_pin,
                 prefix=prefix, report=report)
    pipe.send_bytes(signer.public_key().public_bytes_raw() + bytes.fromhex(pin))
    os._exit(76)


def supervise_review(settings, tenant, manifest, producer, manifest_pin, paths, captures,
                     witness, point, auditor, tip, archive, image_pin, prefix, report,
                     output, trusted, handoff):
    """Keep both signers and the original trust channel out of the lab driver."""
    import multiprocessing
    from scripts.inventory_stop import register, request_body, endorse

    authority = Ed25519PrivateKey.generate()
    public = Ed25519PublicKey.from_public_bytes
    body = request_body(cfg=load(settings), tenant=tenant, sender=(manifest, public(producer), manifest_pin),
                        witness=public(witness), receipt=point, auditor=public(auditor),
                        checkpoint=digest(point), stopped_after=1, witness_tip=tip,
                        image_sha256=image_pin, prefix=prefix, report=report)
    registered = register(trusted, authority, body)
    ctx = multiprocessing.get_context('spawn')
    reader, writer = ctx.Pipe(duplex=False)
    with reader, writer:
        child = ctx.Process(target=issue_stopped_review, args=(
            writer, settings, tenant, manifest, producer, manifest_pin, paths, captures,
            witness, point, auditor, tip, archive, image_pin, prefix, report, output))
        child.start()
        try:
            writer.close()
            child.join(30)
            require(child.exitcode == 76 and reader.poll(), 'unconfirmed review publication')
            trust = reader.recv_bytes(64)
            require(len(trust) == 64, 'missing trust inputs')
        finally:
            if child.is_alive():
                child.kill()
                child.join()
            child.close()
    endorse(handoff, authority, trusted, registered, output, trust[32:].hex(), trust[:32])
    os._exit(77)


def review_after_exit(cfg, tenant, sender, paths, witness, captures, point, auditor,
                      tip, archive, prefix, report):
    import multiprocessing
    from cyberengine.stage import write_private
    from cyberengine.store import key, MAX_ARCHIVE

    root = archive.parent/'offline'
    folder = root/tenant
    folder.mkdir(mode=0o700, parents=True)
    settings = root/'settings'
    policy = dict(mode='isolated', issuer=cfg['issuer'], tenants={tenant:cfg['tenants'][tenant]})
    write_private(settings, canonical(policy).encode())
    for name in ('backup', 'audit'):
        write_private(folder/(name+'.key'), key(cfg, tenant, name))
    output = root/'stopped'
    image_pin = sha256(read_file(archive, MAX_ARCHIVE)).hexdigest()
    trusted = archive.parent/'trust'/'request'
    trusted.parent.mkdir(mode=0o700)
    handoff = root/'endorsement'
    ctx = multiprocessing.get_context('spawn')
    process = ctx.Process(target=supervise_review, args=(
        settings, tenant, sender[0], sender[1].public_bytes_raw(), sender[2],
        paths, captures, witness.public_bytes_raw(), point, auditor.public_bytes_raw(),
        tip, archive, image_pin, prefix, report, output, trusted, handoff))
    process.start()
    try:
        process.join(60)
        require(process.exitcode == 77, 'unconfirmed supervisor exit')
    finally:
        if process.is_alive():
            process.kill()
            process.join()
        process.close()

    def run(scope=tenant, request=trusted, endorsement=handoff, image=archive):
        return subprocess.run([sys.executable, '-m', 'scripts.inventory_stop', settings,
            scope, sender[0], *paths, captures, image, output, request,
            '--handoff', endorsement], capture_output=True, timeout=30)

    raw = read_file(handoff, 1024)
    changed = json.loads(raw)
    changed['body']['pin'] = '0'*64
    save(root/'changed', changed)
    write_private(root/'torn', raw[:-1])
    wrong = json.loads(read_file(trusted, 1024))
    wrong['authority'] = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    save(trusted.parent/'other', wrong)
    other = root/'other'
    require(snapshot(cfg, tenant, other) == point['body']['head']
            and sha256(read_file(other, MAX_ARCHIVE)).hexdigest() != image_pin, 'second snapshot')
    peer = next(t for t in TENANTS if t != tenant)
    blocked = []
    for name, options in [('peer', dict(scope=peer)), ('pin', dict(endorsement=root/'changed')),
                          ('authority', dict(request=trusted.parent/'other')),
                          ('missing', dict(endorsement=root/'missing')),
                          ('truncated', dict(endorsement=root/'torn')),
                          ('image', dict(image=other))]:
        rejected = run(**options)
        require(rejected.returncode == 2 and not rejected.stdout and
                rejected.stderr.startswith(b'Review blocked.'), 'unconfirmed refusal')
        blocked.append(name)
    result = run()
    require(result.returncode == 3 and not (folder/'state.db').exists()
            and canonical(json.loads(result.stdout, object_pairs_hook=unique_keys)) == canonical(report),
            'review changed after reviewer exit')
    return dict(reviewer_exit=76, supervisor_exit=77, review_exit=3, rejected=blocked, promoted=False,
                resume_authorized=False, matched_receipts=report['matched_receipts'])


def review_saved_prefix(cfg, tenant, sender, paths, witness, captures, planned, prefix):
    """Verify the stopped sender against a quarantined copy before any refill."""
    from cyberengine.stage import write_private
    from cyberengine.store import key
    auditor = Ed25519PrivateKey.generate()
    point = seal(cfg, tenant, auditor)
    tip = read_file(paths[0].parent/(tenant+'.receipt.pin'), 64).decode('ascii')
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        archive = root/'archive'
        head = snapshot(cfg, tenant, archive)
        require(head == point['body']['head'], 'checkpoint moved before copy')
        directory = root/tenant
        copy = recover(cfg, tenant, archive, head, directory)
        require(copy['policy_matches'] and copy['event'] == 1, 'wrong offline prefix')
        (directory/'recovered.db').rename(directory/'state.db')
        write_private(directory/'audit.key', key(cfg, tenant, 'audit'))
        report = review_inventory(cfg | dict(_root=root), tenant, sender, point, auditor.public_key(),
                                  digest(point), paths, witness, captures=captures,
                                  stopped_after=1, witness_tip=tip)
        require(report['captured_without_receipt'] == 1 and report['unverified_batches'] == planned-2
                and report['review_required'] and not report['resume_authorized'], 'wrong prefix review')
        after_exit = review_after_exit(cfg, tenant, sender, paths, witness, captures,
                                       point, auditor.public_key(), tip, archive, prefix, report)
        isolated = dict(cfg, _root=root)
        return report, check_key_rollback(isolated, tenant, head), check_archive(isolated, tenant, head), after_exit


def stop_with_tag(api, ca, config, tenant, token, sender, witness, batches, channel):
    """Exit after the durable API response tag, before signing the second receipt."""
    root = sender[0].parent
    source = sender[0], Ed25519PublicKey.from_public_bytes(sender[1]), sender[2]
    box = WitnessedOutbox(*state_paths(root, tenant, create=True), load(config), tenant,
                          source, Ed25519PrivateKey.from_private_bytes(witness),
                          create=True, captures=root/(tenant+'.captures'))
    for index, batch in enumerate(batches):
        box.capture(index, batch)
    with httpx.Client(verify=ssl.create_default_context(cafile=str(ca)), trust_env=False,
                      timeout=10) as client:
        for index in range(2):
            events = box.reserve(index)
            if index == 1:
                channel.send_bytes(bytes.fromhex(box.tip))
                channel.close()
            box.confirm_reservation(index)
            reply, tag = submit_batch(client, f'{api}/v1/{tenant}/events', token, events)
            require(reply == dict(accepted=1, dropped=0), 'provisional send failed')
            if index == 1:
                box.confirm_reservation(index)
                box.box.record(index, tag)
                os._exit(78)
            box.record(index, tag)


def lost_reply_drill(lab, blocked):
    """Lose one real HTTPS body and review both stopped senders without replay."""
    from cyberengine.store import MAX_ARCHIVE
    lab.engine()
    baseline, _ = lab.checkpoints(None)
    lab.stop('engine')
    lab.engine(baseline)
    cfg = load(lab.path)
    peer, = (t for t in TENANTS if t != blocked)
    batches, sources, witnesses, tokens, boxes, stamps = {}, {}, {}, {}, {}, {}
    window = 6
    for t in TENANTS:
        batches[t] = [dict(events=[dict(schema_version='1.0', uid=digest([t, i, j]),
                                       asset='app', at=now(), kind='inventory') for j in range(4)])
                      for i in range(window)]
        sources[t] = prepare(lab, t, batches[t])
        witnesses[t] = Ed25519PrivateKey.generate()
        tokens[t] = issue(lab.path, t, 'inventory')
        box = WitnessedOutbox(*state_paths(lab.root, t, create=True), cfg, t, sources[t],
                              witnesses[t], create=True, captures=lab.root/(t+'.captures'))
        boxes[t] = box
        stamps[t] = []
        for i, batch in enumerate(batches[t]):
            identity = box.capture(i, batch)
            stamps[t].append(CaptureStamp(time.monotonic_ns()//1000, identity))

    failed, peer_started = Event(), Event()
    sent = {t:[] for t in TENANTS}
    closed = []
    def lose_body(response):
        if len(sent[blocked]) == 2:
            require(response.status_code == 200 and not response.is_stream_consumed,
                    'expected unread accepted response')
            response.close()
            closed.append(response.status_code)

    def publish(t, i):
        if i == 1:
            gate = failed if t == peer else peer_started
            require(gate.wait(10), 'missing first peer receipt or interruption')

        def submit(events):
            client = interrupted if t == blocked else lab.client
            sent[t].append(i)
            return submit_batch(client, f'{lab.api}/v1/{t}/events', tokens[t], events)

        try:
            deliver_capture(boxes[t], i, stamps[t][i], submit)
            if t == peer and i == 0:
                peer_started.set()
        except LostReply:
            if t == blocked:
                failed.set()
            raise

    context = ssl.create_default_context(cafile=str(lab.ca))
    with httpx.Client(verify=context, trust_env=False, timeout=5,
                      event_hooks={'response':[lose_body]}) as interrupted, ThreadPoolExecutor(2) as pool:
        try:
            origin = time.monotonic_ns()
            publish_window(pool, publish, 0, window, lambda: (time.monotonic_ns()-origin)//1000, 20_000)
        except LostReply as error:
            require(closed == [200] and sent[blocked] == [0,1] and boxes[blocked].pending,
                    'wrong response lost or uncertain batch retried')
            require(sent[peer] == list(range(window)), 'peer stopped early')
            require(isinstance(error.__cause__, httpx.StreamClosed)
                    and error.tenant == blocked and error.index == 1, 'wrong unresolved delivery')
        else:
            raise RuntimeError('reported a complete delivery window after response loss')

    # Keep both independent witness digests before logout and shutdown.
    tips = {t: boxes[t].tip for t in TENANTS}
    boxes[blocked].confirm_reservation(1)
    for t in TENANTS:
        for i, stamp in enumerate(stamps[t]):
            boxes[t].confirm_capture(i, stamp)
        reply = lab.client.post(f'{lab.api}/v1/{t}/logout', json={},
                                headers={'Authorization':'Bearer '+tokens[t]})
        require(reply.status_code == 200 and reply.json()['data']['revoked'] is True,
                'withdrawal failed')
    shutdown = lab.stop('engine')
    proofs, continuity = lab.checkpoints(baseline)
    require(continuity == {t:'reviewer_signed' for t in TENANTS}, 'missing withdrawal approval')
    reviews, images = {}, {}
    for proof in proofs:
        t, public, path, pin = proof
        folders = state_paths(lab.root, t)
        captures = lab.root/(t+'.captures')
        args = (*folders, cfg, t, sources[t], witnesses[t])
        if t == blocked:
            try:
                WitnessedOutbox(*args, captures=captures)
            except ReviewRequired:
                pass
            else:
                raise RuntimeError('pending intent reopened')
        else:
            restored = WitnessedOutbox(*args, captures=captures)
            restored.confirm_restart(boxes[t].restart_boundary())
        point = json.loads(read_file(path,4096), object_pairs_hook=unique_keys)
        auditor = Ed25519PublicKey.from_public_bytes(read_file(public,32))
        options = dict(interrupted_at=2) if t == blocked else dict(final_tip=boxes[t].tip)
        reviews[t] = review_inventory(cfg, t, sources[t], point, auditor, pin, folders,
                                      witnesses[t].public_key(), captures=captures, **options)
        require(not reviews[t]['resume_authorized'], 'offline review authorized delivery')
        image = lab.root/(t+'.withdrawn')
        require(snapshot(cfg, t, image) == point['body']['head'], 'withdrawn inventory moved')
        image_pin = sha256(read_file(image, MAX_ARCHIVE)).hexdigest()
        images[t] = check_saved_image(lab, t, sources[t], witnesses[t].public_key(), tips[t],
                                      proof, image, image_pin, interrupted_at=2 if t == blocked else None)
        expected = dict(reviews[t], reviewer_signed=True, image_verified=True, promoted=False,
                        pending_operations=0)
        if t == blocked:
            expected.update(intent_tip_matched=True, captured_not_attempted=window-2)
        require(canonical(images[t]) == canonical(expected), 'withdrawn inventory image disagreement')
    require(reviews[blocked]['ledger_status']=='committed' and
            reviews[blocked]['receipt_status']=='unknown' and reviews[blocked]['matched_receipts']==1
            and reviews[peer]['matched_receipts']==window, 'unexpected sender evidence')
    guarded = lab.engine(proofs)
    for t in TENANTS:
        denied = lab.client.post(f'{lab.api}/v1/{t}/events', json=dict(events=[]),
                                 headers={'Authorization':'Bearer '+tokens[t]})
        require(denied.status_code == 401, 'withdrawal lost at restart')
        with txn(cfg,t,False) as db:
            verify(db,cfg,t)
            expected = {event['uid'] for i in sent[t] for event in batches[t][i]['events']}
            require({row[0] for row in db.execute('SELECT uid FROM event')} == expected,
                    'wrong retained event set')
    return dict(blocked=blocked, peer=peer, closed_after_headers=closed[0], shutdown=shutdown,
                checkpoint_tenants=guarded, revoked_denials=len(TENANTS), retry_blocked=True,
                peer_batches_after_loss=len(sent[peer])-1, reviews=reviews, images=images)


def run_lost_replies():
    results = {}
    for t in TENANTS:
        with tempfile.TemporaryDirectory() as directory:
            lab = Lab(Path(directory))
            try:
                results[t] = lost_reply_drill(lab, t)
            finally:
                lab.close()
    return results


def provisional_drill(lab):
    """Corroborate a provisional response without converting it to a signed receipt."""
    from multiprocessing import get_context
    lab.engine()
    cfg = load(lab.path)
    ctx = get_context('spawn')
    stops = {}
    for tenant in TENANTS:
        batches = [dict(events=[dict(schema_version='1.0', uid=digest([tenant,i]), asset='app',
                                     at=now(), kind='inventory')]) for i in range(2)]
        sender = prepare(lab, tenant, batches)
        witness = Ed25519PrivateKey.generate()
        token = issue(lab.path, tenant, 'inventory')
        source = sender[0], sender[1].public_bytes_raw(), sender[2]
        read, write = ctx.Pipe(duplex=False)
        with read, write:
            child = ctx.Process(target=stop_with_tag, args=(lab.api, lab.ca, lab.path, tenant,
                                token, source, witness.private_bytes_raw(), batches, write))
            child.start()
            write.close()
            try:
                child.join(30)
                require(child.exitcode == 78 and read.poll(1), 'missing provisional interruption')
                tip = read.recv_bytes(32).hex()
                code = child.exitcode
            finally:
                if child.is_alive():
                    child.kill()
                    child.join()
                child.close()
        paths = state_paths(lab.root,tenant)
        captures = lab.root/(tenant+'.captures')
        try:
            WitnessedOutbox(*paths,cfg,tenant,sender,witness,captures=captures)
        except ReviewRequired:
            pass
        else:
            raise RuntimeError('provisional response authorized a restart')
        response = lab.client.post(f'{lab.api}/v1/{tenant}/logout', json={},
                                   headers={'Authorization':'Bearer '+token})
        require(response.status_code == 200 and response.json()['data']['revoked'] is True,
                'provisional withdrawal failed')
        stops[tenant] = sender, witness.public_key(), tip, code, token

    lab.stop('engine')
    proofs, _ = lab.checkpoints(None)
    results = {}
    for tenant, public, path, pin in proofs:
        sender, witness, tip, code, token = stops[tenant]
        point = json.loads(read_file(path,4096), object_pairs_hook=unique_keys)
        auditor = Ed25519PublicKey.from_public_bytes(read_file(public,32))
        result = review_inventory(cfg, tenant, sender, point, auditor, pin,
                                  state_paths(lab.root,tenant), witness, provisional_at=2,
                                  captures=lab.root/(tenant+'.captures'), witness_tip=tip)
        require(result['provisional_tag_matched'] and result['committed_batches']==2
                and result['matched_receipts']==1 and result['receipt_status']=='unknown'
                and result['resume_authorized'] is False, 'incorrect provisional evidence')
        results[tenant] = dict(sender_exit=code, replay_blocked=True, review=result)
    guarded = lab.engine(proofs)
    for tenant, row in results.items():
        denied = lab.client.post(f'{lab.api}/v1/{tenant}/events', json=dict(events=[]),
                                 headers={'Authorization':'Bearer '+stops[tenant][-1]})
        require(denied.status_code==401, 'withdrawal lost during provisional restart')
        row['revoked_status'] = denied.status_code
    return dict(checkpoint_tenants=guarded, tenants=results)


def interruption_drill(lab, *, partial=False):
    """Separate small histories so partial delivery never counts toward paced throughput."""
    import multiprocessing
    import shutil
    lab.engine()
    cfg = load(lab.path)
    prepared = {}
    preserved = {}
    floors = {}
    prefixes = {}
    handoffs = {}
    after_exit = {}
    rollbacks = {}
    archives = {}
    planned = 4 if partial else 3
    intent_tips = {}

    def identity(path):
        meta = path.lstat()
        return meta.st_dev, meta.st_ino, meta.st_ctime_ns

    stages = {'harbor': ('after_headers', 74, 2), 'summit': ('before_send', 73, 1)}
    for tenant, (stage, code, _) in stages.items():
        batches = [dict(events=[dict(schema_version='1.0', uid=digest([tenant, n]),
                                     asset='app', at=now(), kind='inventory')]) for n in range(planned)]
        sender = prepare(lab, tenant, batches)
        token = issue(lab.path, tenant, 'inventory')
        paths = state_paths(lab.root,tenant,create=True)
        folder = paths[0]
        witness = Ed25519PrivateKey.generate()
        captures = lab.root/(tenant+'.captures')
        WitnessedOutbox(*paths,cfg,tenant,sender,witness,create=True,captures=captures)
        ctx = multiprocessing.get_context('spawn')
        # Only trust inputs and the frozen export cross the process boundary. No position or receipt
        # is copied from the first writer to its replacement.
        source = (sender[0], sender[1].public_bytes_raw())
        saved = {}
        reviewed = None

        def interrupt(locations, stop, expected):
            args = (lab.api,lab.ca,tenant,token,locations,lab.path,source,sender[2],witness.private_bytes_raw(),batches)
            child = ctx.Process(target=interrupted_sender, args=(*args,stop,partial,reviewed))
            child.start()
            try:
                child.join(30)
                require(child.exitcode == expected, 'wrong sender interruption')
            finally:
                if child.is_alive():
                    child.kill()
                    child.join()
                child.close()

        for stop, expected in [('after_receipt',72),(stage,code)]:
            interrupt(paths, stop, expected)
            if stop == 'after_receipt':
                stored = set(folder.glob('*.batch'))
                retained = set(captures.iterdir()) - {captures/'manifest.pin'}
                require(stored == {folder/'0.batch', folder/'1.batch'} and
                        retained == {captures/'0.pin', captures/'1.pin'}, 'wrong capture prefix')
                seals = set(paths[2].glob('*.seal'))
                require(seals == {paths[2]/'0.seal', paths[2]/'1.seal'}, 'wrong signed prefix')
                saved = {path: identity(path) for path in stored | retained | seals}
                stopped_box = WitnessedOutbox(*paths,cfg,tenant,sender,witness,captures=captures)
                reviewed = stopped_box.prefix_pin(stopped=True)
                prefixes[tenant], rollbacks[tenant], archives[tenant], after_exit[tenant] = review_saved_prefix(
                    cfg, tenant, sender, paths, witness.public_key(), captures, planned, reviewed)
                stopped_box.check_prefix(reviewed, stopped=True)
                # Exercise loss on a stopped copy without touching the original evidence.
                with tempfile.TemporaryDirectory() as scratch:
                    copies = [shutil.copytree(p, Path(scratch)/p.name) for p in (*paths, captures)]
                    def revisions():
                        return {p: identity(p) for directory in copies for p in directory.iterdir()}
                    original = revisions()
                    interrupt(copies[:3], 'copy_check', 75)
                    require(revisions() == original, 'copied stores changed')
                    handoffs[tenant] = dict(copy_exit=75, copy_unchanged=True, prefix_matched=True)
                    (copies[0]/'1.batch').unlink()
                    (copies[3]/'1.pin').unlink()
                    damaged = WitnessedOutbox(*copies[:3],cfg,tenant,sender,witness,captures=copies[3])
                    try:
                        damaged.resume_capture(batches)
                    except ValueError:
                        require(not (copies[0]/'1.batch').exists() and not (copies[3]/'1.pin').exists()
                                and not (copies[0]/'2.batch').exists(), 'damaged export modified')
                    else:
                        raise RuntimeError('paired capture loss undetected')
                    # Remove the remaining capture signature as well. The
                    # delivery journal must still remember the unsent batch.
                    (copies[2]/'1.seal').unlink()
                    truncated = WitnessedOutbox(*copies[:3],cfg,tenant,sender,witness,captures=copies[3])
                    floors[tenant] = truncated.capture_floor
                    require(truncated.capture_floor == 2 and truncated.position[0] == 1,
                            'lost signed capture progress')
                    try:
                        truncated.resume_capture(batches)
                    except ValueError:
                        require(not (copies[0]/'1.batch').exists() and not (copies[3]/'1.pin').exists()
                                and not (copies[2]/'1.seal').exists() and not (copies[0]/'2.batch').exists(),
                                'truncated export modified')
                    else:
                        raise RuntimeError('lost signed prefix was silently recreated')
                preserved[tenant] = len(stored)
        require(all(identity(path) == original for path,original in saved.items()),
                'saved capture replaced during recovery')
        try:
            WitnessedOutbox(*paths,cfg,tenant,sender,witness,captures=captures)
        except ReviewRequired:
            require(read_file(folder/'1.claim',64) and not (folder/'1.tag').exists(),'wrong reservation')
        else:
            raise RuntimeError('ambiguous inventory batch reopened')
        if partial:
            intent_tips[tenant] = read_file(lab.root/(tenant+'.intent.pin'), 64).decode('ascii')
        prepared[tenant] = sender, witness.public_key(), token, code
        reply = lab.client.post(f'{lab.api}/v1/{tenant}/logout', json={},
                                headers={'Authorization': 'Bearer ' + token})
        require(reply.status_code == 200 and reply.json()['data']['revoked'] is True,
                'collector withdrawal failed')

    proofs, _ = lab.checkpoints(None)
    lab.interrupt_engine()
    outcomes = {}
    for tenant, (sender, witness_public, token, code) in prepared.items():
        path, key, pin = sender
        packet = json.loads(read_file(path, 131072), object_pairs_hook=unique_keys)
        auditor = Ed25519PrivateKey.generate()
        point = seal(cfg, tenant, auditor)
        args = cfg, tenant, 'inventory', packet, key, pin, point, auditor.public_key(), digest(point)
        try:
            reconcile(*args)
        except ValueError:
            pass
        else:
            raise RuntimeError('partial sequence reported complete')
        review = review_inventory(cfg, tenant, sender, point, auditor.public_key(), digest(point),
                                  state_paths(lab.root, tenant), witness_public, interrupted_at=2,
                                  captures=lab.root/(tenant+'.captures'),
                                  witness_tip=intent_tips.get(tenant))
        if partial:
            require(review['captured_not_attempted'] == 1 and review['unverified_batches'] == 1
                    and review['witness_tip_matched'] and review['receipt_status'] == 'unknown',
                    'ambiguous partial capture was miscounted')
        require(review['committed_batches'] == stages[tenant][2] and
                review['resume_authorized'] is False, 'unexpected interruption status')
        outcomes[tenant] = dict(after_exit=after_exit[tenant], handoff=handoffs[tenant], archive=archives[tenant], key_rollback=rollbacks[tenant], sender_exit=code, review=review, prefix_review=prefixes[tenant], replay_blocked=True,
                                first_exit=72, recovered_prefix=1, position_handoff=False,
                                preserved_captures=preserved[tenant], paired_loss_rejected=True,
                                capture_floor_before_restart=floors[tenant], triple_loss_rejected=True,
                                appended_after_restart=review['verified_capture_pins']-preserved[tenant])

    guarded = lab.engine(proofs)
    for tenant, (_, _, token, _) in prepared.items():
        url = f'{lab.api}/v1/{tenant}/'
        denied = lab.client.post(url + 'events', json={'events': []},
                                 headers={'Authorization': 'Bearer ' + token})
        require(denied.status_code == 401, 'withdrawal lost across restart')
        reader = issue(lab.path, tenant, 'analyst')
        rows = lab.client.get(url + 'timeline', headers={'Authorization': 'Bearer ' + reader})
        observed = [event['uid'] for event in rows.raise_for_status().json()['data']]
        expected = [digest([tenant, n]) for n in range(stages[tenant][2])]
        require(sorted(observed) == sorted(expected), 'unexpected recovered event set')
        outcomes[tenant].update(revoked_status=denied.status_code, recovered_events=len(observed))
    return dict(checkpoint_tenants=guarded, tenants=outcomes)


def check_saved_image(lab, tenant, sender, witness, tip, proof, image, pin, *, interrupted_at=None):
    """Run the offline CLI with public verification keys and the pre-loss pins."""
    from cyberengine.stage import write_private
    name, auditor, receipt, checkpoint = proof
    require(name == tenant, 'wrong image reviewer')
    manifest_path, producer, expected = sender
    with tempfile.TemporaryDirectory(dir=lab.root) as scratch:
        folder = Path(scratch)
        write_private(folder/'producer', producer.public_bytes_raw())
        write_private(folder/'witness', witness.public_bytes_raw())
        terminal = (['--final-tip', tip] if interrupted_at is None else
                    ['--interrupted-at', str(interrupted_at), '--intent-tip', tip])
        result = subprocess.run([
            sys.executable, '-m', 'scripts.inventory_review', lab.path, tenant,
            manifest_path, folder/'producer', receipt, auditor, *state_paths(lab.root, tenant),
            folder/'witness', '--expected', expected, '--checkpoint', checkpoint,
            '--capture-pins', lab.root/(tenant+'.captures'), *terminal,
            '--image', image, '--image-sha256', pin],
            capture_output=True, timeout=90)
        require(result.returncode == (0 if interrupted_at is None else 3), 'offline inventory image review failed')
        return json.loads(result.stdout, object_pairs_hook=unique_keys)


def crash_recovery(lab,call,senders,previous,witnesses,final_tips,read_signer,history,destinations):
    """Stop only the lab API after acknowledged writes. Check offline copies before restart."""
    cfg=load(lab.path)
    enabled=dict(enabled=True)
    require(call('harbor','custodian','hold',enabled)==dict(hold=True),'hold not set')
    # Capture the committed positions before interruption, separately from
    # the post-stop reconciliation and encrypted recovery checks below.
    proofs,continuity=lab.checkpoints(previous)
    from cyberengine.store import MAX_ARCHIVE
    saved = {}
    for proof in proofs:
        t = proof[0]
        image = lab.root/(t+'.before-loss')
        head = snapshot(cfg, t, image)
        saved[t] = proof, image, sha256(read_file(image, MAX_ARCHIVE)).hexdigest(), head
    require(set(saved) == set(TENANTS) and len(proofs) == 2, 'incomplete inventory copies')
    history.confirm('before_archive')
    anchor_pins, publication = {}, {}
    for t in TENANTS:
        _, image, pin, head = saved[t]
        inputs = (t, cfg, image, pin, head, read_signer, RESTARTS, senders[t],
                  [lab.root/t/f'{i}.tag' for i in range(ROUNDS)], history.records(t))
        publication[t] = stream_archive.publication_drill(*inputs)
        _, journal, pins = state_paths(lab.root, t)
        anchor_pins[t] = stream_archive.retain(*destinations, *inputs,
                                               delivery=(journal, pins, witnesses[t], final_tips[t]))
    history.confirm('after_archive')
    read_key = read_signer.public_key()
    lab.interrupt_engine()
    recovered={}
    comparisons={}
    histories={}
    retained_reads={}
    source_edits=0
    for tenant in TENANTS:
        auditor=Ed25519PrivateKey.generate()
        checkpoint=seal(cfg,tenant,auditor)
        result=review_inventory(cfg,tenant,senders[tenant],checkpoint,auditor.public_key(),
                                digest(checkpoint),state_paths(lab.root,tenant),witnesses[tenant],
                                captures=lab.root/(tenant+'.captures'))
        require(result['matched_receipts']==ROUNDS and result['matched_events']==SIZE*ROUNDS and result['matched_batches']==ROUNDS,
                'collector history mismatch')
        histories[tenant]=result
        proof, image, pin, before = saved[tenant]
        require(before == checkpoint['body']['head'], 'ledger moved after inventory copy')
        comparison = check_saved_image(lab, tenant, senders[tenant], witnesses[tenant],
                                       final_tips[tenant], proof, image, pin)
        expected = dict(result, final_tip_matched=True, reviewer_signed=True, image_verified=True,
                        pending_operations=0, promoted=False)
        require(canonical(comparison) == canonical(expected), 'inventory recovery disagreement')
        comparisons[tenant] = comparison
        archive=lab.root/(tenant+'.backup')
        directory=lab.root/(tenant+'-quarantine')
        head=snapshot(cfg,tenant,archive)
        result=recover(cfg,tenant,archive,head,directory)
        require(result['policy_matches'] and result['event']==SIZE*ROUNDS,'recovery count or scope')
        recovered[tenant]=result['event']
        with closing(sqlite3.connect(directory/'recovered.db')) as db:
            db.execute('BEGIN')
            require(verify(db,cfg,tenant)==head,'recovered head')
            retained_reads[tenant] = recovered_reads(db, tenant, read_key, RESTARTS, history.records(tenant))
            db.rollback()
            for sql,reason in [
                ('DELETE FROM event WHERE rowid=(SELECT min(rowid) FROM event)','missing unretired event'),
                ("UPDATE health SET dropped=dropped+1 WHERE source='inventory'",'source health integrity'),
                ("UPDATE health SET until=beat+3600 WHERE source='inventory'",'source health integrity'),
                ("DELETE FROM health WHERE source='inventory'",'source health integrity'),
                ("INSERT OR REPLACE INTO flags VALUES('hold',?)",'hold history mismatch')]:
                args=(int(tenant!='harbor'),) if '?' in sql else ()
                require(db.execute(sql,args).rowcount==1,'quarantine change')
                try:
                    verify(db,cfg,tenant)
                except ValueError as exc:
                    require(str(exc)==reason,'unexpected integrity failure')
                    if reason=='source health integrity':
                        source_edits+=1
                else:
                    raise RuntimeError('quarantine change not detected')
                finally:
                    db.rollback()
            require(verify(db,cfg,tenant)==head,'quarantine rollback')
    stale_exit=lab.reject_restart(previous)
    reviewer_exit=lab.reject_changed_reviewer(proofs)
    history.confirm('before_recovery_start')
    checked=lab.engine(proofs)
    history.confirm('after_recovery_start')
    unchanged=dict(pruned=0,retained_case_evidence=True)
    call('harbor','custodian','expire',enabled,409)
    require(call('summit','custodian','expire',enabled)==unchanged,'hold crossed tenants')
    call('harbor','custodian','hold',dict(enabled=False),403,'summit')
    call('harbor','custodian','expire',enabled,409)
    require(call('harbor','custodian','hold',dict(enabled=False))==dict(hold=False),'hold release')
    require(call('harbor','custodian','expire',enabled)==unchanged,'premature retirement')
    return dict(termination='after_ack',continuity=continuity,checkpoint_tenants=checked,stale_exit=stale_exit,reviewer_exit=reviewer_exit,sender_history=histories,pre_loss_images=comparisons,recovered=recovered,offline_deletions_rejected=2,
                publication=publication, anchor_pins=anchor_pins, retained_reads=retained_reads, source_edits_rejected=source_edits,hold_edits_rejected=2,hold_denials=2,peer_expiry='no_pruning',
                cross_tenant_release=403,authorized_release=True),proofs


def loaded_assessment(lab,call,tenant):
    """One signed, existing observation per recovered tenant. Do not time fixture creation."""
    control='access-policy'
    asset='app'
    ok=tenant=='harbor'
    plan=call(tenant,'owner','assessment-plan',dict(bindings=[dict(control=control,asset=asset)],
              interval_seconds=300,expires=now()+600))['enrollment']
    stamp=now()
    body=json.dumps(dict(tenant=tenant,enrollment=plan,control=control,asset=asset,observed_at=stamp,
                         report=dict(result=True) if ok else {})).encode()
    key=Ed25519PrivateKey.generate()
    with tempfile.TemporaryDirectory(dir=lab.root) as work:
        paths=[Path(work)/name for name in ('auth','export','signature','pin')]
        for path,data in zip(paths,[issue(lab.path,tenant,'identity').encode(),body,key.sign(body),
                                   key.public_key().public_bytes_raw()],strict=True):
            path.write_bytes(data)
            path.chmod(0o600)
        args=(tenant,plan,control,asset,*paths)
        with httpx.Client(base_url=lab.api,verify=ssl.create_default_context(cafile=str(lab.ca)),trust_env=False,timeout=5) as client:
            started=time.monotonic()
            result=deliver(client,*args)
            elapsed=round((time.monotonic()-started)*1000,2)
            require(result==dict(accepted=True,duplicate=False),'loaded intake')
            require(deliver(client,*args)==dict(accepted=False,duplicate=True),'loaded replay')
        deadline=time.monotonic()+30
        while True:
            status=call(tenant,'analyst','assessment-status')
            if status['results']:
                break
            require(time.monotonic()<deadline,'missing assessment')
            time.sleep(.5)
        row,=status['results']
        require(status['enrollment']==plan and row['control']==control and row['asset']==asset and
                row['result']==('pass' if ok else 'unknown') and row['reason']=='reported'
                and row['observed_at']==stamp and bool(row['incident'])!=ok,'unexpected assessment')
        call(tenant,'owner','assessment-command',dict(command='revoke',enrollment=plan))
        call(tenant,'identity','assessment-grant',status=403)
        require(call(tenant,'custodian','audit')['head'],'assessment ledger')
        return dict(signed_delivery_ms=elapsed,replay='duplicate',result=row['result'],
                    review_case=bool(row['incident']),revoked_grant=403)


def loaded_metrics(lab,tokens,previous):
    """Exercise concurrent authenticated reads after distinct tenant assessments."""
    cfg=load(lab.path)
    started=now()
    jobs=[]
    heads={}
    expected_counts={}
    for tenant in TENANTS:
        # Only the unknown result creates an assessment event for review.
        kinds={'inventory':SIZE*ROUNDS}
        if tenant=='summit':
            kinds['assessment_gap']=1
        with txn(cfg,tenant,False) as db:
            require(dict(db.execute('SELECT kind,count(*) FROM event GROUP BY kind'))==kinds,
                    'unexpected post-assessment events')
        expected_counts[tenant]=sum(kinds.values())
        retired=issue(lab.path,tenant,'analyst')
        url=lab.api+'/v1/'+tenant
        denied=lab.client.post(url+'/logout',headers={'Authorization':'Bearer '+retired},json={})
        require(denied.status_code==200,'revoke metrics session')
        heads[tenant]=metric_evidence.position(cfg,tenant)
        peer=next(t for t in TENANTS if t!=tenant)
        jobs.extend([(tenant,retired,401),(tenant,tokens[peer,'analyst'],403)])
    denials=jobs.copy()
    for _ in range(8):
        jobs.extend((tenant,tokens[tenant,'analyst'],200) for tenant in TENANTS)

    def request(job):
        t,token,status=job
        if status==200:
            data,sample=metric_evidence.measure(lab.client,lab.api,t,token)
            require(data['events']==expected_counts[t] and data['by_state']==({'open':1} if t=='summit' else {}),
                    'metrics crossed tenants')
            return sample
        reply=lab.client.get(lab.api+'/v1/'+t+'/metrics',
                             headers={'Authorization':'Bearer '+token},timeout=30)
        require(reply.status_code==status,'loaded metrics access')
        require('audit_tag' not in reply.json() and 'data' not in reply.json(),'denial leaked data')
        return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        reads=[r for r in pool.map(request,jobs) if r]
    checked=metric_evidence.reconcile(cfg,heads,reads,8)
    # Interrupt only the disposable API after every response was received.
    proofs,continuity=lab.checkpoints(previous)
    lab.interrupt_engine()
    stale=lab.reject_restart(previous)
    checked_tenants=lab.engine(proofs)
    cfg=load(lab.path)
    recovered=metric_evidence.reconcile(cfg,heads,reads,8)
    require(recovered==checked,'lost acknowledged receipts')
    for job in denials:
        request(job)
    require(now()<started+600,'retired token expired during recovery')
    fresh=[request((t,tokens[t,'analyst'],200)) for t in TENANTS]
    extended=metric_evidence.reconcile(cfg,heads,reads+fresh,9)
    restart=dict(termination='after_ack',continuity=continuity,checkpoint_tenants=checked_tenants,
                 stale_exit=stale,verified_receipts=recovered,verified_with_new=extended,
                 revoked_denials=2,cross_tenant_denials=2)
    return dict(after_restart=restart,verified_receipts=checked,revoked_denials=2,cross_tenant_denials=2,
                concurrency=8,max_ms=round(max(r[3] for r in reads),2))


def exercise(lab, archive):
    lab.engine()
    tokens = {(tenant,role): issue(lab.path,tenant,role) for tenant in TENANTS
              for role in ('inventory','analyst','custodian','owner','identity')}
    def call(tenant,role,op,data=None,status=200,identity=None):
        token = tokens[identity or tenant,role]
        response = lab.client.request('GET' if data is None else 'POST',
            f'{lab.api}/v1/{tenant}/{op}',headers={'Authorization':'Bearer '+token},json=data)
        require(response.status_code==status,'status '+str(response.status_code))
        if status==200:
            answer = response.json()
            require(answer['tenant']==tenant and answer['audit_tag'],'receipt')
            return answer['data']

    def batch(t,n):
        at = now()
        return [dict(schema_version='1.0',uid=digest([t,n,j]),asset='app',at=at,kind='inventory')
                for j in range(SIZE)]

    # Freeze each synthetic export and persist its signed batch digests before the first send.
    exports={t:[dict(events=batch(t,n)) for n in range(ROUNDS)] for t in TENANTS}
    senders={t:prepare(lab,t,exports[t]) for t in TENANTS}

    keys={t:Ed25519PrivateKey.generate() for t in TENANTS}

    def reopen(t, *, create=False, config=None):
        paths=state_paths(lab.root,t,create=create)
        return WitnessedOutbox(*paths,config if config is not None else load(lab.path),t,senders[t],keys[t],create=create,
                               captures=lab.root/(t+'.captures'))

    boxes={t:reopen(t,create=True) for t in TENANTS}
    deliveries={t:DeliveryOrigins(boxes[t]) for t in TENANTS}
    origin_checks={t:{} for t in TENANTS}
    verified={t:[] for t in TENANTS}
    calls = {t: [] for t in TENANTS}

    def publish(t,n):
        def submit(events):
            require(len(events) == SIZE, 'incomplete inventory batch')
            require(len(calls[t]) == n, 'out of order submission')
            sent = clock()
            response = submit_batch(lab.client, f'{lab.api}/v1/{t}/events', tokens[t,'inventory'], events)
            calls[t].append([sent, clock()])
            return response
        deliver_capture(boxes[t], n, staged[t][n].result(timeout=30), submit, origins=deliveries[t])

    timings = {t:[] for t in TENANTS}
    restart_rows=[]
    guarded=[]
    previous=None
    renewal=None
    rejected=0
    resumed_ledgers=0
    pauses = []
    phases = []
    replays = []
    supervisor = Ed25519PrivateKey.generate()
    preparations = []
    notifications = []
    startup_checks = []
    trials = {}
    imports = {}
    refusals = {}
    read_signer = Ed25519PrivateKey.generate()
    history = ReadHistory()
    release_checks = []
    handoffs = 0
    origin = time.monotonic_ns()

    def clock():
        return (time.monotonic_ns()-origin)//1000

    with (capture_windows(boxes.copy(),exports,INTERVAL_MS*1000,clock) as staged,
          ThreadPoolExecutor(max_workers=2) as pool):
        n = 0
        for end in (*RESTARTS, ROUNDS):
            if n in RESTARTS:
                paused = clock()
                challenge, stamps = stream_restart.prepared(lab, started, origin)
                require(stamps[-1] <= paused, 'late standby')
                preparations.append(stamps)
                challenges = {}
                for role, began in trials.items():
                    challenges[role], imports[role] = stream_restart.prepared(lab, began, origin, role)
                    require(imports[role][-1] <= paused, 'late refusal process')
                require(len({challenge, *challenges.values()}) == 1+len(trials), 'reused challenge')
                boundary = pause_senders(boxes, n)
                origins = {}
                for t, box in boxes.items():
                    # Use only the original producer futures. A replacement before
                    # the pause must never become the new trusted file identity.
                    captured = [slot.result(timeout=30) for slot in staged[t][:box.capture_floor]]
                    origins[t] = box.confirm_origins(boundary[t], captured)
                    origin_checks[t][f'pause_{n}'] = deliveries[t].confirm(boundary[t])
                boxes.clear()
                stopped_cfg = dict(lab.cfg)
                if previous:
                    stopped_cfg['checkpoint_reviewers'] = lab.review_policy
                config, unchanged = freeze_sender_scope(lab, stopped_cfg)
                tails, matches = {}, {}

                # The stale trial reads the predecessor during joint review.
                # The changed-reviewer trial still waits for both new signatures.
                def refuse(role, proofs):
                    code, reason = stream_restart.reject(
                        lab, proofs, supervisor, challenges[role], boundary, role)
                    refusals[role] = dict(imports_us=imports[role], reason=reason)
                    return code

                shutdown = closed = drained = continuity = stale_exit = reviewed_from = signed = None
                reviewer_exit = launch = None
                stopped = clock()

                def drain():
                    nonlocal shutdown, closed
                    shutdown = lab.stop('engine')
                    closed = clock()
                    unchanged()

                def review():
                    nonlocal reviewer_exit, launch, previous, renewal
                    nonlocal drained, continuity, stale_exit, reviewed_from, signed
                    unchanged()
                    drained = clock()
                    if previous:
                        # Both replay workers can be parked at the gate. Never
                        # enqueue its prerequisite behind those same workers.
                        with ThreadPoolExecutor(max_workers=1) as refusal_pool:
                            previous, continuity, stale_exit, reviewed_from, renewal = renew_after_refusal(
                                refusal_pool, lab, previous, refuse, clock)
                    else:
                        reviewed_from = drained
                        previous, continuity = lab.checkpoints(None)
                    unchanged()
                    lab.cfg['require_restart_checkpoints'] = True
                    signed = clock()
                    if stale_exit:
                        # Prove both original signatures and current ledger positions
                        # are valid immediately before changing just one reviewer.
                        from cyberengine.checkpoints import screen_restart
                        screen_restart(config, previous)
                    reviewer_exit = lab.reject_changed_reviewer(
                        previous, reject=lambda proofs: refuse('reviewer', proofs)) if stale_exit else None
                    require(stopped_config(lab, stopped_cfg) == config, 'changed replay configuration')
                    proofs = {proof[0]: proof for proof in previous}
                    require(set(proofs) == set(TENANTS) and len(previous) == len(TENANTS),
                            'incomplete restart proofs')

                    def reconcile(t, box):
                        tags = read_tags([box.box.folder/f'{i}.tag' for i in range(n)])
                        tails[t], rebuilt = verified_prefix(config, t, proofs[t], box.box.entries[:n], tags)
                        matches[t] = dict(receipts=len(tags), original_deliveries=origins[t], rebuilt=rebuilt,
                                          events=sum(row[0] for row in box.box.entries[:n]))

                    launch = clock() if stale_exit else signed
                    return launch, reconcile

                # Only the live validation requests share this turn. Capture and
                # normal publishing remain independent for the two tenants.
                turn = Lock()
                reads, windows, steps = {}, {}, {}
                guards, ledgers, verified_reads = {}, {}, {}

                def validate(t):
                    with turn:
                        start = clock()
                        tail = tails[t]
                        params = {'offset': str(tail['seq']-1)}
                        response = lab.client.get(f'{lab.api}/v1/{t}/audit', params=params,
                            headers={'Authorization':'Bearer '+tokens[t,'custodian']})
                        require(response.status_code == 200, 'restart audit read failed')
                        reply = json.loads(response.content, object_pairs_hook=unique_keys)
                        require(set(reply) == {'tenant','data','audit_tag'} and reply['tenant'] == t,
                                'wrong restart response')
                        match_live_tail(tail, reply['data'])
                        matches[t]['live_tail'] = True
                        reads[t] = [(reply['audit_tag'], digest([params, None, reply['data']]))]
                        steps[t] = dict(audit=clock())
                        for attempt in range(2):
                            if attempt:
                                invalid = [batch(t,-1)[0],batch(t,0)[0]]
                                call(t,'inventory','events',dict(events=invalid),409)
                                steps[t]['rejection'] = clock()
                            data, sample = metric_evidence.measure(lab.client, lab.api, t, tokens[t,'analyst'])
                            require(data['events'] == n*SIZE, 'wrong event count during restart')
                            reads[t].append((sample[1], sample[2]))
                            steps[t]['after' if attempt else 'before'] = clock()
                        windows[t] = [start, steps[t]['after']]

                        guards[t] = watch_reads(observers, config, t, tail, reads[t])
                    # A full replay on this tenant can overlap the peer's
                    # HTTPS checks. No shared SQLite transaction or sender.
                    begin = clock()
                    verified_reads[t] = verify_restart_reads(config, t, tail, reads[t])
                    guards[t]()
                    ledgers[t] = [begin, clock()]

                def authorize(observed, restored):
                    def finalize():
                        for t in TENANTS:
                            guards[t]()
                        confirm(observed)
                        history.publish(lab.root, read_signer, n, tails, reads)

                    def recheck():
                        confirm(observed)
                        history.check()
                        for t in TENANTS:
                            guards[t]()

                    decision = review_through_release(restored, staged, observed, n, clock, finalize,
                                                      recheck=recheck)
                    release_checks.append(dict(live_us=windows, completed_us=steps, ledger_us=ledgers,
                                               guarded_passes=1+len(decision['extensions_us']),
                                               verified_reads=verified_reads, **decision))

                def activate():
                    nonlocal confirm
                    checked, confirm, marks = stream_restart.activate(
                        lab, previous, supervisor, challenge, n, boundary)
                    dispatched, notified, rechecked = [(stamp-origin)//1000 for stamp in marks]
                    notifications.append(notified)
                    startup_checks.append(dict(dispatched_us=dispatched, rechecked_us=rechecked))
                    return checked

                confirm = None
                with ExitStack() as observers:
                    boxes, checked, ready, replay = restart_senders(
                        pool, boundary, n, lambda t: reopen(t, config=config), activate, validate, clock,
                        review=review, confirm=authorize, drain=drain)
                marks = startup_checks[-1]
                require(launch < marks['dispatched_us'] < notifications[-1] < marks['rechecked_us'] < ready,
                        'invalid listener timing')
                handoffs += 1
                replays.append(replay)
                guarded.append(dict(matched_prefix=matches, shutdown=shutdown, checkpoint_tenants=checked, stale_exit=stale_exit,
                                    reviewer_exit=reviewer_exit, continuity=continuity))
                for t in TENANTS:
                    verified[t].append(boxes[t].sequence)
                    resumed_ledgers+=1
                    rejected+=1
                restart_rows.append(n*SIZE)
                resumed = clock()
                pauses.append([paused, resumed])
                phases.append(dict(pinning=stopped-paused, shutdown=closed-stopped, file_join=drained-closed,
                                   stale_refusal=reviewed_from-drained,
                                   signing=signed-reviewed_from, reviewer_refusal=launch-signed,
                                   startup=ready-launch, validation=resumed-ready))
            if end in RESTARTS:
                started = stream_restart.prepare(lab)
                if previous:
                    trials = {role: stream_restart.prepare(lab, role) for role in stream_restart.REFUSALS}
            window = publish_window(pool, publish, n, end, clock, INTERVAL_MS*1000, staged)
            for t in TENANTS:
                timings[t].extend(window[t])
            n = end
            finish_window(timings, n, clock, time.sleep)
    elapsed = clock()
    captures = {}
    for t in TENANTS:
        captures[t] = []
        for i, slot in enumerate(staged[t]):
            stamp = slot.result()
            boxes[t].confirm_capture(i, stamp)
            captures[t].append(stamp.at)
    for t in TENANTS:
        require(boxes[t].position[0]==ROUNDS,'incomplete outbox')
        cut = boxes[t].restart_boundary()
        origin_checks[t]['before_reopen'] = deliveries[t].confirm(cut)
        checked=reopen(t)
        checked.confirm_restart(cut)
        origin_checks[t]['reopened'] = deliveries[t].confirm(checked.restart_boundary())
        require(checked.position == boxes[t].position, 'final witness mismatch')
        verified[t].append(checked.sequence)
    witnesses = {t:key.public_key() for t,key in keys.items()}
    final_tips = {t:boxes[t].tip for t in TENANTS}
    recovery,proofs = crash_recovery(lab,call,senders,previous,witnesses,final_tips,
                                   read_signer,history,archive)
    for t in TENANTS:
        other = next(x for x in TENANTS if x!=t)
        call(t,'inventory','events',dict(events=batch(other,-1)),403,other)
        expected = {row['uid'] for n in range(ROUNDS) for row in batch(t,n)}
        observed = []
        for offset in range(0,len(expected),200):
            observed.extend(row['uid'] for row in call(t,'analyst','timeline?offset='+str(offset)))
        require(len(observed)==len(expected) and set(observed)==expected,'timeline mismatch')
        require(call(t,'analyst','metrics')['events']==len(expected),'unexpected event')
        require(call(t,'custodian','audit')['head'],'audit integrity')
    assessed={t:loaded_assessment(lab,call,t) for t in TENANTS}
    metrics = loaded_metrics(lab,tokens,proofs)
    history.confirm('closing')
    for t in TENANTS:
        cut = boxes[t].restart_boundary()
        boxes[t].confirm_origins(cut, [slot.result() for slot in staged[t]])
        origin_checks[t]['closing'] = deliveries[t].confirm(cut)
    return dict(read_file_checks=history.evidence,loaded_metrics=metrics,loaded_assessments=assessed,crash_recovery=recovery,tenants=2,scope='isolated synthetic API',batch_size=SIZE,**pacing_summary(timings,pauses,elapsed,phases,replays),
        witness=dict(verified_records=verified, delivery_origins=origin_checks, independent_custody=False,
                     original_captures={t:len(times) for t,times in captures.items()}),
        delivery_phases=delivery_phases(timings, calls),
        capture=capture_summary(captures,timings,pauses),rows_per_tenant=SIZE*ROUNDS,
        refusal_checks=refusals, planned_imports_us=preparations, listener_notified_us=notifications,
        startup_checks=startup_checks, renewal=renewal,
        signed_handoffs=handoffs, release_checks=release_checks,
        guarded_restarts=guarded,clean_restarts=len(restart_rows),restart_rows_per_tenant=restart_rows,
        missing_or_extra_rows=0,
        restart_ledger_checks=resumed_ledgers,rejected_mixed_batches=rejected,tenant_denials=2,verified_ledgers=2)


def supervise(original, data, trust, sender):
    """Keep the active API, senders and read signing key inside this worker."""
    lab = Lab(original)
    try:
        result = exercise(lab, (data, trust))
    finally:
        lab.close()
    # Transmit trusted digests separately. No pins enter the public summary.
    pins = result['crash_recovery'].pop('anchor_pins')
    sender.send_bytes(b''.join(bytes.fromhex(pins[t]) for t in TENANTS))
    sender.send_bytes(bytes.fromhex(save(trust/'completed.receipt', result)))
    sender.close()
    # Unwind no further Python frames. The parent checks this specific exit
    # and removes the entire working directory before starting either reviewer.
    os._exit(75)


def after_supervisor():
    from multiprocessing import get_context
    from scripts.provider_image import document

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        data, trust = root/'copies', root/'pins'
        for folder in (data, trust):
            folder.mkdir(mode=0o700)
        with tempfile.TemporaryDirectory(dir=root) as original:
            context = get_context('spawn')
            receiver, sender = context.Pipe(duplex=False)
            worker = context.Process(target=supervise, args=(Path(original),data,trust,sender))
            worker.start()
            sender.close()
            worker.join()
            require(worker.exitcode == 75, 'incomplete stream supervisor')
            worker.close()
            with receiver:
                raw = receiver.recv_bytes(32*len(TENANTS))
                require(len(raw) == 32*len(TENANTS), 'incomplete trust pins')
                pins = {t:raw[i*32:i*32+32].hex() for i,t in enumerate(TENANTS)}
                result_pin = receiver.recv_bytes(32).hex()
        require(not Path(original).exists(), 'live files survived')
        result = document(trust/'completed.receipt', 1024*1024)
        require(digest(result) == result_pin, 'changed supervisor report')
        checked = {}
        for t in TENANTS:
            def run(expected_pin):
                return subprocess.run([sys.executable, '-m', 'scripts.stream_archive', data, trust, t,
                                       '--anchor-pin', expected_pin], capture_output=True, timeout=60)

            # Withhold the tenant anchor, then substitute a valid peer receipt.
            # Restore each original before the positive review.
            peer = next(other for other in TENANTS if other != t)
            name = f'{RESTARTS[0]}.receipt'
            rejected = []
            for label, path, other in [('missing_anchor', trust/t/'anchor.pin', None),
                                      ('peer_receipt', data/t/name, data/peer/name),
                                      ('peer_manifest', data/t/'manifest.receipt', data/peer/'manifest.receipt')]:
                saved = root/'withheld'
                path.rename(saved)
                try:
                    if other:
                        from cyberengine.store import _write_staged
                        _write_staged(path, read_file(other,stream_archive.MAX_MANIFEST))
                    refused = run(pins[t])
                    require(refused.returncode == 2 and not refused.stdout and
                            refused.stderr.startswith(b'Review blocked.'), 'unexpected archive refusal')
                    rejected.append(label)
                finally:
                    saved.replace(path)
            refused = run(pins[peer])
            require(refused.returncode == 2 and not refused.stdout and
                    refused.stderr.startswith(b'Review blocked.'), 'wrong anchor pin accepted')
            rejected.append('peer_anchor')
            response = run(pins[t])
            require(response.returncode == 0, 'offline supervisor review failed')
            actual = json.loads(response.stdout, object_pairs_hook=unique_keys)
            expected = dict(tenant=t, events=SIZE*ROUNDS, windows=result['crash_recovery']['retained_reads'][t],
                            rebuilt=dict(batches=ROUNDS, events=SIZE*ROUNDS, receipts=ROUNDS),
                            delivery=dict(signed_records=2*ROUNDS+1, verified_captures=ROUNDS, final_tip_matched=True),
                            rechecked_files=6+len(RESTARTS), promoted=False,
                            resume_authorized=False, independent_custody=False)
            require(canonical(actual) == canonical(expected), 'different offline read history')
            inputs = (data, trust, t, RESTARTS, pins[t])
            handoff = review_journal.drill(root, 'stream', inputs, actual)
            checked[t] = dict(actual, rejected=rejected, handoff=handoff)
        result['crash_recovery']['supervisor'] = dict(exit_code=75, original_removed=True, tenants=checked)
        return result


if __name__=='__main__':
    os.umask(0o077)
    os.environ.setdefault('SVC',str(Path.cwd()))
    result = after_supervisor()
    result['lost_replies'] = run_lost_replies()
    with tempfile.TemporaryDirectory() as d:
        lab = Lab(Path(d))
        try:
            result['provisional_senders'] = provisional_drill(lab)
        finally:
            lab.close()
    for name, partial in [('interrupted_senders', False), ('partial_senders', True)]:
        with tempfile.TemporaryDirectory() as d:
            lab = Lab(Path(d))
            try:
                result[name] = interruption_drill(lab, partial=partial)
            finally:
                lab.close()
    print(json.dumps(result,sort_keys=True,indent=2))
