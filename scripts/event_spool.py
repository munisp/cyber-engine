"""Bounded single-writer inventory outbox for the two disposable staging tenants."""
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
import json
import os
import re
import stat
from threading import Event
from typing import NamedTuple

from pydantic_core import to_json

from cyberengine.relay import read_file
from cyberengine.private_files import directory_ids, revision
from cyberengine.store import canonical, digest
from cyberengine.types import Batch, Event as InventoryEvent, Strict
from legacy.defense import unique_keys
from scripts.anchor import save
from scripts.event_review import LIMIT, record_tag, scope


PURPOSE = 'cyber-engine/private-inventory-batch/v1'


# Event has only scalar values and ASCII identifiers. Keep the normalized
# field order identical to canonical(), including optional null fields.
_EVENT_FIELDS = tuple(sorted(InventoryEvent.model_fields))


def _request(batch):
    return dict(dropped=batch.dropped, events=[
        {name: event.__dict__[name] for name in _EVENT_FIELDS}
        for event in batch.events
    ])


class SavedBatch(Strict):
    purpose: str
    pin: str
    index: int
    request: Batch


class ReviewRequired(ValueError):
    """A send may already have committed. A missing response cannot authorize retry."""


def require(condition):
    if not condition:
        raise ValueError('unconfirmed inventory outbox')


def entries(cfg, tenant, sender):
    path, public, pin = sender
    packet = json.loads(read_file(path, 131072), object_pairs_hook=unique_keys)
    return verified_entries(cfg, tenant, packet, public, pin)


def verified_entries(cfg, tenant, packet, public, pin):
    """Validate the same frozen plan at capture and in an offline archive."""
    require(digest(packet) == pin and set(packet) == {'body', 'signature'})
    body = packet['body']
    public.verify(bytes.fromhex(packet['signature']), canonical(body).encode())
    rows = body['entries']
    require(body == dict(scope(cfg, tenant, 'inventory'), entries=rows)
            and type(rows) is list and 0 < len(rows) <= LIMIT)
    for count, ref in rows:
        require(type(count) is int and 1 <= count <= 200 and re.fullmatch('[0-9a-f]{64}', ref))
    require(len({ref for _, ref in rows}) == len(rows))
    return tuple((count, ref) for count, ref in rows)


def capture_message(manifest, index, ref):
    return canonical(dict(purpose='cyber-engine/inventory-capture/v1',
                          manifest=manifest, index=index, sha256=ref)).encode()


def verify_capture(pins, public, manifest, index, ref):
    signature = read_file(pins / f'{index}.seal', 64)
    require(len(signature) == 64)
    public.verify(signature, capture_message(manifest, index, ref))


def publish_capture(pins, key, manifest, index, ref):
    # A single final filename lets a concurrent sender enumerate the journal.
    # A partial signature blocks recovery. Only signal readiness after both syncs.
    signature = key.sign(capture_message(manifest, index, ref))
    path = pins / f'{index}.seal'
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
        stream.write(signature)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(pins, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


class Outbox:
    """The supervisor retains the expected manifest pin and acknowledged prefix."""
    def __init__(self, folder, cfg, tenant, sender, expected=None, *, captures=None, seals=None):
        self.seals = seals
        require(seals is None or captures is not None)
        self.entries = entries(cfg, tenant, sender)
        self.assets = frozenset(cfg["tenants"][tenant]["assets"])
        self.pin = sender[2]
        self.folder = folder
        meta = folder.lstat()
        require(stat.S_ISDIR(meta.st_mode) and not meta.st_mode & 0o077 and meta.st_uid == os.geteuid())
        marker = folder / 'manifest.pin'
        if expected is None:
            record_tag(marker, self.pin)
        require(read_file(marker, 64) == self.pin.encode())
        self.position = (0, self.pin)
        self._restore(self.position if expected is None else expected, captures)

    def checked(self, index, raw, *, saved=None):
        require(type(index) is int and 0 <= index < len(self.entries))
        batch = Batch.model_validate(raw)
        count = len(batch.events)
        require(count and not batch.dropped and all(e.kind == 'inventory' and e.asset in self.assets for e in batch.events))
        request = _request(batch)
        # Encode the normalized request once. It must be the same JSON in
        # both the API receipt and the saved envelope, including defaults.
        encoded = to_json(request)
        result = canonical(dict(accepted=count, dropped=0)).encode()
        ref = sha256(b'[{},' + encoded + b',' + result + b']').hexdigest()
        require(self.entries[index] == (count, ref))
        if saved is not None:
            header = canonical(dict(index=index, pin=self.pin, purpose=PURPOSE))
            require(saved == header[:-1].encode() + b',"request":' + encoded + b'}')
        return request

    def capture(self, index, batch):
        request = self.checked(index, batch)
        return save(self.folder / f'{index}.batch', dict(purpose=PURPOSE, pin=self.pin, index=index, request=request))

    def _snapshot(self, index, captures):
        raw = read_file(self.folder / f'{index}.batch', 1_048_576)
        require(captures is not None or self.seals is None)
        if captures is not None:
            ref = sha256(raw).hexdigest()
            require(read_file(captures / 'manifest.pin', 64) == self.pin.encode())
            require(read_file(captures / f'{index}.pin', 64) == ref.encode())
        return raw

    def _validated(self, index, captures):
        raw = self._snapshot(index, captures)
        require(type(index) is int and 0 <= index < len(self.entries))
        # Decode and validate in one pass. The exact canonical comparison below
        # also rejects repeated keys, aliases and noncanonical encodings.
        item = SavedBatch.model_validate_json(raw)
        request = self.checked(index, item.request, saved=raw)
        if self.seals is not None:
            verify_capture(*self.seals, self.pin, index, sha256(raw).hexdigest())
        return raw, request['events']

    def read(self, index, *, captures=None):
        return self._validated(index, captures)[1]

    def claim(self, index):
        return digest([self.pin, index, self.entries[index], self.position])

    def reserve(self, index, *, captures=None, before_claim=None, confirm=None):
        require(self.position[0] == index)
        raw, events = self._validated(index, captures)
        if before_claim is not None:
            before_claim()
            # Reopen every file after the intent. Only identical bytes can
            # reuse the schema and manifest checks from this reservation.
            require(self.position[0] == index and self._snapshot(index, captures) == raw)
            if self.seals is not None:
                verify_capture(*self.seals, self.pin, index, sha256(raw).hexdigest())
        if confirm is not None:
            confirm()
        if os.path.lexists(self.folder / f'{index}.tag'):
            raise ReviewRequired('unexpected receipt')
        try:
            record_tag(self.folder / f'{index}.claim', self.claim(index))
        except FileExistsError as exc:
            raise ReviewRequired('reserved inventory delivery') from exc
        return events

    def record(self, index, tag):
        require(type(index) is int and self.position[0] == index and 0 <= index < len(self.entries))
        require(type(tag) is str and re.fullmatch('[0-9a-f]{64}', tag))
        claim = self.claim(index)
        require(read_file(self.folder / f'{index}.claim', 64) == claim.encode())
        path = self.folder / f'{index}.tag'
        record_tag(path, tag)
        self.position = (index+1, digest([claim, tag]))
        return path

    def _restore(self, expected, captures):
        """Accept exactly the witnessed prefix. Never infer progress from filenames."""
        count, tip = expected
        require(self.position == (0, self.pin) and type(count) is int and 0 <= count <= len(self.entries))
        for i in range(count):
            self.read(i, captures=captures)
            claim = self.claim(i)
            require(read_file(self.folder / f'{i}.claim', 64) == claim.encode())
            tag = read_file(self.folder / f'{i}.tag', 64).decode('ascii')
            self.position = (i+1, digest([claim, tag]))
        require(self.position[1] == tip)
        for i in range(count, len(self.entries)):
            if any(os.path.lexists(self.folder / f'{i}.{suffix}') for suffix in ('claim','tag')):
                raise ReviewRequired('unconfirmed inventory delivery')


class CaptureStamp(NamedTuple):
    """Kept only by the running supervisor, never taken from a recovered sender."""
    at: int
    identity: tuple


@contextmanager
def capture_windows(boxes, exports, interval_us, clock):
    """Keep staging at the original pace while the API and its readers are offline."""
    stop = Event()
    ready = {t: [Future() for _ in rows] for t, rows in exports.items()}

    def stage(tenant, box):
        try:
            for i, batch in enumerate(exports[tenant]):
                while (delay := i*interval_us-clock()) > 0:
                    if stop.wait(delay / 1_000_000):
                        return
                if stop.is_set():
                    return
                identity = box.capture(i, batch)
                at = clock()
                if isinstance(box, WitnessedOutbox) and box.captures is not None:
                    require(identity is not None)
                    at = CaptureStamp(at, identity)
                ready[tenant][i].set_result(at)
        except BaseException as exc:
            for slot in ready[tenant]:
                if not slot.done():
                    slot.set_exception(exc)
            raise

    with ThreadPoolExecutor(max_workers=len(boxes)) as pool:
        jobs = [pool.submit(stage, t, box) for t, box in boxes.items()]
        try:
            yield ready
            for job in jobs:
                job.result()
        finally:
            stop.set()


WITNESS = 'cyber-engine/inventory-witness/v1'


def prefix_revisions(manifest, directories, n, floor):
    folder, journal_dir, pin_dir, capture_dir = directories
    # Avoid constructing thousands of temporary Path objects on each pass.
    # Every call still obtains fresh no-follow metadata for every file.
    data, captures, pins, journal = map(str, (folder, capture_dir, pin_dir, journal_dir))
    paths = [manifest, folder/'manifest.pin', capture_dir/'manifest.pin']
    for i in range(floor):
        paths.extend((f'{data}/{i}.batch', f'{captures}/{i}.pin', f'{pins}/{i}.seal'))
    for i in range(n):
        paths.extend((f'{data}/{i}.claim', f'{data}/{i}.tag'))
    for i in range(2*n+1):
        paths.extend((f'{journal}/{i}.witness', f'{pins}/{i}.pin'))
    return tuple(revision(path) for path in paths)


def prefix_digest(boundary):
    return digest(['cyber-engine/stopped-prefix/v1', boundary])


class DeliveryOrigins:
    """Supervisor memory only. Never rebuild this record from a recovered prefix."""
    def __init__(self, box):
        require(box.created_here and box.sequence == 1 and box.capture_floor == 0)
        tenant, pin, tip, position, floor, owners, files = box.restart_boundary()
        require(len(files) == 5 and position == (0, pin))
        self.scope = tenant, pin, tuple(owners)
        self.markers = files[:3]
        self.journal = list(files[3:])
        self.deliveries = []
        self.tip = tip
        self.position = position

    def ready(self, box, index):
        require((box.tenant, box.pin, tuple(box.identities)) == self.scope)
        require(index == len(self.deliveries) // 2 and self.position == box.position
                and self.tip == box.tip and len(self.journal) == 2*box.sequence)

    def completed(self, box, index):
        # Keep the claim, intent and provisional tag revisions from the
        # original reservation. Do not resample those files as new anchors.
        _, intent, claim = box.reservation
        _, _, tag = box.provisional_tag
        require(box.position[0] == index+1 and box.sequence == 2*index+3 and not box.pending)
        number = box.sequence-1
        witness, pin = box.journal/f'{number}.witness', box.pins/f'{number}.pin'
        pair = revision(witness), revision(pin)
        require(sha256(read_file(witness, 2048)).hexdigest() == box.tip
                and read_file(pin, 64) == box.tip.encode()
                and pair == (revision(witness), revision(pin)))
        self.deliveries.extend((claim, tag))
        self.journal.extend((*intent, *pair))
        self.tip, self.position = box.tip, box.position

    def confirm(self, boundary):
        tenant, pin, tip, position, floor, owners, files = boundary
        require((tenant, pin, tuple(owners)) == self.scope and position == self.position
                and tip == self.tip and type(floor) is int and floor >= position[0])
        # The producer checks the intervening capture triples independently.
        start = 3 + floor*3
        end = start + len(self.deliveries)
        require(files[:3] == self.markers and files[start:end] == tuple(self.deliveries)
                and files[end:] == tuple(self.journal))
        return dict(batches=position[0], delivery_files=len(self.deliveries),
                    journal_files=len(self.journal), manifest_files=len(self.markers))


class WitnessedOutbox:
    """One sender, separate trusted pin directory and externally retained signing key.

    Each numbered signature is published before its pin. An unmatched pair
    stops recovery. A signed intent must precede any attempt to send.
    """
    def __init__(self, folder, journal, pins, cfg, tenant, sender, key, *, create=False, captures=None):
        self.created_here = create
        self.journal, self.pins, self.key = journal, pins, key
        self.tenant = tenant
        self.manifest = sender[0]
        self.pin = sender[2]
        self.sequence = 0
        self.tip = self.pin
        self.position = (0, self.pin)
        self.pending = False
        self.reservation = None
        self.provisional_tag = None
        self.capture_floor = 0
        require(key.public_key().public_bytes_raw() != sender[1].public_bytes_raw())
        self.captures = captures
        self.seals = None if captures is None else (pins, key.public_key())
        directories = (folder, journal, pins) + (() if captures is None else (captures,))
        self.directories = directories
        self.manifest_revision = revision(self.manifest)
        self.identities = self._identities()
        locations = [p.resolve() for p in directories]
        require(len(set(locations)) == len(directories) and all(
            a not in b.parents for a in locations for b in locations))
        if create:
            require(all(not any(directory.iterdir()) for directory in directories))
            self.box = Outbox(folder, cfg, tenant, sender, captures=captures, seals=self.seals)
            if captures is not None:
                record_tag(captures / 'manifest.pin', self.pin)
            self._append('begin', self.position)
        else:
            if captures is not None:
                require(read_file(captures / 'manifest.pin', 64) == self.pin.encode())
            self._recover(folder, cfg, tenant, sender)
        require(self.identities == self._identities())
        require(revision(self.manifest) == self.manifest_revision)
        self.markers = self._markers()
        for path, _ in self.markers:
            require(read_file(path, 64) == self.pin.encode())
        require(self.markers == self._markers())

    def _identities(self):
        return directory_ids(self.directories)

    def _body(self, phase, position):
        body = dict(purpose=WITNESS, manifest=self.pin, previous=self.tip,
                    sequence=self.sequence, phase=phase, position=list(position))
        if self.captures is not None:
            body['capture_pins'] = True
            body['capture_seals'] = True
            body['capture_floor'] = self.capture_floor
        return body

    def _advance(self, phase, position, tip):
        self.pending = phase == 'intent'
        self.sequence += 1
        self.position, self.tip = position, tip

    def _observe_captures(self, phase, position):
        """Sign a lower bound, without waiting for a concurrent capture to finish."""
        # The next intent already passed a full read. Check any additional
        # contiguous, sealed batches before including them in the journal.
        count = max(self.capture_floor, position[0] + int(phase == 'intent'))
        while count < len(self.box.entries):
            try:
                meta = (self.pins / f'{count}.seal').lstat()
            except FileNotFoundError:
                break
            if stat.S_ISREG(meta.st_mode) and meta.st_size < 64:
                break
            self.box.read(count, captures=self.captures)
            count += 1
        self.capture_floor = count

    def _append(self, phase, position):
        require(self.identities == self._identities())
        if self.captures is not None and phase != 'begin':
            self._observe_captures(phase, position)
            require(self.identities == self._identities())
        if phase == 'receipt':
            # Scanning newly sealed captures can take time. Check again at
            # the signing boundary, after the scan and before publishing.
            self._confirm_files(self.position[0])
            path, tag, version = self.provisional_tag
            require(read_file(path, 64) == tag.encode() and revision(path) == version)
        body = self._body(phase, position)
        packet = dict(body=body, signature=self.key.sign(canonical(body).encode()).hex())
        # Exclusive creation fences a stale writer at the next sequence number.
        tip = save(self.journal / f'{self.sequence}.witness', packet)
        record_tag(self.pins / f'{self.sequence}.pin', tip)
        self._advance(phase, position, tip)

    def _recover(self, folder, cfg, tenant, sender):
        rows = entries(cfg, tenant, sender)
        names = {p.name for p in self.pins.iterdir()}
        if self.captures is not None:
            # Capture may continue during a delivery restart. Only the stopped
            # writer can require an exact inventory of the unsent tail.
            names -= {f'{i}.seal' for i in range(len(rows))}
        length = len(names)
        require(1 <= length <= 2*len(rows)+1)
        require(names == {f'{i}.pin' for i in range(length)})
        require({p.name for p in self.journal.iterdir()} == {f'{i}.witness' for i in range(length)})
        public = self.key.public_key()
        for i in range(length):
            raw = read_file(self.journal / f'{i}.witness', 2048)
            packet = json.loads(raw, object_pairs_hook=unique_keys)
            # The exact packet encoding is checked before advancing.
            tip = sha256(raw).hexdigest()
            require(read_file(self.pins / f'{i}.pin', 64) == tip.encode())
            phase = 'begin' if i == 0 else 'intent' if i % 2 else 'receipt'
            position = self.position
            if phase == 'receipt':
                n = position[0]
                tag = read_file(folder / f'{n}.tag', 64).decode('ascii')
                require(re.fullmatch('[0-9a-f]{64}', tag))
                claim = digest([self.pin, n, rows[n], position])
                position = (n+1, digest([claim, tag]))
            if self.captures is not None:
                floor = packet['body'].get('capture_floor')
                minimum = position[0] + int(phase == 'intent')
                require(type(floor) is int and max(self.capture_floor, minimum) <= floor <= len(rows))
                require(i != 0 or floor == 0)
                self.capture_floor = floor
            body = self._body(phase, position)
            signature = packet['signature']
            require(type(signature) is str and re.fullmatch('[0-9a-f]{128}', signature))
            message = canonical(body)
            require(raw == ('{"body":' + message + ',"signature":"' + signature + '"}').encode())
            public.verify(bytes.fromhex(signature), message.encode())
            self._advance(phase, position, tip)
        if self.pending:
            raise ReviewRequired('unresolved signed inventory intent')
        self.box = Outbox(folder, cfg, tenant, sender, self.position, captures=self.captures, seals=self.seals)

    def capture(self, index, batch):
        require(self.identities == self._identities())
        if self.captures is None:
            self.box.capture(index, batch)
            return
        require(type(index) is int and self.capture_floor <= index < len(self.box.entries))
        require(read_file(self.captures / 'manifest.pin', 64) == self.pin.encode())
        require(not os.path.lexists(self.captures / f'{index}.pin'))
        require(not os.path.lexists(self.pins / f'{index}.seal'))
        if index:
            previous = read_file(self.captures / f'{index-1}.pin', 64).decode('ascii')
            require(re.fullmatch('[0-9a-f]{64}', previous))
            verify_capture(*self.seals, self.pin, index-1, previous)
        ref = self.box.capture(index, batch)
        require(self.identities == self._identities())
        record_tag(self.captures / f'{index}.pin', ref)
        require(self.identities == self._identities())
        publish_capture(self.pins, self.key, self.pin, index, ref)

        return self.capture_identity(index)

    def capture_identity(self, index):
        """Bind one published batch to the original capture store and tenant."""
        require(self.captures is not None and type(index) is int and 0 <= index < len(self.box.entries))
        require(self.identities == self._identities())
        return (self.tenant, self.pin, index, tuple(self.identities),
                revision(self.box.folder / f'{index}.batch'),
                revision(self.captures / f'{index}.pin'), revision(self.pins / f'{index}.seal'))

    def confirm_capture(self, index, stamp):
        require(type(stamp) is CaptureStamp and self.capture_identity(index) == stamp.identity)

    def backlog_revisions(self, stop):
        """Compare unsent captures only. The signed restart boundary covers the prior files."""
        first = self.position[0]
        require(self.captures is not None and not self.pending and self.identities == self._identities())
        require(type(stop) is int and first <= stop <= len(self.box.entries))
        return tuple(revision(path) for i in range(first, stop)
                     for path in (self.box.folder/f'{i}.batch', self.captures/f'{i}.pin',
                                  self.pins/f'{i}.seal'))

    def restart_boundary(self):
        """Private, in-memory comparison for a planned stop with capture still running.

        Only the writer of new captures may continue. Never infer a position
        from local files or include a capture beyond the signed lower bound.
        """
        require(self.captures is not None and not self.pending)
        require(self.identities == self._identities())
        n = self.position[0]
        require(self.box.position == self.position and self.sequence == 2*n+1)
        require(n <= self.capture_floor <= len(self.box.entries))
        folder = self.box.folder
        # Do not fingerprint directory timestamps. An independent capture
        # legitimately adds batches, pins and signatures during this interval.
        require(set(os.listdir(self.journal)) ==
                {f'{i}.witness' for i in range(self.sequence)})
        require({name for name in os.listdir(folder) if name.endswith(('.claim','.tag'))} ==
                {f'{i}.{suffix}' for i in range(n) for suffix in ('claim','tag')})
        seals = {f'{i}.seal' for i in range(len(self.box.entries))}
        require(set(os.listdir(self.pins)) - seals ==
                {f'{i}.pin' for i in range(self.sequence)})

        files = prefix_revisions(self.manifest, self.directories, n, self.capture_floor)
        require(self.identities == self._identities())
        return self.tenant, self.pin, self.tip, self.position, self.capture_floor, self.identities, files

    def confirm_origins(self, boundary, stamps):
        """Join the stopped prefix to the live producer's original capture stamps."""
        tenant, pin, tip, position, floor, owners, files = boundary
        require((tenant, pin, tip, position, floor, owners) ==
                (self.tenant, self.pin, self.tip, self.position, self.capture_floor, self.identities))
        # prefix_revisions starts with three manifest files then one triple
        # per capture. Use that exact sample, including unsent signed captures.
        require(self.captures is not None and len(stamps) == floor >= position[0])
        for i, stamp in enumerate(stamps):
            start = 3 + 3*i
            require(type(stamp) is CaptureStamp and stamp.identity ==
                    (tenant, pin, i, tuple(owners), *files[start:start+3]))
        return position[0]

    def confirm_restart(self, expected):
        """Require the signed state and original files after reopening."""
        require(self.restart_boundary() == expected)
        # The constructor replays acknowledged batches. Recheck any additional
        # signed captures that had not yet been sent at the last receipt.
        for i in range(self.position[0], self.capture_floor):
            self.box.read(i, captures=self.captures)
        require(self.restart_boundary() == expected)

    def _capture_inventory(self, count):
        folder = self.box.folder
        confirmed = self.position[0]
        require(self.identities == self._identities())
        expected = {'manifest.pin'} | {f'{i}.pin' for i in range(count)}
        require({p.name for p in self.captures.iterdir()} == expected)
        require(read_file(self.captures / 'manifest.pin', 64) == self.pin.encode())
        files = {'manifest.pin'} | {f'{i}.batch' for i in range(count)}
        files.update(f'{i}.{kind}' for i in range(confirmed) for kind in ('claim','tag'))
        require({p.name for p in folder.iterdir()} == files)
        require(read_file(folder / 'manifest.pin', 64) == self.pin.encode())
        require({p.name for p in self.journal.iterdir()} ==
                {f'{i}.witness' for i in range(self.sequence)})
        require({p.name for p in self.pins.iterdir()} ==
                {f'{i}.pin' for i in range(self.sequence)} | {f'{i}.seal' for i in range(count)})

    def prefix_pin(self, *, stopped):
        """Bind the signed capture floor to local files, without granting permission to send."""
        require(type(stopped) is bool)
        boundary = self.restart_boundary()
        if stopped:
            # This handoff requires exclusive capture access. Refuse an extra
            # unsigned suffix as well as a missing file before any refill.
            self._capture_inventory(self.capture_floor)
        return prefix_digest(boundary)

    def check_prefix(self, expected, *, stopped):
        if self.prefix_pin(stopped=stopped) != expected:
            raise ReviewRequired('reviewed inventory prefix changed')

    def resume_capture(self, export, *, reviewed=None):
        """Recover a stopped writer from the original frozen export, without sending.

        Require a fresh, successfully recovered sender and exclusive capture
        access. All three stores must agree before appending anything.
        """
        require(self.captures is not None and not self.pending)
        require(type(export) is list and len(export) == len(self.box.entries))
        count = sum(1 for _ in self.captures.iterdir()) - 1
        confirmed = self.position[0]
        require(confirmed <= self.capture_floor <= count <= len(export))

        if reviewed is not None:
            require(count == self.capture_floor)
            self.check_prefix(reviewed, stopped=True)
        else:
            self._capture_inventory(count)
        for i, batch in enumerate(export):
            self.box.checked(i, batch)
            if i < count:
                self.box.read(i, captures=self.captures)
        if reviewed is not None:
            self.check_prefix(reviewed, stopped=True)
        else:
            self._capture_inventory(count)
        for i in range(count, len(export)):
            self.capture(i, export[i])
        if reviewed is not None:
            self.check_prefix(reviewed, stopped=False)
        return count

    def _markers(self):
        paths = [self.box.folder/'manifest.pin']
        if self.captures is not None:
            paths.append(self.captures/'manifest.pin')
        return tuple((path, revision(path)) for path in paths)

    def _delivery_files(self, index):
        """Pin only this delivery. A producer can publish subsequent captures."""
        require(self.identities == self._identities())
        require(revision(self.manifest) == self.manifest_revision and self._markers() == self.markers)
        paths = [self.box.folder/f'{index}.batch']
        if self.captures is not None:
            paths.extend((self.captures/f'{index}.pin', self.pins/f'{index}.seal'))
        return tuple(revision(path) for path in paths)

    def _intent_files(self, index):
        number = 2*index + 1
        require(self.pending and self.sequence == number+1 and self.position[0] == index)
        witness = self.journal/f'{number}.witness'
        pin = self.pins/f'{number}.pin'
        files = revision(witness), revision(pin)
        require(sha256(read_file(witness, 2048)).hexdigest() == self.tip)
        require(read_file(pin, 64) == self.tip.encode())
        require(files == (revision(witness), revision(pin)))
        return files

    def _confirm_files(self, index):
        require(self.pending and self.reservation is not None and type(index) is int)
        original, intent, claim = self.reservation
        require(self._intent_files(index) == intent and self._delivery_files(index) == original)
        path = self.box.folder/f'{index}.claim'
        expected = digest([self.pin, index, self.box.entries[index], self.position])
        require(read_file(path, 64) == expected.encode() and revision(path) == claim)
        require(self.identities == self._identities())

    def confirm_reservation(self, index):
        """Never submit or retry an attempt with a provisional receipt."""
        self._confirm_files(index)
        if (self.box.position != self.position or self.provisional_tag is not None or
                os.path.lexists(self.box.folder/f'{index}.tag')):
            raise ReviewRequired('unconfirmed inventory receipt')

    def reserve(self, index):
        require(not self.pending and type(index) is int and index == self.position[0])
        original = self._delivery_files(index)
        intent_files = None

        def intent():
            nonlocal intent_files
            require(self._delivery_files(index) == original)
            self._append('intent', self.position)
            intent_files = self._intent_files(index)

        def confirm():
            require(self._delivery_files(index) == original)
            require(self._intent_files(index) == intent_files)

        events = self.box.reserve(index, captures=self.captures, before_claim=intent, confirm=confirm)
        self.reservation = original, intent_files, revision(self.box.folder/f'{index}.claim')
        self.confirm_reservation(index)
        return events

    def record(self, index, tag, *, origins=None):
        self.confirm_reservation(index)
        path = self.box.record(index, tag)
        # Check the same files after publishing the tag, before signing it.
        # An interrupted publication stays pending for offline review.
        self.provisional_tag = path, tag, revision(path)
        self._append('receipt', self.box.position)
        if origins is not None:
            origins.completed(self, index)
        self.provisional_tag = self.reservation = None
        return path
