"""Bounded single-writer inventory outbox for the two disposable staging tenants."""
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
import re
import stat
from threading import Event

from cyberengine.relay import read_file
from cyberengine.store import canonical, digest
from cyberengine.types import Batch
from legacy.defense import unique_keys
from scripts.anchor import save
from scripts.event_review import LIMIT, record_tag, scope


PURPOSE = 'cyber-engine/private-inventory-batch/v1'


class ReviewRequired(ValueError):
    """A send may already have committed. A missing response cannot authorize retry."""


def require(condition):
    if not condition:
        raise ValueError('unconfirmed inventory outbox')


def entries(cfg, tenant, sender):
    path, public, pin = sender
    packet = json.loads(read_file(path, 131072), object_pairs_hook=unique_keys)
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


class Outbox:
    """The supervisor retains the expected manifest pin and acknowledged prefix."""
    def __init__(self, folder, cfg, tenant, sender, expected=None):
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
        self._restore(self.position if expected is None else expected)

    def checked(self, index, raw):
        require(type(index) is int and 0 <= index < len(self.entries))
        batch = Batch.model_validate(raw)
        count = len(batch.events)
        require(count and not batch.dropped and all(e.kind == 'inventory' and e.asset in self.assets for e in batch.events))
        request = batch.model_dump()
        ref = digest([{}, request, dict(accepted=count, dropped=0)])
        require(self.entries[index] == (count, ref))
        return request

    def capture(self, index, batch):
        request = self.checked(index, batch)
        save(self.folder / f'{index}.batch', dict(purpose=PURPOSE, pin=self.pin, index=index, request=request))

    def read(self, index):
        raw = read_file(self.folder / f'{index}.batch', 1_048_576)
        item = json.loads(raw, object_pairs_hook=unique_keys)
        request = self.checked(index, item['request'])
        require(raw == canonical(dict(purpose=PURPOSE, pin=self.pin, index=index, request=request)).encode())
        return request['events']

    def claim(self, index):
        return digest([self.pin, index, self.entries[index], self.position])

    def reserve(self, index):
        require(self.position[0] == index)
        events = self.read(index)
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

    def _restore(self, expected):
        """Accept exactly the witnessed prefix. Never infer progress from filenames."""
        count, tip = expected
        require(self.position == (0, self.pin) and type(count) is int and 0 <= count <= len(self.entries))
        for i in range(count):
            self.read(i)
            claim = self.claim(i)
            require(read_file(self.folder / f'{i}.claim', 64) == claim.encode())
            tag = read_file(self.folder / f'{i}.tag', 64).decode('ascii')
            self.position = (i+1, digest([claim, tag]))
        require(self.position[1] == tip)
        for i in range(count, len(self.entries)):
            if any(os.path.lexists(self.folder / f'{i}.{suffix}') for suffix in ('claim','tag')):
                raise ReviewRequired('unconfirmed inventory delivery')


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
                box.capture(i, batch)
                ready[tenant][i].set_result(clock())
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


class WitnessedOutbox:
    """One sender, separate trusted pin directory and externally retained signing key.

    Each numbered signature is published before its pin. An unmatched pair
    stops recovery. A signed intent must precede any attempt to send.
    """
    def __init__(self, folder, journal, pins, cfg, tenant, sender, key, *, create=False):
        self.journal, self.pins, self.key = journal, pins, key
        self.pin = sender[2]
        self.sequence = 0
        self.tip = self.pin
        self.position = (0, self.pin)
        self.pending = False
        require(key.public_key().public_bytes_raw() != sender[1].public_bytes_raw())
        for directory in (folder, journal, pins):
            meta = directory.lstat()
            require(stat.S_ISDIR(meta.st_mode) and not meta.st_mode & 0o077
                    and meta.st_uid == os.geteuid())
        locations = [p.resolve() for p in (folder, journal, pins)]
        require(len(set(locations)) == 3 and all(
            a not in b.parents for a in locations for b in locations))
        if create:
            require(not any(pins.iterdir()) and not any(journal.iterdir()) and not any(folder.iterdir()))
            self.box = Outbox(folder, cfg, tenant, sender)
            self._append('begin', self.position)
        else:
            self._recover(folder, cfg, tenant, sender)

    def _body(self, phase, position):
        return dict(purpose=WITNESS, manifest=self.pin, previous=self.tip,
                    sequence=self.sequence, phase=phase, position=list(position))

    def _advance(self, phase, position, tip):
        self.pending = phase == 'intent'
        self.sequence += 1
        self.position, self.tip = position, tip

    def _append(self, phase, position):
        body = self._body(phase, position)
        packet = dict(body=body, signature=self.key.sign(canonical(body).encode()).hex())
        # Exclusive creation fences a stale writer at the next sequence number.
        tip = save(self.journal / f'{self.sequence}.witness', packet)
        record_tag(self.pins / f'{self.sequence}.pin', tip)
        self._advance(phase, position, tip)

    def _recover(self, folder, cfg, tenant, sender):
        rows = entries(cfg, tenant, sender)
        names = {p.name for p in self.pins.iterdir()}
        length = len(names)
        require(1 <= length <= 2*len(rows)+1)
        require(names == {f'{i}.pin' for i in range(length)})
        require({p.name for p in self.journal.iterdir()} == {f'{i}.witness' for i in range(length)})
        public = self.key.public_key()
        for i in range(length):
            raw = read_file(self.journal / f'{i}.witness', 2048)
            packet = json.loads(raw, object_pairs_hook=unique_keys)
            tip = digest(packet)
            require(read_file(self.pins / f'{i}.pin', 64) == tip.encode())
            phase = 'begin' if i == 0 else 'intent' if i % 2 else 'receipt'
            position = self.position
            if phase == 'receipt':
                n = position[0]
                tag = read_file(folder / f'{n}.tag', 64).decode('ascii')
                require(re.fullmatch('[0-9a-f]{64}', tag))
                claim = digest([self.pin, n, rows[n], position])
                position = (n+1, digest([claim, tag]))
            body = self._body(phase, position)
            signature = packet['signature']
            require(type(signature) is str and re.fullmatch('[0-9a-f]{128}', signature))
            require(raw == canonical(dict(body=body, signature=signature)).encode())
            public.verify(bytes.fromhex(signature), canonical(body).encode())
            self._advance(phase, position, tip)
        if self.pending:
            raise ReviewRequired('unresolved signed inventory intent')
        self.box = Outbox(folder, cfg, tenant, sender, self.position)

    def capture(self, index, batch):
        self.box.capture(index, batch)

    def reserve(self, index):
        require(not self.pending and type(index) is int and index == self.position[0])
        self.box.read(index)
        self._append('intent', self.position)
        return self.box.reserve(index)

    def record(self, index, tag):
        require(self.pending and self.position[0] == index)
        path = self.box.record(index, tag)
        self._append('receipt', self.box.position)
        return path
