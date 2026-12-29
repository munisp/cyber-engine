"""Offline, verification-only reconciliation of stopped inventory senders."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import stat

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cyberengine.relay import read_file
from cyberengine.store import canonical, digest, load
from cyberengine.types import Batch
from legacy.defense import unique_keys
from scripts.event_review import reconcile, require
from scripts.event_spool import PURPOSE, WITNESS, entries, verify_capture


def transcript(paths, sender_pin, rows, public, interrupted_at, assets, captures=None,
               *, stopped_after=None, witness_tip=None):
    """Derive the required files from the manifest and stated stop, never a directory high-water mark."""
    data, journal, pins = paths
    if captures is not None:
        paths = (*paths, captures)
    for path in paths:
        meta = path.lstat()
        require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.geteuid() and not meta.st_mode & 0o077)
    locations = {p.resolve() for p in paths}
    require(len(locations) == len(paths) and not any(a in b.parents for a in locations for b in locations))
    captured = attempted = len(rows)
    if stopped_after is not None:
        require(interrupted_at is None and type(stopped_after) is int
                and 0 < stopped_after < len(rows) and witness_tip is not None)
        attempted = stopped_after
    if interrupted_at is not None:
        require(type(interrupted_at) is int and 1 <= interrupted_at <= len(rows))
        attempted = interrupted_at
    confirmed = attempted - int(interrupted_at is not None)
    size = 1 + attempted + confirmed
    if witness_tip is not None:
        require(captures is not None and (stopped_after is not None or interrupted_at is not None)
                and type(witness_tip) is str and re.fullmatch('[0-9a-f]{64}', witness_tip))
        # The independent digest selects the last receipt or unresolved intent.
        # Do not trust a count inferred from the remaining batch filenames.
        last = json.loads(read_file(journal/f'{size-1}.witness', 2048), object_pairs_hook=unique_keys)
        require(digest(last) == witness_tip)
        captured = last['body']['capture_floor']
        require(type(captured) is int and attempted <= captured < len(rows))

    # The signed genesis selects a single format for the whole history.
    # Legacy digests remain reviewable, but never count as signed captures.
    first = json.loads(read_file(journal/'0.witness', 2048), object_pairs_hook=unique_keys)
    sealed = captures is not None and 'capture_seals' in first['body']
    tracked = sealed and 'capture_floor' in first['body']
    require(witness_tip is None or tracked)
    floor = None
    expected_pins = {f'{i}.pin' for i in range(size)}
    if sealed:
        expected_pins.update(f'{i}.seal' for i in range(captured))

    def files():
        if captures is not None:
            pins_expected = {'manifest.pin'} | {f'{i}.pin' for i in range(captured)}
            require({p.name for p in captures.iterdir()} == pins_expected)
            require(read_file(captures/'manifest.pin', 64) == sender_pin.encode())
        expected = {'manifest.pin'} | {f'{i}.batch' for i in range(captured)}
        expected.update(f'{i}.claim' for i in range(attempted))
        expected.update(f'{i}.tag' for i in range(confirmed))
        require({p.name for p in data.iterdir()} == expected)
        require({p.name for p in journal.iterdir()} == {f'{i}.witness' for i in range(size)})
        require({p.name for p in pins.iterdir()} == expected_pins)
        require(read_file(data/'manifest.pin', 64) == sender_pin.encode())

    def verify(number, phase, previous, position):
        nonlocal floor
        raw = read_file(journal/f'{number}.witness', 2048)
        doc = json.loads(raw, object_pairs_hook=unique_keys)
        signature = doc['signature']
        require(type(signature) is str and re.fullmatch('[0-9a-f]{128}', signature))
        body = dict(purpose=WITNESS, manifest=sender_pin, sequence=number, previous=previous,
                    position=position, phase=phase)
        if captures is not None:
            body['capture_pins'] = True
            if sealed:
                body['capture_seals'] = True
            if tracked:
                value = doc['body'].get('capture_floor')
                require(type(value) is int and (number+1)//2 <= value <= len(rows))
                require(value == 0 if number == 0 else value >= floor)
                body['capture_floor'] = floor = value
        require(raw == canonical(dict(body=body, signature=signature)).encode())
        public.verify(bytes.fromhex(signature), canonical(body).encode())
        tip = digest(doc)
        require(read_file(pins/f'{number}.pin', 64) == tip.encode())
        return tip

    files()
    tags = []
    position = [0, sender_pin]
    previous = verify(0, 'begin', sender_pin, position)
    for i, (count, ref) in enumerate(rows[:captured]):
        raw = read_file(data/f'{i}.batch', 1_048_576)
        if captures is not None:
            observed = sha256(raw).hexdigest()
            require(read_file(captures/f'{i}.pin', 64) == observed.encode())
            if sealed:
                verify_capture(pins, public, sender_pin, i, observed)
        request = Batch.model_validate(json.loads(raw, object_pairs_hook=unique_keys)['request']).model_dump()
        require(raw == canonical(dict(purpose=PURPOSE, pin=sender_pin, index=i, request=request)).encode())
        require(all(event['kind']=='inventory' and event['asset'] in assets for event in request['events']))
        require(not request['dropped'] and len(request['events']) == count)
        require(ref == digest([{}, request, dict(accepted=count, dropped=0)]))
        if i >= attempted:
            continue
        previous = verify(2*i+1, 'intent', previous, position)
        claim = digest([sender_pin, i, [count, ref], position])
        require(read_file(data/f'{i}.claim', 64) == claim.encode())
        if i < confirmed:
            tag = read_file(data/f'{i}.tag', 64).decode('ascii')
            require(re.fullmatch('[0-9a-f]{64}', tag))
            tags.append(tag)
            position = [i+1, digest([claim, tag])]
            previous = verify(2*i+2, 'receipt', previous, position)
    files()
    if witness_tip is not None:
        require(previous == witness_tip and floor == captured)
    return tags, previous, size, sealed, floor


def review(cfg, tenant, sender, receipt, auditor, checkpoint, paths, witness, interrupted_at=None,
           *, captures=None, stopped_after=None, witness_tip=None):
    path, producer, pin = sender
    require(len({k.public_bytes_raw() for k in (producer, auditor, witness)}) == 3)
    rows = entries(cfg, tenant, sender)
    assets = cfg["tenants"][tenant]["assets"]
    def scan():
        return transcript(paths, pin, rows, witness, interrupted_at, assets, captures,
                          stopped_after=stopped_after, witness_tip=witness_tip)
    tags, tip, size, sealed, floor = scan()
    packet = json.loads(read_file(path, 131072), object_pairs_hook=unique_keys)
    result = reconcile(cfg, tenant, 'inventory', packet, producer, pin, receipt, auditor,
                       checkpoint, tags=tags, retention=True, interrupted_at=interrupted_at,
                       stopped_after=stopped_after)
    require(entries(cfg, tenant, sender) == rows)
    require(scan() == (tags, tip, size, sealed, floor))
    captured = len(rows)
    if witness_tip is not None:
        captured = floor
        result.update(unverified_batches=len(rows)-captured, witness_tip_matched=True)
        if interrupted_at is not None:
            # Keep the open claim separate even when the ledger shows a commit.
            result['captured_not_attempted'] = captured - interrupted_at
        else:
            result['captured_without_receipt'] = captured - stopped_after
    if captures is not None:
        result['verified_capture_pins'] = captured
        result['verified_capture_seals'] = captured if sealed else 0
        result['witnessed_capture_floor'] = floor
    return dict(result, verified_witness_records=size, captured_batches=captured, resume_authorized=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('tenant', choices=('harbor','summit'))
    for field in ('manifest','producer','receipt','auditor','outbox','journal','pins','witness'):
        parser.add_argument(field, type=Path)
    parser.add_argument('--expected', required=True)
    parser.add_argument('--checkpoint', required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--interrupted-at', type=int)
    mode.add_argument('--stopped-after', type=int, help='Acknowledged batches before a partial capture stop')
    parser.add_argument('--witness-tip', help='Retained final receipt or intent digest for a partially captured export')
    parser.add_argument('--capture-pins', type=Path)
    args = parser.parse_args()

    def public(path):
        return Ed25519PublicKey.from_public_bytes(read_file(path, 32))

    try:
        result = review(load(args.config), args.tenant, (args.manifest, public(args.producer), args.expected),
                        json.loads(read_file(args.receipt, 4096), object_pairs_hook=unique_keys),
                        public(args.auditor), args.checkpoint, (args.outbox, args.journal, args.pins),
                        public(args.witness), args.interrupted_at, captures=args.capture_pins,
                        stopped_after=args.stopped_after, witness_tip=args.witness_tip)
    except (InvalidSignature, sqlite3.Error, OSError, ValueError, KeyError, TypeError,
            IndexError, AttributeError, RecursionError, OverflowError):
        parser.exit(2, 'Review blocked. Preserve the stopped histories.\n')
    print(json.dumps(result, sort_keys=True))
    if args.interrupted_at is not None or args.stopped_after is not None:
        parser.exit(3)


if __name__ == '__main__':
    main()
