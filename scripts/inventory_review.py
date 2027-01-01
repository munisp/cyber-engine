"""Offline, verification-only reconciliation of stopped inventory senders."""
import argparse
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cyberengine.checkpoints import review as review_checkpoint
from cyberengine.private_files import directory_ids, versions
from cyberengine.relay import read_file
from cyberengine.stage import write_private
from cyberengine.store import MAX_ARCHIVE, canonical, digest, key, load, recover
from cyberengine.types import Batch
from legacy.defense import unique_keys
from scripts.event_review import LIMIT, reconcile, require
from scripts.event_spool import PURPOSE, WITNESS, entries, verify_capture


def transcript(paths, sender_pin, rows, public, interrupted_at, assets, captures=None,
               *, stopped_after=None, witness_tip=None, provisional=False):
    """Derive the required files from the manifest and stated stop, never a directory high-water mark."""
    require(type(provisional) is bool)
    if provisional:
        require(interrupted_at is not None and witness_tip is not None)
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
        require(type(captured) is int and attempted <= captured <= len(rows))
        require(provisional or captured < len(rows))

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
        expected.update(f'{i}.tag' for i in range(confirmed + int(provisional)))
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


def history_revisions(manifest, paths, captures):
    """Sample the entire private journal, including unsent batches and seals."""
    folders = (*paths, captures)
    parents = directory_ids(folders)
    files = [manifest]
    for folder in folders:
        for item in folder.iterdir():
            files.append(item)
            require(len(files) <= 9*LIMIT + 5)
    files.sort()
    result = versions(*files)
    require(directory_ids(folders) == parents)
    return parents, files, result


def review(cfg, tenant, sender, receipt, auditor, checkpoint, paths, witness, interrupted_at=None,
           *, captures=None, stopped_after=None, witness_tip=None, final_tip=None,
           provisional_at=None):
    path, producer, pin = sender
    provisional = provisional_at is not None
    if provisional:
        require(cfg.get('mode') == 'isolated' and tenant in ('harbor','summit')
                and interrupted_at is None and stopped_after is None and final_tip is None
                and type(provisional_at) is int and 1 <= provisional_at <= LIMIT
                and witness_tip is not None and captures is not None)
        interrupted_at = provisional_at

        before = history_revisions(path, paths, captures)
        provisional_tag = read_file(paths[0]/f'{provisional_at-1}.tag', 64).decode('ascii')
    else:
        provisional_tag = None
    require(len({k.public_bytes_raw() for k in (producer, auditor, witness)}) == 3)
    rows = entries(cfg, tenant, sender)
    assets = cfg["tenants"][tenant]["assets"]
    def scan():
        return transcript(paths, pin, rows, witness, interrupted_at, assets, captures,
                          stopped_after=stopped_after, witness_tip=witness_tip, provisional=provisional)
    tags, tip, size, sealed, floor = scan()
    if final_tip is not None:
        require(interrupted_at is None and stopped_after is None and witness_tip is None
                and sealed and floor == len(rows) and type(final_tip) is str and tip == final_tip)
    packet = json.loads(read_file(path, 131072), object_pairs_hook=unique_keys)
    result = reconcile(cfg, tenant, 'inventory', packet, producer, pin, receipt, auditor,
                       checkpoint, tags=tags, retention=True, interrupted_at=interrupted_at,
                       stopped_after=stopped_after, provisional_tag=provisional_tag)
    require(entries(cfg, tenant, sender) == rows)
    require(scan() == (tags, tip, size, sealed, floor))
    if provisional:
        # A new ledger write during the second scan invalidates this
        # comparison. Enforce any configured custodian and reviewer pins.
        require(review_checkpoint(cfg, tenant, receipt, auditor, checkpoint)['additional_rows'] == 0)
        require(history_revisions(path, paths, captures) == before)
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
    if final_tip is not None:
        result.update(final_tip_matched=True)
    return dict(result, verified_witness_records=size, captured_batches=captured, resume_authorized=False)


def review_image(cfg, tenant, sender, receipt, auditor, checkpoint, paths, witness, *,
                 captures, image, image_sha256, final_tip=None, interrupted_at=None, intent_tip=None):
    """Compare a fully captured history to a pinned copy, including a last open intent."""
    require(cfg['mode'] == 'isolated' and tenant in ('harbor', 'summit') and captures is not None)
    interrupted = interrupted_at is not None
    if interrupted:
        require(type(interrupted_at) is int and 1 <= interrupted_at <= LIMIT and final_tip is None)
        tip = intent_tip
    else:
        require(intent_tip is None)
        tip = final_tip
    require(type(tip) is str and re.fullmatch('[0-9a-f]{64}', tip))
    require(digest(receipt) == checkpoint and receipt['body']['version'] == 3
            and receipt['body']['tenant'] == tenant)
    # The normal audit confirmation below verifies both signatures and the exact
    # position. Also keep the reviewer separate from both sender-side keys.
    reviewer = cfg['checkpoint_reviewers'][tenant]['reviewer']
    require(reviewer not in (sender[1].public_bytes_raw().hex(), witness.public_bytes_raw().hex()))
    def revisions():
        keys = cfg['_root']/tenant
        return (versions(image, keys/'audit.key', keys/'backup.key'),
                history_revisions(sender[0], paths, captures))

    before = revisions()
    with recovered_ledger(cfg, tenant, receipt, image, image_sha256) as (isolated, status):
        result = review(isolated, tenant, sender, receipt, auditor, checkpoint, paths,
                        witness, captures=captures, final_tip=final_tip, interrupted_at=interrupted_at)
        if interrupted:
            # Both scans verified each numbered witness against its pin. Bind
            # the terminal intent to a digest retained outside these folders.
            require(result['witnessed_capture_floor'] == result['planned_batches']
                    and result['verified_capture_seals'] == result['planned_batches']
                    and result['verified_witness_records'] == 2 * interrupted_at
                    and read_file(paths[2]/f'{2*interrupted_at-1}.pin', 64) == tip.encode())
            result.update(intent_tip_matched=True,
                          captured_not_attempted=result['captured_batches']-interrupted_at)
    require(revisions() == before)
    return dict(result, image_verified=True, reviewer_signed=True, promoted=False,
                pending_operations=status['pending_reconciliation'])


@contextmanager
def recovered_ledger(cfg, tenant, receipt, image, image_sha256):
    """Open a pinned image in quarantine for the duration of an offline comparison."""
    require(cfg['mode'] == 'isolated' and tenant in ('harbor', 'summit'))
    raw = read_file(image, MAX_ARCHIVE)
    require(sha256(raw).hexdigest() == image_sha256)
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch).resolve()
        sealed = root / 'snapshot'
        write_private(sealed, raw)
        folder = root / tenant
        folder.mkdir(mode=0o700)
        for purpose in ('audit', 'backup'):
            write_private(folder / (purpose + '.key'), key(cfg, tenant, purpose))
        # Preserve the complete reviewer policy but open only this tenant's copy.
        isolated = dict(cfg, _root=root)
        target = root / 'quarantine'
        status = recover(isolated, tenant, sealed, receipt['body']['head'], target)
        require(status['policy_matches'])
        (target / 'recovered.db').rename(folder / 'state.db')
        yield isolated, status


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
    mode.add_argument('--provisional-at', type=int, help='1-based batch with a saved tag but no signed receipt')
    mode.add_argument('--stopped-after', type=int, help='Acknowledged batches before a partial capture stop')
    parser.add_argument('--witness-tip', help='Externally retained signed intent or partial capture receipt digest')
    parser.add_argument('--capture-pins', type=Path)
    parser.add_argument('--image', type=Path, help='Private encrypted snapshot for fully captured journals')
    parser.add_argument('--image-sha256')
    parser.add_argument('--final-tip', help='Separately retained digest of the final signed receipt')
    parser.add_argument('--intent-tip', help='Pinned last signed intent for an interrupted image review')
    args = parser.parse_args()

    def public(path):
        return Ed25519PublicKey.from_public_bytes(read_file(path, 32))

    bundle = (args.image, args.image_sha256, args.final_tip, args.intent_tip)
    snapshot = any(value is not None for value in bundle)
    try:
        if snapshot:
            require(os.geteuid() != 0 and args.image and args.image_sha256
                    and args.stopped_after is None and args.witness_tip is None and args.provisional_at is None)
            trust = (args.config, args.producer, args.witness, args.receipt, args.auditor)
            initial = versions(*trust)
        inputs = (load(args.config), args.tenant, (args.manifest, public(args.producer), args.expected),
                  json.loads(read_file(args.receipt, 4096), object_pairs_hook=unique_keys),
                  public(args.auditor), args.checkpoint, (args.outbox, args.journal, args.pins),
                  public(args.witness))
        if snapshot:
            result = review_image(*inputs, captures=args.capture_pins, final_tip=args.final_tip,
                                  image=args.image, image_sha256=args.image_sha256,
                                  interrupted_at=args.interrupted_at, intent_tip=args.intent_tip)
            require(versions(*trust) == initial)
        else:
            result = review(*inputs, args.interrupted_at, captures=args.capture_pins,
                            stopped_after=args.stopped_after, witness_tip=args.witness_tip,
                            provisional_at=args.provisional_at)
    except (InvalidSignature, InvalidTag, sqlite3.Error, OSError, ValueError, KeyError, TypeError,
            IndexError, AttributeError, RecursionError, OverflowError):
        parser.exit(2, 'Review blocked. Preserve the stopped histories.\n')
    print(json.dumps(result, sort_keys=True))
    if args.interrupted_at is not None or args.stopped_after is not None or args.provisional_at is not None:
        parser.exit(3)


if __name__ == '__main__':
    main()
