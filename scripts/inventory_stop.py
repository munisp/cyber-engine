"""Recheck a stopped inventory prefix after its reviewer exits. Never resume delivery."""
import argparse
import json
import os
from pathlib import Path
import re
import sqlite3

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cyberengine.private_files import read_file
from cyberengine.store import canonical, digest, load
from legacy.defense import unique_keys
from scripts import anchor, inventory_review
from scripts.event_review import LIMIT, require
from scripts.event_spool import directory_ids, prefix_digest, prefix_revisions
from scripts.queue_custody import authenticate, sign

PURPOSE = 'cyber-engine/stopped-inventory/v1'
FIELDS = {'scope', 'manifest', 'producer', 'witness', 'auditor', 'receipt',
          'checkpoint', 'image', 'tip', 'confirmed', 'prefix', 'result'}


def _public(value):
    require(type(value) is str and re.fullmatch('[0-9a-f]{64}', value))
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(value))


def _match(body, tenant, manifest, directories):
    # The signed last receipt selects the position. Full transcript verification
    # below independently reconstructs it from every acknowledgement.
    n = body['confirmed']
    require(type(n) is int and 0 < n < LIMIT)
    raw = read_file(directories[1] / f'{2*n}.witness', 2048)
    packet = json.loads(raw, object_pairs_hook=unique_keys)
    require(digest(packet) == body['tip'])
    position = packet['body']['position']
    floor = packet['body']['capture_floor']
    require(type(floor) is int and n <= floor < LIMIT and position[0] == n)
    ids = directory_ids(directories)
    files = prefix_revisions(manifest, directories, n, floor)
    require(directory_ids(directories) == ids)
    boundary = (tenant, body['manifest'], body['tip'], position, floor, ids, files)
    require(prefix_digest(boundary) == body['prefix'])


def _compare(cfg, tenant, manifest, paths, captures, image, body, public):
    require(tenant in ('harbor','summit') and body['scope'] == anchor.binding(cfg, tenant))
    producer, witness, auditor = (_public(body[k]) for k in ('producer','witness','auditor'))
    require(len(public) == 32 and
            len({public.hex(), body['producer'], body['witness'], body['auditor']}) == 4)
    point = body['receipt']
    require(point['body']['version'] == 1 and point['body']['tenant'] == tenant
            and digest(point) == body['checkpoint'])
    directories = (*paths, captures)
    _match(body, tenant, manifest, directories)
    with inventory_review.recovered_ledger(cfg, tenant, point, image, body['image']) as (copy, status):
        result = inventory_review.review(
            copy, tenant, (manifest, producer, body['manifest']), point, auditor,
            body['checkpoint'], paths, witness, captures=captures,
            stopped_after=body['confirmed'], witness_tip=body['tip'])
        require(status['pending_reconciliation'] == 0 and digest(result) == body['result'])
    _match(body, tenant, manifest, directories)
    return result


def retain(path, signer, *, cfg, tenant, sender, paths, captures, witness,
           receipt, auditor, checkpoint, stopped_after, witness_tip,
           image, image_sha256, prefix, report):
    """Verify independently pinned inputs before exclusive private publication."""
    public = signer.public_key().public_bytes_raw()
    body = dict(purpose=PURPOSE, scope=anchor.binding(cfg, tenant), manifest=sender[2],
                producer=sender[1].public_bytes_raw().hex(), witness=witness.public_bytes_raw().hex(),
                auditor=auditor.public_bytes_raw().hex(), receipt=receipt, checkpoint=checkpoint,
                confirmed=stopped_after, tip=witness_tip, image=image_sha256, prefix=prefix,
                result=digest(report))
    _compare(cfg, tenant, sender[0], paths, captures, image, body, public)
    return anchor.save(path, sign(signer, body))


def review(cfg, tenant, manifest, paths, captures, image, path, expected, public):
    raw = read_file(path, 8192)
    signed = json.loads(raw, object_pairs_hook=unique_keys)
    require(raw == canonical(signed).encode() and digest(signed) == expected)
    body = authenticate(public, signed, PURPOSE, FIELDS)
    return _compare(cfg, tenant, manifest, paths, captures, image, body, public)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('tenant', choices=('harbor','summit'))
    for field in ('manifest','outbox','journal','pins','captures','image','receipt','public'):
        parser.add_argument(field, type=Path)
    parser.add_argument('--expected', required=True)
    args = parser.parse_args()
    try:
        require(os.geteuid() != 0)
        result = review(load(args.config), args.tenant, args.manifest,
                        (args.outbox, args.journal, args.pins), args.captures,
                        args.image, args.receipt, args.expected, read_file(args.public, 32))
    except (InvalidSignature, InvalidTag, sqlite3.Error, OSError, ValueError, KeyError, TypeError,
            IndexError, AttributeError, RecursionError, OverflowError):
        parser.exit(2, 'Review blocked. Preserve the stopped histories.\n')
    print(json.dumps(result, sort_keys=True))
    parser.exit(3)


if __name__ == '__main__':
    os.umask(0o077)
    main()
