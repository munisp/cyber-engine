"""Recheck a stopped inventory prefix after its reviewer exits. Never resume delivery."""
import argparse
import json
import os
from pathlib import Path
import re
import sqlite3

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cyberengine.private_files import directory_ids, read_file, versions
from cyberengine.store import canonical, digest, load
from legacy.defense import unique_keys
from scripts import anchor, inventory_review
from scripts.event_review import LIMIT, require
from scripts.event_spool import prefix_digest, prefix_revisions
from scripts.queue_custody import authenticate, sign

PURPOSE = 'cyber-engine/stopped-inventory/v1'
FIELDS = {'scope', 'manifest', 'producer', 'witness', 'auditor', 'receipt',
          'checkpoint', 'image', 'tip', 'confirmed', 'prefix', 'result'}


REQUEST = 'cyber-engine/inventory-request/v1'
HANDOFF = 'cyber-engine/inventory-endorsement/v1'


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


def request_body(*, cfg, tenant, sender, witness,
                 receipt, auditor, checkpoint, stopped_after, witness_tip,
                 image_sha256, prefix, report):
    return dict(purpose=PURPOSE, scope=anchor.binding(cfg, tenant), manifest=sender[2],
                producer=sender[1].public_bytes_raw().hex(), witness=witness.public_bytes_raw().hex(),
                auditor=auditor.public_bytes_raw().hex(), receipt=receipt, checkpoint=checkpoint,
                confirmed=stopped_after, tip=witness_tip, image=image_sha256, prefix=prefix,
                result=digest(report))


def retain(path, signer, *, cfg, tenant, sender, paths, captures, image, **details):
    """Verify independently pinned inputs before exclusive private publication."""
    public = signer.public_key().public_bytes_raw()
    body = request_body(cfg=cfg, tenant=tenant, sender=sender, **details)
    _compare(cfg, tenant, sender[0], paths, captures, image, body, public)
    return anchor.save(path, sign(signer, body))


def _receipt(path, expected, public):
    raw = read_file(path, 8192)
    signed = json.loads(raw, object_pairs_hook=unique_keys)
    require(raw == canonical(signed).encode() and digest(signed) == expected)
    return authenticate(public, signed, PURPOSE, FIELDS)


def review(cfg, tenant, manifest, paths, captures, image, path, expected, public):
    body = _receipt(path, expected, public)
    return _compare(cfg, tenant, manifest, paths, captures, image, body, public)


def register(trusted, supervisor, body):
    """Before launching the reviewer, pin this exact request in a fresh trust slot."""
    require(set(body) == FIELDS | {'purpose'} and body['purpose'] == PURPOSE)
    authority = supervisor.public_key().public_bytes_raw().hex()
    require(authority not in (body['producer'], body['witness'], body['auditor']))
    directory_ids([trusted.parent])
    return anchor.save(trusted, dict(purpose=REQUEST, authority=authority, intent=digest(body)))


def _document(path):
    raw = read_file(path, 1024)
    doc = json.loads(raw, object_pairs_hook=unique_keys)
    require(type(doc) is dict and raw == canonical(doc).encode())
    return doc


def _request(trusted):
    request = _document(trusted)
    require(set(request) == {'purpose','authority','intent'} and request['purpose'] == REQUEST)
    _public(request['authority'])
    return request


def _bound(request, path, endorsement):
    public = _public(endorsement['reviewer']).public_bytes_raw()
    body = _receipt(path, endorsement['pin'], public)
    require(endorsement['request'] == digest(request) and digest(body) == request['intent'])
    require(request['authority'] not in (public.hex(), body['producer'], body['witness'], body['auditor']))
    return body, public


def endorse(target, supervisor, trusted, registered, path, expected, public):
    """Accept only the key and digest from the original review channel."""
    folders = directory_ids([trusted.parent, target.parent, path.parent])
    require(folders[0] not in folders[1:])
    request = _request(trusted)
    require(digest(request) == registered and
            request['authority'] == supervisor.public_key().public_bytes_raw().hex())
    body = dict(purpose=HANDOFF, request=registered, reviewer=public.hex(), pin=expected)
    _bound(request, path, body)
    return anchor.save(target, sign(supervisor, body))


def recover_review(cfg, tenant, manifest, paths, captures, image, path, trusted, handoff):
    """Read an externally selected request and verify the stopped files without either signer."""
    def identities():
        folders = directory_ids([trusted.parent, handoff.parent, path.parent])
        require(folders[0] not in folders[1:])
        require(tenant in ('harbor', 'summit') and tenant in cfg['tenants'])
        folder = cfg['_root']/tenant
        return versions(trusted, handoff, path, image, folder/'audit.key', folder/'backup.key')

    before = identities()
    request = _request(trusted)
    endorsement = authenticate(bytes.fromhex(request['authority']), _document(handoff),
                               HANDOFF, {'request','reviewer','pin'})
    body, public = _bound(request, path, endorsement)
    result = _compare(cfg, tenant, manifest, paths, captures, image, body, public)
    require(before == identities())
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('tenant', choices=('harbor','summit'))
    for field in ('manifest','outbox','journal','pins','captures','image','receipt','public'):
        parser.add_argument(field, type=Path)
    selector = parser.add_mutually_exclusive_group(required=True)
    selector.add_argument('--expected')
    selector.add_argument('--handoff', type=Path, help='signed endorsement, with public set to the trusted request')
    args = parser.parse_args()
    try:
        require(os.geteuid() != 0)
        initial = versions(args.config, args.public)
        inputs = (load(args.config), args.tenant, args.manifest,
                  (args.outbox, args.journal, args.pins), args.captures, args.image, args.receipt)
        if args.handoff is not None:
            result = recover_review(*inputs, args.public, args.handoff)
        else:
            result = review(*inputs, args.expected, read_file(args.public, 32))
        require(versions(args.config, args.public) == initial)
    except (InvalidSignature, InvalidTag, sqlite3.Error, OSError, ValueError, KeyError, TypeError,
            IndexError, AttributeError, RecursionError, OverflowError):
        parser.exit(2, 'Review blocked. Preserve the stopped histories.\n')
    print(json.dumps(result, sort_keys=True))
    parser.exit(3)


if __name__ == '__main__':
    os.umask(0o077)
    main()
