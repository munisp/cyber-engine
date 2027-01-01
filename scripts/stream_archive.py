"""Private read-only replay of a completed synthetic stream after supervisor exit."""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import argparse
import json
import os
import sqlite3
import tempfile

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cyberengine.private_files import directory_ids, read_file, versions
from cyberengine.store import (MAX_ARCHIVE, _sync_folder, _write_staged, canonical,
                               digest, key, recover, verify, verify_archived_inventory)
from scripts import anchor, event_spool, queue_custody, review_journal
from scripts.provider_image import document

LEGACY = 'cyber-engine/stream-archive/v1'
PURPOSE = 'cyber-engine/stream-archive/v2'
MAX_MANIFEST = 262144
FIELDS = {'tenant','policy','head','image','windows'}
TENANTS = ('harbor', 'summit')


def require(condition):
    if not condition:
        raise ValueError('inconsistent stream archive')


def locations(data, trust, tenant):
    require(tenant in TENANTS)
    directory_ids((data, trust))
    a, b = data.resolve(), trust.resolve()
    require(a != b and a not in b.parents and b not in a.parents)
    return data/tenant, trust/tenant


def inventory_plan(cfg, tenant, public, inventory):
    require(type(inventory) is dict and set(inventory) == {'producer','pin','packet','tags'})
    producer = bytes.fromhex(inventory['producer'])
    require(producer != public and producer.hex() == inventory['producer'])
    entries = event_spool.verified_entries(cfg, tenant, inventory['packet'],
                                           Ed25519PublicKey.from_public_bytes(producer), inventory['pin'])
    tags = inventory['tags']
    require(type(tags) is list and len(tags) == len(entries))
    for tag in tags:
        require(type(tag) is str and len(tag) == 64 and bytes.fromhex(tag).hex() == tag)
    return entries, tags


def retain(data, trust, tenant, cfg, image, image_pin, head, signer, cuts, sender, tag_paths, receipts):
    """Write the trust record last. A partial export has no usable commit point."""
    folder, keys = locations(data, trust, tenant)
    require(len(receipts) == len(cuts) > 0 and tuple(sorted(set(cuts))) == cuts)
    require(cfg['tenants'][tenant]['acceptance'] == 'pending')
    from scripts.event_review import read_tags
    path, producer, plan_pin = sender
    sources = (path, *tag_paths)
    before = versions(*sources)
    inventory = dict(producer=producer.public_bytes_raw().hex(), pin=plan_pin,
                     packet=document(path, 131072), tags=read_tags(sources[1:]))
    inventory_plan(cfg, tenant, signer.public_key().public_bytes_raw(), inventory)
    raw = read_file(image, MAX_ARCHIVE)
    require(sha256(raw).hexdigest() == image_pin)
    folder.mkdir(mode=0o700)
    keys.mkdir(mode=0o700)
    settings = dict(mode='isolated', issuer=cfg['issuer'], tenants={tenant:cfg['tenants'][tenant]})
    anchor.save(folder/'scope.receipt', settings)
    _write_staged(folder/'ledger.backup', raw)
    for purpose in ('audit','backup'):
        _write_staged(keys/(purpose+'.key'), key(cfg, tenant, purpose))
    windows = []
    for count, (path, pin) in zip(cuts, receipts, strict=True):
        require(type(count) is int and count > 0)
        packet = read_file(path, 4096)
        require(sha256(packet).hexdigest() == pin)
        _write_staged(folder/f'{count}.receipt', packet)
        windows.append([count,pin])
    body = dict(purpose=PURPOSE, tenant=tenant, policy=anchor.binding(cfg, tenant),
                head=head, image=image_pin, windows=windows, inventory=inventory)
    signed = queue_custody.sign(signer, body)
    require(len(canonical(signed).encode()) <= MAX_MANIFEST)
    pin = anchor.save(folder/'manifest.receipt', signed)
    for directory in (folder, data, keys, trust):
        _sync_folder(directory)
    require(versions(*sources) == before)
    return anchor.save(keys/'anchor.pin', dict(public=signer.public_key().public_bytes_raw().hex(), pin=pin))


def review(data, trust, tenant, cuts, expected):
    """Use only the selected tenant's retained files. Never open a running store."""
    from scripts.stream import recovered_reads

    folder, keys = locations(data, trust, tenant)
    require(cuts and all(type(n) is int and n > 0 for n in cuts) and tuple(sorted(set(cuts))) == cuts)
    marker, manifest = keys/'anchor.pin', folder/'manifest.receipt'
    settings, image = folder/'scope.receipt', folder/'ledger.backup'
    paths = [folder/f'{n}.receipt' for n in cuts]
    inputs = (marker, manifest, settings, image, keys/'audit.key', keys/'backup.key', *paths)
    before = versions(*inputs)
    trusted = document(marker, 512)
    require(set(trusted) == {'public','pin'} and digest(trusted) == expected)
    public = bytes.fromhex(trusted['public'])
    signed = document(manifest, MAX_MANIFEST)
    require(digest(signed) == trusted['pin'])
    legacy = signed['body']['purpose'] == LEGACY
    body = queue_custody.authenticate(public, signed, LEGACY if legacy else PURPOSE,
                                     FIELDS if legacy else FIELDS | {'inventory'})
    policy = document(settings, 1024*1024)
    require(set(policy) == {'mode','issuer','tenants'} and set(policy['tenants']) == {tenant}
            and policy['tenants'][tenant]['acceptance'] == 'pending')
    cfg = dict(policy, _root=trust)
    require(body['tenant'] == tenant and body['policy'] == anchor.binding(cfg, tenant))
    if not legacy:
        entries, tags = inventory_plan(cfg, tenant, public, body['inventory'])
    raw = read_file(image, MAX_ARCHIVE)
    require(sha256(raw).hexdigest() == body['image'])
    receipts = [(p, sha256(read_file(p,4096)).hexdigest()) for p in paths]
    require(canonical(body['windows']) == canonical([[n,pin] for n,(_,pin) in zip(cuts,receipts,strict=True)]))
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        _write_staged(root/'sealed', raw)
        status = recover(cfg, tenant, root/'sealed', body['head'], root/'offline')
        require(status['policy_matches'] is True and status['pending_reconciliation'] == 0)
        uri = (root/'offline'/'recovered.db').resolve().as_uri()+'?mode=ro&immutable=1'
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.execute('PRAGMA query_only=ON')
            db.execute('BEGIN')
            details = {}
            if legacy:
                require(verify(db,cfg,tenant) == body['head'])
            else:
                details['rebuilt'] = verify_archived_inventory(db, cfg, tenant, body['head'], entries, tags)
                require(details['rebuilt']['events'] == status['event'])
            matched = recovered_reads(db, tenant, Ed25519PublicKey.from_public_bytes(public), cuts, receipts)
    require(before == versions(*inputs))
    return dict(**details, tenant=tenant, events=status['event'], windows=matched, rechecked_files=len(inputs),
                promoted=False, resume_authorized=False, independent_custody=False)


def main():
    from scripts.stream import RESTARTS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('data', type=Path)
    parser.add_argument('trust', type=Path)
    parser.add_argument('tenant', choices=TENANTS)
    parser.add_argument('--anchor-pin', required=True)
    review_journal.arguments(parser)
    args = parser.parse_args()
    try:
        require(os.geteuid() != 0)
        inputs = (args.data, args.trust, args.tenant, RESTARTS, args.anchor_pin)
        if args.journal is None and args.phase is None and args.journal_ack is None:
            result = review(*inputs)
        else:
            result = review_journal.run(args.journal, args.phase, 'stream', inputs, ack=args.journal_ack)
    except (InvalidSignature, InvalidTag, sqlite3.Error, OSError, ValueError, KeyError,
            TypeError, IndexError, AttributeError, RuntimeError, OverflowError):
        parser.exit(2, 'Review blocked. Preserve private evidence.\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    os.umask(0o077)
    main()
