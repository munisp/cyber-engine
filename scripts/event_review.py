"""Reconcile a stopped synthetic collector's complete batch history without replay."""
import argparse
import json
import os
from pathlib import Path
import re
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cyberengine.relay import read_file
from cyberengine.store import canonical, digest, load, txn, verify
from cyberengine.types import Batch
from legacy.defense import unique_keys
from scripts.anchor import binding, confirm

PURPOSE = 'cyber-engine/event-history/v1'
LIMIT = 1000


def require(ok):
    if not ok:
        raise ValueError('unconfirmed collector history')


def scope(cfg, tenant, source):
    require(tenant in ('harbor', 'summit') and type(source) is str)
    policy = cfg['tenants'][tenant]
    actor = tenant + '-' + source
    profile = policy['access'][actor]
    require(source in policy['sources'] and profile['role'] == 'collector'
            and profile['source'] == source)
    return dict(purpose=PURPOSE, tenant=tenant, actor=actor, scope=binding(cfg, tenant))


def manifest(cfg, tenant, source, batches, key):
    """Build before sending. No event content or credentials in the signed record."""
    body = scope(cfg, tenant, source)
    entries = []
    seen = set()
    for raw in batches:
        batch = Batch.model_validate(raw)
        count = len(batch.events)
        require(count and not batch.dropped and len(entries) < LIMIT)
        for event in batch.events:
            require(event.uid not in seen and event.asset in cfg['tenants'][tenant]['assets'])
            seen.add(event.uid)
        result = dict(accepted=count, dropped=0)
        entries.append([count, digest([{}, batch.model_dump(), result])])
    require(entries)
    body['entries'] = entries
    return dict(body=body, signature=key.sign(canonical(body).encode()).hex())


def reconcile(cfg, tenant, source, packet, producer, expected, receipt, auditor, checkpoint):
    required = scope(cfg, tenant, source)
    require(producer.public_bytes_raw() != auditor.public_bytes_raw())
    require(set(packet) == {'body', 'signature'} and digest(packet) == expected)
    body = packet['body']
    producer.verify(bytes.fromhex(packet['signature']), canonical(body).encode())
    entries = body['entries']
    require(body == dict(required, entries=entries) and type(entries) is list
            and 0 < len(entries) <= LIMIT)
    refs = set()
    for entry in entries:
        require(type(entry) is list and len(entry) == 2)
        count, ref = entry
        require(type(count) is int and 1 <= count <= 200 and type(ref) is str
                and re.fullmatch('[0-9a-f]{64}', ref) and ref not in refs)
        refs.add(ref)
    require(confirm(cfg, tenant, receipt, auditor, checkpoint)['unanchored'] == 0)
    # Confirm and scan may open different snapshots. Require the very same signed tip.
    with txn(cfg, tenant, False) as db:
        db.execute('PRAGMA query_only=ON')
        require(verify(db, cfg, tenant) == receipt['body']['head'])
        matched = total = pending = 0
        for verb, ref in db.execute("""SELECT verb,ref FROM audit
                WHERE actor=? AND verb IN ('ingest','events') ORDER BY seq""",
                (required['actor'],)):
            if verb == 'ingest':
                pending += 1
            else:
                require(matched < len(entries) and entries[matched] == [pending, ref])
                matched += 1
                total += pending
                pending = 0
        require(pending == 0 and matched == len(entries))
    return dict(matched_batches=matched, matched_events=total, release='held',
                customer_acceptance='pending')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('tenant')
    parser.add_argument('source')
    for field in ('packet', 'producer', 'receipt', 'auditor'):
        parser.add_argument(field, type=Path)
    parser.add_argument('--expected', required=True)
    parser.add_argument('--checkpoint', required=True)
    args = parser.parse_args()

    def document(path, limit):
        return json.loads(read_file(path, limit), object_pairs_hook=unique_keys)

    def public(path):
        return Ed25519PublicKey.from_public_bytes(read_file(path, 32))

    try:
        result = reconcile(load(args.config), args.tenant, args.source,
                           document(args.packet, 131072), public(args.producer), args.expected,
                           document(args.receipt, 4096), public(args.auditor), args.checkpoint)
    except (InvalidSignature, sqlite3.Error, OSError, ValueError, KeyError, TypeError,
            IndexError, AttributeError, RecursionError, OverflowError):
        parser.exit(2, 'Review blocked. Preserve both histories for reconciliation.\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
