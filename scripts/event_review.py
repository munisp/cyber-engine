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


def record_tag(path, tag):
    """Create one private receipt per batch. Never overwrite a prior acknowledgement."""
    require(type(tag) is str and re.fullmatch('[0-9a-f]{64}', tag))
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
        stream.write(tag.encode('ascii'))
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def read_tags(paths):
    require(0 < len(paths) <= LIMIT)
    return [read_file(path, 64).decode('ascii') for path in paths]


def retention_summary(db, policy, source, groups, entries):
    """Account for the selected collector only, inside the verified read snapshot."""
    # The ledger verifier already checks hold transitions, retirement batches,
    # and the complete set of surviving ingestion digests across all sources.
    positions = {}
    for group in groups:
        for ref in group:
            require(ref not in positions)
            positions[ref] = None

    retired = set()
    for actor, verb, ref in db.execute("""SELECT actor,verb,ref FROM audit
            WHERE verb IN ('hold','retire_event','expire') ORDER BY seq"""):
        require(policy['access'][actor]['role'] == 'custodian')
        if verb == 'retire_event' and ref in positions:
            require(ref not in retired)
            retired.add(ref)

    # Keep only row positions until checking one batch at a time. Database
    # storage order is independent of the producer's signed event order.
    for rowid, kind, raw, received in db.execute(
            'SELECT rowid,kind,body,received FROM event WHERE source=?', (source,)):
        ref = digest([source, kind, json.loads(raw), received])
        if ref in positions:
            require(ref not in retired and positions[ref] is None)
            positions[ref] = rowid

    verified = partial = gone = 0
    for group, (count, expected) in zip(groups, entries[:len(groups)], strict=True):
        live = [positions[ref] for ref in group if ref not in retired]
        require(None not in live)
        if not live:
            gone += 1
        elif len(live) < count:
            partial += 1
        else:
            # Recompute the request receipt independently of the audit's batch
            # reference. A missing body must never be inferred from its digest.
            events = [json.loads(db.execute('SELECT body FROM event WHERE rowid=?',
                                           (rowid,)).fetchone()[0]) for rowid in live]
            require(digest([{}, dict(events=events, dropped=0),
                            dict(accepted=count, dropped=0)]) == expected)
            verified += 1

    held = db.execute("SELECT 1 FROM flags WHERE k='hold' AND v=1").fetchone()
    return dict(stored_events=len(positions)-len(retired), retired_events=len(retired),
                reverified_batches=verified, partially_retired_batches=partial,
                fully_retired_batches=gone, tenant_hold=held is not None)


def reconcile(cfg, tenant, source, packet, producer, expected, receipt, auditor, checkpoint,
              *, tags=None, interrupted_at=None, retention=False, stopped_after=None,
              provisional_tag=None):
    """Compare a complete history or account for one unresolved sequential send.

    interrupted_at is the 1-based batch under review, never authority to resume.
    The signed ledger must end immediately before or at that batch for this actor.
    stopped_after instead requires an exact, acknowledged inventory prefix.
    It makes no assertion about local files or subsequent delivery.
    """
    require(type(retention) is bool and (not retention or tags is not None))
    if provisional_tag is not None:
        require(source == 'inventory' and interrupted_at is not None and retention
                and type(provisional_tag) is str and re.fullmatch('[0-9a-f]{64}', provisional_tag))
    required = scope(cfg, tenant, source)
    require(producer.public_bytes_raw() != auditor.public_bytes_raw())
    require(set(packet) == {'body', 'signature'} and digest(packet) == expected)
    body = packet['body']
    producer.verify(bytes.fromhex(packet['signature']), canonical(body).encode())
    entries = body['entries']
    require(body == dict(required, entries=entries) and type(entries) is list
            and 0 < len(entries) <= LIMIT)
    confirmed = len(entries)
    if stopped_after is not None:
        require(source == 'inventory' and interrupted_at is None and retention and tags is not None
                and type(stopped_after) is int and 0 < stopped_after < len(entries))
        confirmed = stopped_after
    if interrupted_at is not None:
        require(type(interrupted_at) is int and 1 <= interrupted_at <= len(entries)
                and tags is not None)
        confirmed = interrupted_at - 1
    if tags is not None:
        require(type(tags) in (list, tuple) and len(tags) == confirmed
                and all(type(tag) is str and re.fullmatch('[0-9a-f]{64}', tag) for tag in tags))
        tags = tuple(tags)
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
        groups = []
        current = []
        matched = total = pending = 0
        for verb, ref, tag in db.execute("""SELECT verb,ref,tag FROM audit
                WHERE actor=? AND verb IN ('ingest','events') ORDER BY seq""",
                (required['actor'],)):
            if verb == 'ingest':
                pending += 1
                require(matched < len(entries) and pending <= entries[matched][0])
                if retention:
                    current.append(ref)
            else:
                require(matched < len(entries) and entries[matched] == [pending, ref])
                if tags is not None and matched < confirmed:
                    require(tags[matched] == tag)
                elif provisional_tag is not None:
                    require(matched == confirmed and tag == provisional_tag)
                if retention:
                    groups.append(current)
                    current = []
                matched += 1
                total += pending
                pending = 0
        require(pending == 0)
        details = {}
        if retention:
            details['retention'] = retention_summary(db, cfg['tenants'][tenant], source, groups, entries)
        if interrupted_at is not None:
            require(matched in (confirmed, interrupted_at))
            if provisional_tag is not None:
                # The ledger can corroborate the saved response, but the
                # witness never signed a receipt for this batch.
                require(matched == interrupted_at)
                details['provisional_tag_matched'] = True
            return dict(interrupted_at=interrupted_at, planned_batches=len(entries),
                        committed_batches=matched, committed_events=total,
                        matched_receipts=confirmed, receipt_status='unknown',
                        ledger_status='committed' if matched == interrupted_at else 'absent_at_checkpoint',
                        review_required=True, resume_authorized=False,
                        release='held', customer_acceptance='pending', **details)
        if stopped_after is not None:
            require(matched == confirmed)
            return dict(planned_batches=len(entries), committed_batches=matched, committed_events=total,
                        matched_receipts=confirmed, review_required=True, resume_authorized=False,
                        release='held', customer_acceptance='pending', **details)
        require(matched == len(entries))
    result = dict(matched_batches=matched, matched_events=total, release='held',
                  customer_acceptance='pending', **details)
    if tags is not None:
        result['matched_receipts'] = len(tags)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('tenant')
    parser.add_argument('source')
    for field in ('packet', 'producer', 'receipt', 'auditor'):
        parser.add_argument(field, type=Path)
    parser.add_argument('--interrupted-at', type=int, metavar='N',
                        help='review unresolved batch N (1-based) with exactly N-1 earlier tags')
    parser.add_argument('--tags', nargs='+', type=Path, help='private batch receipts in manifest order')
    parser.add_argument('--retention', action='store_true',
                        help='check stored batches and retirement receipts with saved tags')
    parser.add_argument('--expected', required=True)
    parser.add_argument('--checkpoint', required=True)
    args = parser.parse_args()

    def document(path, limit):
        return json.loads(read_file(path, limit), object_pairs_hook=unique_keys)

    def public(path):
        return Ed25519PublicKey.from_public_bytes(read_file(path, 32))

    try:
        tags = read_tags(args.tags) if args.tags is not None else None
        if args.interrupted_at == 1 and tags is None:
            tags = []
        result = reconcile(load(args.config), args.tenant, args.source,
                           document(args.packet, 131072), public(args.producer), args.expected,
                           document(args.receipt, 4096), public(args.auditor), args.checkpoint,
                           tags=tags, interrupted_at=args.interrupted_at, retention=args.retention)
    except (InvalidSignature, sqlite3.Error, OSError, ValueError, KeyError, TypeError,
            IndexError, AttributeError, RecursionError, OverflowError):
        parser.exit(2, 'Review blocked. Preserve both histories for reconciliation.\n')
    print(json.dumps(result, sort_keys=True))
    if args.interrupted_at is not None:
        parser.exit(3)


if __name__ == '__main__':
    main()
