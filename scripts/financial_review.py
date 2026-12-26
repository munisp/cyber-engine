"""Offline review of a withdrawn synthetic settlement mandate at a pinned audit head."""
import argparse
import json
from pathlib import Path
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import HTTPException

from cyberengine import financial as fs
from cyberengine.financial_service import EXERCISES, reports, retain_facts
from cyberengine.relay import read_file
from cyberengine.release_review import active
from cyberengine.store import digest, load, txn, verify
from legacy.defense import unique_keys
from scripts.anchor import confirm


def require(value):
    if not value:
        raise ValueError('unconfirmed settlement history')


def commitment(tenant, enrollment, settings, packets):
    """Pin ordered normalized revisions from the sender, excluding transport retries."""
    plan = fs.FinancialPlan.model_validate(settings)
    refs = []
    for raw in packets:
        batch = fs.FinancialBatch.model_validate(raw)
        require(batch.tenant == tenant and batch.enrollment == enrollment)
        refs.append(digest(batch.model_dump()))
    require(refs and len(set(refs)) == len(refs))
    return digest(['settlement-history-v1', tenant, enrollment, plan.model_dump(), refs])


def review(cfg, tenant, enrollment, expected, receipt, auditor, checkpoint):
    require(tenant in ('harbor', 'summit') and cfg['mode'] == 'isolated')
    require(confirm(cfg, tenant, receipt, auditor, checkpoint)['unanchored'] == 0)
    with txn(cfg, tenant, False) as db:
        db.execute('PRAGMA query_only=ON')
        require(verify(db, cfg, tenant) == receipt['body']['head'])
        return replay(db, cfg['tenants'][tenant], tenant, enrollment, expected, auditor)


def check_revision(plan, previous, batch, at):
    require(batch.revision == previous.revision + 1 and batch.observed_at > previous.observed_at)
    for name in ('core', 'rail'):
        before = {r.ref for r in getattr(previous, name).rows}
        require(before <= {r.ref for r in getattr(batch, name).rows})
    for name in EXERCISES:
        old, new = getattr(previous.assurance, name), getattr(batch.assurance, name)
        if old:
            require(new and new.completed >= old.completed)
    for item in fs.calendar_review(plan, previous.assurance, at):
        if any(d['state'] != 'recorded' for d in item['delivery']):
            name = item['kind']
            require(getattr(previous.assurance, name).report_ref ==
                    getattr(batch.assurance, name).report_ref)


def replay(db, scope, tenant, enrollment, expected, auditor):
    plan = None
    withdrawn = False
    opened = {}
    packets = []
    seen_reports = {}
    failed = unknown = closed = 0
    for raw, tag in db.execute('SELECT body,tag FROM assurance_history ORDER BY seq'):
        row = json.loads(raw, object_pairs_hook=unique_keys)
        actor, at, kind = row['actor'], row['at'], row['kind']
        if tag == enrollment:
            require(kind == 'fs_plan' and row['id'] == 'settlement' and plan is None)
            require(row['scope'] == digest([tenant, scope]) and active(scope, actor, 'owner', at))
            plan = fs.FinancialPlan.model_validate(row['plan'])
            fs.validate_plan(plan, scope, actor, at)
            require(auditor.public_bytes_raw().hex() not in
                    {getattr(plan, s+'_key') for s in fs.SOURCES})
            start, owner = at, actor
            continue
        if row['id'] != enrollment:
            continue
        require(plan and not withdrawn and start <= at < plan.expires)
        require(active(scope, owner, 'owner', at))
        if kind == 'fs_revoke':
            require(active(scope, actor, 'owner', at))
            withdrawn = True
        elif kind == 'fs_batch':
            require('database' in scope['sources'] and active(scope, actor, 'collector', at)
                    and scope['access'][actor]['source'] == 'database')
            batch = fs.FinancialBatch.model_validate(row['signed_packet'])
            require(batch.enrollment == enrollment)
            fs.authenticate(batch, tenant, plan, start, at)
            result = fs.evaluate(plan, batch, scope, at)
            require(not result['stale'] and result['controls'] == row['checks'])
            failed += list(row['checks'].values()).count('fail')
            unknown += list(row['checks'].values()).count('unknown')
            incoming = reports(batch)
            for ref in incoming:
                if ref in seen_reports:
                    retain_facts(seen_reports[ref], incoming)
                seen_reports[ref] = batch
            prior = opened.get(batch.sequence)
            if prior:
                require(not prior['closed'])
                check_revision(plan, prior['batch'], batch, at)
            else:
                require(batch.sequence == len(opened)+1 <= 256 and batch.revision == 1)
                if opened:
                    require(batch.observed_at > opened[batch.sequence-1]['batch'].observed_at)
            opened[batch.sequence] = dict(batch=batch, receipt=tag, reviewer=None,
                                         finding=prior['finding'] if prior else tag, closed=False)
            packets.append(row['signed_packet'])
        else:
            require(kind in ('fs_verify', 'fs_close') and row['sequence'] == closed+1)
            current = opened[row['sequence']]
            require(not current['closed'] and current['receipt'] == row['receipt']
                    and current['finding'] == row['finding'])
            checks = fs.evaluate(plan, current['batch'], scope, at)['controls']
            require(set(checks.values()) == {'pass'})
            if kind == 'fs_verify':
                require(not active(scope, current['reviewer'], 'reviewer', at)
                        and actor != owner
                        and active(scope, actor, 'reviewer', at))
                current['reviewer'] = actor
            else:
                require(active(scope, actor, 'owner', at) and actor != current['reviewer']
                        and active(scope, current['reviewer'], 'reviewer', at))
                current['closed'] = True
                closed += 1
    require(withdrawn and commitment(tenant, enrollment, plan.model_dump(), packets) == expected)
    return dict(revisions=len(packets), closed=closed, outstanding=len(opened)-closed,
                historical_failures=failed, historical_unknowns=unknown, withdrawn=True,
                release='held', customer_acceptance='pending')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('config', 'sender_pin', 'receipt', 'auditor'):
        parser.add_argument(name, type=Path)
    parser.add_argument('tenant', choices=('harbor', 'summit'))
    parser.add_argument('--checkpoint', required=True)
    parser.add_argument('--expected', required=True)
    args = parser.parse_args()
    try:
        pin = json.loads(read_file(args.sender_pin, 1024), object_pairs_hook=unique_keys)
        require(digest(pin) == args.expected and set(pin) == {'purpose','enrollment','expected'}
                and pin['purpose'] == 'settlement-history-v1')
        receipt = json.loads(read_file(args.receipt, 4096), object_pairs_hook=unique_keys)
        auditor = Ed25519PublicKey.from_public_bytes(read_file(args.auditor, 32))
        result = review(load(args.config), args.tenant, pin['enrollment'], pin['expected'],
                        receipt, auditor, args.checkpoint)
    except (InvalidSignature, HTTPException, sqlite3.Error, OSError, ValueError, KeyError,
            TypeError, IndexError, AttributeError, RecursionError, OverflowError):
        parser.exit(2, 'Review blocked. Preserve the mandate and both histories.\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
