"""Reconcile a withdrawn synthetic provider's last three runs from private receipts."""
import argparse
import json
import os
from pathlib import Path
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cyberengine import checkpoints
from cyberengine.private_files import read_file
from cyberengine.store import canonical, digest, load, txn, verify
from legacy.defense import unique_keys
from scripts import anchor, provider_cadence, queue_custody
from scripts.assessment_review import review

PURPOSE = 'cyber-engine/provider-cadence/v2'
FIELDS = {'binding', 'terminal', 'shutdown', 'witness', 'stopped', 'observations', 'status_reads'}
STATUS = ('enrollment', 'state', 'expires', 'generation', 'last_run', 'due', 'results')


def require(condition):
    if not condition:
        raise ValueError('inconsistent provider cadence evidence')


def observation(status):
    return digest({name: status[name] for name in STATUS})


def retain(path, binding, trial, terminal, auditor, witness):
    """Keep signed checkpoints and digests. Omit tokens, reports and case details."""
    shutdown, before, recovered, following, revoked, prior, overdue = trial
    require(auditor.public_key().public_bytes_raw() != witness)
    require(all(digest(doc) == pin for doc, pin in (prior, overdue)))
    for row in (before, recovered, following, revoked):
        # Validate the small allowlist before serializing any caller-supplied metadata.
        provider_cadence.reconstruct({}, [], row['_read'])
    body = dict(purpose=PURPOSE, binding=digest(binding), terminal=terminal,
                shutdown=shutdown, witness=digest(witness.hex()), stopped=[prior[0], overdue[0]],
                status_reads=[row['_read'] for row in (before, recovered, following, revoked)],
                observations=[observation(row) for row in (before, recovered, following)])
    return anchor.save(path, queue_custody.sign(auditor, body))


def reconcile(cfg, binding, packet, expected, auditor, witness):
    tenant, enrollment, control, asset = binding
    require(tenant == 'harbor' and cfg.get('mode') == 'isolated' and auditor != witness)
    require(digest(packet) == expected)
    body = queue_custody.authenticate(auditor, packet, PURPOSE, FIELDS)
    require(body['binding'] == digest(binding) and body['witness'] == digest(witness.hex()))
    terminal = body['terminal']
    key = Ed25519PublicKey.from_public_bytes(auditor)
    checked = checkpoints.confirm(cfg, tenant, terminal, key, digest(terminal))
    require(checked['unanchored'] == 0)
    head = terminal['body']['head']
    history = review(cfg, binding, head, quality=True)
    quality = history['quality']
    require(history['reports'] == 1 and history['latest_referenced']
            and quality['distinct_references'] == 1 and quality['repeat_references'] >= 2)
    with txn(cfg, tenant, False) as db:
        db.execute('PRAGMA query_only=ON')
        require(verify(db, cfg, tenant) == head)
        plan = db.execute('SELECT * FROM plan WHERE id=?', (enrollment,)).fetchone()
        require(plan and plan['state'] == 'revoked' and json.loads(plan['targets']) == [[control, asset]])
        rows = db.execute("""SELECT generation,started,results FROM assessment
            WHERE plan=? ORDER BY generation DESC LIMIT 3""", (enrollment,)).fetchall()
        # Reconstruct the observed active states. The persisted plan must stay revoked.
        statuses = [dict(enrollment=enrollment, state='active', expires=plan['expires'],
                         generation=g, last_run=at, due=at+plan['cadence'], results=json.loads(raw))
                    for g, at, raw in reversed(rows)]
        require(len(statuses) == 3 and [observation(s) for s in statuses] == body['observations'])
        require(plan['due'] == statuses[-1]['due'] and statuses[-1]['last_run'] <= terminal['body']['at'])
        reads = body['status_reads']
        require(type(reads) is list and len(reads) == 4)
        statuses = [provider_cadence.reconstruct(row, [[control, asset]], proof)
                    for row, proof in zip(statuses, reads[:3], strict=True)]
        revoked = provider_cadence.withdrawn(statuses[-1], reads[-1])
    require(type(body['stopped']) is list and len(body['stopped']) == 2)
    prior, overdue = [(doc, digest(doc)) for doc in body['stopped']]
    require(overdue[0]['body']['at'] <= terminal['body']['at'])
    trial = (body['shutdown'], *statuses, revoked, prior, overdue)
    timing = provider_cadence.confirm(cfg, head, trial, Ed25519PublicKey.from_public_bytes(witness),
                                      terminal_at=terminal['body']['at'])
    return dict(cadence=timing, release='held', customer_acceptance='pending')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('binding', nargs=4, metavar='SCOPE')
    parser.add_argument('auditor', type=Path)
    parser.add_argument('witness', type=Path)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--expected', required=True)
    args = parser.parse_args()
    try:
        raw = read_file(args.archive, 8192)
        packet = json.loads(raw, object_pairs_hook=unique_keys)
        require(canonical(packet).encode() == raw)
        result = reconcile(load(args.config), args.binding, packet, args.expected,
                           read_file(args.auditor, 32), read_file(args.witness, 32))
    except (InvalidSignature, sqlite3.Error, OSError, ValueError, KeyError, TypeError, IndexError,
            AttributeError, RuntimeError, OverflowError):
        parser.exit(2, 'Review blocked. Preserve the private checkpoints and ledger.\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    os.umask(0o077)
    main()
