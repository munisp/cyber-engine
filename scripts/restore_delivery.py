"""Rehearse recovery of a revoked synthetic binding without the original stores."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import tempfile

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cyberengine.relay import read_file
from cyberengine.stage import write_private
from cyberengine.store import MAX_ARCHIVE, canonical, digest, recover, txn, verify
from legacy.defense import unique_keys
from scripts import anchor, queue_custody
from scripts.case_history import open_case_history
from scripts.review_delivery import review_chain
from scripts.signed_queue import check, private

MAX_IMAGE = MAX_ARCHIVE


def rehearse(cfg, binding, producer, custodian, archive, expected, auditor, receipt,
             audit_expected, image, image_sha256, *, grants=None, case_history=False):
    tenant, enrollment, control, asset = binding
    check(tenant in ('harbor', 'summit') and cfg['mode'] == 'isolated')
    check(len({producer, custodian, auditor}) == 3)
    check(digest(receipt) == audit_expected and digest(archive) == expected)
    body = receipt['body']
    check(body['tenant'] == tenant and body['scope'] == anchor.binding(cfg, tenant))
    Ed25519PublicKey.from_public_bytes(auditor).verify(
        bytes.fromhex(receipt['signature']), canonical(body).encode())
    raw = read_file(image, MAX_IMAGE)
    check(sha256(raw).hexdigest() == image_sha256)
    keys = cfg['_root'] / tenant
    private(keys)
    # Use only the prechecked bytes. No fallback to a running database or
    # delivery directory, no issuer signing key, no worker and no promotion.
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch).resolve()
        sealed = root / 'snapshot'
        write_private(sealed, raw)
        copy = root / tenant
        copy.mkdir(mode=0o700)
        isolated = dict(cfg, _root=root, tenants={tenant: cfg['tenants'][tenant]})
        for purpose in ('audit.key', 'backup.key'):
            secret = read_file(keys / purpose, 32)
            check(len(secret) == 32)
            write_private(copy / purpose, secret)
        target = root / 'restore'
        status = recover(isolated, tenant, sealed, body['head'], target)
        check(status['policy_matches'])
        (target / 'recovered.db').rename(copy / 'state.db')
        with txn(isolated, tenant, False) as db:
            db.execute('PRAGMA query_only=ON')
            check(verify(db, isolated, tenant) == body['head'])
            plan = db.execute('SELECT state,targets FROM plan WHERE id=?', (enrollment,)).fetchone()
            check(plan and plan['state'] == 'revoked' and [control, asset] in json.loads(plan['targets']))
            check(type(case_history) is bool)
            extra = dict(case_history=open_case_history(db, binding)) if case_history else {}
        journal = queue_custody.recover(isolated, binding, producer, custodian,
                                        archive, expected, root, grants=grants)
        result = review_chain(isolated, binding, producer, custodian, archive, expected,
                              journal, auditor, receipt, audit_expected, grants=grants)
        return dict(**result, **extra, revoked=True, promoted=False,
                    pending_operations=status['pending_reconciliation'])


def document(path, limit):
    return json.loads(read_file(path, limit), object_pairs_hook=unique_keys)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('binding', nargs=4, metavar='SCOPE')
    for name in ('producer', 'custodian', 'archive', 'auditor', 'receipt', 'image'):
        parser.add_argument(name, type=Path)
    for name in ('expected', 'audit-expected', 'image-sha256'):
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--case-history', action='store_true',
                        help='Require one open, scheduler-only report case and replay all its evidence.')
    parser.add_argument('--grant-public', type=Path)
    parser.add_argument('--grant-history', type=Path)
    parser.add_argument('--grant-expected')
    args = parser.parse_args()
    try:
        check(os.geteuid() != 0)
        grants = None
        values = (args.grant_public, args.grant_history, args.grant_expected)
        if any(v is not None for v in values):
            check(all(values))
            grants = (read_file(args.grant_public, 32),
                      document(args.grant_history, queue_custody.LIMIT), args.grant_expected)
        cfg = document(args.config, 1024 * 1024)
        cfg['_root'] = args.config.resolve().parent
        result = rehearse(cfg, args.binding, read_file(args.producer, 32),
                          read_file(args.custodian, 32), document(args.archive, queue_custody.LIMIT),
                          args.expected, read_file(args.auditor, 32), document(args.receipt, 4096),
                          args.audit_expected, args.image, args.image_sha256, grants=grants, case_history=args.case_history)
    except (InvalidSignature, InvalidTag, OSError, sqlite3.Error, ValueError, KeyError,
            TypeError, AttributeError, IndexError, RecursionError, OverflowError):
        parser.exit(2, 'Recovery blocked. Preserve both backups and the independent checkpoints.\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    os.umask(0o077)
    main()
