"""Compare a stopped queue to a separately pinned signed archive without restoring it."""
import argparse
import json
import os
from pathlib import Path
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from scripts.review_backlog import checked_history
from scripts import grant_history

from cyberengine.relay import read_file
from cyberengine.store import load
from legacy.defense import unique_keys
from scripts.queue_custody import DRAINED,LIMIT,confirm
from scripts.signed_queue import review_journal


def compare(cfg,binding,public,custodian,backup,expected,state,*,pending=False,ledger_head=None,grants=None):
    """Verify the archive against tenant history and compare every local receipt in order."""
    with review_journal(state) as db:
        rows=confirm(cfg,binding,public,custodian,backup,expected,pending=pending,ledger_head=ledger_head,grants=grants)
        stored=db.execute('SELECT * FROM delivery ORDER BY seq')
        for actual,signed in zip(stored,rows,strict=True):
            if actual!=signed:
                raise ValueError('Journal differs from signed delivery checkpoint')
    result=dict(matched_rows=len(rows),acknowledged_rows=len(rows)-int(pending),
                pending_sequence=len(rows) if pending else None,release='held')
    if grants is not None and not pending:
        result.update(grant_history=backup['body']['grant_history'],grant_bound=True)
    elif grants is not None:
        mark=backup['body']['interruption']
        result.update(server_state=mark['status'],grant_history=mark['grant_history'])
    return result


def review_chain(cfg,binding,public,custodian,backup,expected,state,auditor,receipt,audit_expected,*,grants=None,quality=False):
    """Match a drained signed queue and assessment history to one exact audit head."""
    if len({public,custodian,auditor})!=3:
        raise ValueError('distinct producer, custody and audit keys required')
    history=checked_history(cfg,binding,receipt,Ed25519PublicKey.from_public_bytes(auditor),audit_expected,quality=quality)
    # The journal and ledger are read in separate transactions. Require the
    # verified ledger to remain at the same head when matching every receipt.
    bound=backup['body']['purpose']==DRAINED
    if grants is not None and grants[0] in (public,custodian,auditor):
        raise ValueError('distinct grant observer key required')
    result=compare(cfg,binding,public,custodian,backup,expected,state,ledger_head=receipt['body']['head'],
                   grants=grants if bound else None)
    if result['acknowledged_rows']!=history['reports']:
        raise ValueError('unmatched report history')
    # Legacy archives allow a separate offline comparison only.
    if grants is not None and not bound:
        observer,documents,pin=grants
        result['grant_history']=grant_history.match(cfg,binding,public,observer,documents,pin,
            backup['body']['entries'],receipt['body']['head'])
    return dict(**result,history=history,customer_acceptance='pending')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config',type=Path)
    parser.add_argument('binding',nargs=4,metavar='SCOPE')
    for name in ('producer_public','custodian_public','backup','state'):
        parser.add_argument(name,type=Path)
    parser.add_argument('--expected',required=True)
    parser.add_argument('--pending',action='store_true')
    parser.add_argument('--quality',action='store_true',
                        help='include evaluation reasons and repeat references at the signed audit head')
    parser.add_argument('--audit-public',type=Path)
    parser.add_argument('--audit-receipt',type=Path)
    parser.add_argument('--audit-expected')
    parser.add_argument('--grant-public',type=Path)
    parser.add_argument('--grant-history',type=Path)
    parser.add_argument('--grant-expected')
    args=parser.parse_args()
    audit=(args.audit_public,args.audit_receipt,args.audit_expected)
    combined=any(value is not None for value in audit)
    grant=(args.grant_public,args.grant_history,args.grant_expected)
    requested=any(value is not None for value in grant)
    if requested and not all(grant):
        parser.error('grant review needs all three grant inputs')
    if args.quality and not combined:
        parser.error('quality review requires the signed audit checkpoint')
    if combined and (args.pending or not all(audit)):
        parser.error('combined review requires a drained journal and all three audit inputs')
    try:
        document=json.loads(read_file(args.backup,LIMIT),object_pairs_hook=unique_keys)
        inputs=(load(args.config),args.binding,read_file(args.producer_public,32),
                read_file(args.custodian_public,32),document,args.expected,args.state)
        grants=None
        if requested:
            grants=(read_file(args.grant_public,32),
                    json.loads(read_file(args.grant_history,LIMIT),object_pairs_hook=unique_keys),
                    args.grant_expected)
        if combined:
            receipt=json.loads(read_file(args.audit_receipt,4096),object_pairs_hook=unique_keys)
            result=review_chain(*inputs,read_file(args.audit_public,32),receipt,args.audit_expected,grants=grants,quality=args.quality)
        else:
            result=compare(*inputs,pending=args.pending,grants=grants)
    except (InvalidSignature,sqlite3.Error,OSError,ValueError,KeyError,TypeError,
            AttributeError,RecursionError,OverflowError):
        parser.exit(2,'Review blocked. Preserve the stopped queue and verify the trusted checkpoint.\n')
    print(json.dumps(result,sort_keys=True))


if __name__=='__main__':
    os.umask(0o077)
    main()
