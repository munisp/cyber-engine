"""Compare a stopped queue to a separately pinned signed archive without restoring it."""
import argparse
import json
import os
from pathlib import Path
import sqlite3

from cryptography.exceptions import InvalidSignature

from cyberengine.relay import read_file
from cyberengine.store import load
from legacy.defense import unique_keys
from scripts.queue_custody import LIMIT,confirm
from scripts.signed_queue import review_journal


def compare(cfg,binding,public,custodian,backup,expected,state,*,pending=False):
    """Verify the archive against tenant history and compare every local receipt in order."""
    with review_journal(state) as db:
        rows=confirm(cfg,binding,public,custodian,backup,expected,pending=pending)
        stored=db.execute('SELECT * FROM delivery ORDER BY seq')
        for actual,signed in zip(stored,rows,strict=True):
            if actual!=signed:
                raise ValueError('Journal differs from signed delivery checkpoint')
    return dict(matched_rows=len(rows),acknowledged_rows=len(rows)-int(pending),
                pending_sequence=len(rows) if pending else None,release='held')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config',type=Path)
    parser.add_argument('binding',nargs=4,metavar='SCOPE')
    for name in ('producer_public','custodian_public','backup','state'):
        parser.add_argument(name,type=Path)
    parser.add_argument('--expected',required=True)
    parser.add_argument('--pending',action='store_true')
    args=parser.parse_args()
    try:
        document=json.loads(read_file(args.backup,LIMIT),object_pairs_hook=unique_keys)
        result=compare(load(args.config),args.binding,read_file(args.producer_public,32),
                       read_file(args.custodian_public,32),document,args.expected,
                       args.state,pending=args.pending)
    except (InvalidSignature,sqlite3.Error,OSError,ValueError,KeyError,TypeError,
            AttributeError,RecursionError,OverflowError):
        parser.exit(2,'Review blocked. Preserve the stopped queue and verify the trusted checkpoint.\n')
    print(json.dumps(result,sort_keys=True))


if __name__=='__main__':
    os.umask(0o077)
    main()
