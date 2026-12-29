"""Review one synthetic assessment backlog at an exact signed tenant checkpoint."""
import argparse
import json
import os
from pathlib import Path
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cyberengine.relay import read_file
from cyberengine.store import load
from legacy.defense import unique_keys
from scripts.anchor import confirm
from scripts.assessment_review import review


def checked_history(cfg,binding,receipt,public,expected,*,quality=False,paused=False):
    tenant=binding[0]
    if cfg.get('mode')!='isolated' or tenant not in ('harbor','summit'):
        raise ValueError('unknown staging scope')
    confirmed=confirm(cfg,tenant,receipt,public,expected)
    if confirmed['unanchored']!=0:
        raise ValueError('checkpoint covers only a prefix')
    # Recheck the head inside the read transaction in case another commit followed confirmation.
    return review(cfg,binding,receipt['body']['head'],quality=quality,paused=paused)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config',type=Path)
    parser.add_argument('binding',nargs=4,metavar='SCOPE')
    parser.add_argument('public',type=Path)
    parser.add_argument('receipt',type=Path)
    parser.add_argument('--expected',required=True)
    parser.add_argument('--quality',action='store_true',
                        help='separate original reports from scheduled evaluation outcomes and freshness')
    parser.add_argument('--paused',action='store_true',
                        help='require an unexpired paused plan and show queued source verdicts')
    args=parser.parse_args()
    try:
        receipt=json.loads(read_file(args.receipt,4096),object_pairs_hook=unique_keys)
        public=Ed25519PublicKey.from_public_bytes(read_file(args.public,32))
        history=checked_history(load(args.config),args.binding,receipt,public,args.expected,
                                quality=args.quality,paused=args.paused)
    except (InvalidSignature,sqlite3.Error,OSError,ValueError,KeyError,TypeError,IndexError,
            AttributeError,RecursionError,OverflowError):
        parser.exit(2,'Review blocked. Preserve the ledger and verify scope and checkpoint.\n')
    print(json.dumps(dict(history=history,release='held',customer_acceptance='pending'),sort_keys=True))


if __name__=='__main__':
    os.umask(0o077)
    main()
