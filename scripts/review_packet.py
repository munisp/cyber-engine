"""Export and verify short-lived, independently signed *staging* reviews.

No API accepts these files. They have no production authorization effect.
"""
import argparse
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cyberengine.assurance import GATES
from cyberengine.relay import read_file
from cyberengine.release_review import status
from cyberengine.store import canonical,digest,load,now,txn
from scripts.preflight import inspect
from scripts.release import contents
from scripts.regression_inventory import verify_results


def packet(cfg,tenant,gate):
    if cfg.get('mode')!='isolated' or gate not in GATES or tenant not in cfg['tenants']:
        raise ValueError('unknown review scope')
    scope=cfg['tenants'][tenant]
    if scope.get('acceptance')!='pending':
        raise ValueError('unexpected scope')
    with txn(cfg,tenant,False) as db:
        view=status(db,cfg,tenant)
    current=view['gates'][gate]
    if current['local_review']!='examined':
        raise ValueError('no current two-person local review')
    row=current['last']
    # No names, contact routes, inventories, raw event details or original documents.
    return dict(purpose='cyber-engine-staging-review-v1',tenant=tenant,gate=gate,
                condition=GATES[gate],scope_sha256=digest(scope),checkpoint=view['checkpoint'],
                revision=row['tag'],expires=row['expires'],reviewed_at=row['at'],
                production_ready=False,customer_acceptance='pending')


def verify_packet(cfg,tenant,gate,document,owner,reviewer):
    if owner[0]==reviewer[0]:
        raise ValueError('independent pinned signing keys required')
    for pin,signature in (owner,reviewer):
        Ed25519PublicKey.from_public_bytes(pin).verify(signature,document)
    fresh=packet(cfg,tenant,gate)
    if document!=canonical(fresh).encode() or fresh['expires']<=now():
        raise ValueError('different or expired review')
    return dict(gate=gate,review_signatures=2,release='held',customer_acceptance='pending',
                production_ready=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=['export','verify'])
    parser.add_argument('config',type=Path)
    parser.add_argument('tenant')
    parser.add_argument('gate',choices=sorted(GATES))
    parser.add_argument('document',type=Path)
    parser.add_argument('--owner',nargs=2,metavar=('PIN','SIGNATURE'),type=Path)
    parser.add_argument('--reviewer',nargs=2,metavar=('PIN','SIGNATURE'),type=Path)
    args=parser.parse_args()
    if args.document.resolve().is_relative_to(Path.cwd().resolve()):
        parser.error('keep review files outside the repository')
    files=contents(Path.cwd())
    inspect(files)
    verify_results(files)
    cfg=load(args.config)
    if args.command=='export':
        if args.owner or args.reviewer:
            parser.error('pins and signatures are for verification only')
        data=canonical(packet(cfg,args.tenant,args.gate)).encode()
        with args.document.open('xb') as f:
            f.write(data)
        return
    if not args.owner or not args.reviewer:
        parser.error('provide the independent owner and reviewer pins and signatures')
    def pair(paths):
        return read_file(paths[0],32),read_file(paths[1],64)
    print(canonical(verify_packet(cfg,args.tenant,args.gate,read_file(args.document,4096),
                                  pair(args.owner),pair(args.reviewer))))


if __name__=='__main__':
    os.umask(0o077)
    main()
