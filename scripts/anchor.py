"""Offline tenant audit checkpoints. A custodian holds the trusted public key and latest digest."""
import argparse
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey

from cyberengine.relay import read_file
from cyberengine.store import canonical,digest,load,now,txn,verify
from legacy.defense import unique_keys


def binding(cfg,tenant):
    if cfg.get('mode')!='isolated' or tenant not in cfg['tenants']:
        raise ValueError('invalid enrollment')
    return digest([tenant,cfg['issuer'],cfg['tenants'][tenant]])


def seal(cfg,tenant,key):
    scope=binding(cfg,tenant)
    with txn(cfg,tenant,False) as db:
        head=verify(db,cfg,tenant)
        seq=db.execute('SELECT max(seq) FROM audit').fetchone()[0]
        if not seq or head=='genesis':
            raise ValueError('empty audit trail')
        body=dict(version=1,purpose='staging-audit',tenant=tenant,scope=scope,seq=seq,head=head,at=now())
    return dict(body=body,signature=key.sign(canonical(body).encode()).hex())


def confirm(cfg,tenant,receipt,key,expected):
    if set(receipt)!= {'body','signature'} or digest(receipt)!=expected:
        raise ValueError('unexpected receipt')
    body=receipt['body']
    key.verify(bytes.fromhex(receipt['signature']),canonical(body).encode())
    if (set(body)!={'version','purpose','tenant','scope','seq','head','at'}
            or body['purpose']!='staging-audit' or body['version']!=1
            or body['tenant']!=tenant or body['scope']!=binding(cfg,tenant)
            or type(body['seq']) is not int or body['seq']<1
            or type(body['at']) is not int or not 0<body['at']<=now()):
        raise ValueError('wrong scope')
    with txn(cfg,tenant,False) as db:
        verify(db,cfg,tenant)
        saved=db.execute('SELECT tag FROM audit WHERE seq=?',(body['seq'],)).fetchone()
        if not saved or saved[0]!=body['head']:
            raise ValueError('rollback or divergence')
        latest=db.execute('SELECT max(seq) FROM audit').fetchone()[0]
    return dict(verified_through=body['seq'],unanchored=latest-body['seq'],customer_acceptance='pending')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode',choices=('seal','confirm'))
    p.add_argument('config',type=Path)
    p.add_argument('tenant')
    p.add_argument('key',type=Path)
    p.add_argument('receipt',type=Path)
    p.add_argument('--expected')
    a=p.parse_args()
    cfg=load(a.config)
    raw=read_file(a.key,32)
    if a.mode=='seal':
        if a.expected:
            p.error('expected digest applies to confirmation only')
        doc=seal(cfg,a.tenant,Ed25519PrivateKey.from_private_bytes(raw))
        with a.receipt.open('xb') as f:
            f.write(canonical(doc).encode())
            f.flush()
            os.fsync(f.fileno())
        print(digest(doc))
    else:
        if not a.expected:
            p.error('supply the digest retained independently by the custodian')
        doc=json.loads(read_file(a.receipt,4096),object_pairs_hook=unique_keys)
        print(json.dumps(confirm(cfg,a.tenant,doc,Ed25519PublicKey.from_public_bytes(raw),a.expected)))


if __name__=='__main__':
    os.umask(0o077)
    main()
