"""Offline tenant audit checkpoints. A custodian holds the trusted public key and latest digest."""
import argparse
import json
import os
from pathlib import Path
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey

from cyberengine.relay import read_file
from cyberengine.checkpoints import advance,approve,binding,confirm,review,seal
from cyberengine.store import canonical,digest,load
from legacy.defense import unique_keys


def save(path,doc):
    """Publish a complete private receipt without replacing earlier evidence."""
    with tempfile.NamedTemporaryFile(dir=path.parent) as temp:
        temp.write(canonical(doc).encode())
        temp.flush()
        os.fsync(temp.fileno())
        os.link(temp.name,path)
    directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return digest(doc)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode',choices=('seal','confirm','review','approve','advance'))
    p.add_argument('config',type=Path)
    p.add_argument('tenant')
    p.add_argument('key',type=Path)
    p.add_argument('receipt',type=Path)
    p.add_argument('--expected')
    p.add_argument('--reviewed')
    p.add_argument('--out',type=Path)
    p.add_argument('--approval',type=Path)
    a=p.parse_args()
    if a.approval is not None and a.mode!='advance':
        p.error('only advance accepts --approval')
    if a.mode in ('approve','advance'):
        if not a.reviewed or not a.out:
            p.error('supply the reviewed digest and a new output path')
    elif a.reviewed is not None or a.out is not None:
        p.error('only approve and advance accept --reviewed and --out')
    if a.mode=='seal' and a.expected is not None:
        p.error('use advance for a prior checkpoint')
    if a.mode!='seal' and not a.expected:
        p.error('supply the digest retained independently by the custodian')
    cfg=load(a.config)
    raw=read_file(a.key,32)
    if a.mode=='seal':
        doc=seal(cfg,a.tenant,Ed25519PrivateKey.from_private_bytes(raw))
        print(save(a.receipt,doc))
        return
    doc=json.loads(read_file(a.receipt,4096),object_pairs_hook=unique_keys)
    if a.mode in ('approve','advance'):
        key=Ed25519PrivateKey.from_private_bytes(raw)
        if a.mode=='approve':
            result=approve(cfg,a.tenant,doc,key,a.expected,a.reviewed)
        else:
            proof=json.loads(read_file(a.approval,4096),object_pairs_hook=unique_keys) if a.approval else None
            if a.approval and proof is None:
                p.error('empty approval')
            result=advance(cfg,a.tenant,doc,key,a.expected,a.reviewed,approval=proof)
        print(save(a.out,result))
    else:
        action=review if a.mode=='review' else confirm
        print(json.dumps(action(cfg,a.tenant,doc,Ed25519PublicKey.from_public_bytes(raw),a.expected)))


if __name__=='__main__':
    os.umask(0o077)
    main()
