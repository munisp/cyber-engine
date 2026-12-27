"""Offline tenant audit checkpoints. A custodian holds the trusted public key and latest digest."""
import argparse
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey

from cyberengine.relay import read_file
from cyberengine.checkpoints import binding,confirm,seal
from cyberengine.store import canonical,digest,load
from legacy.defense import unique_keys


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
