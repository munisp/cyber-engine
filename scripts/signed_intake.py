"""Optional signed file intake for the 19 completed-report profiles in isolated staging."""
import argparse
import json
import os
from pathlib import Path
import ssl
import sys
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import httpx

from cyberengine import relay
from cyberengine.private_files import read_file
from cyberengine.relay import ReceiptUnconfirmed,SUPPORTED,forward_snapshot,grant


def deliver(client,tenant,enrollment,control,asset,token,export,signature,public_key):
    binding=(tenant,enrollment,control,asset)
    grant(client,binding,token)
    versions=relay.revisions(public_key,signature,export)
    public=read_file(public_key,32)
    verifier=Ed25519PublicKey.from_public_bytes(public)
    sig=read_file(signature,64)
    content=read_file(export,4194304)
    verifier.verify(sig,content)
    return forward_snapshot(client,binding,token,content,versions=versions,
                            pin=public_key,verified_key=public)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tenant')
    parser.add_argument('enrollment')
    parser.add_argument('control',choices=sorted(SUPPORTED))
    parser.add_argument('asset')
    for name in ('token','export','signature','public_key'):
        parser.add_argument(name,type=Path)
    parser.add_argument('--ca',type=Path,required=True)
    parser.add_argument('--port',type=int,default=8443)
    parser.add_argument('--every',type=int)
    opts=parser.parse_args()
    if not 1<=opts.port<=65535 or (opts.every is not None and not 10<=opts.every<=3600):
        parser.error('Invalid port or interval')
    context=ssl.create_default_context(cafile=str(opts.ca))
    with httpx.Client(base_url=f'https://127.0.0.1:{opts.port}',verify=context,
                      trust_env=False,follow_redirects=False,timeout=5) as client:
        while True:
            try:
                ack=deliver(client,opts.tenant,opts.enrollment,opts.control,opts.asset,
                            opts.token,opts.export,opts.signature,opts.public_key)
            except ReceiptUnconfirmed as exc:
                sys.exit(str(exc))
            except (InvalidSignature,httpx.HTTPError,OSError,ValueError,KeyError,TypeError,
                    AttributeError,RecursionError,OverflowError):
                sys.exit('Intake stopped. Check grant, pinned key, signed export and scoped receipt.')
            print(json.dumps(ack),flush=True)
            if opts.every is None:
                return
            time.sleep(opts.every)


if __name__=='__main__':
    main()
