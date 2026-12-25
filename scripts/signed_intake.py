"""Optional signed file intake for the eight completed-report profiles in isolated staging."""
import argparse
import json
import os
from pathlib import Path
import re
import ssl
import sys
import tempfile
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import httpx

from cyberengine.posture import PRODUCERS
from cyberengine.relay import read_file, relay
from cyberengine.reports import POLICIES
from cyberengine.store import now

SUPPORTED = {name for name,rule in POLICIES.items() if rule['profile'] in PRODUCERS}


def deliver(client,tenant,enrollment,control,asset,token,export,signature,public_key):
    if (not re.fullmatch('[a-z][a-z0-9-]{1,39}',tenant) or
            not re.fullmatch('[a-f0-9]{64}',enrollment) or control not in SUPPORTED or
            asset not in POLICIES[control]['assets']):
        raise ValueError('Invalid binding')
    auth = read_file(token,8192).decode().strip()
    response = client.get('/v1/'+tenant+'/assessment-grant',headers={'Authorization':'Bearer '+auth})
    if response.status_code!=200:
        raise PermissionError('No grant')
    receipt = response.json()
    grant = receipt['data']
    if (receipt['tenant']!=tenant or not receipt.get('audit_tag') or grant['enrollment']!=enrollment or
            [control,asset] not in grant['bindings'] or grant['expires']<=now()):
        raise PermissionError('Grant mismatch')
    # The trusted key comes from the operator's configuration, never from an export.
    verifier = Ed25519PublicKey.from_public_bytes(read_file(public_key,32))
    sig = read_file(signature,64)
    content = read_file(export,4194304)
    verifier.verify(sig,content)
    # Project the verified bytes only. Reopening the producer path could pick up a different version.
    with tempfile.TemporaryDirectory() as directory:
        private = Path(directory)/'verified.json'
        with private.open('xb') as f:
            os.fchmod(f.fileno(),0o600)
            f.write(content)
        return relay(client,tenant,enrollment,control,asset,token,private)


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
            except (InvalidSignature,httpx.HTTPError,OSError,ValueError,KeyError,TypeError,
                    AttributeError,RecursionError,OverflowError):
                sys.exit('Intake stopped. Check grant, pinned key, signed export and scoped receipt.')
            print(json.dumps(ack),flush=True)
            if opts.every is None:
                return
            time.sleep(opts.every)


if __name__=='__main__':
    main()
