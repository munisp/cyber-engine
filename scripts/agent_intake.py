"""Forward a signed agent assessment from one private file to a loopback tenant."""
import argparse
import json
from pathlib import Path
import re
import ssl
import time

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cyberengine.agents import AgentBinding, AgentEvidence, AgentReport, signed_bytes
from cyberengine.relay import read_file, response_data
from cyberengine.store import digest, now
from legacy.defense import unique_keys


def project(*, identifier, request_hash, response, http_status, **fields):
    """For a trusted producer. Accept selected columns of an already completed exchange."""
    if (type(identifier) is not str or not identifier.strip()
            or len(identifier.encode('utf-16-le'))>1024):
        raise ValueError('invalid identifier')
    identifier = identifier.strip()
    if type(http_status) is not int or http_status!=200:
        raise ValueError('no successful clearance response')
    if (type(response) is not dict or set(response)!={'skill_identifier','status','integrity'}
            or response['skill_identifier']!=identifier):
        raise ValueError('clearance identity mismatch')
    if request_hash is not None:
        if type(request_hash) is not str:
            raise ValueError('invalid provider hash')
        request_hash = request_hash.lower().removeprefix('sha256:')
    return AgentEvidence(identifier_digest=digest(identifier),provider_hash=request_hash,
                         status=response['status'],integrity=response['integrity'],**fields)


def deliver(client,tenant,binding,token,packet,pin):
    if not re.fullmatch('[a-z][a-z0-9-]{1,39}',tenant):
        raise ValueError('invalid tenant')
    base='/v1/'+tenant+'/agent-'

    def grant():
        auth={'Authorization':'Bearer '+read_file(token,8192).decode().strip()}
        reply=client.get(base+'grant',headers=auth)
        reply.raise_for_status()
        envelope=json.loads(reply.content,object_pairs_hook=unique_keys)
        if (envelope.get('tenant')!=tenant or type(envelope.get('data')) is not list or
                sum(row.get('asset')==binding.asset and row.get('enrollment')==binding.enrollment
                    and type(row.get('expires')) is int and row['expires']>now()
                    for row in envelope['data'])!=1):
            raise PermissionError('no matching enrollment')
        return auth

    grant()
    public=read_file(pin,32)
    raw=json.loads(read_file(packet,32768).decode(),object_pairs_hook=unique_keys)
    report=AgentReport.model_validate(raw)
    if (report.evidence.tenant!=tenant or report.evidence.asset!=binding.asset or
            report.evidence.enrollment!=binding.enrollment):
        raise PermissionError('mismatched agent scope')
    Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(report.signature),
                                                    signed_bytes(report.evidence))
    auth=grant()
    if public!=read_file(pin,32):
        raise PermissionError('producer pin changed')
    reply=client.post(base+'report',headers=auth,json=report.model_dump())
    result,_=response_data(reply,tenant)
    if (set(result)!={'duplicate','observation'} or type(result['duplicate']) is not bool or
            not re.fullmatch('[0-9a-f]{64}',result['observation'])):
        raise ValueError('invalid agent receipt')
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('tenant','asset','enrollment'):
        p.add_argument(key)
    for key in ('token','packet','pin'):
        p.add_argument(key,type=Path)
    p.add_argument('--ca',type=Path,required=True)
    p.add_argument('--port',type=int,default=8443)
    p.add_argument('--every',type=int)
    opts=p.parse_args()
    if not 1<=opts.port<=65535 or (opts.every is not None and not 10<=opts.every<=3600):
        p.error('invalid local port or interval')
    binding=AgentBinding(asset=opts.asset,enrollment=opts.enrollment)
    with httpx.Client(base_url=f'https://127.0.0.1:{opts.port}',trust_env=False,
                      verify=ssl.create_default_context(cafile=str(opts.ca)),
                      follow_redirects=False,timeout=10) as client:
        while True:
            try:
                result=deliver(client,opts.tenant,binding,opts.token,opts.packet,opts.pin)
            except Exception:
                raise SystemExit('Agent intake stopped. Check scope, signature and service health.') from None
            print(json.dumps(result),flush=True)
            if opts.every is None:
                break
            time.sleep(opts.every)


if __name__=='__main__':
    main()
