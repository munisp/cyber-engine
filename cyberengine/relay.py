"""One local producer file per explicitly assigned tenant/control/asset. Never list directories."""
import argparse
import json
import os
from pathlib import Path
import re
import ssl
import secrets
import sys
import time

import httpx

from legacy.defense import unique_keys
from .private_files import read_file
from .reports import POLICIES, project
from .store import now, digest
from .types import Observation
from . import response_binding as rb

SUPPORTED={k for k,v in POLICIES.items() if v['profile']!='heartbeat'}


def response_data(response,tenant):
    if response.status_code in (408,429,500,502,503,504):
        raise TimeoutError('Temporary API failure')
    if response.status_code!=200:
        raise PermissionError('Delivery denied')
    if len(response.content)>65536:
        raise ValueError('Oversize response')
    body=json.loads(response.content,object_pairs_hook=unique_keys)
    if (type(body) is not dict or set(body)!={'tenant','data','audit_tag'} or
            body['tenant']!=tenant or type(body['data']) is not dict or
            type(body['audit_tag']) is not str or not re.fullmatch('[0-9a-f]{64}',body['audit_tag'])):
        raise ValueError('Invalid scoped response')
    return body['data'],body['audit_tag']


def confirm(response,tenant,op,nonce,model,data,tag):
    # Compare against the audit reference computed from our own submission.
    # The peer is authenticated by the configured loopback TLS certificate.
    ref = digest([{},model,data])
    expected = rb.binding(tenant,op,nonce,ref,tag)
    if response.headers.get_list(rb.RESPONSE)!=[expected]:
        raise ValueError('Invalid collector response binding')


def grant(client,binding,token):
    tenant,plan,control,asset=binding
    if (not re.fullmatch('[a-z][a-z0-9-]{1,39}',tenant) or not re.fullmatch('[0-9a-f]{64}',plan)
            or control not in SUPPORTED or asset not in POLICIES[control]['assets']):
        raise ValueError('Invalid binding')
    auth={'Authorization':'Bearer '+read_file(token,8192).decode().strip()}
    nonce=secrets.token_hex(32)
    response=client.get('/v1/'+tenant+'/assessment-grant',headers=auth|{rb.REQUEST:nonce})
    data,tag=response_data(response,tenant)
    if (set(data)!={'enrollment','bindings','expires'} or data['enrollment']!=plan or
            type(data['expires']) is not int or data['expires']<=now() or
            type(data['bindings']) is not list or [control,asset] not in data['bindings']):
        raise PermissionError('Inactive binding')
    seen=set()
    for pair in data['bindings']:
        if (type(pair) is not list or len(pair)!=2 or not all(type(v) is str for v in pair)
                or pair[0] not in SUPPORTED or pair[1] not in POLICIES[pair[0]]['assets']
                or POLICIES[pair[0]]['source']!=POLICIES[control]['source'] or tuple(pair) in seen):
            raise PermissionError('Unexpected grant scope')
        seen.add(tuple(pair))
    confirm(response,tenant,'assessment-grant',nonce,None,data,tag)
    return auth


def parse_ack(response,tenant):
    ack,tag=response_data(response,tenant)
    if (set(ack)!={'accepted','duplicate'} or type(ack['accepted']) is not bool
            or type(ack['duplicate']) is not bool or ack['accepted']==ack['duplicate']):
        raise ValueError('Invalid receipt')
    return ack,tag


def receipt(response,tenant,nonce,model):
    ack,tag=parse_ack(response,tenant)
    confirm(response,tenant,'assessment-report',nonce,model,ack,tag)
    return ack,tag


def submit(client,tenant,auth,observation):
    # Snapshot the normalized model before the transport sees the request.
    model=Observation.model_validate(observation).model_dump()
    nonce=secrets.token_hex(32)
    response=client.post('/v1/'+tenant+'/assessment-report',
                         headers=auth|{rb.REQUEST:nonce},json=observation)
    return receipt(response,tenant,nonce,model)


class SnapshotChanged(ValueError):
    """Stop this attempt and require a new grant and fresh input validation."""


class ReceiptUnconfirmed(ValueError):
    """The server may have committed, but the input changed during submission."""


def revisions(*paths):
    """Sample only named files after authorization. read_file checks ownership and contents."""
    def version(path):
        stat=os.lstat(path)
        return stat.st_dev,stat.st_ino,stat.st_size,stat.st_mtime_ns,stat.st_ctime_ns
    return {path:version(path) for path in paths}


def forward_snapshot(client,binding,token,content,*,versions,pin=None,verified_key=None):
    tenant,plan,control,asset=binding
    data=json.loads(content.decode('utf8'),object_pairs_hook=unique_keys)
    if (type(data) is not dict or set(data)!={'tenant','enrollment','control','asset','observed_at','report'}
            or (data['tenant'],data['enrollment'],data['control'],data['asset'])!=tuple(binding)):
        raise ValueError('Report binding mismatch')
    if type(data['observed_at']) is not int or not 0<=data['observed_at']<=now():
        raise ValueError('Invalid collection time')
    observation=project(control,asset,data['report'],data['observed_at'],plan)
    # Scope and producer custody may change during local projection.
    auth=grant(client,binding,token)
    if pin is not None and read_file(pin,32)!=verified_key:
        raise PermissionError('Producer key changed')
    # A new producer generation can have identical bytes. Never release a
    # previously projected observation after a detected input replacement.
    if not versions or revisions(*versions)!=versions:
        raise SnapshotChanged('Producer snapshot changed')
    def confirm_snapshot():
        # The grant may have expired during the POST. Only inspect metadata.
        # The caller must not advance to a replacement on an ambiguous commit.
        try:
            if revisions(*versions)==versions:
                return
        except OSError:
            pass
        raise ReceiptUnconfirmed('Input changed during submission. Reconcile the original report.')

    try:
        ack,_=submit(client,tenant,auth,observation)
    except (httpx.HTTPError,OSError,ValueError,TypeError,KeyError,RecursionError,OverflowError,AttributeError):
        confirm_snapshot()
        raise
    confirm_snapshot()
    return ack


def relay(client, tenant, enrollment, control, asset, token_path, report_path):
    binding=(tenant,enrollment,control,asset)
    grant(client,binding,token_path)
    versions=revisions(report_path)
    return forward_snapshot(client,binding,token_path,read_file(report_path,4194304),versions=versions)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('tenant')
    p.add_argument('enrollment')
    p.add_argument('control', choices=sorted(SUPPORTED))
    p.add_argument('asset')
    p.add_argument('token',type=Path)
    p.add_argument('report',type=Path)
    p.add_argument('--ca',type=Path,required=True)
    p.add_argument('--port',type=int,default=8443)
    p.add_argument('--once',action='store_true')
    p.add_argument('--every',type=int,default=60)
    a=p.parse_args()
    if not 10<=a.every<=3600 or not 1<=a.port<=65535:
        p.error('Invalid local polling interval or port')
    context=ssl.create_default_context(cafile=str(a.ca))
    with httpx.Client(base_url=f'https://127.0.0.1:{a.port}',verify=context,
                      follow_redirects=False,trust_env=False,timeout=5) as client:
        failures=0
        while True:
            try:
                result=relay(client,a.tenant,a.enrollment,a.control,a.asset,a.token,a.report)
                print(json.dumps(result),flush=True)
                failures=0
            except ReceiptUnconfirmed as exc:
                sys.exit(str(exc))
            except PermissionError:
                sys.exit('Access unavailable. Relay stopped without forwarding evidence.')
            except (httpx.HTTPError, OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError, AttributeError):
                failures+=1
                if a.once or failures>=5:
                    sys.exit('Delivery failed. Check the source envelope and scoped receipt.')
                print('Delivery deferred.',file=sys.stderr)
            if a.once:
                return
            time.sleep(min(3600,a.every*2**failures))
if __name__=='__main__':
    main()
