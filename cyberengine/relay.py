"""One local producer file per explicitly assigned tenant/control/asset. Never list directories."""
import argparse
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import time

import httpx

from legacy.defense import unique_keys
from .reports import POLICIES, project
from .posture import PRODUCERS
from .store import now

def read_file(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077 or meta.st_size > limit:
            raise ValueError('Expected a private regular file')
        data = stream.read(limit+1)
        final = os.fstat(stream.fileno())
        if (len(data)>limit or len(data)!=meta.st_size or meta.st_nlink!=1 or meta.st_uid!=os.geteuid()
                or final.st_ctime_ns!=meta.st_ctime_ns or final.st_mtime_ns!=meta.st_mtime_ns):
            raise ValueError('File changed while reading')
        return data

def relay(client, tenant, enrollment, control, asset, token_path, report_path):
    if not re.fullmatch('[a-z][a-z0-9-]{1,39}', tenant) or not re.fullmatch('[0-9a-f]{64}', enrollment):
        raise ValueError('Invalid binding')
    if asset not in POLICIES[control]['assets']:
        raise ValueError('Invalid asset')
    token = read_file(token_path,8192).decode().strip()
    headers = {'Authorization':'Bearer '+token}
    prefix = f'/v1/{tenant}/assessment-'
    grant = client.get(prefix+'grant',headers=headers)
    if grant.status_code != 200:
        raise PermissionError('No active grant')
    response = grant.json()
    if (response['tenant'] != tenant or response['data']['enrollment'] != enrollment
            or [control,asset] not in response['data']['bindings']):
        raise PermissionError('Scope changed')
    data = json.loads(read_file(report_path,4194304),object_pairs_hook=unique_keys)
    fields = {'tenant','asset','control','observed_at','report'}
    if POLICIES[control]['profile'] in PRODUCERS:
        fields.add('enrollment')
        if data.get('enrollment')!=enrollment:
            raise ValueError('Report enrollment mismatch')
    if (set(data) != fields
            or (data['tenant'],data['asset'],data['control']) != (tenant,asset,control)):
        raise ValueError('Report binding mismatch')
    observation = project(control,asset,data['report'],data['observed_at'],enrollment)
    ack = client.post(prefix+'report',headers=headers,json=observation)
    if ack.status_code != 200:
        raise ValueError('No receipt')
    body = ack.json()
    if body.get('tenant')!=tenant or not body.get('audit_tag'):
        raise ValueError('Invalid receipt')
    return body['data']

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('tenant')
    p.add_argument('enrollment')
    p.add_argument('control', choices=sorted(POLICIES))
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
