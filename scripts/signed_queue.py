"""Ordered, crash-recoverable intake of completed, producer-signed local reports."""
import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
import sys
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import httpx

from cyberengine.relay import read_file
from cyberengine.reports import POLICIES,project
from cyberengine.store import digest,now
from legacy.defense import unique_keys

SUPPORTED={k for k,v in POLICIES.items() if v['profile']!='heartbeat'}
GENESIS='0'*64


def check(ok):
    if not ok:
        raise ValueError('Invalid queue state or report')


def private(folder):
    check(not folder.is_symlink() and folder.is_dir() and folder.stat().st_uid==os.geteuid()
          and not folder.stat().st_mode & 0o077)


def response_data(response,tenant):
    if response.status_code in (408,429,500,502,503,504):
        raise TimeoutError('Temporary API failure')
    if response.status_code!=200:
        raise PermissionError('Delivery denied')
    check(len(response.content)<=65536)
    body=json.loads(response.content,object_pairs_hook=unique_keys)
    check(set(body)=={'tenant','data','audit_tag'} and body['tenant']==tenant
          and re.fullmatch('[0-9a-f]{64}',body['audit_tag']))
    return body['data'],body['audit_tag']


def grant(client,binding,token):
    tenant,plan,control,asset=binding
    auth={'Authorization':'Bearer '+read_file(token,8192).decode().strip()}
    response=client.get('/v1/'+tenant+'/assessment-grant',headers=auth)
    data,_=response_data(response,tenant)
    if (data['enrollment']!=plan or [control,asset] not in data['bindings']
            or type(data['expires']) is not int or data['expires']<=now()):
        raise PermissionError('Inactive binding')
    return auth


def connect(folder):
    private(folder)
    dbfile=folder/'delivery.sqlite'
    fd=os.open(dbfile,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    try:
        meta=os.fstat(fd)
        check(dbfile.is_file() and meta.st_nlink==1 and meta.st_uid==os.geteuid()
              and not meta.st_mode & 0o077)
    finally:
        os.close(fd)
    db=sqlite3.connect(dbfile,timeout=12)
    db.execute('PRAGMA synchronous=FULL')
    db.execute('''CREATE TABLE IF NOT EXISTS delivery(
        seq INTEGER PRIMARY KEY, binding TEXT NOT NULL, previous TEXT NOT NULL,
        fingerprint TEXT UNIQUE NOT NULL, observation TEXT NOT NULL, stamp INTEGER NOT NULL,
        receipt TEXT UNIQUE, duplicate INTEGER)''')
    return db


def verified_packet(binding,key,seq,previous,raw,signature):
    """Project only the bytes authenticated by the independently pinned producer."""
    tenant,plan,control,asset=binding
    check(type(raw) is bytes and len(raw)<=4194304)
    key.verify(signature,raw)
    envelope=json.loads(raw.decode('utf8'),object_pairs_hook=unique_keys)
    check(set(envelope)=={'tenant','enrollment','control','asset','sequence','previous','observed_at','report'})
    check((envelope['tenant'],envelope['enrollment'],envelope['control'],envelope['asset'])==tuple(binding))
    check(type(envelope['sequence']) is int and envelope['sequence']==seq
          and envelope['previous']==previous and type(envelope['observed_at']) is int
          and 0<=envelope['observed_at']<=now())
    observation=project(control,asset,envelope['report'],envelope['observed_at'],plan)
    fingerprint=sha256(raw).hexdigest()
    return observation,fingerprint


def step(client,binding,token,pin,inbox,state):
    """Attempt at most one sequence number. Never read ahead or discard a pending entry."""
    tenant,plan,control,asset=binding
    check(re.fullmatch('[a-z][a-z0-9-]{1,39}',tenant) and re.fullmatch('[0-9a-f]{64}',plan)
          and control in SUPPORTED and asset in POLICIES[control]['assets'])
    grant(client,binding,token)
    public=read_file(pin,32)
    key=Ed25519PublicKey.from_public_bytes(public)
    scope=digest([binding,public.hex(),POLICIES[control]])
    private(inbox)
    check(inbox.resolve()!=state.resolve())
    with closing(connect(state)) as db:
        # Serialize selection and reservation. A process can die after the server commits.
        with db:
            db.execute('BEGIN IMMEDIATE')
            last=db.execute('SELECT * FROM delivery ORDER BY seq DESC LIMIT 1').fetchone()
            if last and last[1]!=scope:
                raise PermissionError('Different queue scope')
            pending=last and last[6] is None
            if pending:
                seq,previous=last[0],last[2]
            else:
                seq,previous=(last[0]+1,last[3]) if last else (1,GENESIS)
            check(1<=seq<=99999999)
            # Renew after a possible wait for the database lock and before opening any source.
            grant(client,binding,token)
            path=inbox/f'{seq:08d}.json'
            try:
                raw=read_file(path,4194304)
            except FileNotFoundError:
                if pending:
                    raise ValueError('Missing pending input') from None
                return dict(state='waiting',sequence=seq)
            observation,fingerprint=verified_packet(binding,key,seq,previous,raw,
                read_file(path.with_suffix('.sig'),64))
            stamp=observation['observed_at']
            entry=(seq,scope,previous,fingerprint,digest(observation),stamp)
            if pending:
                check(last[:6]==entry)
            else:
                check(not last or stamp>last[5])
                db.execute('INSERT INTO delivery VALUES(?,?,?,?,?,?,NULL,NULL)',entry)
        # Keep the writer lock until the scoped API receipt commits. Re-read the
        # reservation because a concurrent worker may already have reconciled it.
        with db:
            db.execute('BEGIN IMMEDIATE')
            current=db.execute('SELECT * FROM delivery WHERE seq=?',(seq,)).fetchone()
            check(current and current[:6]==entry)
            if current[6] is not None:
                return dict(state='reconciled',sequence=seq)
            auth=grant(client,binding,token)
            check(read_file(pin,32)==public)
            response=client.post('/v1/'+tenant+'/assessment-report',headers=auth,json=observation)
            ack,tag=response_data(response,tenant)
            check(set(ack)=={'accepted','duplicate'} and type(ack['accepted']) is bool
                  and type(ack['duplicate']) is bool and ack['accepted']!=ack['duplicate'])
            db.execute('UPDATE delivery SET receipt=?,duplicate=? WHERE seq=?',(tag,int(ack['duplicate']),seq))
        return dict(state='duplicate' if ack['duplicate'] else 'accepted',sequence=seq)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tenant')
    parser.add_argument('enrollment')
    parser.add_argument('control',choices=sorted(SUPPORTED))
    parser.add_argument('asset')
    for name in ('token','pin','inbox','state'):
        parser.add_argument(name,type=Path)
    parser.add_argument('--ca',type=Path,required=True)
    parser.add_argument('--port',type=int,default=8443)
    parser.add_argument('--every',type=int)
    opts=parser.parse_args()
    if not 1<=opts.port<=65535 or (opts.every is not None and not 5<=opts.every<=3600):
        parser.error('Invalid port or interval')
    binding=(opts.tenant,opts.enrollment,opts.control,opts.asset)
    context=ssl.create_default_context(cafile=str(opts.ca))
    with httpx.Client(base_url=f'https://127.0.0.1:{opts.port}',verify=context,
                      trust_env=False,follow_redirects=False,timeout=5) as client:
        failures=0
        while True:
            try:
                result=step(client,binding,opts.token,opts.pin,opts.inbox,opts.state)
            except (httpx.TransportError,TimeoutError):
                failures+=1
                if not opts.every or failures>=5:
                    sys.exit('Delivery unavailable. Resume with the same binding and journal.')
                time.sleep(min(3600,opts.every*2**failures))
                continue
            except (InvalidSignature,httpx.HTTPError,OSError,ValueError,KeyError,TypeError,
                    AttributeError,RecursionError,OverflowError,sqlite3.Error):
                sys.exit('Intake stopped. Review grant, input sequence, signature and receipt.')
            print(json.dumps(result),flush=True)
            failures=0
            if not opts.every:
                return
            time.sleep(opts.every if result['state']=='waiting' else 0.25)


if __name__=='__main__':
    os.umask(0o077)
    main()
