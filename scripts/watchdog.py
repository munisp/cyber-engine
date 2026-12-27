"""Local, one-tenant source monitor. Store status changes, never send messages."""
import argparse
import json
import os
from pathlib import Path
import re
import sqlite3
from scripts.monitor_journal import record
import ssl
import time

import httpx

from cyberengine.catalog import SOURCES
from cyberengine.relay import read_file
from cyberengine.store import now
from legacy.defense import unique_keys


def observe(client,base,tenant,source,token):
    if (not re.fullmatch(r'https://127\.0\.0\.1:[0-9]{1,5}',base)
            or not re.fullmatch('[a-z][a-z0-9-]{1,39}',tenant) or source not in SOURCES):
        raise ValueError('invalid local monitor binding')
    try:
        response=client.get(f'{base}/v1/{tenant}/source-health',
                            headers={'Authorization':'Bearer '+token})
        if response.status_code!=200 or len(response.content)>65536:
            return 'unavailable'
        body=json.loads(response.content,object_pairs_hook=unique_keys)
        if body['tenant']!=tenant or not re.fullmatch('[0-9a-f]{64}',body['audit_tag']):
            return 'unavailable'
        row,=[item for item in body['data'] if item['source']==source]
        if (any(type(row[key]) is not bool for key in ('maintenance','silent','late','attention')) or
                any(type(row[key]) is not int or row[key]<0 for key in ('beat','delay','dropped','until'))):
            return 'unavailable'
        if row['maintenance']:
            return 'maintenance' if row['until']>now() and not row['attention'] else 'unavailable'
        if row['silent'] or row['late'] or row['dropped'] or row['attention']:
            return 'alarm'
        if not 0<row['beat']<=now() or row['delay']>120:
            return 'unavailable'
        return 'healthy'
    except (httpx.HTTPError,TypeError,ValueError,KeyError,RecursionError):
        return 'unavailable'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    parser.add_argument('tenant')
    parser.add_argument('source',choices=SOURCES)
    parser.add_argument('token',type=Path)
    parser.add_argument('--ca',required=True,type=Path)
    parser.add_argument('--port',type=int,default=8443)
    parser.add_argument('--every',type=int)
    parser.add_argument('--resume',help='last separately retained poll pin')
    opts=parser.parse_args()
    pin=opts.resume
    if not 1<=opts.port<=65535 or (opts.every is not None and not 5<=opts.every<=300):
        parser.error('invalid port or interval')
    with httpx.Client(verify=ssl.create_default_context(cafile=str(opts.ca)),trust_env=False,
                      follow_redirects=False,timeout=5) as client:
        while True:
            try:
                token=read_file(opts.token,8192).decode().strip()
                state=observe(client,f'https://127.0.0.1:{opts.port}',opts.tenant,opts.source,token)
            except (ValueError,OSError):
                state='unavailable'
            try:
                receipt=record(opts.folder,opts.tenant,opts.source,state,expected=pin)
            except (ValueError,OSError,sqlite3.Error):
                print(json.dumps(dict(state='unavailable',journal='unverified')),flush=True)
                return 3
            pin=receipt['pin']
            print(json.dumps(receipt),flush=True)
            if not opts.every:
                return {'healthy':0,'maintenance':1,'alarm':2,'unavailable':3}[state]
            time.sleep(opts.every)


if __name__=='__main__':
    os.umask(0o077)
    raise SystemExit(main())
