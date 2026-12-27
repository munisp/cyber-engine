"""Recover a drained or interrupted signed-report journal from independently signed metadata in staging."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from cyberengine.relay import read_file
from cyberengine.store import canonical, digest, load
from legacy.defense import unique_keys
from scripts.anchor import binding as tenant_scope
from scripts.receipt_review import validate
from scripts.signed_queue import GENESIS, POLICIES, SUPPORTED, check, checkpoint, connect, private, review_journal, verified_packet

MAX_ROWS = 65536
LIMIT = 32 * 1024 * 1024
PRODUCER = 'cyber-engine/producer-batch/v1'
WITNESSED = 'cyber-engine/interrupted-delivery/v2'
INTERRUPTED = 'cyber-engine/interrupted-delivery/v1'
CUSTODY = 'cyber-engine/delivery-backup/v1'
DRAINED = 'cyber-engine/delivery-backup/v2'


def scope_id(binding, public):
    tenant, enrollment, control, asset = binding
    check(re.fullmatch('[a-z][a-z0-9-]{1,39}',tenant) and re.fullmatch('[0-9a-f]{64}',enrollment)
          and control in SUPPORTED and asset in POLICIES[control]['assets'] and len(public)==32)
    return digest([binding,public.hex(),POLICIES[control]])


def sign(key, body):
    return dict(body=body, signature=key.sign(canonical(body).encode()).hex())


def authenticate(public, document, purpose, fields):
    check(type(document) is dict and set(document)=={'body','signature'}
          and type(document['signature']) is str and re.fullmatch('[0-9a-f]{128}',document['signature']))
    body=document['body']
    check(type(body) is dict and set(body)==fields|{'purpose'} and body['purpose']==purpose)
    Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(document['signature']),
                                                     canonical(body).encode())
    return body


def attest(binding, signer, packets):
    """Producer side only. Take ordered (bytes, detached signature) pairs at publication."""
    key=signer.public_key()
    scope=scope_id(binding,key.public_bytes_raw())
    previous=chain=GENESIS
    count=0
    stamp=-1
    for count,(packet,signature) in enumerate(packets,1):
        check(count<=MAX_ROWS)
        obs,previous=verified_packet(binding,key,count,previous,packet,signature)
        check(obs['observed_at']>stamp)
        stamp=obs['observed_at']
        chain=digest([chain,count,previous,digest(obs),stamp])
    check(count)
    return sign(signer,dict(purpose=PRODUCER,scope=scope,count=count,head=previous,chain=chain))


def check_manifest(binding, public, manifest):
    producer=authenticate(public,manifest,PRODUCER,{'scope','count','head','chain'})
    check(producer['scope']==scope_id(binding,public) and type(producer['count']) is int
          and 1<=producer['count']<=MAX_ROWS)
    return producer


def rows_from(binding, public, manifest, entries, *, pending=False):
    proof=check_manifest(binding,public,manifest)
    check(type(entries) is list and len(entries)==proof['count'])
    previous=chain=GENESIS
    records=[]
    for seq,item in enumerate(entries,1):
        check(type(item) is list and len(item)==5)
        fingerprint,observation,stamp,receipt,duplicate=item
        check(all(type(x) is str and re.fullmatch('[0-9a-f]{64}',x)
                  for x in (fingerprint,observation)))
        check(type(stamp) is int and 0<=stamp<2**31)
        if pending and seq==len(entries):
            check(receipt is None and duplicate is None)
        else:
            check(type(receipt) is str and re.fullmatch('[0-9a-f]{64}',receipt)
                  and type(duplicate) is int and duplicate in (0,1))
        chain=digest([chain,seq,fingerprint,observation,stamp])
        records.append((seq,proof['scope'],previous,*item))
        previous=fingerprint
    check(chain==proof['chain'] and previous==proof['head'])
    return records


def _grant_pin(public,custodian,grants,pending):
    if grants is None:
        return None
    observer,documents,expected=grants
    check(type(observer) is bytes and len(observer)==32
          and observer not in (public,custodian) and type(documents) is list
          and digest(documents)==expected)
    return digest([WITNESSED if pending else DRAINED,observer.hex(),expected])


def seal(cfg,binding,public,manifest,state,custodian,*,pending=False,grants=None):
    """Require a drained journal by default. Explicit pending mode requires one open tail."""
    tenant=binding[0]
    scoped=tenant_scope(cfg,tenant)
    key=custodian.public_key().public_bytes_raw()
    check(public!=key)
    pin=_grant_pin(public,key,grants,pending)
    proof=check_manifest(binding,public,manifest)
    entries=[]
    expected=GENESIS
    with review_journal(state,signed_migration=True) as db:
        cursor=db.execute('''SELECT seq,binding,previous,fingerprint,observation,stamp,receipt,duplicate
                             FROM delivery ORDER BY seq''')
        for seq,scope,prev,*item in cursor:
            check(len(entries)<proof['count'] and seq==len(entries)+1 and scope==proof['scope']
                  and prev==expected)
            expected=item[0]
            entries.append(item)
        rows=rows_from(binding,public,manifest,entries,pending=pending)
        result=validate(cfg,binding,proof['scope'],rows,proof['count'],proof['head'],pending=pending,
                        provenance=(public,grants) if grants is not None else None)
    body=dict(purpose=CUSTODY,tenant_scope=scoped,manifest=manifest,entries=entries)
    if pending:
        body.update(purpose=INTERRUPTED,interruption=result)
    if pin is not None:
        body.update(purpose=WITNESSED if pending else DRAINED,grant_pin=pin)
        if not pending:
            body['grant_history']=result
    return sign(custodian,body)


def confirm(cfg,binding,public,custodian,backup,expected,*,pending=False,ledger_head=None,grants=None):
    """No access to the producer inbox or relay token, even after revocation."""
    check(public!=custodian and digest(backup)==expected)
    fields={'tenant_scope','manifest','entries'}
    pin=_grant_pin(public,custodian,grants,pending)
    if pending:
        if pin is None:
            body=authenticate(custodian,backup,INTERRUPTED,fields|{'interruption'})
        else:
            body=authenticate(custodian,backup,WITNESSED,fields|{'interruption','grant_pin'})
            check(body['grant_pin']==pin)
        mark=body['interruption']
        check(type(mark) is dict and type(mark.get('anchor')) is str)
    elif pin is not None:
        body=authenticate(custodian,backup,DRAINED,fields|{'grant_pin','grant_history'})
        check(body['grant_pin']==pin)
    else:
        body=authenticate(custodian,backup,CUSTODY,fields)
    check(body['tenant_scope']==tenant_scope(cfg,binding[0]))
    rows=rows_from(binding,public,body['manifest'],body['entries'],pending=pending)
    seen=validate(cfg,binding,scope_id(binding,public),rows,len(rows),rows[-1][3],
                  pending=pending,anchor=mark['anchor'] if pending else None,ledger_head=ledger_head,
                  provenance=(public,grants) if grants is not None else None)
    if pending:
        check(canonical(seen)==canonical(mark))
    elif pin is not None:
        check(canonical(seen)==canonical(body['grant_history']))
    return rows


def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def recover(cfg,binding,public,custodian,backup,expected,parent,*,pending=False,grants=None):
    """Build a new inactive journal only. Never replace a worker's existing state."""
    private(parent)
    rows=confirm(cfg,binding,public,custodian,backup,expected,pending=pending,grants=grants)
    # Publish only after a durable write and independent readback. The caller
    # gets a fresh directory, never a reused or user-selected database file.
    state=Path(tempfile.mkdtemp(dir=parent,prefix='recovered-'))
    try:
        with closing(connect(state)) as db:
            with db:
                db.executemany('INSERT INTO delivery VALUES(?,?,?,?,?,?,?,?)',rows)
                checkpoint(db,rows[-1])
        with closing(connect(state)) as db:
            check(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)])
            check(db.execute('SELECT * FROM delivery ORDER BY seq').fetchall()==rows)
        sync_dir(state)
        sync_dir(parent)
        if grants is not None:
            # Detect an intervening withdrawal, deadline or commit while
            # reconstructing the inactive directory. Never start a relay.
            check(confirm(cfg,binding,public,custodian,backup,expected,
                          pending=pending,grants=grants)==rows)
        return state
    except BaseException:
        shutil.rmtree(state)
        raise


def save(path,document):
    private(path.parent)
    content=canonical(document).encode()
    check(len(content)<=LIMIT)
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        source=Path(tmp)/'receipt'
        with source.open('xb') as f:
            os.fchmod(f.fileno(),0o600)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.link(source,path)
    sync_dir(path.parent)
    return digest(document)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('command',choices=('seal','check','restore'))
    p.add_argument('config',type=Path)
    p.add_argument('binding',nargs=4,metavar='SCOPE')
    for name in ('producer_public','custodian_key','backup'):
        p.add_argument(name,type=Path)
    p.add_argument('--manifest',type=Path)
    p.add_argument('--state',type=Path)
    p.add_argument('--parent',type=Path)
    p.add_argument('--expected')
    p.add_argument('--pending',action='store_true',help='require a single unacknowledged final report')
    p.add_argument('--grant-public',type=Path)
    p.add_argument('--grant-history',type=Path)
    p.add_argument('--grant-expected')
    opts=p.parse_args()
    grant_args=(opts.grant_public,opts.grant_history,opts.grant_expected)
    grants=None
    if any(v is not None for v in grant_args):
        if not all(grant_args):
            p.error('supply all three grant inputs')
        grants=(read_file(opts.grant_public,32),
                json.loads(read_file(opts.grant_history,LIMIT),object_pairs_hook=unique_keys),
                opts.grant_expected)
    cfg=load(opts.config)
    public=read_file(opts.producer_public,32)
    key=read_file(opts.custodian_key,32)
    if opts.command=='seal':
        if not opts.manifest or not opts.state or opts.expected or opts.parent:
            p.error('sealing needs a manifest and existing state')
        proof=json.loads(read_file(opts.manifest,4096),object_pairs_hook=unique_keys)
        backup=seal(cfg,opts.binding,public,proof,opts.state,Ed25519PrivateKey.from_private_bytes(key),
                    pending=opts.pending,grants=grants)
        print(save(opts.backup,backup))
    else:
        if opts.state or opts.manifest or not opts.expected or bool(opts.parent)!=(opts.command=='restore'):
            p.error('use a trusted digest and supply a private parent only for restore')
        backup=json.loads(read_file(opts.backup,LIMIT),object_pairs_hook=unique_keys)
        args=(cfg,opts.binding,public,key,backup,opts.expected)
        if opts.command=='check':
            rows=confirm(*args,pending=opts.pending,grants=grants)
            result=dict(verified_rows=len(rows),release='held')
            if opts.pending:
                result.update(pending_sequence=len(rows),acknowledged_rows=len(rows)-1,
                              server_state=backup['body']['interruption']['status'])
            if grants is not None:
                mark=backup['body']['interruption'] if opts.pending else backup['body']
                result['grant_history']=mark['grant_history']
            print(json.dumps(result))
        else:
            print(recover(*args,opts.parent,pending=opts.pending,grants=grants))


if __name__=='__main__':
    os.umask(0o077)
    try:
        main()
    except (InvalidSignature,sqlite3.Error,OSError,ValueError,KeyError,TypeError,
            AttributeError,RecursionError,OverflowError):
        raise SystemExit('Custody check failed. Preserve the original journal and verify all trusted inputs.') from None
