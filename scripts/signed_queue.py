"""Ordered, crash-recoverable intake of completed, producer-signed local reports."""
import argparse
from contextlib import closing, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import ssl
import stat
import sys
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import httpx

from cyberengine.relay import SUPPORTED,grant,read_file,submit
from cyberengine.reports import POLICIES,project
from cyberengine.store import digest,now
from legacy.defense import unique_keys

GENESIS='0'*64


def check(ok):
    if not ok:
        raise ValueError('Invalid queue state or report')


def private(folder):
    check(not folder.is_symlink() and folder.is_dir() and folder.stat().st_uid==os.geteuid()
          and not folder.stat().st_mode & 0o077)


class JournalChanged(ValueError):
    """Local journal continuity was lost. Stop and reconcile offline."""


# Each SQL write invalidates the cursor in the same transaction. Only the
# reservation, receipt and verified recovery paths may commit a new cursor.
# This detects accidental edits, not a privileged rewrite of both tables.
DELIVERY = """CREATE TABLE delivery(
    seq INTEGER PRIMARY KEY, binding TEXT NOT NULL, previous TEXT NOT NULL,
    fingerprint TEXT UNIQUE NOT NULL, observation TEXT NOT NULL, stamp INTEGER NOT NULL,
    receipt TEXT UNIQUE, duplicate INTEGER)"""
INSTANCE = 'CREATE TABLE instance(id TEXT PRIMARY KEY NOT NULL)'
GUARD = 'CREATE TABLE progress(id INTEGER PRIMARY KEY CHECK(id=1), head TEXT NOT NULL)'
TRIGGERS = tuple(
    f'CREATE TRIGGER invalidate_{verb} AFTER {verb} ON delivery BEGIN DELETE FROM progress; END'
    for verb in ('insert','update','delete'))


def checkpoint(db, row):
    check(db.in_transaction)
    db.execute('INSERT INTO progress VALUES(1,?)',(digest(row),))


def cursor(db):
    """Check the journal under the same write lock used to advance it."""
    check(db.in_transaction)
    schema=db.execute("""SELECT sql FROM sqlite_schema
                         WHERE type IN ('table','trigger','view') AND name NOT LIKE 'sqlite_%'""")
    if {sql for sql, in schema} != {DELIVERY,INSTANCE,GUARD,*TRIGGERS}:
        raise JournalChanged('Unexpected or legacy journal schema')
    last=db.execute('SELECT * FROM delivery ORDER BY seq DESC LIMIT 1').fetchone()
    if db.execute('SELECT id,head FROM progress').fetchall()!=[(1,digest(last))]:
        raise JournalChanged('Journal changed outside the relay')
    return last


def identity(db,marker):
    try:
        value=read_file(marker,64).decode('ascii')
    except (ValueError,OSError) as exc:
        raise JournalChanged('Unreadable journal identity') from exc
    if not re.fullmatch('[0-9a-f]{64}',value) or db.execute(
            'SELECT id FROM instance').fetchall()!=[(value,)]:
        raise JournalChanged('Journal identity mismatch')


def file_version(path):
    try:
        meta=path.lstat()
    except OSError as exc:
        raise JournalChanged('Missing journal file') from exc
    if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink!=1 or
            meta.st_uid!=os.geteuid() or meta.st_mode & 0o077):
        raise JournalChanged('Expected private journal file')
    return meta.st_dev,meta.st_ino,meta.st_size,meta.st_mtime_ns,meta.st_ctime_ns


@contextmanager
def review_journal(folder, *, signed_migration=False):
    """Read an existing stopped relay without initializing or repairing it."""
    private(folder)
    path,marker=folder/'delivery.sqlite',folder/'journal.id'
    def versions():
        missing=not marker.exists() and not marker.is_symlink()
        return file_version(path),None if missing else file_version(marker)
    initial=versions()
    with closing(sqlite3.connect(path.absolute().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN')
        if initial[1] is None:
            # A pre-marker journal is eligible only for signed offline migration.
            schema=db.execute("SELECT sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'")
            if not signed_migration or schema.fetchall()!=[(DELIVERY,)]:
                raise JournalChanged('Missing journal identity')
        else:
            cursor(db)
            identity(db,marker)
        if db.execute('PRAGMA quick_check').fetchall()!=[('ok',)]:
            raise JournalChanged('Damaged journal')
        yield db
        # Check the names again while the same read transaction is held.
        if versions()!=initial:
            raise JournalChanged('Journal replaced during review')


def connect(folder):
    private(folder)
    dbfile=folder/'delivery.sqlite'
    marker=folder/'journal.id'
    flags=os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK
    if not marker.exists():
        flags|=os.O_CREAT
    try:
        fd=os.open(dbfile,flags,0o600)
    except FileNotFoundError:
        raise JournalChanged('Missing database for existing journal') from None
    try:
        meta=os.fstat(fd)
        check(dbfile.is_file() and meta.st_nlink==1 and meta.st_uid==os.geteuid()
              and not meta.st_mode & 0o077)
    finally:
        os.close(fd)
    db=sqlite3.connect(dbfile,timeout=12)
    try:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA synchronous=FULL')
        with db:
            db.execute('BEGIN IMMEDIATE')
            if not db.execute('SELECT 1 FROM sqlite_schema LIMIT 1').fetchone():
                # Serialize creation with the first writer. Never silently
                # reset a previously initialized relay to sequence one.
                if marker.exists() or marker.is_symlink():
                    raise JournalChanged('Empty database for existing journal')
                for statement in (DELIVERY,INSTANCE,GUARD,*TRIGGERS):
                    db.execute(statement)
                instance=secrets.token_hex(32)
                db.execute('INSERT INTO instance VALUES(?)',(instance,))
                checkpoint(db,None)
                # An interrupted initialization fails closed before any
                # source read. Persist the marker before committing SQLite.
                with os.fdopen(os.open(marker,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as f:
                    f.write(instance.encode())
                    f.flush()
                    os.fsync(f.fileno())
                directory=os.open(folder,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            cursor(db)
            identity(db,marker)
    except BaseException:
        db.close()
        raise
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


class EvidenceChanged(ValueError):
    """The named evidence no longer matches the files opened for this attempt."""


def evidence_version(path):
    info=path.lstat()
    return info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns


def optional_version(path):
    try:
        return evidence_version(path)
    except FileNotFoundError:
        return None


class ScopeChanged(EvidenceChanged):
    """The publisher's inbox binding is unavailable or inconsistent."""


def bind_inbox(inbox,scope,versions,required):
    # Sample after waiting for the journal lock. Direct producers may lack a
    # marker, but switching modes mid-attempt also invalidates the sample.
    marker=inbox/'.scope'
    try:
        versions[marker]=optional_version(marker)
        if versions[marker] is None:
            if not required:
                return
        elif read_file(marker,64)==scope.encode('ascii'):
            return
    except (OSError,ValueError):
        pass
    raise ScopeChanged('Invalid publisher inbox binding')


def confirm_evidence(inbox,versions):
    # Metadata only. A receipt arriving after the grant expires must never
    # authorize a second read of the producer's report.
    try:
        private(inbox)
        if all(optional_version(path)==expected for path,expected in versions.items()):
            return
    except (OSError,ValueError):
        pass
    raise EvidenceChanged('Signed evidence changed during delivery')


def step(client,binding,token,pin,inbox,state,*,require_scope=False):
    """Attempt at most one sequence number. Never read ahead or discard a pending entry."""
    tenant,plan,control,asset=binding
    check(re.fullmatch('[a-z][a-z0-9-]{1,39}',tenant) and re.fullmatch('[0-9a-f]{64}',plan)
          and control in SUPPORTED and asset in POLICIES[control]['assets'])
    grant(client,binding,token)
    versions={pin:evidence_version(pin)}
    public=read_file(pin,32)
    key=Ed25519PublicKey.from_public_bytes(public)
    scope=digest([binding,public.hex(),POLICIES[control]])
    private(inbox)
    check(inbox.resolve()!=state.resolve())
    with closing(connect(state)) as db:
        journal=state/'delivery.sqlite'
        marker=state/'journal.id'
        location=file_version(journal)[:2],file_version(marker)

        def confirm_local():
            private(state)
            if (file_version(journal)[:2],file_version(marker))!=location:
                raise JournalChanged('Journal replaced during delivery')
            identity(db,marker)
            confirm_evidence(inbox,versions)

        # Serialize selection and reservation. A process can die after the server commits.
        with db:
            db.execute('BEGIN IMMEDIATE')
            last=cursor(db)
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
            confirm_local()
            bind_inbox(inbox,scope,versions,require_scope)
            confirm_local()
            path=inbox/f'{seq:08d}.json'
            signature=path.with_suffix('.sig')
            try:
                versions[path]=evidence_version(path)
            except FileNotFoundError:
                if pending:
                    raise ValueError('Missing pending input') from None
                return dict(state='waiting',sequence=seq)
            versions[signature]=evidence_version(signature)
            raw=read_file(path,4194304)
            observation,fingerprint=verified_packet(binding,key,seq,previous,raw,read_file(signature,64))
            confirm_local()
            stamp=observation['observed_at']
            entry=(seq,scope,previous,fingerprint,digest(observation),stamp)
            if pending:
                check(last[:6]==entry)
            else:
                check(not last or stamp>last[5])
                db.execute('INSERT INTO delivery VALUES(?,?,?,?,?,?,NULL,NULL)',entry)
                checkpoint(db,(*entry,None,None))
        # Keep the writer lock until the scoped API receipt commits. Re-read the
        # reservation because a concurrent worker may already have reconciled it.
        with db:
            db.execute('BEGIN IMMEDIATE')
            cursor(db)
            current=db.execute('SELECT * FROM delivery WHERE seq=?',(seq,)).fetchone()
            check(current and current[:6]==entry)
            confirm_local()
            if current[6] is not None:
                return dict(state='reconciled',sequence=seq)
            auth=grant(client,binding,token)
            check(read_file(pin,32)==public)
            confirm_local()
            ack,tag=submit(client,tenant,auth,observation)
            # If local custody changed while the POST was in flight, keep
            # the reservation. The API may already have accepted the report.
            confirm_local()
            db.execute('UPDATE delivery SET receipt=?,duplicate=? WHERE seq=?',(tag,int(ack['duplicate']),seq))
            checkpoint(db,(*entry,tag,int(ack['duplicate'])))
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
    parser.add_argument('--require-scope',action='store_true',
                        help='Require the local publisher scope marker even on an empty inbox')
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
                result=step(client,binding,opts.token,opts.pin,opts.inbox,opts.state,require_scope=opts.require_scope)
            except (httpx.TransportError,TimeoutError):
                failures+=1
                if not opts.every or failures>=5:
                    sys.exit('Delivery unavailable. Resume with the same binding and journal.')
                time.sleep(min(3600,opts.every*2**failures))
                continue
            except ScopeChanged:
                sys.exit('Inbox binding unavailable or inconsistent. Check publisher scope before retrying.')
            except JournalChanged:
                sys.exit('Journal changed or predates continuity checks. Stop and verify signed recovery evidence.')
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
