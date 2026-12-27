"""Local PostgreSQL synchronous physical replication and supervised standby promotion."""
import secrets
from time import monotonic
import psycopg
from psycopg import sql
from cyberengine.bridge import TENANTS,receipt,persist,load_receipt
from cyberengine.store import digest,now
from scripts.delivery import setup
from scripts.lab import HOST,port,require,wait


def pair(lab):
    root=lab.root
    lab.pg=dict(host=HOST,port=port(),user='engine_owner',dbname='postgres',
                password=secrets.token_hex(32),connect_timeout=5)
    (root/'pgpw').write_text(lab.pg['password'])
    lab.run(['initdb','-D','primary','-U','engine_owner','--no-locale','-E','UTF8',
             '--pwfile=pgpw','--auth-local=reject','--auth-host=scram-sha-256'])
    def start(name,p):
        lab.start(name,['postgres','-D',name,'-h',HOST,'-p',str(p),
                '-c','shared_preload_libraries=pgaudit','-c','unix_socket_directories=',
                '-c','shared_buffers=32MB','-c','jit=off','-c','wal_level=replica',
                '-c','wal_keep_size=64MB','-c','log_min_error_statement=panic'])
        lab.ready(name,lambda: lab.connected(HOST+':'+str(p)))
    start('primary',lab.pg['port'])
    roles=setup(lab)
    replication_secret=secrets.token_hex(32)
    with psycopg.connect(**lab.pg) as db:
        db.execute(sql.SQL('CREATE ROLE replica LOGIN REPLICATION PASSWORD {}').format(
            sql.Literal(replication_secret)))
    pgpass=root/'replication.pass'
    pgpass.write_text(f"{HOST}:{lab.pg['port']}:replication:replica:{replication_secret}\n")
    pgpass.chmod(0o600)
    lab.run(['pg_basebackup','-D','standby','-X','stream','-c','fast','-w','-h',HOST,
             '-p',str(lab.pg['port']),'-U','replica'],{'PGPASSFILE':str(pgpass)})
    (root/'standby'/'standby.signal').touch()
    # All settings refer only to this exercise's disposable directories and ports.
    with (root/'standby'/'postgresql.auto.conf').open('a') as f:
        f.write(f"\nprimary_conninfo='host={HOST} port={lab.pg['port']} user=replica application_name=mirror passfile={pgpass}'\n")
    standby=port()
    start('standby',standby)
    with psycopg.connect(**lab.pg,autocommit=True) as db:
        db.execute("ALTER SYSTEM SET synchronous_standby_names='FIRST 1 (mirror)'")
        db.execute('SELECT pg_reload_conf()')
        wait(lambda:db.execute("SELECT state,sync_state FROM pg_stat_replication WHERE application_name='mirror'").fetchall()
             ==[('streaming','sync')],'synchronous standby',30)
    return roles,standby


def promote(lab):
    lab.run(['pg_ctl','stop','-D','primary','-m','immediate','-w','-t','20'])
    require(lab.jobs['primary'].wait(5) is not None,'unfenced primary')
    lab.run(['pg_ctl','promote','-D','standby','-w','-t','30'])


def exercise(lab):
    roles,standby=pair(lab)
    expected={t:[receipt(t,dict(id=digest([t,i]),p=1,created=now())) for i in range(32)] for t in TENANTS}
    for t,items in expected.items():
        with psycopg.connect(**roles[t]) as db:
            db.execute("SET synchronous_commit='remote_apply'")
            for item in items:
                persist(db,item)
        with psycopg.connect(**dict(roles[t],port=standby)) as db:
            require(db.execute('SELECT pg_is_in_recovery()').fetchone()==(True,),'standby mode')
            require(all(load_receipt(db,t,item['ref'])==item for item in items),'remote apply')
    started=monotonic()
    promote(lab)
    results={}
    for t,items in expected.items():
        other,=[name for name in TENANTS if name!=t]
        with psycopg.connect(**dict(roles[t],port=standby),autocommit=True) as db:
            require(db.execute('SELECT pg_is_in_recovery()').fetchone()==(False,),'promotion')
            require(all(load_receipt(db,t,item['ref'])==item for item in items),'lost receipt')
            for item in items:
                persist(db,item)
            require(db.execute('SELECT count(*) FROM receipts').fetchone()==(len(items),),'replay')
            require(db.execute('SELECT count(*) FROM receipts WHERE tenant=%s',(other,)).fetchone()==(0,),'tenant read')
            try:
                persist(db,expected[other][0])
            except psycopg.errors.InsufficientPrivilege:
                pass
            else:
                raise RuntimeError('tenant write')
            fresh=receipt(t,dict(id=digest([t,'new']),p=2,created=now()))
            persist(db,fresh)
            require(load_receipt(db,t,fresh['ref'])==fresh,'promoted write')
            results[t]=dict(committed=len(items),missing=0,duplicates=0,other_rows=0,other_write='denied',new_writes=1)
    return dict(mode='remote_apply',primary_stopped=True,standby_promoted=True,tenants=results,
                recovery_ms=round((monotonic()-started)*1000))
