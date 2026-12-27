"""Local PostgreSQL synchronous physical replication and supervised standby promotion."""
from contextlib import contextmanager
import secrets
from time import monotonic
import psycopg
from psycopg import sql
from cyberengine.bridge import TENANTS,receipt,persist,load_receipt
from cyberengine.store import digest,now
from scripts.delivery import setup
from scripts import pg_transport as tls
from scripts.lab import HOST,port,require,wait


def on_standby(options,port):
    return dict(options,host=tls.hostname('standby'),port=port)


@contextmanager
def session(options,role,*,autocommit=False):
    require(options['user']==role and options['hostaddr']==HOST and options['sslmode']=='verify-full'
            and options['host'] in {tls.hostname(n) for n in tls.NODES},'database connection binding')
    with psycopg.connect(**options,autocommit=autocommit) as db:
        tls.check_session(db,role,tls.serial(options['sslcert']))
        if role==tls.OWNER:
            tls.check_policy(db)
        yield db


def pair(lab):
    root=lab.root
    folder=tls.provision(root)
    lab.pg=dict(tls.client_settings(folder,tls.OWNER,'primary'),port=port(),user='engine_owner',dbname='postgres',
                password=secrets.token_hex(32),connect_timeout=5)
    (root/'pgpw').write_text(lab.pg['password'])
    lab.run(['initdb','-D','primary','-U','engine_owner','--no-locale','-E','UTF8',
             '--pwfile=pgpw','--auth-local=reject','--auth-host=scram-sha-256'])
    def start(name,p):
        lab.start(name,['postgres','-D',name,'-h',HOST,'-p',str(p),
                '-c','shared_preload_libraries=pgaudit','-c','unix_socket_directories=',
                '-c','shared_buffers=32MB','-c','jit=off','-c','wal_level=replica',
                '-c','wal_keep_size=64MB','-c','log_min_error_statement=panic']+tls.server_settings(folder,name))
        lab.ready(name,lambda: lab.connected(HOST+':'+str(p)))
    start('primary',lab.pg['port'])
    with session(lab.pg,tls.OWNER) as db:
        require(db.execute('SELECT pg_is_in_recovery()').fetchone()==(False,),'primary mode')
    lab.checked_nodes=['primary']
    lab.sender_sessions=set()
    roles=setup(lab)
    for tenant in TENANTS:
        roles[tenant].update(tls.client_settings(folder,tenant,'primary'))
    replication_secret=secrets.token_hex(32)
    with session(lab.pg,tls.OWNER) as db:
        db.execute(sql.SQL('CREATE ROLE replica LOGIN REPLICATION PASSWORD {}').format(
            sql.Literal(replication_secret)))
    pgpass=root/'replication.pass'
    replica=tls.client_settings(folder,'replica','primary')
    pgpass.write_text(f"{replica['host']}:{lab.pg['port']}:replication:replica:{replication_secret}\n")
    pgpass.chmod(0o600)
    conninfo=psycopg.conninfo.make_conninfo(**replica,port=lab.pg['port'],user='replica',
                                           application_name='mirror',passfile=str(pgpass))
    lab.run(['pg_basebackup','-D','standby','-X','stream','-c','fast','-w','-d',conninfo])
    (root/'standby'/'standby.signal').touch()
    with (root/'standby'/'postgresql.auto.conf').open('a') as f:
        escaped=conninfo.replace('\\','\\\\').replace("'","''")
        f.write(f"\nprimary_conninfo='{escaped}'\n")
    standby=port()
    start('standby',standby)
    with session(lab.pg,tls.OWNER,autocommit=True) as db:
        db.execute("ALTER SYSTEM SET synchronous_standby_names='FIRST 1 (mirror)'")
        db.execute('SELECT pg_reload_conf()')

        def synchronized():
            wait(lambda:db.execute("SELECT state,sync_state FROM pg_stat_replication WHERE application_name='mirror'").fetchall()
                 ==[('streaming','sync')],'synchronous standby',30)
            tls.check_session(db,'replica',tls.serial(replica['sslcert']),mirror=True)
            sender,=db.execute("SELECT pid,backend_start FROM pg_stat_replication WHERE application_name='mirror'").fetchall()
            lab.sender_sessions.add(sender)

        synchronized()
        barrier,=db.execute('SELECT pg_current_wal_flush_lsn()').fetchone()
        lab.run(['pg_ctl','stop','-D','standby','-m','fast','-w','-t','20'])
        require(lab.jobs['standby'].wait(5)==0,'standby did not stop')
        wait(lambda:db.execute('SELECT count(*) FROM pg_stat_replication').fetchone()==(0,),
             'sender disconnect',15)
        start('standby',standby)
        synchronized()
    with session(on_standby(lab.pg,standby),tls.OWNER,autocommit=True) as db:
        require(db.execute('SELECT pg_is_in_recovery()').fetchone()==(True,),'standby restart')
        wait(lambda:db.execute('SELECT pg_last_wal_replay_lsn() >= %s::pg_lsn',(barrier,)).fetchone()==(True,),
             'standby replay barrier',15)
        lab.checked_nodes.append('standby')
    return roles,standby


def transport_report(lab):
    require(len(lab.sender_sessions)==2 and lab.checked_nodes==['primary','standby','promoted'],
            'incomplete database recovery')
    return dict(protocol='TLSv1.3',server_verification='verify-full',role_bound=True,
                synchronous_sessions=len(lab.sender_sessions),replay_barrier=True,access_rules_checked=lab.checked_nodes.copy())


def promote(lab,standby):
    lab.run(['pg_ctl','stop','-D','primary','-m','immediate','-w','-t','20'])
    require(lab.jobs['primary'].wait(5) is not None,'unfenced primary')
    lab.run(['pg_ctl','promote','-D','standby','-w','-t','30'])
    with session(on_standby(lab.pg,standby),tls.OWNER) as db:
        require(db.execute('SELECT pg_is_in_recovery()').fetchone()==(False,),'promoted mode')
        lab.checked_nodes.append('promoted')


def exercise(lab):
    roles,standby=pair(lab)
    expected={t:[receipt(t,dict(id=digest([t,i]),p=1,created=now())) for i in range(32)] for t in TENANTS}
    for t,items in expected.items():
        with session(roles[t],t) as db:
            db.execute("SET synchronous_commit='remote_apply'")
            for item in items:
                persist(db,item)
        with session(on_standby(roles[t],standby),t) as db:
            require(db.execute('SELECT pg_is_in_recovery()').fetchone()==(True,),'standby mode')
            require(all(load_receipt(db,t,item['ref'])==item for item in items),'remote apply')
    started=monotonic()
    promote(lab,standby)
    results={}
    for t,items in expected.items():
        other,=[name for name in TENANTS if name!=t]
        with session(on_standby(roles[t],standby),t,autocommit=True) as db:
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
    return dict(transport=transport_report(lab),mode='remote_apply',primary_stopped=True,standby_promoted=True,tenants=results,
                recovery_ms=round((monotonic()-started)*1000))
