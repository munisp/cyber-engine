"""Verify organization isolation and export one synthetic attribute from a disposable upstream MISP Core API."""
from collections import Counter
from dataclasses import dataclass,replace
import json
import re
import secrets
import signal
import shutil
import subprocess
from uuid import uuid4
from time import monotonic_ns, time

from legacy.defense import unique_keys
from scripts.lab import HOST,address,port,require


def interrupt_database(lab,server):
    """Stop only the disposable MariaDB child launched with this lab's data directory."""
    proc=lab.jobs['database']
    require(proc.args==server and '--datadir='+str(lab.root/'db') in server
            and proc.poll() is None,'unexpected database process')
    proc.kill()
    status=proc.wait(15)
    require(status==-signal.SIGKILL,'database interruption unconfirmed')
    del lab.jobs['database']
    return status


def database(lab,usr,lib):
    root = lab.root
    data = root/'db'
    data.mkdir()
    db_port = port()
    password = secrets.token_hex(24)
    basedir = '--basedir='+str(usr)
    datadir = '--datadir='+str(data)
    lab.run([usr/'bin/mariadb-install-db','--no-defaults',basedir,datadir,'--skip-test-db',
             '--auth-root-authentication-method=socket'],dict(LD_LIBRARY_PATH=lib))
    setup = root/'db.sql'
    setup.write_text(f"""CREATE DATABASE misp CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'lab'@'127.0.0.1' IDENTIFIED BY '{password}';
GRANT ALL ON misp.* TO 'lab'@'127.0.0.1';
""")
    server=[usr/'sbin/mariadbd','--no-defaults',basedir,datadir,'--socket=',
        '--bind-address='+HOST,'--skip-name-resolve','--port='+str(db_port),'--innodb-buffer-pool-size=32M',
        '--pid-file='+str(root/'db.pid')]
    lab.inputs.check('database',server[0])
    launched=server+['--init-file='+str(setup)]
    lab.start('database',launched.copy(),LD_LIBRARY_PATH=lib)
    lab.ready('database',lambda:lab.connected(f'{HOST}:{db_port}'))
    mysql = root/'client.cnf'
    mysql.write_text(f'[client]\nuser=lab\npassword={password}\nhost={HOST}\nport={db_port}\nprotocol=tcp\n')
    def execute(sql):
        result = subprocess.run([usr/'bin/mariadb','--defaults-file='+str(mysql),'misp'],
            cwd=root,env=lab.env|dict(LD_LIBRARY_PATH=lib),input=sql,capture_output=True,timeout=40)
        require(result.returncode==0,'seed database')
    def restart(forced):
        nonlocal launched
        # Reopen the same database without bootstrap SQL, setup grants or fixture writes.
        if forced:
            status=interrupt_database(lab,launched)
        else:
            status=lab.stop('database')
            require(status==0,'database shutdown failed')
        lab.inputs.check('database',server[0])
        launched=server
        lab.start('database',launched.copy(),LD_LIBRARY_PATH=lib)
        lab.ready('database',lambda:lab.connected(f'{HOST}:{db_port}'))
        execute(b'SELECT COUNT(*) FROM events;')
        return status
    return db_port,password,execute,restart


def seed_readers(execute):
    # Setup only. No provider response or request parameter enters these statements.
    execute(b"""INSERT INTO roles (id,name,perm_auth,perm_add,perm_modify,perm_modify_org,
        perm_publish,perm_sync,perm_admin,perm_audit,perm_full,perm_site_admin)
        VALUES (101,'Local API reader',1,0,0,0,0,0,0,0,0,0);""")
    organizations={org:str(uuid4()) for org in (101,102)}
    for org in organizations:
        execute(f"""INSERT INTO organisations (id,name,date_created,date_modified,uuid,local)
            VALUES ({org},'Fixture {org}',NOW(),NOW(),'{organizations[org]}',1);
            INSERT INTO users (id,org_id,email,role_id,termsaccepted,password,date_created,date_modified)
            SELECT {org},{org},'reader{org}@example.invalid',101,1,password,UNIX_TIMESTAMP(),
                   UNIX_TIMESTAMP() FROM users WHERE id=1;""".encode())
    return organizations


def reader_policy(key,org,expiry,used):
    require(key['read_only'] is True and str(key['expiration'])==str(expiry) and
            key['allowed_ips']==[HOST] and str(key['user_id'])==str(org) and
            re.fullmatch('[1-9][0-9]*',str(key['id'])) and
            re.fullmatch('[A-Za-z0-9]{40}',key['authkey_raw']) and key['authkey_raw'] not in used,
            'MISP reader policy')


def private_attribute(attr,uid,value,event_id):
    require(attr['uuid']==uid and str(attr['event_id'])==event_id and attr['to_ids'] is False
            and attr['deleted'] is False and attr['value']==value and attr['type']=='text'
            and attr['category']=='Other' and attr['comment']=='','MISP attribute binding')
    return {k:attr[k] for k in ('uuid','timestamp','deleted','to_ids','value','type','category','comment')}


def decode(response):
    data=json.loads(response.content,object_pairs_hook=unique_keys)
    require(type(data) is dict,'unexpected MISP response')
    return data


def event_binding(owner,org,eid):
    require(owner['uuid']==eid and str(owner['distribution'])=='0' and
            str(owner['org_id'])==str(owner['orgc_id'])==str(org) and
            re.fullmatch('[1-9][0-9]*',str(owner['id'])),'MISP private event')
    return str(owner['id'])


@dataclass(frozen=True)
class Revision:
    event_id: str
    event_time: str
    row_id: str
    row_time: str
    distribution: str


class RevisionChanged(RuntimeError):
    """A well-formed MISP fixture no longer matches its local witness."""


def check_revision(current,expected):
    if current!=expected:
        raise RevisionChanged('MISP source revision changed')


def attribute_revision(attr,uid,value,event_id,event_time):
    private_attribute(attr,uid,value,event_id)
    require(attr['object_id']=='0' and attr['distribution'] in ('0','5') and
            re.fullmatch('[1-9][0-9]*',attr['id']) and
            re.fullmatch('[1-9][0-9]{0,9}',attr['timestamp']),'MISP attribute revision')
    return Revision(event_id,event_time,attr['id'],attr['timestamp'],attr['distribution'])


def event_revision(owner,org,org_uuid,eid,uid,value):
    event_id=event_binding(owner,org,eid)
    require(all(row['uuid']==org_uuid and str(row['id'])==str(org)
                for row in (owner['Org'],owner['Orgc'])) and
            re.fullmatch('[1-9][0-9]{0,9}',owner['timestamp']) and
            type(owner['Attribute']) is list and len(owner['Attribute'])==1,
            'MISP organization or event revision')
    return attribute_revision(owner['Attribute'][0],uid,value,event_id,owner['timestamp'])


def retired(response,expiry):
    # Do not credit timeout, disappearance or a nominal denial carrying attribute data.
    require(time()<expiry and response.status_code==403,'MISP withdrawal unconfirmed')
    body=decode(response)
    require(set(body)=={'message','name','url'} and
            all(type(v) is str and v.strip() for v in body.values()),'MISP denial body')


def check_exclusion(response,uid):
    require(response.status_code==405,'MISP exclusion '+str(response.status_code))
    body=decode(response)
    # The pinned development router echoes the action twice in its error envelope.
    path='/index.php/attributes/view/attributes/view/'+uid+'.json'
    require(body==dict(name='Invalid attribute',message='Invalid attribute',url=path),
            'MISP exclusion body')


def drill(lab,base,auth,execute,authorized,restart,organizations):
    setup=dict(Authorization=auth,Accept='application/json')
    def request(method,path,identity,**kwargs):
        authorized()
        lab.client.cookies.clear()
        response=lab.client.request(method,base+path,headers=identity,timeout=25,**kwargs)
        authorized()
        return response

    counts=Counter()
    fixtures={}
    readers={}
    used={auth}
    pins={}
    def snapshot(org):
        uid,value,eid=fixtures[org]
        response=request('GET','/events/view/'+eid+'.json',setup)
        owner=decode(response.raise_for_status())['Event']
        return event_revision(owner,org,organizations[org],eid,uid,value)

    for org,value in ((101,'synthetic record'),(102,'separate fixture')):
        eid,uid=str(uuid4()),str(uuid4())
        event=dict(uuid=eid,info='Isolated import '+str(org),distribution='0',analysis='0',
                   threat_level_id='4',Attribute=[dict(type='text',value=value,category='Other',
                                                        uuid=uid,to_ids=False,comment='')])
        request('POST','/events/add',setup,json=dict(Event=event)).raise_for_status()
        # Assign private fixture ownership before either reader exercises the API.
        execute(f"UPDATE events SET org_id={org},orgc_id={org},user_id={org} WHERE uuid='{eid}';".encode())
        fixtures[org]=(uid,value,eid)
        pins[org]=snapshot(org)
        expiry=int(time())+300
        policy=dict(read_only=True,allowed_ips=[HOST],expiration=expiry)
        response=request('POST','/auth_keys/add/'+str(org),setup,json=dict(AuthKey=policy))
        key=decode(response.raise_for_status())['AuthKey']
        reader_policy(key,org,expiry,used)
        used.add(key['authkey_raw'])
        readers[org]=(dict(Authorization=key['authkey_raw'],Accept='application/json'),str(key['id']),expiry)
    require(readers[101][1]!=readers[102][1],'MISP duplicate key identifier')

    def fetch(org,identity,method='GET'):
        return request(method,'/attributes/view/'+fixtures[org][0]+'.json',identity)
    def confirm(org):
        check_revision(snapshot(org),pins[org])
        counts['ownership_checks']+=1

    def read(org,identity):
        # Bracket each independent attribute read with a complete event view.
        confirm(org)
        uid,value,_=fixtures[org]
        pin=pins[org]
        attr=decode(fetch(org,identity).raise_for_status())['Attribute']
        check_revision(attribute_revision(attr,uid,value,pin.event_id,pin.event_time),pin)
        confirm(org)
        result=private_attribute(attr,uid,value,pin.event_id)
        counts['setup_reads' if identity is setup else 'reads']+=1
        return result
    def observe_pair():
        results={}
        for org,other in ((101,102),(102,101)):
            identity=readers[org][0]
            require(fetch(org,{'Accept':'application/json'}).status_code in (401,403),'MISP authorization')
            counts['anonymous_denials']+=1
            results[org]=read(org,identity)
            require(fetch(org,identity,'HEAD').status_code==200,'MISP existence control')
            counts['existence_controls']+=1
            check_exclusion(fetch(other,identity),fixtures[other][0])
            counts['cross_org_denials']+=1
            require(fetch(other,identity,'HEAD').status_code==404,'MISP existence exclusion')
            counts['existence_denials']+=1
        return results
    from scripts import misp_receipt
    first=observe_pair()
    witness=misp_receipt.seal(lab.root/'misp.receipt',authorized,organizations[101],
                              fixtures[101][2],first[101],pins[101])

    def reopen(storage,forced=False):
        del pins[101]
        status=restart(storage,forced)
        pins[101]=misp_receipt.recover(witness,authorized,first[101])
        counts['receipt_reopens']+=1
        return status

    reopen(False)
    counts['restarts']+=1
    require(observe_pair()==first,'attribute changed after restart')
    crashes={}
    def recover_storage(withdrawn,forced):
        before=counts.copy()
        started=monotonic_ns()
        status=reopen(True,forced)
        counts['restarts']+=1
        counts['storage_restarts']+=1
        for target,(reader,_,until) in readers.items():
            require(read(target,setup)==first[target],'MISP recovered attribute changed')
            if target==102 and withdrawn==101:
                require(read(target,reader)==first[target],'MISP peer recovery')
                check_exclusion(fetch(101,reader),fixtures[101][0])
                require(fetch(101,reader,'HEAD').status_code==404,'MISP recovered exclusion')
                counts['peer_recoveries']+=1
            else:
                retired(fetch(target,reader),until)
                counts['recovered_denials']+=1
        require(all(time()<until for _,_,until in readers.values()),'MISP recovery past expiry')
        return dict(exit_status=status,verified_ms=(monotonic_ns()-started)//1_000_000,
                    checks=dict(counts-before))

    for org,(identity,kid,expiry) in readers.items():
        request('POST','/auth_keys/revoke/'+kid,setup,json={}).raise_for_status()
        retired(fetch(org,identity),expiry)
        counts['retired_denials']+=1
        require(read(org,setup)==first[org],'MISP control read')
        if org==101:
            require(read(102,readers[102][0])==first[102],'unrelated MISP reader disrupted')
        # Interrupt before a clean shutdown could flush the withdrawal.
        # Require the same evidence again after the subsequent planned restart.
        crashes['one_withdrawn' if org==101 else 'both_withdrawn']=recover_storage(org,True)
        recover_storage(org,False)
    # Both readers are retired. Change only the excluded fixture, using
    # locally generated UUIDs. Compare successive snapshots so each fault
    # has to change exactly one field and fail the same check as a live read.
    uid,_,eid=fixtures[102]
    previous=pins[102]
    rejected=[]
    for field,delta,statement in (
        ('event_time',-1,f"UPDATE events SET timestamp=timestamp-1 WHERE uuid='{eid}'"),
        ('row_time',-1,f"UPDATE attributes SET timestamp=timestamp-1 WHERE uuid='{uid}'"),
        ('row_id',1000,f"UPDATE attributes SET id=id+1000 WHERE uuid='{uid}'"),
    ):
        authorized()
        execute(statement.encode())
        if field=='row_id':
            reopen(True)
            counts['restarts']+=1
            counts['storage_restarts']+=1
        current=snapshot(102)
        expected=replace(previous,**{field:str(int(getattr(previous,field))+delta)})
        require(current==expected,'MISP control change not isolated')
        try:
            check_revision(current,previous)
        except RevisionChanged:
            rejected.append(field)
        else:
            raise RuntimeError('MISP changed control accepted')
        previous=current

    for org,(identity,_,expiry) in readers.items():
        retired(fetch(org,identity),expiry)
        counts['recovered_denials']+=1
    require(read(101,setup)==first[101],'MISP selected evidence changed')
    # The second fixture is exclusively a local isolation control.
    return first[101],dict(distinct_key=True,read_only=True,loopback_only=True,lifetime_seconds=300,
        unchanged=True,revoked='denied',setup_control=200,organizations=len(readers),
        revision_denials=rejected,storage_interruptions=crashes,private_events=len({pin.event_id for pin in pins.values()}),peer_preserved=True,**counts),witness


def observe(lab,home,authorized):
    authorized()
    root = lab.root
    usr = home/'ph/debs/usr'
    lib = str(usr/'lib/x86_64-linux-gnu')
    db_port,password,execute,restart_database = database(lab,usr,lib)
    source = home/'misp/var/www/MISP'
    execute((source/'INSTALL/MARIADB.sql').read_bytes())
    app = root/'MISP/app'
    shutil.copytree(source/'app',app,symlinks=True)
    shutil.copyfile(source/'VERSION.json',app.parent/'VERSION.json')
    conf = app/'Config'
    generation = secrets.token_hex(24)
    cipher = str(secrets.randbits(96))
    endpoint = address()
    base = 'http://'+endpoint
    cache,key = port(),secrets.token_hex(20)
    (root/'redis.conf').write_text(f'bind {HOST}\nport {cache}\nrequirepass {key}\nsave ""\n')
    def start_cache():
        # A new empty directory prevents a snapshot from restoring cached permissions.
        directory=root/('cache-'+uuid4().hex)
        directory.mkdir()
        lab.start('cache',['redis-server',root/'redis.conf','--dir',directory,'--appendonly','no'])
        lab.ready('cache',lambda:lab.connected(f'{HOST}:{cache}'))
    start_cache()
    for name in ('bootstrap','core','database','config'):
        content = (conf/(name+'.default.php')).read_text()
        if name=='database':
            content = content.replace("'localhost'","'127.0.0.1'").replace('3306',str(db_port))
            content = content.replace('db login','lab').replace('db password',password)
        if name=='config':
            content += f"""
$config['Security']['salt'] = '{generation}';
$config['Security']['cipherSeed'] = '{cipher}';
$config['MISP']['disable_emailing'] = true;
$config['Security']['advanced_authkeys'] = true;
$config['Security']['api_key_quick_lookup'] = false;
$config['MISP']['background_jobs'] = false;
$config['MISP']['baseurl'] = '{base}';
$config['MISP']['redis_host'] = '127.0.0.1';
$config['MISP']['redis_port'] = {cache};
$config['MISP']['redis_password'] = '{key}';
"""
        if name=='core':
            for field,value in [('salt',generation),('cipherSeed',cipher)]:
                content = re.sub(r"Configure::write\('Security\."+field+r"', '[^']*'\);",
                                 f"Configure::write('Security.{field}', '{value}');",content)
        (conf/(name+'.php')).write_text(content)
    ini = root/'local.ini'
    ext, = (usr/'lib/php').glob('202*')
    modules = ('ctype curl dom fileinfo iconv igbinary intl mbstring mysqlnd mysqli pdo pdo_mysql '
               'phar posix redis simplexml tokenizer xml xmlreader xmlwriter bcmath')
    ini.write_text(f'date.timezone=UTC\nsession.save_path={root}\nextension_dir={ext}\nerror_log={root}/php.log\n'+
        'display_errors=Off\nlog_errors=On\nallow_url_fopen=Off\n'+
        ''.join(f'extension={mod}\n' for mod in modules.split()))
    php = [usr/'bin/php8.4','-c',ini]
    env = dict(LD_LIBRARY_PATH=lib,PHP_INI_SCAN_DIR='')
    lab.inputs.check('php',php[0])
    lab.inputs.check('console',app/'Console/cake.php')
    text = lab.run(php+[app/'Console/cake.php','-app',app,'User','init'],env,cwd=app).decode()
    auth, = re.findall(r'^[A-Za-z0-9]{40}$',text,re.M)
    # Discard the installation password before the first HTTP listener exists.
    lab.inputs.check('php',php[0])
    hashed = lab.run(php+['-r','echo password_hash(bin2hex(random_bytes(32)), PASSWORD_DEFAULT);'],env)
    require(re.fullmatch(rb'\$2y\$[./a-zA-Z0-9$]{56}',hashed),'disposable password hash')
    execute(b"UPDATE users SET password='"+hashed+b"',change_pw=0,termsaccepted=1 WHERE id=1;")
    def start():
        lab.inputs.check('php',php[0])
        lab.inputs.check('front',app/'webroot/index.php')
        lab.inputs.check('attributes',app/'Controller/AttributesController.php')
        lab.inputs.check('events',app/'Controller/EventsController.php')
        lab.start('misp-core',php+['-S',endpoint,'-t',app/'webroot',app/'webroot/index.php'],**env)
        lab.ready('misp-core',lambda:lab.connected(endpoint))
    organizations=seed_readers(execute)
    start()
    def restart(storage,forced):
        require(storage or not forced,"expected storage restart")
        status=None
        authorized()
        lab.stop('misp-core')
        if storage:
            lab.stop('cache')
            status=restart_database(forced)
            start_cache()
        start()
        authorized()
        return status
    attr,reader,witness=drill(lab,base,auth,execute,authorized,restart,organizations)
    lab.stop('misp-core')
    version = json.loads((source/'VERSION.json').read_text())
    return attr,dict(version='.'.join(str(version[k]) for k in ('major','minor','hotfix')),
                     core_server=True,attribute_readback=True,unauthenticated='denied',reader=reader),witness
