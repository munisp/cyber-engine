"""Verify organization isolation and export one synthetic attribute from a disposable upstream MISP Core API."""
from collections import Counter
import json
import re
import secrets
import shutil
import subprocess
from uuid import uuid4
from time import time

from scripts.lab import HOST,address,port,require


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
    lab.start('database',[usr/'sbin/mariadbd','--no-defaults',basedir,datadir,'--socket=',
        '--bind-address='+HOST,'--skip-name-resolve','--port='+str(db_port),'--innodb-buffer-pool-size=32M',
        '--pid-file='+str(root/'db.pid'),'--init-file='+str(setup)],LD_LIBRARY_PATH=lib)
    lab.ready('database',lambda:lab.connected(f'{HOST}:{db_port}'))
    mysql = root/'client.cnf'
    mysql.write_text(f'[client]\nuser=lab\npassword={password}\nhost={HOST}\nport={db_port}\nprotocol=tcp\n')
    def execute(sql):
        result = subprocess.run([usr/'bin/mariadb','--defaults-file='+str(mysql),'misp'],
            cwd=root,env=lab.env|dict(LD_LIBRARY_PATH=lib),input=sql,capture_output=True,timeout=40)
        require(result.returncode==0,'seed database')
    return db_port,password,execute


def seed_readers(execute):
    # Setup only. No provider response or request parameter enters these statements.
    execute(b"""INSERT INTO roles (id,name,perm_auth,perm_add,perm_modify,perm_modify_org,
        perm_publish,perm_sync,perm_admin,perm_audit,perm_full,perm_site_admin)
        VALUES (101,'Local API reader',1,0,0,0,0,0,0,0,0,0);""")
    for org in (101,102):
        execute(f"""INSERT INTO organisations (id,name,date_created,date_modified,uuid,local)
            VALUES ({org},'Fixture {org}',NOW(),NOW(),'{uuid4()}',1);
            INSERT INTO users (id,org_id,email,role_id,termsaccepted,password,date_created,date_modified)
            SELECT {org},{org},'reader{org}@example.invalid',101,1,password,UNIX_TIMESTAMP(),
                   UNIX_TIMESTAMP() FROM users WHERE id=1;""".encode())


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


def check_exclusion(response,uid):
    require(response.status_code==405,'MISP exclusion '+str(response.status_code))
    body=response.json()
    # The pinned development router echoes the action twice in its error envelope.
    path='/index.php/attributes/view/attributes/view/'+uid+'.json'
    require(body==dict(name='Invalid attribute',message='Invalid attribute',url=path),
            'MISP exclusion body')


def drill(lab,base,auth,execute,authorized,restart):
    setup=dict(Authorization=auth,Accept='application/json')
    def request(method,path,identity,**kwargs):
        authorized()
        lab.client.cookies.clear()
        return lab.client.request(method,base+path,headers=identity,timeout=25,**kwargs)

    counts=Counter()
    fixtures={}
    readers={}
    used={auth}
    for org,value in ((101,'synthetic record'),(102,'separate fixture')):
        eid,uid=str(uuid4()),str(uuid4())
        event=dict(uuid=eid,info='Isolated import '+str(org),distribution='0',analysis='0',
                   threat_level_id='4',Attribute=[dict(type='text',value=value,category='Other',
                                                        uuid=uid,to_ids=False,comment='')])
        request('POST','/events/add',setup,json=dict(Event=event)).raise_for_status()
        # Assign private fixture ownership before either reader exercises the API.
        execute(f"UPDATE events SET org_id={org},orgc_id={org},user_id={org} WHERE uuid='{eid}';".encode())
        owner=request('GET','/events/view/'+eid+'.json',setup).raise_for_status().json()['Event']
        require(owner['uuid']==eid and str(owner['distribution'])=='0' and
                str(owner['org_id'])==str(owner['orgc_id'])==str(org),'MISP private event')
        fixtures[org]=(uid,value,str(owner['id']))
        expiry=int(time())+300
        policy=dict(read_only=True,allowed_ips=[HOST],expiration=expiry)
        response=request('POST','/auth_keys/add/'+str(org),setup,json=dict(AuthKey=policy))
        key=response.raise_for_status().json()['AuthKey']
        reader_policy(key,org,expiry,used)
        used.add(key['authkey_raw'])
        readers[org]=(dict(Authorization=key['authkey_raw'],Accept='application/json'),str(key['id']))
    require(readers[101][1]!=readers[102][1],'MISP duplicate key identifier')

    def fetch(org,identity,method='GET'):
        return request(method,'/attributes/view/'+fixtures[org][0]+'.json',identity)
    def read(org,identity):
        attr=fetch(org,identity).raise_for_status().json()['Attribute']
        result=private_attribute(attr,*fixtures[org])
        counts['setup_reads' if identity is setup else 'reads']+=1
        return result
    def observe_pair():
        results={}
        for org,other in ((101,102),(102,101)):
            identity,_=readers[org]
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
    first=observe_pair()
    restart()
    require(observe_pair()==first,'attribute changed after restart')
    for org,(identity,kid) in readers.items():
        request('POST','/auth_keys/revoke/'+kid,setup,json={}).raise_for_status()
        require(fetch(org,identity).status_code in (401,403),'retired MISP key still active')
        counts['retired_denials']+=1
        require(read(org,setup)==first[org],'MISP control read')
        if org==101:
            require(read(102,readers[102][0])==first[102],'unrelated MISP reader disrupted')
    # The second fixture is exclusively a local isolation control.
    return first[101],dict(distinct_key=True,read_only=True,loopback_only=True,lifetime_seconds=300,
        restarts=1,unchanged=True,revoked='denied',setup_control=200,organizations=len(readers),
        private_events=len({row[2] for row in fixtures.values()}),peer_preserved=True,**counts)


def observe(lab,home,authorized):
    authorized()
    root = lab.root
    usr = home/'ph/debs/usr'
    lib = str(usr/'lib/x86_64-linux-gnu')
    db_port,password,execute = database(lab,usr,lib)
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
    lab.start('cache',['redis-server',root/'redis.conf'])
    lab.ready('cache',lambda:lab.connected(f'{HOST}:{cache}'))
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
    text = lab.run(php+[app/'Console/cake.php','-app',app,'User','init'],env,cwd=app).decode()
    auth, = re.findall(r'^[A-Za-z0-9]{40}$',text,re.M)
    # Discard the installation password before the first HTTP listener exists.
    hashed = lab.run(php+['-r','echo password_hash(bin2hex(random_bytes(32)), PASSWORD_DEFAULT);'],env)
    require(re.fullmatch(rb'\$2y\$[./a-zA-Z0-9$]{56}',hashed),'disposable password hash')
    execute(b"UPDATE users SET password='"+hashed+b"',change_pw=0,termsaccepted=1 WHERE id=1;")
    def start():
        lab.start('misp-core',php+['-S',endpoint,'-t',app/'webroot',app/'webroot/index.php'],**env)
        lab.ready('misp-core',lambda:lab.connected(endpoint))
    seed_readers(execute)
    start()
    def restart():
        lab.stop('misp-core')
        start()
    attr,reader=drill(lab,base,auth,execute,authorized,restart)
    lab.stop('misp-core')
    version = json.loads((source/'VERSION.json').read_text())
    return attr,dict(version='.'.join(str(version[k]) for k in ('major','minor','hotfix')),
                     core_server=True,attribute_readback=True,unauthenticated='denied',reader=reader)
