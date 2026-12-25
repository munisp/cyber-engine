"""Read one synthetic attribute from a disposable upstream MISP Core API."""
import json
import re
import secrets
import shutil
import subprocess
from uuid import uuid4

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


def observe(lab,home):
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
    lab.start('misp-core',php+['-S',endpoint,'-t',app/'webroot',app/'webroot/index.php'],**env)
    lab.ready('misp-core',lambda:lab.connected(endpoint))
    headers = dict(Authorization=auth,Accept='application/json')
    uid = str(uuid4())
    event = dict(info='Isolated import',distribution='0',analysis='0',threat_level_id='4',
                 Attribute=[dict(type='text',value='synthetic record',category='Other',uuid=uid,
                                 to_ids=False,comment='')])
    result = lab.client.post(base+'/events/add',json=dict(Event=event),headers=headers,timeout=25)
    require(result.is_success,'event status '+str(result.status_code))
    execute(b'UPDATE auth_keys SET read_only=1;')
    url = base+'/attributes/view/'+uid+'.json'
    lab.client.cookies.clear()
    require(lab.client.get(url,headers={'Accept':'application/json'}).status_code in (401,403),'MISP authorization')
    result = lab.client.get(url,headers=headers).raise_for_status().json()
    attr = result['Attribute']
    require(attr['uuid']==uid and not attr['to_ids'],'attribute binding')
    version = json.loads((source/'VERSION.json').read_text())
    return attr,dict(version='.'.join(str(version[k]) for k in ('major','minor','hotfix')),
                     core_server=True,attribute_readback=True,unauthenticated='denied')
