"""One isolated OpenCTI GraphQL server with private, disposable upstream dependencies."""
import base64
from datetime import datetime,timedelta,timezone
import json
import secrets
from uuid import uuid4

from scripts import cti_search
from cyberengine.stage import write_private
from scripts.lab import BASE,HOST,address,port,require


def rabbit(lab,home):
    root = lab.root
    erlang = home/'debs/usr/lib/erlang'
    broker, = (home/'debs/usr/lib/rabbitmq/lib').glob('rabbitmq_server-*')
    # Debian's launcher hardcodes its package installation directory.
    launcher = root/'erl'
    launcher.write_text((erlang/'bin/erl').read_text().replace('/usr/lib/erlang',str(erlang)))
    launcher.chmod(0o700)
    epmd,dist,amqp,admin = port(),port(),port(),port()
    password = secrets.token_hex(24)
    (root/'plugins').write_text('[rabbitmq_management].\n')
    (root/'rabbitmq.conf').write_text(f"""listeners.tcp.1 = {HOST}:{amqp}
management.tcp.ip = {HOST}
management.tcp.port = {admin}
distribution.listener.interface = {HOST}
default_user = local
default_pass = {password}
disk_free_limit.absolute = 100MB
vm_memory_high_watermark.absolute = 256MB
""")
    lab.start('epmd',[erlang/'bin/epmd','-address',HOST,'-port',str(epmd)])
    lab.ready('epmd',lambda:lab.connected(f'{HOST}:{epmd}'))
    lab.start('rabbit',[broker/'sbin/rabbitmq-server'],
        ERL_EPMD_ADDRESS=HOST,ERL_EPMD_PORT=str(epmd),RABBITMQ_DIST_PORT=str(dist),
        RABBITMQ_NODENAME='local@localhost',RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS='+S 2:2 +A 3 -start_epmd false',
        RABBITMQ_MNESIA_BASE=str(root/'mnesia'),RABBITMQ_LOG_BASE=str(root/'logs'),
        RABBITMQ_PLUGINS_DIR=str(broker/'plugins'),RABBITMQ_ENABLED_PLUGINS_FILE=str(root/'plugins'),
        RABBITMQ_CONFIG_FILE=str(root/'rabbitmq.conf'),RABBITMQ_PID_FILE=str(root/'broker.pid'),
        PATH=f"{root}:{erlang}/bin:{lab.env['PATH']}")
    lab.ready('rabbit',lambda:lab.client.get(f'http://{HOST}:{admin}/api/overview',auth=('local',password)).is_success)
    return dict(hostname=HOST,username='local',password=password,port=amqp,port_management=admin)


def observe(lab,home,authorized):
    root = lab.root
    mq = rabbit(lab,home)
    cache = port()
    cache_key = secrets.token_hex(24)
    redis = root/'redis.conf'
    redis.write_text(f'bind {HOST}\nport {cache}\nrequirepass {cache_key}\nsave ""\n')
    lab.start('cache',['redis-server',redis])
    lab.ready('cache',lambda:lab.connected(f'{HOST}:{cache}'))
    data = root/'objects'
    data.mkdir()
    gateway = address()
    access,secret = secrets.token_hex(12),secrets.token_hex(24)
    lab.start('objects',[home/'debs/usr/bin/versitygw','--port',gateway,'posix',data],
              ROOT_ACCESS_KEY_ID=access,ROOT_SECRET_ACCESS_KEY=secret)
    lab.ready('objects',lambda:lab.connected(gateway))
    platform = home/'opencti/opencti-platform/opencti-graphql'
    search,engine=cti_search.start(lab,home,platform)
    endpoint = 'http://'+address()
    token = str(uuid4())
    settings = dict(app=dict(port=int(endpoint.split(':')[-1]),base_url=endpoint,enabled_ui=False,
        admin=dict(email='lab@example.invalid',password=secrets.token_urlsafe(30)+'Ab1!',token=token),
        encryption_key=base64.b64encode(secrets.token_bytes(32)).decode(),health_access_key=str(uuid4()),child_locking_process=dict(enabled=False),
        python_execution_venv=str(home/'ctdeps')),redis=dict(hostname=HOST,port=cache,password=cache_key),
        rabbitmq=mq,elasticsearch=search,s3=dict(endpoint=HOST,port=int(gateway.split(':')[-1]),
        access_key=access,secret_key=secret,use_ssl=False))
    for name in json.loads((platform/'config/default.json').read_text()):
        if name.endswith(('_manager','_scheduler','_connector')):
            settings[name] = dict(enabled=False)
    config = root/'settings.json'
    write_private(config,json.dumps(settings).encode())
    for name in ['src','build','config','static','public','node_modules']:
        (root/name).symlink_to(platform/name,target_is_directory=True)
    native = home/'bk/debs/usr'
    lab.start('platform',['node','--max-old-space-size=960',platform/'build/back.mjs','--conf',config],
        NODE_OPTIONS='--require='+str(BASE/'scripts/provider-loopback.cjs'),NODE_ENV='production',
        PYTHONHOME=str(native),PYTHONPATH=str(home/'ctdeps'),LD_LIBRARY_PATH=str(native/'lib/x86_64-linux-gnu'),
        LD_PRELOAD=str(native/'lib/x86_64-linux-gnu/libpython3.11.so.1.0'),AWS_EC2_METADATA_DISABLED='true')
    def query(text,variables,credential=token):
        return lab.client.post(endpoint+'/graphql',headers={'Authorization':'Bearer '+credential} if credential else {},
            json=dict(query=text,variables=variables),timeout=25)
    def online():
        r = query('query { about { version } }',{})
        return r.is_success and 'application/json' in r.headers.get('content-type','') and bool((r.json().get('data') or {}).get('about'))
    lab.ready('platform',online)
    version = query('query { about { version } }',{}).json()['data']['about']['version']
    start = datetime.now(timezone.utc).replace(microsecond=0)
    item = dict(name='Local lifecycle check',pattern_type='stix',x_opencti_main_observable_type='Domain-Name',
        pattern="[domain-name:value = 'example.invalid']",valid_from=start.isoformat(),
        valid_until=(start+timedelta(hours=6)).isoformat())
    def create(fixture):
        r=query('mutation Add($input: IndicatorAddInput!) { indicatorAdd(input:$input) { id standard_id } }',
                dict(input=fixture))
        return r.raise_for_status().json()['data']['indicatorAdd']
    row=create(item)
    other=create(dict(item,name='Excluded fixture',pattern="[domain-name:value = 'other.invalid']"))
    require(row['id']!=other['id'] and row['standard_id']!=other['standard_id'],'distinct fixtures')
    read = 'query Read($id: String!) { indicator(id:$id) { toStix revoked } }'
    variables = dict(id=row['id'])
    denied = query(read,variables,'')
    if denied.status_code not in (401,403):
        denial = denied.raise_for_status().json()
        require(denial.get('errors') and not (denial.get('data') or {}).get('indicator'),
                'authentication required')
    authorized()
    record = query(read,variables).raise_for_status().json()['data']['indicator']
    result = json.loads(record['toStix'])
    require(result.get('revoked',record['revoked']) is record['revoked'],'consistent revocation')
    result['revoked'] = record['revoked']
    require(result['id']==row['standard_id'] and result['type']=='indicator','indicator binding')
    lab.stop('platform')
    isolation=cti_search.check(lab,search,engine)
    evidence,reader=cti_search.collect(lab,search['url'],row,other,result,authorized)
    isolation['reader']=reader
    return evidence,dict(version=version,indicator_readback=True,unauthenticated='denied',search=isolation)
