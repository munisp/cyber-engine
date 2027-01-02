"""One isolated OpenCTI GraphQL server with private, disposable upstream dependencies."""
import base64
from datetime import datetime,timedelta,timezone
import json
import secrets
import os
import signal
from time import monotonic_ns
from uuid import uuid4

from cyberengine.private_files import versions
from scripts.wazuh_service import IndexerRun
from scripts import cti_receipt,cti_search,indexer_access
from cyberengine.exports import identifier
from legacy.defense import unique_keys
from cyberengine.stage import write_private
from scripts.lab import BASE,HOST,address,port,require,wait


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


def lifecycle(response,row,previous=None):
    """Reject partial GraphQL results and compare a minimal STIX projection across restart."""
    require(not response.get('errors'),'partial GraphQL response')
    record=response['data']['indicator']
    identifier(row['id'])
    require(record['id']==row['id'] and record['standard_id']==row['standard_id'],
            'GraphQL indicator changed')
    stix=json.loads(record['toStix'],object_pairs_hook=unique_keys)
    require(stix['type']=='indicator' and stix['spec_version']=='2.1' and
            stix['id']==row['standard_id'] and stix['id'].startswith('indicator--'),'STIX identity')
    identifier(stix['id'][11:])
    revoked=record['revoked']
    require(type(revoked) is bool and stix.get('revoked',revoked) is revoked,'inconsistent revocation')
    times=('created','modified','valid_from','valid_until')
    require(all(type(stix[k]) is str and stix[k].endswith('Z') for k in times),'expected UTC lifecycle')
    created,modified,start,end=(datetime.fromisoformat(stix[k]) for k in times)
    require(created<=modified and start<end,'inconsistent lifecycle bounds')
    result={k:stix[k] for k in ('type','spec_version','id',*times)}
    result['revoked']=revoked
    require(previous is None or previous==result,'indicator changed during restart')
    return result


def graphql_result(response,field):
    response.raise_for_status()
    require(response.status_code==200 and 'application/json' in response.headers.get('content-type',''),
            'unexpected GraphQL response')
    body=json.loads(response.content,object_pairs_hook=unique_keys)
    require(type(body) is dict and 'errors' not in body and type(body.get('data')) is dict
            and set(body['data'])=={field} and type(body['data'][field]) is dict,
            'partial GraphQL response')
    return body


def require_running(jobs,phase):
    # Only fixed child labels and numeric exit statuses belong in diagnostics.
    stopped=[]
    for name in ('epmd','rabbit','cache','objects','wazuh','platform'):
        code=jobs[name].poll()
        if code is not None:
            stopped.append(f'{name}={code}')
    if stopped:
        raise RuntimeError(f'OpenCTI {phase} child exit '+', '.join(stopped))


def interrupt_platform(lab):
    """Interrupt only the disposable Node process group started by Lab.start."""
    proc=lab.jobs['platform']
    require(proc.poll() is None and os.getpgid(proc.pid)==proc.pid,'expected live platform group')
    os.killpg(proc.pid,signal.SIGKILL)
    status=proc.wait(15)
    require(status==-signal.SIGKILL,'platform interruption unconfirmed')
    del lab.jobs['platform']
    return status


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
    indexer=IndexerRun(lab,home,authorized,cti=True)
    search,engine,service_hash=cti_search.start(lab,indexer,platform)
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
    starts=[]
    platform_versions=[]
    counts=dict(graphql_reads=0,anonymous_denials=0,application_position_checks=0,application_scope_checks=0)
    def launch(phase):
        authorized()
        started=monotonic_ns()
        lab.inputs.check('graphql',platform/'build/back.mjs')
        lab.inputs.check('loopback',BASE/'scripts/provider-loopback.cjs')
        lab.start('platform',['node','--max-old-space-size=960',platform/'build/back.mjs','--conf',config],
            NODE_OPTIONS='--require='+str(BASE/'scripts/provider-loopback.cjs'),NODE_ENV='production',
            PYTHONHOME=str(native),PYTHONPATH=str(home/'ctdeps'),LD_LIBRARY_PATH=str(native/'lib/x86_64-linux-gnu'),
            LD_PRELOAD=str(native/'lib/x86_64-linux-gnu/libpython3.11.so.1.0'),AWS_EC2_METADATA_DISABLED='true')

        def online():
            require_running(lab.jobs,phase)
            response=query('query { about { version } }',{})
            if response.status_code in (502,503,504):
                return False
            about=graphql_result(response,'about')['data']['about']
            require(about.get('version')=='7.261224.0','unexpected OpenCTI version')
            platform_versions.append(about['version'])
            return True

        try:
            # Initial schema and data setup may take longer than re-opening
            # existing state. Never renew the collector grant while waiting.
            wait(online,'OpenCTI '+phase,seconds=180 if phase=='initial' else 90)
        except RuntimeError:
            require_running(lab.jobs,phase)
            raise
        elapsed=(monotonic_ns()-started)//1_000_000
        authorized()
        require_running(lab.jobs,phase)
        starts.append(dict(phase=phase,ready_ms=elapsed))

    def query(text,variables,credential=token):
        lab.client.cookies.clear()
        return lab.client.post(endpoint+'/graphql',headers={'Authorization':'Bearer '+credential} if credential else {},
            json=dict(query=text,variables=variables),timeout=25)
    launch('initial')
    start = datetime.now(timezone.utc).replace(microsecond=0)
    item = dict(name='Local lifecycle check',pattern_type='stix',x_opencti_main_observable_type='Domain-Name',
        pattern="[domain-name:value = 'example.invalid']",valid_from=start.isoformat(),
        valid_until=(start+timedelta(hours=6)).isoformat())
    def create(fixture):
        authorized()
        r=query('mutation Add($input: IndicatorAddInput!) { indicatorAdd(input:$input) { id standard_id } }',
                dict(input=fixture))
        authorized()
        return graphql_result(r,'indicatorAdd')['data']['indicatorAdd']
    row=create(item)
    other=create(dict(item,name='Excluded fixture',pattern="[domain-name:value = 'other.invalid']"))
    require(row['id']!=other['id'] and row['standard_id']!=other['standard_id'],'distinct fixtures')
    authorized()
    indexer_access.configure(lab,search['url'],(),service_hash=service_hash,position_for=row['id'])
    authorized()

    def read(pin=None,previous=None):
        text='query Read($id: String!) { indicator(id:$id) { id standard_id toStix revoked } }'
        variables=dict(id=row['id'])
        authorized()
        denied=query(text,variables,'')
        authorized()
        require(denied.status_code in (200,401,403),'unexpected anonymous response')
        if denied.content:
            denial=json.loads(denied.content,object_pairs_hook=unique_keys)
            require(not (denial.get('data') or {}).get('indicator') and
                    (denied.status_code!=200 or denial.get('errors')),'authentication required')
        else:
            require(denied.status_code!=200,'missing denial')
        counts['anonymous_denials']+=1
        with (indexer_access.client(root,search['url'],'cti_epoch') as observer,
              indexer_access.client(root,search['url'],'cti_position') as reader,
              indexer_access.client(root,search['url'],'cti_reader') as future):
            scoped=cti_search.check_application_scope(observer,reader,future,row,other,authorized)
            before=cti_search.application_position(observer,reader,row,authorized)
            cti_search.require_position(scoped,before[1])
            counts['application_scope_checks']+=1
            if pin is None:
                pin=before
            cti_search.require_position(before,pin)
            counts['application_position_checks']+=1
            result=lifecycle(graphql_result(query(text,variables),'indicator'),row,previous)
            cti_search.require_position(cti_search.application_position(observer,reader,row,authorized),pin)
            counts['application_position_checks']+=1
        require_running(lab.jobs,starts[-1]['phase'])
        counts['graphql_reads']+=1
        return pin,result

    path = root/'lifecycle.receipt'
    observation = read()
    rejected, early = cti_receipt.interrupt(root/'unfinished.receipt', authorized, row,
                                             *observation, 'before_checkpoint')
    require(rejected is None, 'uncommitted OpenCTI reference')
    trusted, late = cti_receipt.interrupt(path, authorized, row, *observation, 'after_checkpoint')
    del observation
    handoff = versions(path, cti_receipt.checkpoint(path))
    phases = []

    def recover_reference(phase):
        witness = cti_receipt.resume(path, trusted)
        reference = cti_receipt.recover(witness, authorized, row)
        require(versions(path, cti_receipt.checkpoint(path)) == handoff, 'changed OpenCTI handoff')
        phases.append(phase)
        return reference

    require(lab.stop('platform') in (0,-signal.SIGTERM),'unexpected platform stop')
    launch('planned_restart')
    read(*recover_reference('planned_restart'))
    lost=monotonic_ns()
    interrupted=interrupt_platform(lab)
    launch('after_interruption')
    read(*recover_reference('after_interruption'))
    recovered_ms=(monotonic_ns()-lost)//1_000_000
    require(lab.stop('platform') in (0,-signal.SIGTERM),'unexpected platform stop')
    isolation=cti_search.check(lab,search,engine)
    pin, result = recover_reference('reader_handoff')
    evidence,reader=cti_search.collect(lab,search,row,other,result,authorized,indexer=indexer,application_pin=pin)
    closing_pin, original = recover_reference('after_withdrawal')
    cti_search.require_position(closing_pin, pin)
    require(evidence == original, 'OpenCTI evidence differs from signed lifecycle')
    counts['receipt'] = dict(verified_phases=phases, writer_exits=[early, late],
                             incomplete_refusals=1, independent_custody=False)
    isolation['reader']=reader
    isolation['lifecycle']=indexer.finish()
    return evidence,dict(version=platform_versions[0],indicator_readback=True,unauthenticated='denied',search=isolation,
                         platform_restarts=len(starts)-1,lifecycle_preserved=True,
                         launches=starts,interruption_exit=interrupted,recovered_ms=recovered_ms,
                         reader_handoff_verified=True,**counts)
