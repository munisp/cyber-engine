"""Dedicated TLS search account for the disposable OpenCTI service."""
from collections import Counter
import re
import secrets
import ssl
import subprocess

import httpx

from cyberengine.exports import identifier
from scripts import indexer_access as access
from scripts.lab import require,wait
from scripts.wazuh_service import payload, start_indexer


def start(lab,home,platform):
    password=secrets.token_hex(32)
    # Use the bcrypt library shipped in the pinned OpenCTI archive. Never pass
    # a secret in argv or an environment variable.
    code="const b=require('bcryptjs'); process.stdout.write(b.hashSync(require('fs').readFileSync(0,'utf8'),12))"
    hashed=subprocess.run(['node','-e',code],input=password,capture_output=True,text=True,
                          env=lab.env,cwd=platform,check=True,timeout=15).stdout
    base,version=start_indexer(lab,home,service_hash=hashed)
    access.loopback_port(base)
    config=dict(url=base,username='cti_service',password=password,index_prefix='opencti',
                engine_client='opensearch',sniff_on_start=False,
                ssl=dict(ca=str(lab.root/'indexer/issuer.pem'),reject_unauthorized=True))
    with access.client(lab.root,base,None) as reader:
        def ready():
            r=reader.get('/_plugins/_security/authinfo',auth=identity(config))
            if r.status_code==503:
                return False
            user=r.raise_for_status().json()
            return user['user_name']=='cti_service' and 'cti_platform' in user['roles']
        wait(ready,'dedicated search account')
        require(reader.get('/').status_code==401,'anonymous backend access')
    # Lab's API CA and this node's CA are independent. Require a trust failure.
    try:
        lab.client.get(base)
    except httpx.ConnectError as exc:
        cause=exc
        while cause and not isinstance(cause,ssl.SSLCertVerificationError):
            cause=cause.__cause__ or cause.__context__
        require(cause is not None,'unverified TLS failure')
    else:
        raise RuntimeError('unexpected trust of search server')
    return config,version,hashed


def identity(config):
    return config['username'],config['password']


def check(lab,config,version):
    base=config['url']
    path='/separate-fixture/_doc/marker'
    with access.client(lab.root,base,'setup') as setup:
        require(setup.put(path,json=dict(marker=True)).status_code==201,'create separate fixture')
        require(setup.get(path).json()['_source']=={'marker':True},'verify separate fixture')
    with access.client(lab.root,base,None) as reader:
        auth=identity(config)
        require(reader.get(path,auth=auth).status_code==403,'separate index access')
        require(reader.get('/',auth=auth).status_code==200,'service identity unavailable')
        access.configure(lab,base,())
        wait(lambda:retired_service_ready(reader.get('/',auth=auth)),'retired search account',15)
    return dict(engine=version,verified_tls=True,wrong_ca_rejected=True,anonymous=401,
                separate_index=403,service_access=200,retired=401)


def project(document,row,reference):
    """Fail closed on drift from the native GraphQL fixture or extra source fields."""
    require(reference['type']=='indicator' and reference['spec_version']=='2.1','unexpected STIX reference')
    data=document['_source']
    require(document['found'] is True and document['_index']==access.CTI_INDEX and
            document['_id']==data['internal_id']==row['id'] and
            data['standard_id']==row['standard_id']==reference['id'] and
            data['entity_type']=='Indicator' and set(data)==set(access.CTI_FIELDS),
            'indicator scope or field mismatch')
    result=dict(type='indicator',spec_version='2.1',id=data['standard_id'])
    for key in ('created','modified','valid_from','valid_until','revoked'):
        require(type(data[key]) is (bool if key=='revoked' else str) and
                type(reference[key]) is type(data[key]) and data[key]==reference[key],'indicator lifecycle mismatch '+key)
        result[key]=data[key]
    return result


def verify_fixture(doc,fixture):
    require(doc.get('found') is True and doc['_id']==fixture['id'] and doc['_index']==access.CTI_INDEX,
            'wrong stored fixture')
    source=doc['_source']
    require(source['internal_id']==fixture['id'] and source['standard_id']==fixture['standard_id']
            and source['pattern'] and source['name'],'incomplete unfiltered fixture')


def verify_exclusion(response):
    # A missing index or unavailable shard must never count as a document denial.
    require(response.status_code==404,'excluded read returned HTTP '+str(response.status_code))
    body=payload(response)
    require(body.get('found') is False and '_source' not in body and 'error' not in body,
            'expected document-level exclusion')


SETTINGS = '/'+access.CTI_INDEX+'/_settings/index.uuid'


class RevisionChanged(RuntimeError):
    """The selected document or its backing index changed."""


def generation(response):
    value = payload(response.raise_for_status())
    for key in (access.CTI_INDEX, 'settings', 'index', 'uuid'):
        require(type(value) is dict and set(value)=={key}, 'unexpected OpenCTI settings')
        value = value[key]
    require(type(value) is str and re.fullmatch('[A-Za-z0-9_-]{22}', value),
            'invalid OpenCTI index identity')
    return value


def position(document, fixture):
    require(document.get('found') is True and document.get('_index')==access.CTI_INDEX
            and document.get('_id')==fixture['id'], 'wrong indicator position')
    values = tuple(document.get(k) for k in ('_version','_seq_no','_primary_term'))
    require(all(type(n) is int and minimum<=n<2**63 for n,minimum in zip(values,(1,0,1))),
            'invalid indicator revision')
    return (document['_index'],document['_id'],*values)


def same_position(document, fixture, pin):
    if position(document,fixture)!=pin:
        raise RevisionChanged('indicator revision changed')


def bound_projection(observer, reader, row, reference, uuid, pin, authorized):
    """Only release a projection after both UUID checks and a closing grant."""
    identifier(row['id'])
    target = '/'+access.CTI_INDEX+'/_doc/'+row['id']

    def check_index():
        authorized()
        if generation(observer.get(SETTINGS))!=uuid:
            raise RevisionChanged('OpenCTI index changed')
        authorized()

    check_index()
    doc = payload(reader.get(target).raise_for_status())
    same_position(doc,row,pin)
    result = project(doc,row,reference)
    check_index()
    return result


def revision_control(setup, fixture, pin, authorized):
    # Only the excluded synthetic control, after both identities are retired.
    authorized()
    identifier(fixture['id'])
    path = '/'+access.CTI_INDEX+'/_doc/'+fixture['id']
    original = payload(setup.get(path).raise_for_status())
    same_position(original,fixture,pin)
    authorized()
    response = setup.put(path, params=dict(if_seq_no=original['_seq_no'],
                         if_primary_term=original['_primary_term']), json=original['_source'])
    require(response.status_code==200, 'control write failed')
    authorized()
    current = payload(setup.get(path).raise_for_status())
    verify_fixture(current,fixture)
    require(current['_source']==original['_source'], 'control content changed')
    try:
        same_position(current,fixture,pin)
    except RevisionChanged:
        return
    raise RuntimeError('accepted overwritten indicator')


def check_application_scope(observer,reader,future,row,other,authorized):
    """Confirm field and document isolation before each native lifecycle read."""
    identifier(row['id'])
    identifier(other['id'])
    require(other['id']!=row['id'],'distinct fixtures')
    path='/'+access.CTI_INDEX+'/_doc/'
    target=path+row['id']
    authorized()
    require(observer.get(target).status_code==403,'epoch observer saw document')
    authorized()
    require(reader.get(SETTINGS).status_code==403,'position reader saw settings')
    authorized()
    require(reader.get('/'+access.CTI_INDEX+'/_search').status_code==403,'position reader search')
    authorized()
    require(future.get(target).status_code==403,'premature lifecycle access')
    authorized()
    verify_exclusion(reader.get(path+other['id']))
    authorized()
    doc=payload(reader.get(target).raise_for_status())
    require(doc.get('_source')=={'internal_id':row['id']} and
            set(doc)=={'_index','_id','_version','_seq_no','_primary_term','found','_source'},
            'unexpected position reader fields')
    revision=position(doc,row)
    authorized()
    return revision


def retired_service_ready(response):
    """A recovering security index can respond 503 after the data index is ready."""
    if response.status_code==503:
        return False
    require(response.status_code==401,'retired service HTTP '+str(response.status_code))
    return True


def require_denial(response,role):
    require(response.status_code==403,role+' expected 403, got '+str(response.status_code))


def confirm_withdrawal(root,endpoint,row,authorized):
    """Both application identities must stay disabled through the handoff."""
    identifier(row['id'])
    with (access.client(root,endpoint,'cti_position') as reader,
          access.client(root,endpoint,'cti_epoch') as observer):
        authorized()
        require_denial(reader.get('/'+access.CTI_INDEX+'/_doc/'+row['id']),'position reader')
        authorized()
        require_denial(observer.get(SETTINGS),'epoch observer')
        authorized()


def application_position(observer,reader,row,authorized):
    """Read revision metadata only, while the GraphQL service is running."""
    identifier(row['id'])
    authorized()
    uuid=generation(observer.get(SETTINGS))
    authorized()
    target='/'+access.CTI_INDEX+'/_doc/'+row['id']
    doc=payload(reader.get(target,params={'_source':'false'}).raise_for_status())
    require(set(doc)=={'_index','_id','_version','_seq_no','_primary_term','found'},
            'unexpected OpenCTI metadata')
    revision=position(doc,row)
    authorized()
    if generation(observer.get(SETTINGS))!=uuid:
        raise RevisionChanged('index changed during metadata read')
    authorized()
    return uuid,revision


def require_position(current,original):
    if current!=original:
        raise RevisionChanged('OpenCTI application evidence changed')


def collect(lab,config,row,other,reference,authorized,*,home,application_pin):
    identifier(row['id'])
    identifier(other['id'])
    require(row['id']!=other['id'] and row['standard_id']!=other['standard_id'],'distinct fixtures')
    authorized()
    base=config['url']
    path='/'+access.CTI_INDEX+'/_doc/'
    target=path+row['id']
    excluded=path+other['id']
    counts = Counter()

    def check_withdrawal(endpoint):
        confirm_withdrawal(lab.root,endpoint,row,authorized)
        counts['application_withdrawals_checked']+=1

    check_withdrawal(base)

    def confirm_fixtures(endpoint):
        # The security index can be available while application shards are
        # recovering. Wait for primary availability before testing scope.
        with access.client(lab.root,endpoint,'setup') as setup:
            def available():
                status=setup.get('/_cluster/health/'+access.CTI_INDEX)
                if status.status_code==503:
                    return False
                health=status.raise_for_status().json()
                return (health.get('status') in ('yellow','green') and
                        health.get('active_primary_shards',0)>0 and not health.get('initializing_shards'))
            wait(available,'OpenCTI primary recovery',45)
            authorized()
            uuid = generation(setup.get(SETTINGS))
            pins = []
            for fixture in (row,other):
                authorized()
                doc=payload(setup.get(path+fixture['id']).raise_for_status())
                verify_fixture(doc,fixture)
                pins.append(position(doc,fixture))
                counts['fixture_checks']+=1
            authorized()
            require(generation(setup.get(SETTINGS))==uuid,'index changed during setup')
            return uuid, tuple(pins)

    uuid, pins = confirm_fixtures(base)
    require_position((uuid,pins[0]),application_pin)
    authorized()
    access.configure(lab,base,(),indicator=row['id'])
    def read(endpoint):
        check_withdrawal(endpoint)
        authorized()
        with access.client(lab.root,endpoint,None) as service:
            require(service.get('/',auth=identity(config)).status_code==401,'service regained access')
            counts['retired_service_denials']+=1
        with (access.client(lab.root,endpoint,'cti_reader') as reader,
              access.client(lab.root,endpoint,'cti_observer') as observer):
            authorized()
            require(reader.get(SETTINGS).status_code==403,'reader saw index settings')
            require(observer.get(target).status_code==403,'observer saw document')
            require(observer.get('/separate-fixture/_settings/index.uuid').status_code==403,
                    'observer saw unrelated settings')
            counts['separation_checks']+=3
            require(reader.get('/'+access.CTI_INDEX+'/_search').status_code==403,'reader search access')
            authorized()
            verify_exclusion(reader.get(excluded))
            result = bound_projection(observer,reader,row,reference,uuid,pins[0],authorized)
            counts['revision_bound_reads']+=1
            counts['observer_checks']+=2
            return result

    try:
        first=read(base)
        lab.stop('wazuh')
        base=None
        authorized()
        base,version=start_indexer(lab,home,restart=True,cti_restart=True)
        require(version=='2.19.8','changed search engine')
        with access.client(lab.root,base,'cti_reader') as reader:
            def ready():
                response=reader.get('/_plugins/_security/authinfo')
                if response.status_code==503:
                    return False
                info=response.raise_for_status().json()
                return info['user_name']=='cti_reader' and 'cti_evidence' in info['roles']
            wait(ready,'restored reader role')
        require(confirm_fixtures(base)==(uuid,pins),'index or fixture changed on restart')
        result=read(base)
        require(result==first,'indexer restart changed lifecycle')
    finally:
        if base is not None and 'wazuh' in lab.jobs:
            access.configure(lab,base,())
    def retired(endpoint):
        authorized()
        with (access.client(lab.root,endpoint,'cti_reader') as reader,
              access.client(lab.root,endpoint,'cti_observer') as observer,
              access.client(lab.root,endpoint,None) as service):
            # A setup CA health read does not establish role database readiness.
            # Never retry an unexpected success or count unavailability as withdrawal.
            wait(lambda:retired_service_ready(service.get('/',auth=identity(config))),
                 'retired service authentication',15)
            check_withdrawal(endpoint)
            require_denial(reader.get(target),'retired lifecycle reader')
            require_denial(observer.get(SETTINGS),'retired lifecycle observer')
            require(service.get('/',auth=identity(config)).status_code==401,'retired service')
            counts['retired_observer_denials']+=1
            counts['retired_reader_denials']+=1
            counts['retired_service_denials']+=1

    retired(base)
    lab.stop('wazuh')
    authorized()
    base,version=start_indexer(lab,home,restart=True,cti_restart=True)
    require(version=='2.19.8','changed search engine after retirement')
    require(confirm_fixtures(base)==(uuid,pins),'withdrawal changed fixtures')
    retired(base)
    with access.client(lab.root,base,'setup') as setup:
        revision_control(setup,other,pins[1],authorized)
        counts['identical_rewrites_rejected']+=1
        authorized()
        same_position(payload(setup.get(target).raise_for_status()),row,pins[0])
        require(generation(setup.get(SETTINGS))==uuid,'changed index after control')
    authorized()
    return result,dict(scoped_read=200,excluded=404,search=403,fields=len(access.CTI_FIELDS),
                       lifecycle_matched=True,retired=403,restarts=2,scoped_reads=2,
                       exclusions=2,search_denials=2,**counts)
