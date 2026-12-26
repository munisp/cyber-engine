"""Dedicated TLS search account for the disposable OpenCTI service."""
import secrets
import ssl
import subprocess

import httpx

from cyberengine.exports import identifier
from scripts import indexer_access as access
from scripts.lab import require,wait
from scripts.wazuh_service import start_indexer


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
    return config,version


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
        wait(lambda:reader.get('/',auth=auth).status_code==401,'retired search account',15)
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
    body=response.json()
    require(body.get('found') is False and '_source' not in body and 'error' not in body,
            'expected document-level exclusion')


def collect(lab,config,row,other,reference,authorized,*,home):
    identifier(row['id'])
    identifier(other['id'])
    require(row['id']!=other['id'] and row['standard_id']!=other['standard_id'],'distinct fixtures')
    authorized()
    base=config['url']
    path='/'+access.CTI_INDEX+'/_doc/'
    target=path+row['id']
    excluded=path+other['id']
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
            for fixture in (row,other):
                doc=setup.get(path+fixture['id']).raise_for_status().json()
                verify_fixture(doc,fixture)

    confirm_fixtures(base)
    authorized()
    access.configure(lab,base,(),indicator=row['id'])
    def read(endpoint):
        authorized()
        with access.client(lab.root,endpoint,None) as service:
            require(service.get('/',auth=identity(config)).status_code==401,'service regained access')
        with access.client(lab.root,endpoint,'cti_reader') as reader:
            authorized()
            require(reader.get('/'+access.CTI_INDEX+'/_search').status_code==403,'reader search access')
            verify_exclusion(reader.get(excluded))
            authorized()
            return project(reader.get(target).raise_for_status().json(),row,reference)

    try:
        first=read(base)
        lab.stop('wazuh')
        base=None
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
        confirm_fixtures(base)
        result=read(base)
        require(result==first,'indexer restart changed lifecycle')
    finally:
        if base is not None and 'wazuh' in lab.jobs:
            access.configure(lab,base,())
    with access.client(lab.root,base,'cti_reader') as reader:
        wait(lambda:reader.get(target).status_code==403,'retired reader',15)
    return result,dict(scoped_read=200,excluded=404,search=403,fields=len(access.CTI_FIELDS),
                       lifecycle_matched=True,retired=403,restarts=1,scoped_reads=2,fixture_checks=4,
                       exclusions=2,search_denials=2,retired_service_denials=2)
