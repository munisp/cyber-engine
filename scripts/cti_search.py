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
                data[key]==reference[key],'indicator lifecycle mismatch '+key)
        result[key]=data[key]
    return result


def collect(lab,base,row,other,reference,authorized):
    identifier(row['id'])
    identifier(other['id'])
    require(row['id']!=other['id'] and row['standard_id']!=other['standard_id'],'distinct fixtures')
    authorized()
    path='/'+access.CTI_INDEX+'/_doc/'
    target=path+row['id']
    excluded=path+other['id']
    with access.client(lab.root,base,'setup') as setup:
        for fixture in (row,other):
            r=setup.get(path+fixture['id']).raise_for_status().json()
            require(r['_source']['standard_id']==fixture['standard_id'] and
                    r['_source']['pattern'] and r['_source']['name'],'verify unfiltered fixture')
    authorized()
    access.configure(lab,base,(),indicator=row['id'])
    with access.client(lab.root,base,'cti_reader') as reader:
        try:
            authorized()
            require(reader.get('/'+access.CTI_INDEX+'/_search').status_code==403,'reader search access')
            denial=reader.get(excluded)
            require(denial.status_code==404 and denial.json().get('found') is False and
                    '_source' not in denial.json(),'excluded indicator exposed')
            authorized()
            result=project(reader.get(target).raise_for_status().json(),row,reference)
        finally:
            access.configure(lab,base,())
        wait(lambda:reader.get(target).status_code==403,'retired reader',15)
    return result,dict(scoped_read=200,excluded=404,search=403,fields=len(access.CTI_FIELDS),
                       lifecycle_matched=True,retired=403)
