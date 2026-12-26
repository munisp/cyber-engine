"""Dedicated secured SCA and OpenCTI search nodes. No manager, agent, live feeds or host monitoring."""
from copy import deepcopy
from pathlib import Path
import shutil
import yaml
import httpx

from scripts import indexer_access as access
from datetime import datetime, timezone

from scripts.lab import HOST,address,port,require,wait
from cyberengine.store import digest,now


def start_indexer(lab,home,*,service_hash=None,restart=False,cti_restart=False):
    root = lab.root
    src = home/'wz/etc/wazuh-indexer'
    conf = root/'indexer'
    install=root/'secured'
    require(not cti_restart or restart,'missing restart mode')
    require(not restart or service_hash is None,'restart cannot install a service credential')
    service=service_hash is not None or cti_restart
    config={'cluster.name':'staging-indexer','node.name':'disposable',**access.settings(service=service)}
    if restart:
        # Never recreate the roles or switch TLS profiles during recovery.
        require(yaml.safe_load((conf/'opensearch.yml').read_text())==config,'indexer profile changed')
    else:
        shutil.copytree(home/'wz/usr/share/wazuh-indexer',install)
        shutil.copytree(home/'indexer-security',install/'plugins/opensearch-security')
        conf.mkdir()
        (conf/'jvm.options.d').mkdir()
        access.credentials(root,conf)
        (conf/'opensearch.yml').write_text(yaml.safe_dump(config))
        jvm = (src/'jvm.options').read_text()
        for path in ('/var/lib/wazuh-indexer','/var/log/wazuh-indexer'):
            jvm = jvm.replace(path,str(root))
        (conf/'jvm.options').write_text(jvm)
        shutil.copyfile(src/'log4j2.properties',conf/'log4j2.properties')
    base = 'https://'+address()
    java_home = Path(shutil.which('java')).resolve().parents[1]
    lab.start('wazuh',[install/'bin/opensearch','-Ediscovery.type=single-node','-Enetwork.host='+HOST,
        '-Ehttp.port='+base.split(':')[-1],'-Etransport.port='+str(port()),'-Epath.data='+str(root/'data'),
        '-Epath.logs='+str(root/'logs'),'-Enode.store.allow_mmap=false'],OPENSEARCH_PATH_CONF=str(conf),
        OPENSEARCH_JAVA_HOME=str(java_home),OPENSEARCH_JAVA_OPTS='-Xms256m -Xmx256m -XX:ActiveProcessorCount=2')
    with access.client(root,base,'setup') as setup:
        lab.ready('wazuh',lambda:setup.get('/').status_code in (200,503))
        if not restart:
            access.configure(lab,base,() if service else access.TENANTS,service_hash=service_hash)
        lab.ready('wazuh',lambda:setup.get('/').is_success)
        version=setup.get('/').json()['version']['number']
        require(version=='2.19.8','indexer engine version')
        if service:
            return base,version
        # An admin can read the root before the role database has loaded.
        with access.client(root,base,'harbor') as reader:
            def ready():
                auth=reader.get('/_plugins/_security/authinfo')
                if auth.status_code==503:
                    return False
                info=auth.raise_for_status().json()
                return info['user_name']=='harbor' and 'read_harbor' in info['roles']
            wait(ready,'certificate roles')
        return base,version


UID=access.SCA_ID
EXCLUDED=digest(['app','excluded-sca'])
AGENTS={'harbor':'001','summit':'002'}


def selected(document,tenant):
    require(document.get('found') is True and document.get('_index')==access.index(tenant)
            and document.get('_id')==UID,'unexpected index or document')
    row=document['_source']
    require(row['agent']['id']==AGENTS[tenant] and row['data']['sca']['type']=='check'
            and row['data']['sca']['policy_id']=='local_baseline'
            and row['data']['sca']['check']['id']=='1001','unexpected agent or policy')
    return row


def check_readers(root,base,fixtures,authorized,counts):
    # The node log is new on every start. A connection failure alone proves nothing.
    def handshake_denied():
        with (root/'wazuh.log').open('rb') as log:
            return any(b'(certificate_required) Empty client certificate chain' in line for line in log)
    with access.client(root,base,None) as anonymous:
        try:
            response=anonymous.get('/'+access.index('harbor')+'/_doc/'+UID)
        except (httpx.RemoteProtocolError,httpx.ReadError,httpx.ConnectError):
            wait(handshake_denied,'missing certificate rejection',5)
            counts['tls_denials']+=1
        else:
            raise RuntimeError('client certificate required, got '+str(response.status_code))
    with access.client(root,base,'unassigned') as stranger:
        require(stranger.get('/'+access.index('harbor')+'/_doc/'+UID).status_code==403,'unmapped identity')
    counts['unassigned_denials']+=1
    # Confirm both documents and the fields that must be hidden still exist.
    with access.client(root,base,'setup') as setup:
        for tenant in AGENTS:
            for uid in (UID,EXCLUDED):
                full=setup.get('/'+access.index(tenant)+'/_doc/'+uid).raise_for_status().json()['_source']
                require(full['agent']['name']=='excluded' and full['data']['sca']['check']['title']=='excluded'
                        and full['note']=='excluded','missing unfiltered SCA fixture')
    results={}
    for tenant,other in [('harbor','summit'),('summit','harbor')]:
        with access.client(root,base,tenant) as reader:
            path='/'+access.index(tenant)
            require(reader.get('/'+access.index(other)+'/_doc/'+UID).status_code==403,'tenant isolation')
            require(reader.get(path+'/_search').status_code==403,'search must be denied')
            counts['tenant_denials']+=1
            counts['search_denials']+=1
            hidden=reader.get(path+'/_doc/'+EXCLUDED)
            require(hidden.status_code==404 and hidden.json().get('found') is False and
                    '_source' not in hidden.json(),'unselected SCA document exposed')
            counts['document_denials']+=1
            # Summit is an independent isolation fixture, never submitted for assessment.
            if tenant=='harbor':
                authorized()
            doc=reader.get(path+'/_doc/'+UID).raise_for_status().json()
            results[tenant]=selected(doc,tenant)
            require(results[tenant]==fixtures[tenant],'wrong tenant record')
            counts['scoped_reads']+=1
    return results


def observe(lab,home,authorized):
    base,version=start_indexer(lab,home)
    fixtures={}
    with access.client(lab.root,base,'setup') as writer:
        for tenant,outcome in [('harbor','failed'),('summit','passed')]:
            # Identical document IDs in two indexes expose accidental routing across tenants.
            report=dict(timestamp=datetime.fromtimestamp(now(),timezone.utc).isoformat(),
                agent=dict(id=AGENTS[tenant]),data=dict(sca=dict(type='check',policy_id='local_baseline',
                check=dict(id='1001',result=outcome))))
            fixtures[tenant]=report
            full=deepcopy(report)
            full['note']='excluded'
            full['agent']['name']='excluded'
            full['data']['sca']['check']['title']='excluded'
            path='/'+access.index(tenant)+'/_create/'
            require(writer.put(path+UID,json=full).status_code==201,'index fixture')
            # DLS evaluates the refreshed index. An administrative realtime GET
            # alone cannot establish that either fixture is visible to the filter.
            require(writer.put(path+EXCLUDED,params={'refresh':'wait_for'},json=full).status_code==201,
                    'same-index control')
            require(writer.put(path+UID,json=full).status_code==409,'duplicate document')
    counts=dict(document_denials=0,tls_denials=0,unassigned_denials=0,tenant_denials=0,search_denials=0,scoped_reads=0)
    previous=check_readers(lab.root,base,fixtures,authorized,counts)
    lab.stop('wazuh')
    base,_=start_indexer(lab,home,restart=True)
    with access.client(lab.root,base,'setup') as setup:
        wait(lambda:setup.get('/_cluster/health').json().get('status') in ('yellow','green'),'index recovery')
    current=check_readers(lab.root,base,fixtures,authorized,counts)
    require(current==previous,'restart changed evidence')
    with access.client(lab.root,base,'summit') as revoked,access.client(lab.root,base,'harbor') as reader:
        path='/'+access.index('summit')+'/_doc/'+UID
        require(revoked.get(path).status_code==200,'reader before withdrawal')
        access.configure(lab,base,('harbor',))
        wait(lambda:revoked.get(path).status_code==403,'retired role')
        authorized()
        result=selected(reader.get('/'+access.index('harbor')+'/_doc/'+UID).raise_for_status().json(),'harbor')
        require(result==previous['harbor'],'retained role')
    return result,dict(engine=version,duplicate=409,agent=False,manager=False,
        plugins=['job-scheduler','index-management','security'],
        isolation=dict(**counts,fields=len(access.SCA_FIELDS),restarts=1,revoked=403,remaining_reader=200))
