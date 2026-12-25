"""Minimal Wazuh Indexer distribution. No manager, agent, live feeds or host monitoring."""
from pathlib import Path
import shutil
from datetime import datetime, timezone

from scripts.lab import HOST,address,port,require
from cyberengine.store import digest,now


def start_indexer(lab,home):
    root = lab.root
    install = home/'wz/usr/share/wazuh-indexer'
    src = home/'wz/etc/wazuh-indexer'
    conf = root/'indexer'
    conf.mkdir()
    (conf/'jvm.options.d').mkdir()
    (conf/'opensearch.yml').write_text('cluster.name: staging-indexer\nnode.name: disposable\n')
    jvm = (src/'jvm.options').read_text()
    for path in ('/var/lib/wazuh-indexer','/var/log/wazuh-indexer'):
        jvm = jvm.replace(path,str(root))
    (conf/'jvm.options').write_text(jvm)
    shutil.copyfile(src/'log4j2.properties',conf/'log4j2.properties')
    base = 'http://'+address()
    java_home = Path(shutil.which('java')).resolve().parents[1]
    lab.start('wazuh',[install/'bin/opensearch','-Ediscovery.type=single-node','-Enetwork.host='+HOST,
        '-Ehttp.port='+base.split(':')[-1],'-Etransport.port='+str(port()),'-Epath.data='+str(root/'data'),
        '-Epath.logs='+str(root/'logs'),'-Enode.store.allow_mmap=false'],OPENSEARCH_PATH_CONF=str(conf),
        OPENSEARCH_JAVA_HOME=str(java_home),OPENSEARCH_JAVA_OPTS='-Xms256m -Xmx256m -XX:ActiveProcessorCount=2')
    lab.ready('wazuh',lambda:lab.client.get(base).is_success)
    version = lab.client.get(base).json()['version']['number']
    require(version=='2.19.8','indexer engine version')
    return base,version


def observe(lab,home):
    base,version = start_indexer(lab,home)
    # Writer is the isolated test fixture. The report reader uses one exact index and ID.
    uid = digest(['app','synthetic-sca'])
    name = 'wazuh-alerts-4.x-staging'
    report = dict(timestamp=datetime.fromtimestamp(now(),timezone.utc).isoformat(),agent=dict(id='001'),
        data=dict(sca=dict(type='check',policy_id='local_baseline',check=dict(id='1001',result='failed'))))
    url = base+'/'+name+'/_create/'+uid
    require(lab.client.put(url,json=report).status_code==201,'index fixture')
    require(lab.client.put(url,json=report).status_code==409,'duplicate document')
    result = lab.client.get(base+'/'+name+'/_doc/'+uid).raise_for_status().json()
    require(result['_id']==uid and result['_index']==name and result['found'] and
            result['_source']['agent']['id']=='001','index binding')
    return result['_source'],dict(engine=version,duplicate=409,agent=False,manager=False,plugins=['job-scheduler','index-management'])
