"""Dedicated secured SCA and OpenCTI search nodes. No manager, agent, live feeds or host monitoring."""
from collections import Counter
from contextlib import ExitStack,contextmanager
from time import monotonic_ns
import re
import os
import signal
from copy import deepcopy
import json
from pathlib import Path
import shutil
import yaml
import httpx

from legacy.defense import unique_keys
from scripts import sca_pins,sca_writer
from scripts import indexer_access as access
from datetime import datetime, timezone

from scripts.lab import HOST,address,port,require,wait
from cyberengine.private_files import read_file
from cyberengine.store import digest,now


def unmapped_ready(response):
    """Only an initializing role database may defer this readiness control."""
    if response.status_code==503:
        return False
    require(response.status_code==403,'expected unmapped certificate denial')
    return True


def start_indexer(lab,home,*,service_hash=None,restart=False,cti_restart=False,rotated=False,closed=False):
    require(type(closed) is bool and (not closed or
            (restart and not rotated and not cti_restart and service_hash is None)),
            'invalid withdrawn restart')
    require(type(rotated) is bool and (not rotated or (restart and not cti_restart and service_hash is None)),
            'invalid rotation restart')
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
        conf.mkdir(mode=0o700)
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
    lab.inputs.check('launcher',install/'bin/opensearch')
    engine, = (install/'lib').glob('opensearch-[0-9]*.jar')
    security, = (install/'plugins/opensearch-security').glob('opensearch-security-[0-9]*.jar')
    lab.inputs.check('engine',engine)
    lab.inputs.check('security',security)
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
        # Use a distinct negative control after withdrawal. No document or
        # settings request is retried or counted towards readiness.
        if closed:
            with access.client(root,base,'unassigned') as control:
                wait(lambda:unmapped_ready(control.get('/')),'unmapped certificate')
            return base,version
        who=access.ROTATED[0] if rotated else 'harbor'
        with access.client(root,base,who) as reader:
            def ready():
                auth=reader.get('/_plugins/_security/authinfo')
                if auth.status_code==503:
                    return False
                info=auth.raise_for_status().json()
                return info['user_name']==who and 'read_harbor' in info['roles']
            wait(ready,'certificate roles')
        return base,version


UID=access.SCA_ID
EXCLUDED=digest(['app','excluded-sca'])
AGENTS={'harbor':'001','summit':'002'}


class RevisionChanged(RuntimeError):
    """The same document selector now refers to different evidence."""


def payload(response):
    obj=json.loads(response.content,object_pairs_hook=unique_keys)
    require(type(obj) is dict,'invalid indexer response')
    return obj


def revision(document,tenant):
    return fixture_revision(document,tenant,UID)


def fixture_revision(document,tenant,uid):
    require(uid in (UID,EXCLUDED),'unexpected SCA selector')
    require(document.get('_index')==access.index(tenant) and document.get('_id')==uid,
            'unexpected index or document')
    values=tuple(document.get(k) for k in ('_version','_seq_no','_primary_term'))
    require(all(type(v) is int and v>=minimum for v,minimum in zip(values,(1,0,1))),
            'invalid SCA revision')
    return (tenant,uid,*values)


def check_revision(document,tenant,pin):
    if revision(document,tenant)!=pin:
        raise RevisionChanged('SCA revision changed')


def selected(document,tenant):
    require(document.get('found') is True and document.get('_index')==access.index(tenant)
            and document.get('_id')==UID,'unexpected index or document')
    def fields(obj,names):
        require(type(obj) is dict and set(obj)==set(names.split()),'unexpected SCA fields')
        return obj
    row=fields(document.get('_source'),'timestamp agent data')
    agent=fields(row['agent'],'id')
    sca=fields(fields(row['data'],'sca')['sca'],'type policy_id check')
    check=fields(sca['check'],'id result')
    require(agent['id']==AGENTS[tenant] and sca['type']=='check' and sca['policy_id']=='local_baseline'
            and check['id']=='1001' and type(check['result']) is str and type(row['timestamp']) is str
            and row['timestamp'].strip(),'unexpected agent or policy')
    return row


def check_hidden(response,tenant):
    doc=payload(response)
    require(response.status_code==404 and doc==dict(_id=EXCLUDED,_index=access.index(tenant),
            found=False) and doc['found'] is False,'unexpected exclusion response')


def read(reader,tenant,authorized,expected,pin):
    if tenant=='harbor':
        authorized()
    response=reader.get('/'+access.index(tenant)+'/_doc/'+UID)
    if tenant=='harbor':
        authorized()
    doc=payload(response.raise_for_status())
    require(set(doc)=={'found','_index','_id','_version','_seq_no','_primary_term','_source'},
            'unexpected document envelope')
    row=selected(doc,tenant)
    require(row==expected,'wrong tenant record')
    check_revision(doc,tenant,pin)
    return row


class GenerationChanged(RuntimeError):
    """The fixed index name no longer describes the approved generation."""


def generation(setup,tenant):
    name=access.index(tenant)
    settings=payload(setup.get('/'+name+'/_settings/index.uuid').raise_for_status())
    for key in (name,'settings','index','uuid'):
        require(type(settings) is dict and set(settings)=={key},'unexpected index settings')
        settings=settings[key]
    require(type(settings) is str and re.fullmatch('[a-zA-Z0-9_-]{22}',settings),'invalid index generation')
    return settings


@contextmanager
def stable_index(observer,tenant,expected,authorized):
    """Recheck the pinned index independently of the document revision."""
    def verify():
        authorized()
        current=generation(observer,tenant)
        authorized()
        if current!=expected:
            raise GenerationChanged('index generation changed')
    verify()
    yield
    verify()


def scoped_read(observer,reader,tenant,authorized,fixtures,pins,generations,counts):
    with stable_index(observer,tenant,generations[tenant],authorized):
        row=read(reader,tenant,authorized,fixtures[tenant],pins[tenant])
    counts['generation_bound_reads']+=1
    return row


def isolation_control(lab,base,fixtures,pins,generations,authorized,counts,hidden):
    # Only setup can replace this disposable, unassessed fixture. A new
    # index can repeat the document ID, primary term, sequence and version.
    name=access.index('summit')
    path='/'+name+'/_doc/'+UID
    prior=generations['summit']
    with (access.client(lab.root,base,'setup') as setup,
          access.client(lab.root,base,'generation_summit') as observer,
          access.client(lab.root,base,'summit') as reader):
        authorized()
        original=payload(setup.get(path).raise_for_status())
        check_revision(original,'summit',pins['summit'])
        full=original['_source']
        new=None
        try:
            with stable_index(observer,'summit',prior,authorized):
                before=read(reader,'summit',authorized,fixtures['summit'],pins['summit'])
                authorized()
                require(generation(setup,'summit')==prior,'unexpected control generation')
                require(payload(setup.delete('/'+name).raise_for_status()).get('acknowledged') is True,
                        'control index replacement')
                for uid in (UID,EXCLUDED):
                    response=setup.put('/'+name+'/_create/'+uid,params={'refresh':'wait_for'},json=full)
                    require(response.status_code==201,'control recreation')
                    if uid==UID:
                        check_revision(payload(response),'summit',pins['summit'])
                    else:
                        # Recreating the control must reproduce both documents.
                        require(fixture_revision(payload(response),'summit',EXCLUDED)==hidden['summit'],
                                'changed exclusion revision')
                new=generation(setup,'summit')
                require(new!=prior,'control generation unchanged')
        except GenerationChanged:
            require(new is not None and generation(observer,'summit')==new,'unexpected control generation after read')
            counts['mid_read_rejections']+=1
        else:
            raise RuntimeError('index changed during read')
        try:
            scoped_read(observer,reader,'summit',authorized,fixtures,pins,generations,counts)
        except GenerationChanged:
            counts['stale_generation_rejections']+=1
        else:
            raise RuntimeError('retired generation accepted')
        # Only the isolation control is repinned. Never refresh Harbor's pin.
        generations['summit']=new
        after=scoped_read(observer,reader,'summit',authorized,fixtures,pins,generations,counts)
        require(after==before,'control projection changed')
        check_hidden(reader.get('/'+name+'/_doc/'+EXCLUDED),'summit')
        counts['identical_recreations']+=1


def check_readers(root,base,fixtures,pins,generations,authorized,counts):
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
        with (access.client(root,base,tenant) as reader,
              access.client(root,base,'generation_'+tenant) as observer):
            path='/'+access.index(tenant)
            require(reader.get('/'+access.index(other)+'/_doc/'+UID).status_code==403,'tenant isolation')
            require(reader.get(path+'/_search').status_code==403,'search must be denied')
            counts['tenant_denials']+=1
            counts['search_denials']+=1
            check_hidden(reader.get(path+'/_doc/'+EXCLUDED),tenant)
            counts['document_denials']+=1
            # Summit is an independent isolation fixture, never submitted for assessment.
            authorized()
            require(reader.get(path+'/_settings/index.uuid').status_code==403,'reader sees settings')
            require(observer.get(path+'/_doc/'+UID).status_code==403,'observer sees document')
            require(observer.get('/'+access.index(other)+'/_settings/index.uuid').status_code==403,
                    'observer crossed tenant')
            counts['reader_settings_denials']+=1
            counts['observer_document_denials']+=1
            counts['observer_tenant_denials']+=1
            results[tenant]=scoped_read(observer,reader,tenant,authorized,fixtures,pins,generations,counts)
            counts['scoped_reads']+=1
    return results


def interrupt_indexer(lab):
    """Interrupt only the disposable indexer session started by this lab."""
    proc=lab.jobs['wazuh']
    require(proc.poll() is None and os.getpgid(proc.pid)==proc.pid,'expected live indexer group')
    os.killpg(proc.pid,signal.SIGKILL)
    status=proc.wait(15)
    require(status==-signal.SIGKILL,'indexer interruption unconfirmed')
    del lab.jobs['wazuh']
    return status


class IndexerRun:
    """Bind one local service to its original cluster across process replacements."""

    def __init__(self, lab, home, authorized, *, cti=False):
        self.lab, self.home, self.authorized = lab, home, authorized
        self.phases = (('reader', 'retired', 'final') if cti else
                       ('initial', 'restricted', 'rotated', 'withdrawn', 'final'))
        self.cluster = self.proc = None
        self.exits = []
        self.checks = 0

    def _live(self):
        proc = self.proc
        require(proc is not None and self.lab.jobs.get('wazuh') is proc
                and proc.poll() is None and os.getpgid(proc.pid) == proc.pid,
                'expected original live indexer session')

    def _identity(self):
        self._live()
        self.authorized()
        with access.client(self.lab.root, self.base, 'setup') as setup:
            info = payload(setup.get('/').raise_for_status())
        self.authorized()
        self._live()
        cluster = info.get('cluster_uuid')
        require(info.get('cluster_name') == 'staging-indexer' and info.get('name') == 'disposable'
                and type(cluster) is str and re.fullmatch('[a-zA-Z0-9_-]{22}', cluster)
                and (self.cluster is None or self.cluster == cluster), 'indexer cluster changed')
        self.cluster = cluster
        self.checks += 1

    def start(self, **options):
        require(self.proc is None and 'wazuh' not in self.lab.jobs and len(self.exits) < len(self.phases)
                and options.get('restart', False) is bool(self.exits), 'unexpected indexer start')
        self.base, version = start_indexer(self.lab, self.home, **options)
        self.proc = self.lab.jobs['wazuh']
        self._identity()
        return self.base, version

    def stop(self, phase):
        require(len(self.exits) < len(self.phases) and self.phases[len(self.exits)] == phase
                and self.checks == 2*len(self.exits)+1, 'unexpected indexer stop')
        self._identity()
        if phase in ('rotated', 'withdrawn'):
            status = interrupt_indexer(self.lab)
            expected = -signal.SIGKILL
        else:
            status = self.lab.stop('wazuh')
            expected = 128 + signal.SIGTERM
        require(type(status) is int and status == expected and self.proc.returncode == status
                and 'wazuh' not in self.lab.jobs, 'unconfirmed indexer exit')
        self.exits.append(dict(phase=phase, status=status))
        self.proc = None
        return status

    def finish(self):
        self.stop('final')
        return dict(cluster_checks=self.checks, exits=self.exits)


def recover(lab,indexer,generations,authorized,counts,restore,*,phase='planned'):
    require(phase in ('planned','rotated','withdrawn'),'invalid recovery phase')
    if phase=='planned':
        indexer.stop('initial' if not counts['restarts'] else 'restricted')
    else:
        authorized()
        counts[phase+'_exit']=indexer.stop(phase)
    restore()
    authorized()
    base,_=indexer.start(restart=True,rotated=phase=='rotated',closed=phase=='withdrawn')
    with access.client(lab.root,base,'setup') as setup:
        for tenant in AGENTS:
            def available():
                r=setup.get('/_cluster/health/'+access.index(tenant))
                if r.status_code in (404,503):
                    return False
                health=payload(r.raise_for_status())
                return (health['status'] in ('yellow','green') and health['active_primary_shards']>0
                        and health['initializing_shards']==0)
            wait(available,'SCA index recovery',45)
            require(generation(setup,tenant)==generations[tenant],'index generation changed')
            counts['generation_checks']+=1
    counts['restarts']+=1
    return base


def withdraw(lab,base,fixtures,pins,generations,authorized,counts):
    # Rewrite only the independent synthetic control. The old pin must fail
    # even though all six visible fields, the index and the ID still match.
    path='/'+access.index('summit')+'/_doc/'+UID
    with access.client(lab.root,base,'setup') as setup,access.client(lab.root,base,'summit') as reader:
        original=payload(setup.get(path).raise_for_status())
        check_revision(original,'summit',pins['summit'])
        params=dict(refresh='wait_for',if_seq_no=original['_seq_no'],if_primary_term=original['_primary_term'])
        updated=payload(setup.put(path,params=params,json=original['_source']).raise_for_status())
        replacement=revision(updated,'summit')
        require(updated['result']=='updated' and updated['_version']==original['_version']+1
                and updated['_seq_no']>original['_seq_no'],'missing control update')
        try:
            read(reader,'summit',authorized,fixtures['summit'],pins['summit'])
        except RevisionChanged:
            counts['replacement_rejections']+=1
        else:
            raise RuntimeError('stale SCA revision accepted')
        with access.client(lab.root,base,'generation_summit') as observer:
            scoped_read(observer,reader,'summit',authorized,fixtures,
                        pins|{'summit':replacement},generations,counts)
        access.configure(lab,base,('harbor',))
        wait(lambda:reader.get(path).status_code==403,'retired role')
    return replacement


def retained(root,base,fixtures,pins,generations,replacement,authorized,counts):
    path='/'+access.index('summit')+'/_doc/'+UID
    with access.client(root,base,'setup') as setup:
        doc=payload(setup.get(path).raise_for_status())
        require(doc['found'] is True,'missing retired control')
        check_revision(doc,'summit',replacement)
        hidden=setup.get('/'+access.index('harbor')+'/_doc/'+EXCLUDED)
        require(payload(hidden.raise_for_status())['found'] is True,'missing exclusion control')
    with access.client(root,base,'summit') as retired,access.client(root,base,'harbor') as reader:
        require(retired.get(path).status_code==403,'role restored unexpectedly')
        counts['retired_denials']+=1
        require(reader.get(path).status_code==403,'retained reader crossed tenant')
        check_hidden(reader.get('/'+access.index('harbor')+'/_doc/'+EXCLUDED),'harbor')
        with (access.client(root,base,'generation_summit') as withdrawn,
              access.client(root,base,'generation_harbor') as observer):
            authorized()
            require(withdrawn.get('/'+access.index('summit')+'/_settings/index.uuid').status_code==403,
                    'retired observer restored')
            counts['observer_retired_denials']+=1
            result=scoped_read(observer,reader,'harbor',authorized,fixtures,pins,generations,counts)
        counts['retained_reads']+=1
        return result


def check_inactive(reader,observer,tenant,authorized):
    """A transport failure or a missing record cannot prove role withdrawal."""
    path='/'+access.index(tenant)
    authorized()
    status=reader.get(path+'/_doc/'+UID).status_code
    require(status==403,f'inactive reader denial required, received {status}')
    authorized()
    status=observer.get(path+'/_settings/index.uuid').status_code
    require(status==403,f'inactive observer denial required, received {status}')
    authorized()


def verify_retained(setup,pins,authorized):
    """Establish that both denied documents still exist at the pinned revisions."""
    for tenant in AGENTS:
        authorized()
        doc=payload(setup.get('/'+access.index(tenant)+'/_doc/'+UID).raise_for_status())
        authorized()
        require(doc.get('found') is True,'missing withdrawal control')
        check_revision(doc,tenant,pins[tenant])


def confirm_fixture(doc,tenant,uid,pin,body_digest):
    """Only the disposable initializer may inspect the full synthetic source."""
    require(set(doc)=={'found','_index','_id','_version','_seq_no','_primary_term','_source'}
            and doc['found'] is True and type(doc['_source']) is dict,
            'invalid retained SCA envelope')
    if fixture_revision(doc,tenant,uid)!=pin or digest(doc['_source'])!=body_digest:
        raise RevisionChanged('retained SCA evidence changed')


def verify_copies(setup,pins,hidden,bodies,generations,authorized):
    """Check four fixed records in both read modes without refreshing the indexes."""
    counts=Counter()
    for tenant in access.TENANTS:
        with stable_index(setup,tenant,generations[tenant],authorized):
            for uid,pin in ((UID,pins[tenant]),(EXCLUDED,hidden[tenant])):
                for mode,realtime in (('realtime','true'),('refreshed','false')):
                    authorized()
                    response=setup.get('/'+access.index(tenant)+'/_doc/'+uid,
                                       params={'realtime':realtime})
                    authorized()
                    require(response.status_code==200,'missing retained SCA evidence')
                    confirm_fixture(payload(response),tenant,uid,pin,bodies[tenant])
                    counts[mode]+=1
        counts['stable_indexes']+=1
    return dict(counts)


def rotation(lab,base,fixtures,pins,generations,authorized,counts,restart,replacement,hidden,bodies):
    """Move both grants through a verified blackout and reopen from durable role state."""
    names={'original':('harbor','generation_harbor'),'successor':access.ROTATED,
           'peer':('summit','generation_summit')}
    denied={}
    stats=Counter()

    def clients(stack):
        return {key:tuple(stack.enter_context(access.client(lab.root,base,who)) for who in pair)
                for key,pair in names.items()}

    def inactive(phase,pairs,keys):
        denied[phase]=0
        for key in keys:
            check_inactive(*pairs[key],'summit' if key=='peer' else 'harbor',authorized)
            denied[phase]+=1

    def confirm(phase,pairs):
        inactive(phase,pairs,('original','peer'))
        reader,observer=pairs['successor']
        own='/'+access.index('harbor')
        other='/'+access.index('summit')
        settings='/_settings/index.uuid'
        for client,path in ((reader,own+settings),(reader,other+'/_doc/'+UID),(reader,own+'/_search'),
                            (observer,own+'/_doc/'+UID),(observer,other+settings)):
            authorized()
            require(client.get(path).status_code==403,'successor role exceeded scope')
            stats['permission_denials']+=1
        authorized()
        check_hidden(reader.get(own+'/_doc/'+EXCLUDED),'harbor')
        stats['excluded_documents']+=1
        scoped_read(observer,reader,'harbor',authorized,fixtures,pins,generations,counts)
        stats['scoped_reads']+=1

    with ExitStack() as stack:
        pairs=clients(stack)
        reader,observer=pairs['original']
        scoped_read(observer,reader,'harbor',authorized,fixtures,pins,generations,counts)
        inactive('before',pairs,('successor',))
        started=monotonic_ns()
        authorized()
        access.configure(lab,base,())
        inactive('gap',pairs,names)
        authorized()
        access.configure(lab,base,('harbor',),rotated=True)
        confirm('switched',pairs)
        cutover_ms=(monotonic_ns()-started)//1_000_000

    started=monotonic_ns()
    base=restart(phase='rotated')
    with ExitStack() as stack:
        pairs=clients(stack)
        confirm('restarted',pairs)
        restart_ms=(monotonic_ns()-started)//1_000_000
        authorized()
        access.configure(lab,base,())
        inactive('closed',pairs,names)
    final_pins=pins|{'summit':replacement}
    def check_copies(setup):
        return verify_copies(setup,final_pins,hidden,bodies,generations,authorized)

    with access.client(lab.root,base,'setup') as setup:
        retained_checks={'before_stop':check_copies(setup)}
    started=monotonic_ns()
    base=restart(phase='withdrawn')
    with access.client(lab.root,base,'setup') as setup:
        verify_retained(setup,final_pins,authorized)
        retained_checks['recovered']=check_copies(setup)
        with ExitStack() as stack:
            inactive('recovered_closed',clients(stack),names)
        retained_checks['after_denials']=check_copies(setup)
    return dict(**stats,retained_checks=retained_checks,denied_pairs=denied,cutover_ms=cutover_ms,restart_ms=restart_ms,
                withdrawn_ms=(monotonic_ns()-started)//1_000_000)


def observe(lab,home,authorized):
    indexer=IndexerRun(lab,home,authorized)
    base,version=indexer.start()
    fixtures={}
    hidden={}
    bodies={}
    pins={}
    generations={}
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
            bodies[tenant]=digest(full)
            path='/'+access.index(tenant)+'/_create/'
            created=writer.put(path+UID,json=full)
            require(created.status_code==201,'index fixture')
            pins[tenant]=revision(payload(created),tenant)
            generations[tenant]=generation(writer,tenant)
            # DLS evaluates the refreshed index. An administrative realtime GET
            # alone cannot establish that either fixture is visible to the filter.
            excluded=writer.put(path+EXCLUDED,params={'refresh':'wait_for'},json=full)
            require(excluded.status_code==201,'same-index control')
            hidden[tenant]=fixture_revision(payload(excluded),tenant,EXCLUDED)
            require(writer.put(path+UID,json=full).status_code==409,'duplicate document')
    counts=Counter()
    previous=check_readers(lab.root,base,fixtures,pins,generations,authorized,counts)
    # Retain only the selected tenant's original revision. The unassessed
    # control index is deliberately replaced later and cannot supply this pin.
    receipt=lab.root/'sca.receipt'
    (lab.root/'witness').mkdir(mode=0o700)
    args=authorized,digest(previous['harbor']),generations['harbor'],pins['harbor']
    incomplete=lab.root/'unfinished.receipt'
    prior,early=sca_writer.interrupt(incomplete,*args,'before_receipt')
    trusted,late=sca_writer.interrupt(receipt,*args,'after_receipt')
    recovery=sca_writer.Recovery(receipt,trusted)
    del args
    evidence=Counter()
    try:
        sca_writer.reference(receipt,prior)
    except sca_writer.CheckpointChanged:
        evidence['prior_checkpoint_rejections']+=1
    else:
        raise RuntimeError('wrong SCA checkpoint accepted')
    # A digest of the correct bytes alone does not bind the local handoff.
    content_pin=digest(json.loads(read_file(sca_writer.checkpoint(receipt),2048),
                                  object_pairs_hook=unique_keys))
    try:
        sca_writer.reference(receipt,content_pin)
    except sca_writer.CheckpointChanged:
        evidence['unbound_checkpoint_rejections']+=1
    else:
        raise RuntimeError('unbound SCA checkpoint accepted')
    certs=sca_pins.identities(lab.root)
    for key,i,j in [('role_swap',2,3),('premature_rotation',2,4)]:
        swapped=certs.copy()
        swapped[i],swapped[j]=swapped[j],swapped[i]
        try:
            sca_pins.reopen(receipt,*sca_writer.reference(receipt,trusted),authorized(),swapped,digest(previous['harbor']))
        except sca_pins.BindingChanged:
            evidence[key]+=1
        else:
            raise RuntimeError('unexpected SCA identity accepted')

    def restore():
        del generations['harbor'],pins['harbor']
        generations['harbor'],pins['harbor']=recovery.restart(authorized,digest(fixtures['harbor']))
        evidence['stable_input_checks']+=1
        evidence['verified_restarts']+=1

    def restart(*,phase='planned'):
        return recover(lab,indexer,generations,authorized,counts,restore,phase=phase)

    isolation_control(lab,base,fixtures,pins,generations,authorized,counts,hidden)
    base=restart()
    current=check_readers(lab.root,base,fixtures,pins,generations,authorized,counts)
    require(current==previous,'restart changed evidence')
    replacement=withdraw(lab,base,fixtures,pins,generations,authorized,counts)
    retained(lab.root,base,fixtures,pins,generations,replacement,authorized,counts)
    base=restart()
    result=retained(lab.root,base,fixtures,pins,generations,replacement,authorized,counts)
    rotated=rotation(lab,base,fixtures,pins,generations,authorized,counts,restart,replacement,hidden,bodies)
    recovery.confirm(authorized,digest(result))
    evidence['stable_input_checks']+=1
    evidence['closing_checks']+=1
    return result,dict(engine=version,rotation=rotated,lifecycle=indexer.finish(),
        receipt=dict(**evidence,writer_exits=[early,late],independent_custody=False),duplicate=409,agent=False,manager=False,
        plugins=['job-scheduler','index-management','security'],
        isolation=dict(**counts,fields=len(access.SCA_FIELDS),revoked=403,remaining_reader=200))
