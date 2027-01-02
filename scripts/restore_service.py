"""Read a real Velero Restore through the CLI on a disposable API server without nodes or workloads."""
from collections import Counter
import datetime
import json
import os
import signal
import ssl
import time
import stat

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID

from legacy.defense import unique_keys
from hashlib import sha256
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine import exports
from cyberengine.reports import timestamp
from cyberengine.relay import read_file
from cyberengine.store import digest
from scripts import restore_archive, restore_audit, restore_pins, restore_recovery, restore_snapshot
from scripts.restore_pins import BACKUP, validate_pin
from cyberengine.stage import write_private
from scripts.lab import HOST,address,require,wait


def certificates(root):
    start = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'temporary-client-issuer')])
    issuer = rsa.generate_private_key(public_exponent=65537,key_size=2048)
    def cert(key,subject):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(start-datetime.timedelta(minutes=1))
                .not_valid_after(start+datetime.timedelta(minutes=20)))
    ca = cert(issuer,name).add_extension(x509.BasicConstraints(ca=True,path_length=0),True)
    (root/'clients.pem').write_bytes(ca.sign(issuer,hashes.SHA256()).public_bytes(ser.Encoding.PEM))
    for who in ('account','initializer','reader','peer'):
        key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
        write_private(root/(who+'.key'),key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
        subject = [x509.NameAttribute(NameOID.COMMON_NAME,who)]
        if who=='initializer':
            subject.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME,'system:masters'))
        c = cert(key,x509.Name(subject)).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),False)
        (root/(who+'.pem')).write_bytes(c.sign(issuer,hashes.SHA256()).public_bytes(ser.Encoding.PEM))


METADATA='application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1'


def verify_metadata(raw,pin,namespace,kind):
    """Neither the backup nor the closing restore check accepts a full object."""
    validate_pin(pin,namespace,kind)
    obj=json.loads(raw,object_pairs_hook=unique_keys)
    require(type(obj) is dict and set(obj)=={'kind','apiVersion','metadata'} and
            obj['kind']=='PartialObjectMetadata' and obj['apiVersion']=='meta.k8s.io/v1'
            and type(obj['metadata']) is dict,kind+' metadata required')
    meta=obj['metadata']
    require(meta.get('name')==pin['name'] and meta.get('namespace')==namespace
            and meta.get('deletionTimestamp') is None,kind+' scope')
    require(meta.get('uid')==pin['uid'],kind+' UID changed')
    require(all(type(pin.get(k)) is str and pin[k] and pin[k]==meta.get(k)
                for k in ('resourceVersion','creationTimestamp')),kind+' revision changed')


def verify_backup(raw,pin,namespace):
    verify_metadata(raw,pin,namespace,'backup')


def paired_read(namespace,pin,backup_pin,fetch,read,authorized,*,confirm,failure_control=False):
    """Bracket both Restore observations with authorized, revision-pinned Backup reads."""
    validate_pin(pin,namespace,'restore')
    require(type(failure_control) is bool and (not failure_control or namespace=='control'),
            'failure fixture scope')
    validate_pin(backup_pin,namespace,'backup')
    require(pin['uid']!=backup_pin['uid'],'shared resource identity')
    def checked(operation):
        authorized()
        value=operation(namespace)
        authorized()
        return value
    verify_backup(checked(fetch),backup_pin,namespace)
    project=failed_control if failure_control else pending
    result=project(checked(read),pin,namespace)
    verify_backup(checked(fetch),backup_pin,namespace)
    verify_metadata(checked(confirm),pin,namespace,'restore')
    verify_backup(checked(fetch),backup_pin,namespace)
    return result


def cli_record(raw):
    result=json.loads(raw,object_pairs_hook=unique_keys)
    require(type(result) is dict,'unexpected restore envelope')
    if result.get('kind')=='RestoreList':
        meta=result.get('metadata',{})
        require(type(meta) is dict and meta.get('continue','')=='' and
                type(meta.get('remainingItemCount',0)) is int and meta.get('remainingItemCount',0)==0,
                'partial restore list')
        require(result.get('apiVersion')=='velero.io/v1' and type(result.get('items')) is list
                and len(result['items'])==1,
                'incomplete restore selection')
        result=result['items'][0]
    require(type(result) is dict and result.get('kind')=='Restore' and result.get('apiVersion')=='velero.io/v1','unexpected restore response')
    return result


def reject_changed(record,pin,expected,reason):
    meta=record['metadata']
    require(all(meta[k]==expected[k] for k in ('uid','resourceVersion','creationTimestamp')),
            'unexpected control revision')
    try:
        pending(record,pin,'control')
    except RuntimeError as exc:
        require(str(exc)==reason,'unexpected rejection')
    else:
        raise RuntimeError('changed restore accepted')


def bound_restore(record,pin,namespace):
    """Never follow a reused name or a changed reference."""
    meta=record['metadata']
    validate_pin(pin,namespace,'restore')
    require(meta['uid']==pin['uid'],'restore UID changed')
    require(meta['resourceVersion']==pin['resourceVersion'] and
            meta['creationTimestamp']==pin['creationTimestamp'],'restore revision changed')
    require(record['kind']=='Restore' and record['apiVersion']=='velero.io/v1' and
            meta['name']=='review' and meta['namespace']==namespace and
            record['spec']['backupName']==BACKUP and meta.get('deletionTimestamp') is None,'restore binding')
    return dict(kind='Restore',apiVersion='velero.io/v1',metadata=dict(creationTimestamp=meta['creationTimestamp']))


def pending(record,pin,namespace='default'):
    result=bound_restore(record,pin,namespace)
    require(record.get('status',{})=={},'expected unreported status')
    return result


def failed_control(record,pin,namespace):
    """Return only a local verdict and time. The control cannot supply a report body."""
    require(namespace=='control','failure fixture scope')
    result=bound_restore(record,pin,namespace)
    status=record.get('status')
    created=pin['creationTimestamp']
    require(type(status) is dict and status.get('phase')=='Failed' and
            type(status.get('errors')) is int and status['errors']==1 and
            status.get('startTimestamp')==status.get('completionTimestamp')==created and
            status.get('failureReason')=='synthetic control detail','unexpected failure fixture')
    result['status']={k:status[k] for k in ('phase','errors','startTimestamp','completionTimestamp')}
    verdict=exports.restore(result,timestamp)
    require(verdict==('fail',timestamp(created)),'failure projection changed')
    return verdict


def reader_identity(ca,certificate,config,key):
    """Identify the private local inputs without storing or hashing the private key."""
    def snapshot():
        revisions=[]
        for path in (ca,certificate,config,key):
            meta=path.lstat()
            require(stat.S_ISREG(meta.st_mode) and meta.st_nlink==1 and
                    meta.st_uid==os.geteuid() and not meta.st_mode & 0o077 and
                    0<meta.st_size<=16384,'unsafe reader input')
            revisions.append((meta.st_dev,meta.st_ino,meta.st_size,meta.st_mtime_ns,meta.st_ctime_ns))
        return revisions
    before=snapshot()
    hashes=[sha256(read_file(path,16384)).hexdigest() for path in (ca,certificate,config)]
    require(before==snapshot(),'reader inputs changed')
    return digest(['local-velero-reader-v2',before,hashes])


def interrupt_plane(jobs):
    """Stop only the two running child servers created by this disposable lab."""
    servers={name:jobs[name] for name in ('kubernetes','etcd')}
    require(len(set(servers.values()))==2 and
            all(p.poll() is None and os.getsid(p.pid)==p.pid for p in servers.values()),
            'expected two isolated running servers')
    for proc in servers.values():
        proc.kill()
    exits={}
    for name,proc in servers.items():
        exits[name]=proc.wait(15)
        del jobs[name]
        require(exits[name]==-signal.SIGKILL,'unexpected server exit')
    return exits


def observe(lab,home,authorized):
    authorized()
    root = lab.root
    certificates(root)
    peer,kv = 'http://'+address(),'http://'+address()
    endpoint = address()
    audit = restore_audit.Audit(root)
    def boot(peer=peer, kv=kv, endpoint=endpoint, directory="kv", flags=None):
        lab.start('etcd',[lab.inputs.check('etcd',lab.home/'bin/etcd'),'--name=only','--data-dir='+str(directory),'--listen-client-urls='+kv,
            '--advertise-client-urls='+kv,'--listen-peer-urls='+peer,
            '--initial-advertise-peer-urls='+peer,'--initial-cluster=only='+peer])
        lab.ready('etcd',lambda:lab.client.get(kv+'/health').is_success)
        lab.start('kubernetes',[lab.inputs.check('kube-apiserver',lab.home/'bin/kube-apiserver'),'--etcd-servers='+kv,'--bind-address='+HOST,
            '--advertise-address='+HOST,'--secure-port='+endpoint.split(':')[1],'--anonymous-auth=false',
            '--authorization-mode=RBAC','--client-ca-file=clients.pem','--tls-cert-file='+str(lab.ca),
            '--tls-private-key-file='+str(lab.key),'--service-cluster-ip-range=10.250.0.0/24',
            '--service-account-issuer=https://localhost','--service-account-signing-key-file=account.key',
            '--service-account-key-file=account.key',*(audit.flags() if flags is None else flags)])
        return "https://"+endpoint
    boot()
    base = 'https://'+endpoint
    def client(who, server=base):
        ctx = ssl.create_default_context(cafile=str(lab.ca))
        ctx.load_cert_chain(root/(who+'.pem'),root/(who+'.key'))
        return httpx.Client(base_url=server,verify=ctx,trust_env=False,timeout=10)
    velero = home/'velero'
    with client('initializer') as owner,client('reader') as reader,client('peer') as peer_reader:
        lab.ready('kubernetes',lambda:owner.get('/readyz').is_success)
        kube = dict(apiVersion='v1',kind='Config',clusters=[dict(name='lab',cluster={
            'server':base,'certificate-authority':str(lab.ca)})],users=[dict(name='lab',user={
            'client-certificate':str(root/'initializer.pem'),'client-key':str(root/'initializer.key')})],
            contexts=[dict(name='lab',context=dict(cluster='lab',user='lab',namespace='default'))])
        kube['current-context']='lab'
        config = root/'isolated.json'
        config.write_text(json.dumps(kube))
        crds = json.loads(lab.run([lab.inputs.check('velero',velero),'install','--crds-only','--dry-run','-o','json','--kubeconfig',config]))
        for obj in crds['items']:
            require(obj['kind']=='CustomResourceDefinition' and obj['spec']['group']=='velero.io','CRD scope')
            owner.post('/apis/apiextensions.k8s.io/v1/customresourcedefinitions',json=obj).raise_for_status()
        path = '/apis/velero.io/v1/namespaces/{}/restores'
        backups = '/apis/velero.io/v1/namespaces/{}/backups'
        wait(lambda:owner.get(backups.format('default')).is_success,'backup API')
        backup=dict(apiVersion='velero.io/v1',kind='Backup',metadata=dict(name=BACKUP),spec={})
        backup_pins={}
        role_path = '/apis/rbac.authorization.k8s.io/v1/namespaces/{}/'
        rbac = 'rbac.authorization.k8s.io'
        wait(lambda:owner.get(path.format('default')).is_success,'restore API')
        owner.post('/api/v1/namespaces',json=dict(apiVersion='v1',kind='Namespace',
                   metadata=dict(name='control'))).raise_for_status()
        restore = dict(apiVersion='velero.io/v1',kind='Restore',metadata=dict(name='review'),
                       spec=dict(backupName=BACKUP))
        readers={ns:restore_audit.Reader(connection,ns,audit,authorized)
                 for ns,connection in [('default',reader),('control',peer_reader)]}
        pins={}
        configs={}
        for namespace,who in (('default','reader'),('control','peer')):
            authorized()
            roles=role_path.format(namespace)
            owner.post(roles+'roles',json=dict(apiVersion=rbac+'/v1',kind='Role',metadata=dict(name='one-report'),
                rules=[dict(apiGroups=['velero.io'],resources=['restores'],resourceNames=['review'],
                            verbs=['get']),
                       dict(apiGroups=['velero.io'],resources=['backups'],resourceNames=[BACKUP],
                            verbs=['get'])])).raise_for_status()
            owner.post(roles+'rolebindings',json=dict(apiVersion=rbac+'/v1',kind='RoleBinding',
                metadata=dict(name='reader'),subjects=[dict(apiGroup=rbac,kind='User',name=who)],
                roleRef=dict(apiGroup=rbac,kind='Role',name='one-report'))).raise_for_status()
            kube['users'][0]['user']={'client-certificate':str(root/(who+'.pem')),
                                     'client-key':str(root/(who+'.key'))}
            kube['contexts'][0]['context']['namespace']=namespace
            configs[namespace]=root/(who+'.json')
            configs[namespace].write_text(json.dumps(kube))
            collection=path.format(namespace)
            base_path=backups.format(namespace)
            backup_pins[namespace]=owner.post(base_path,json=backup).raise_for_status().json()['metadata']
            owner.post(base_path,json=backup|dict(metadata=dict(name='other'))).raise_for_status()
            pins[namespace]=owner.post(collection,json=restore).raise_for_status().json()['metadata']
            owner.post(collection,json=restore|dict(metadata=dict(name='other'))).raise_for_status()
        # Seed the negative control once, before sealing either reader's pins.
        crd,=[obj for obj in crds['items'] if obj['spec']['names']['kind']=='Restore']
        version,=[v for v in crd['spec']['versions'] if v['name']=='v1']
        target=path.format('control')+'/review'
        if 'status' in (version.get('subresources') or {}):
            target+='/status'
        initial=pins['control']
        created=initial['creationTimestamp']
        failure=dict(phase='Failed',errors=1,failureReason='synthetic control detail',
                     startTimestamp=created,completionTimestamp=created)
        authorized()
        seeded=owner.patch(target,json=dict(metadata=dict(resourceVersion=initial['resourceVersion']),
                           status=failure),headers={'Content-Type':'application/merge-patch+json'}
                           ).raise_for_status().json()
        authorized()
        pins['control']=seeded['metadata']
        require(pins['control']['uid']==initial['uid'] and pins['control']['creationTimestamp']==created
                and pins['control']['resourceVersion']!=initial['resourceVersion'],'control status revision')
        expected_failure=failed_control(seeded,pins['control'],'control')
        failure_reads=[]
        require(pins['default']['uid']!=pins['control']['uid'],'shared restore identity')
        require(backup_pins['default']['uid']!=backup_pins['control']['uid'],'shared backup identity')
        counts=Counter()
        lineage=Counter()
        recovery=Counter()
        receipts={ns:root/(ns+'.pair') for ns in readers}
        heads={}
        identities={'default':'reader','control':'peer'}

        def source(ns):
            who=identities[ns]
            return reader_identity(lab.ca,root/(who+'.pem'),configs[ns],root/(who+'.key'))

        signer=Ed25519PrivateKey.generate()
        public=signer.public_key()
        for ns in readers:
            heads[ns]=restore_pins.seal(receipts[ns],signer,authorized(),ns,source(ns),
                                        pins[ns],backup_pins[ns])
            recovery['sealed']+=1
        del signer
        recorder = restore_archive.Recorder(audit, authorized, heads, public)

        def check_receipt(ns):
            doc=restore_pins.reopen(receipts[ns],heads[ns],public,authorized(),ns,source(ns))
            require(doc['body']['pair']==restore_pins.pair(pins[ns],backup_pins[ns],ns),
                    'reader receipt mismatch')

        # Even the correct digest of another signed namespace must not authorize it.
        grant=authorized()
        for key,ns,identity in [('swapped_namespace','control',source('control')),
                                ('swapped_reader','default',source('control'))]:
            try:
                restore_pins.reopen(receipts['default'],heads['default'],public,grant,ns,identity)
            except RuntimeError as exc:
                require(str(exc)=='restore receipt binding','unexpected receipt rejection')
                recovery[key]+=1
            else:
                raise RuntimeError('accepted another restore scope')


        def fetch(namespace,tags=None):
            response=readers[namespace].get(backups.format(namespace)+'/'+BACKUP,headers={'Accept':METADATA})
            return restore_audit.capture(response.raise_for_status(),tags).content

        def confirm(namespace,tags=None):
            response=readers[namespace].get(path.format(namespace)+'/review',headers={'Accept':METADATA})
            return restore_audit.capture(response.raise_for_status(),tags).content

        def read(namespace):
            check_receipt(namespace)
            command=[lab.inputs.check('velero',velero),'restore','get','review','--namespace',namespace,
                     '--kubeconfig',configs[namespace],'-o','json']
            raw=restore_audit.guarded(authorized,lambda:lab.run(command))
            audit.cli(namespace)
            check_receipt(namespace)
            recovery['cli_reads_checked']+=1
            return cli_record(raw)

        def scoped(namespace):
            if counts['restarts']:
                pair=restore_pins.restart(receipts[namespace],heads[namespace],public,namespace,
                                          lambda:source(namespace),authorized)
                pins[namespace],backup_pins[namespace]=pair['restore'],pair['backup']
                recovery['fresh_process_reads']+=1
            check_receipt(namespace)
            client=readers[namespace]
            other='control' if namespace=='default' else 'default'
            collection=path.format(namespace)
            authorized()
            wait(lambda:client.get(collection+'/review').is_success,'reader access')
            tags=[]
            for kind,denied in [('name',collection+'/other'),('namespace',path.format(other)+'/review'),
                                ('list',collection)]:
                authorized()
                require(owner.get(denied).is_success,'missing restore fixture')
                response=client.get(denied)
                require(response.status_code==403,'missing restore exclusion '+kind)
                restore_audit.capture(response,tags)
                counts[kind+'_denials']+=1
            base_path=backups.format(namespace)
            for kind,denied in [('name',base_path+'/other'),('namespace',backups.format(other)+'/'+BACKUP),
                                ('list',base_path)]:
                authorized()
                require(owner.get(denied).is_success,'missing backup fixture')
                response=client.get(denied,headers={'Accept':METADATA})
                require(response.status_code==403,'missing backup exclusion '+kind)
                restore_audit.capture(response,tags)
                lineage[kind+'_denials']+=1
            observations=[]
            def backup_metadata(ns):
                raw=fetch(ns,tags)
                observations.append(ns)
                return raw
            result=paired_read(namespace,pins[namespace],backup_pins[namespace],backup_metadata,read,
                               authorized,confirm=lambda ns:confirm(ns,tags),failure_control=namespace=='control')
            audit.record(namespace,'pair',tags)
            require(observations==[namespace]*3,'incomplete backup observations')
            lineage['metadata_reads']+=len(observations)
            check_receipt(namespace)
            recovery['closing_checks']+=1
            if namespace=='control':
                require(result==expected_failure,'control status changed')
                failure_reads.append(counts['restarts'])
            lineage['verified_pairs']+=1
            counts['scoped_reads']+=1
            counts['closing_metadata_checks']+=1
            return result

        def restart(*,stopped=False):
            authorized()
            # Do not recover identities from the live objects or a cached response.
            pins.clear()
            backup_pins.clear()
            if not stopped:
                lab.stop('kubernetes')
                lab.stop('etcd')
            require('kubernetes' not in lab.jobs and 'etcd' not in lab.jobs,'plane still running')
            recorder.close_boot()
            boot()
            lab.ready('kubernetes',lambda:owner.get('/readyz').is_success)
            counts['restarts']+=1

        def empty():
            for kind in ('pods','nodes'):
                require(not owner.get('/api/v1/'+kind).raise_for_status().json()['items'],'unexpected '+kind)
            counts['empty_checks']+=1

        def withdrawn(namespace,expected,expected_backup,after_restart=False):
            authorized()
            target=path.format(namespace)+'/review'
            tags=[]
            def denied():
                authorized()
                response=readers[namespace].get(target)
                if response.status_code!=403:
                    return False
                restore_audit.capture(response,tags)
                return True
            if after_restart:
                require(denied(),'withdrawn role returned after restart')
            else:
                wait(denied,'withdrawn restore role')
            actual=owner.get(target).raise_for_status().json()['metadata']
            require(all(actual[k]==expected[k] for k in ('uid','resourceVersion')),
                    'withdrawal changed fixture')
            authorized()
            resource=backups.format(namespace)+'/'+BACKUP
            response=readers[namespace].get(resource,headers={'Accept':METADATA})
            require(response.status_code==403,'backup role survived withdrawal')
            restore_audit.capture(response,tags)
            audit.record(namespace,'withdrawn',tags)
            verify_backup(owner.get(resource,headers={'Accept':METADATA}).raise_for_status().content,
                          expected_backup,namespace)
            lineage['retired_denials']+=1
            counts['retired_denials']+=1

        empty()
        original={ns:scoped(ns) for ns in readers}
        restart()
        empty()
        require({ns:scoped(ns) for ns in readers}==original,'restart changed projection')

        # Keep Restore unchanged while a same-name Backup changes underneath it.
        def reject_backup(expected,reason):
            authorized()
            verify_backup(fetch('control'),expected,'control')
            require(failed_control(read('control'),pins['control'],'control')==original['control'],
                    'control restore changed with backup')
            try:
                paired_read('control',pins['control'],backup_pins['control'],fetch,read,authorized,
                            confirm=confirm,failure_control=True)
            except RuntimeError as exc:
                require(str(exc)==reason,'unexpected backup rejection')
            else:
                raise RuntimeError('changed backup accepted')

        authorized()
        resource=backups.format('control')+'/'+BACKUP
        ref=backup_pins['control']
        patch=dict(metadata=dict(resourceVersion=ref['resourceVersion'],annotations={'stage':'changed'}))
        revisions=[]
        def change_during_read(namespace):
            # Only the initializer can change the disposable control object.
            record=read(namespace)
            require(namespace=='control' and failed_control(record,pins[namespace],namespace)==original[namespace],
                    'unexpected control before revision')
            authorized()
            response=owner.patch(resource,json=patch,headers={'Content-Type':'application/merge-patch+json'})
            revisions.append(response.raise_for_status().json()['metadata'])
            return record

        try:
            paired_read('control',pins['control'],ref,fetch,change_during_read,authorized,
                        confirm=confirm,failure_control=True)
        except RuntimeError as exc:
            require(len(revisions)==1 and str(exc)=='backup revision changed','expected late revision rejection')
        else:
            raise RuntimeError('backup changed during CLI read')
        revised=revisions[0]
        require(revised['uid']==ref['uid'] and revised['resourceVersion']!=ref['resourceVersion'],
                'unexpected backup revision')
        lineage['changes_during_read_rejected']+=1
        reject_backup(revised,'backup revision changed')
        options=dict(apiVersion='v1',kind='DeleteOptions',preconditions=dict(
            uid=ref['uid'],resourceVersion=revised['resourceVersion']))
        authorized()
        owner.request('DELETE',resource,json=options).raise_for_status()
        wait(lambda:owner.get(resource).status_code==404,'removed backup fixture')
        new_backup=owner.post(backups.format('control'),json=backup).raise_for_status().json()['metadata']
        reject_backup(new_backup,'backup UID changed')

        # Setup changes only disposable metadata. Neither reader has update permission.
        pin=pins['control']
        target=path.format('control')+'/review'
        authorized()
        change=dict(metadata=dict(resourceVersion=pin['resourceVersion'],annotations={'stage':'changed'}))
        # Reuse only the initializer's control pins for these negative cases.
        # Never refresh the default assessment pins or return a control result.
        def interrupted(expected,operation,reason):
            changes=[]
            def during_confirmation(namespace):
                require(namespace=='control','fixture namespace')
                changes.append(operation())
                authorized()
                return confirm(namespace)
            try:
                paired_read('control',expected,new_backup,fetch,read,authorized,confirm=during_confirmation,
                            failure_control=expected['uid']==pin['uid'])
            except httpx.HTTPStatusError as exc:
                require(reason=='withdrawn' and exc.response.status_code==403 and
                        exc.request.url.path==target and exc.request.method=='GET',
                        'unexpected withdrawal failure')
            except RuntimeError as exc:
                require(str(exc)==reason and reason!='withdrawn','unexpected restore rejection')
            else:
                raise RuntimeError('stale restore forwarded')
            require(len(changes)==1,'missing late change')
            return changes[0]

        def revise():
            return owner.patch(target,json=change,headers={'Content-Type':'application/merge-patch+json'}
                               ).raise_for_status().json()['metadata']
        newer=interrupted(pin,revise,'restore revision changed')
        require(newer['uid']==pin['uid'] and newer['resourceVersion']!=pin['resourceVersion'],
                'expected same object with a new revision')
        reject_changed(read('control'),pin,newer,'restore revision changed')
        counts['late_revision_rejected']+=1

        def replace():
            options=dict(apiVersion='v1',kind='DeleteOptions',preconditions=dict(
                uid=pin['uid'],resourceVersion=newer['resourceVersion']))
            owner.request('DELETE',target,json=options).raise_for_status()
            wait(lambda:owner.get(target).status_code==404,'removed fixture')
            return owner.post(path.format('control'),json=restore).raise_for_status().json()['metadata']
        replacement=interrupted(newer,replace,'restore UID changed')
        require(replacement['uid']!=pin['uid'],'distinct replacement')
        reject_changed(read('control'),pin,replacement,'restore UID changed')
        counts['late_replacement_rejected']+=1

        def withdraw_backup_only(namespace,tags):
            require(namespace=='control','withdrawal outside control')
            roles=role_path.format(namespace)+'roles/one-report'
            authorized()
            role=owner.get(roles).raise_for_status().json()
            require([rule['resources'] for rule in role['rules']]==[['restores'],['backups']],
                    'unexpected control rights')
            role['rules'].pop()
            authorized()
            owner.put(roles,json=role).raise_for_status()

            def denied():
                authorized()
                response=readers[namespace].get(resource,headers={'Accept':METADATA})
                if response.status_code==403:
                    restore_audit.capture(response,tags)
                    return True
                verify_backup(response.raise_for_status().content,new_backup,namespace)
                return False

            wait(denied,'withdrawn backup permission')
            authorized()
            verify_backup(owner.get(resource,headers={'Accept':METADATA}).raise_for_status().content,
                          new_backup,namespace)
            authorized()
            return confirm(namespace,tags)

        def retire():
            # Two in-flight observations share the same disposable control pair.
            # The inner one loses only Backup access. The outer one loses both.
            confirmed=[]
            tags=[]
            def partial(namespace):
                raw=withdraw_backup_only(namespace,tags)
                verify_metadata(raw,replacement,namespace,'restore')
                confirmed.append(namespace)
                return raw
            try:
                paired_read('control',replacement,new_backup,fetch,read,authorized,confirm=partial)
            except httpx.HTTPStatusError as exc:
                require(confirmed==['control'] and exc.request.method=='GET' and
                        exc.request.url.path==resource and exc.request.headers.get('Accept')==METADATA and
                        exc.response.status_code==403,'unexpected partial withdrawal failure')
                restore_audit.capture(exc.response,tags)
                audit.record('control','partial',tags)
                lineage['backup_only_denial']=exc.response.status_code
                lineage['restore_still_readable']=len(confirmed)
            else:
                raise RuntimeError('withdrawn backup permission ignored')
            authorized()
            owner.delete(role_path.format('control')+'rolebindings/reader').raise_for_status()
            withdrawn('control',replacement,new_backup)
        interrupted(replacement,retire,'withdrawn')
        counts['late_withdrawal_rejected']+=1

        # The retired reader has no further CLI calls. Replace its config with
        # identical bytes and require offline rejection under the original pin.
        copy=root/'replacement.json'
        write_private(copy,read_file(configs['control'],16384))
        copy.replace(configs['control'])
        try:
            check_receipt('control')
        except RuntimeError as exc:
            require(str(exc)=='restore receipt binding','unexpected local replacement failure')
            recovery['config_replacements_rejected']+=1
        else:
            raise RuntimeError('replaced reader configuration accepted')
        restart()
        empty()
        withdrawn('control',replacement,new_backup,after_restart=True)
        result=scoped('default')
        require(result==original['default'],'peer revision changed after withdrawal')
        # Lose both servers after a real CLI result, before its closing GET.
        # Only failure of that specific GET counts as an interrupted read.
        del result
        exits={}
        started=None
        def lose_servers(ns):
            nonlocal started
            require(ns=='default' and started is None,'interruption scope')
            started=time.monotonic_ns()
            exits.update(interrupt_plane(lab.jobs))
            return confirm(ns)

        before=recovery['cli_reads_checked']
        prefix=[]
        try:
            paired_read('default',pins['default'],backup_pins['default'],lambda ns:fetch(ns,prefix),read,
                        authorized,confirm=lose_servers)
        except httpx.TransportError as exc:
            request=exc.request
            require(len(exits)==2 and request.method=='GET' and
                    request.url==httpx.URL(base+path.format('default')+'/review') and
                    request.headers.get('Accept')==METADATA,'unexpected interruption')
        else:
            raise RuntimeError('unconfirmed restore escaped interruption')
        lost=recovery['cli_reads_checked']-before
        require(lost==1,'expected one interrupted CLI result')
        audit.record('default','interrupted',prefix)
        restart(stopped=True)
        empty()
        prior=counts['retired_denials']+lineage['retired_denials']
        withdrawn('control',replacement,new_backup,after_restart=True)
        denied=counts['retired_denials']+lineage['retired_denials']-prior
        result=scoped('default')
        require(denied==2 and result==original['default'],'interruption recovery changed scope or projection')
        interruption=dict(exits=exits,discarded_reads=lost,peer_denials=denied,
                          recovery_ms=(time.monotonic_ns()-started)//1_000_000)
        owner.delete(role_path.format('default')+'rolebindings/reader').raise_for_status()
        withdrawn('default',pins['default'],backup_pins['default'])
        authorized()
        require(failure_reads==[0,1] and 'status' not in result,'control isolation')
        # Both reader grants have been withdrawn. Compare with the signed
        # default pair and the deliberately replaced control, never the old
        # peer receipt or metadata first seen after recovery.
        check_receipt('default')
        pairs = {'default':restore_pins.pair(pins['default'],backup_pins['default'],'default'),
                 'control':restore_pins.pair(replacement,new_backup,'control')}
        lab.stop('kubernetes')
        copy_peer, directory, identity, timings = restore_snapshot.recover(lab, kv, authorized)
        recorder.close_boot()
        summary, replay = recorder.finish()
        retained, origin = recorder.pin, recorder.source
        expected = digest({k:v for k,v in summary.items() if k not in ('closed_files','policy_rechecked')})
        audit.boots.clear()
        del recorder
        replay['handoff'] = restore_recovery.replacement_drill(root, authorized, origin, retained, expected)
        started = time.monotonic_ns()
        snapshot = restore_snapshot.inspect_copy(lab, boot, client, copy_peer, directory, identity, pairs,
                                                 authorized, METADATA, verify_metadata)
        snapshot.update(timings)
        snapshot['startup_and_review_ms'] = (time.monotonic_ns()-started)//1_000_000
        # The plane is stopped and the reader retired. Check only local files.
        # Verify the signed original first so an unrelated refusal cannot count.
        check_receipt('default')
        receipt=receipts['default']
        duplicate=root/'copy.pair'
        write_private(duplicate,read_file(receipt,4096))
        duplicate.replace(receipt)
        try:
            check_receipt('default')
        except RuntimeError as exc:
            require(str(exc)=='restore receipt replaced','unexpected restore receipt rejection')
            recovery['receipt_replacements_rejected']+=1
        else:
            raise RuntimeError('replaced restore receipt accepted')
        authorized()
        return result,dict(audit=summary,audit_replay=replay,failure_control=dict(phase='Failed',result=expected_failure[0],
                           before_restart=failure_reads.count(0),after_restart=failure_reads.count(1)),
                           phase='unreported',controller=False,crds=len(crds['items']),workloads=0,
                           list_denied=403,other_resource=403,restored_data=False,
                           interruption=interruption,snapshot=snapshot,
                           receipts=dict(independent_custody=False,**recovery),
                           backup=dict(metadata_only=True,revision_rejected=True,replacement_rejected=True,
                                       **lineage),
                           isolation=dict(nodes=0,retired=403,revision_preserved=True,readers=len(readers),
                                          replacement_rejected=True,revision_rejected=True,
                                          peer_preserved=True,**counts))
