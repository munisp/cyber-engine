"""Read a real Velero Restore through the CLI on a disposable API server without nodes or workloads."""
import datetime
import json
import ssl

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID

from cyberengine.exports import identifier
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
    for who in ('account','initializer','reader'):
        key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
        write_private(root/(who+'.key'),key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
        subject = [x509.NameAttribute(NameOID.COMMON_NAME,who)]
        if who=='initializer':
            subject.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME,'system:masters'))
        c = cert(key,x509.Name(subject)).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),False)
        (root/(who+'.pem')).write_bytes(c.sign(issuer,hashes.SHA256()).public_bytes(ser.Encoding.PEM))


BACKUP='absent-synthetic-backup'


def pending(record,pin):
    """Project only an unchanged, unreported fixture. Never follow a reused name."""
    meta=record['metadata']
    identifier(pin['uid'])
    require(type(pin['resourceVersion']) is str and pin['resourceVersion'] and pin['creationTimestamp'],
            'missing pinned revision')
    require(meta['uid']==pin['uid'],'restore UID changed')
    require(meta['resourceVersion']==pin['resourceVersion'] and
            meta['creationTimestamp']==pin['creationTimestamp'],'restore revision changed')
    require(record['kind']=='Restore' and record['apiVersion']=='velero.io/v1' and
            meta['name']=='review' and meta['namespace']=='default' and
            record['spec']['backupName']==BACKUP and not meta.get('deletionTimestamp'),'restore binding')
    require(record.get('status',{})=={},'expected unreported status')
    return dict(kind='Restore',apiVersion='velero.io/v1',metadata=dict(creationTimestamp=meta['creationTimestamp']))


def observe(lab,home,authorized):
    authorized()
    root = lab.root
    certificates(root)
    peer,kv = 'http://'+address(),'http://'+address()
    endpoint = address()
    def boot():
        lab.start('etcd',['etcd','--name=only','--data-dir=kv','--listen-client-urls='+kv,
            '--advertise-client-urls='+kv,'--listen-peer-urls='+peer,
            '--initial-advertise-peer-urls='+peer,'--initial-cluster=only='+peer])
        lab.ready('etcd',lambda:lab.client.get(kv+'/health').is_success)
        lab.start('kubernetes',['kube-apiserver','--etcd-servers='+kv,'--bind-address='+HOST,
            '--advertise-address='+HOST,'--secure-port='+endpoint.split(':')[1],'--anonymous-auth=false',
            '--authorization-mode=RBAC','--client-ca-file=clients.pem','--tls-cert-file='+str(lab.ca),
            '--tls-private-key-file='+str(lab.key),'--service-cluster-ip-range=10.250.0.0/24',
            '--service-account-issuer=https://localhost','--service-account-signing-key-file=account.key',
            '--service-account-key-file=account.key'])
    boot()
    base = 'https://'+endpoint
    def client(who):
        ctx = ssl.create_default_context(cafile=str(lab.ca))
        ctx.load_cert_chain(root/(who+'.pem'),root/(who+'.key'))
        return httpx.Client(base_url=base,verify=ctx,trust_env=False,timeout=10)
    velero = home/'velero'
    with client('initializer') as owner,client('reader') as reader:
        lab.ready('kubernetes',lambda:owner.get('/readyz').is_success)
        kube = dict(apiVersion='v1',kind='Config',clusters=[dict(name='lab',cluster={
            'server':base,'certificate-authority':str(lab.ca)})],users=[dict(name='lab',user={
            'client-certificate':str(root/'initializer.pem'),'client-key':str(root/'initializer.key')})],
            contexts=[dict(name='lab',context=dict(cluster='lab',user='lab',namespace='default'))])
        kube['current-context']='lab'
        config = root/'isolated.json'
        config.write_text(json.dumps(kube))
        crds = json.loads(lab.run([velero,'install','--crds-only','--dry-run','-o','json','--kubeconfig',config]))
        for obj in crds['items']:
            require(obj['kind']=='CustomResourceDefinition' and obj['spec']['group']=='velero.io','CRD scope')
            owner.post('/apis/apiextensions.k8s.io/v1/customresourcedefinitions',json=obj).raise_for_status()
        path = '/apis/velero.io/v1/namespaces/default/restores'
        wait(lambda:owner.get(path).is_success,'restore API')
        role_path = '/apis/rbac.authorization.k8s.io/v1/namespaces/default/'
        rbac = 'rbac.authorization.k8s.io'
        owner.post(role_path+'roles',json=dict(apiVersion=rbac+'/v1',kind='Role',metadata=dict(name='one-report'),
             rules=[dict(apiGroups=['velero.io'],resources=['restores'],resourceNames=['review'],verbs=['get'])])).raise_for_status()
        owner.post(role_path+'rolebindings',json=dict(apiVersion=rbac+'/v1',kind='RoleBinding',metadata=dict(name='reader'),
             subjects=[dict(apiGroup=rbac,kind='User',name='reader')],
             roleRef=dict(apiGroup=rbac,kind='Role',name='one-report'))).raise_for_status()
        kube['users'][0]['user'] = {'client-certificate':str(root/'reader.pem'),
                                   'client-key':str(root/'reader.key')}
        config.write_text(json.dumps(kube))
        restore = dict(apiVersion='velero.io/v1',kind='Restore',metadata=dict(name='review'),
                       spec=dict(backupName=BACKUP))
        pin=owner.post(path,json=restore).raise_for_status().json()['metadata']
        owner.post(path,json=restore|dict(metadata=dict(name='other'))).raise_for_status()
        owner.post('/api/v1/namespaces',json=dict(apiVersion='v1',kind='Namespace',
                   metadata=dict(name='summit'))).raise_for_status()
        other=path.replace('/default/','/summit/')
        owner.post(other,json=restore).raise_for_status()
        target=path+'/review'

        def read():
            authorized()
            result=json.loads(lab.run([velero,'restore','get','review','--namespace','default',
                                      '--kubeconfig',config,'-o','json']))
            if result.get('kind')=='RestoreList':
                result,=result['items']
            authorized()
            return result

        def round_trip():
            authorized()
            wait(lambda:reader.get(target).is_success,'reader access')
            for denied in (path+'/other',other+'/review'):
                require(owner.get(denied).is_success and reader.get(denied).status_code==403,
                        'expected existing out-of-scope restore')
            require(reader.get(path).status_code==403,'list permission')
            require(not owner.get('/api/v1/pods').raise_for_status().json()['items'],'unexpected workload')
            require(not owner.get('/api/v1/nodes').raise_for_status().json()['items'],'unexpected node')
            return pending(read(),pin)

        original=round_trip()
        lab.stop('kubernetes')
        lab.stop('etcd')
        boot()
        lab.ready('kubernetes',lambda:owner.get('/readyz').is_success)
        wait(lambda:owner.get(target).is_success,'retained restore')
        result=round_trip()
        require(result==original,'restart changed projection')

        # Only setup changes the disposable fixtures. RBAC resourceNames alone
        # cannot distinguish a deleted object from a new one with the same name.
        options=dict(apiVersion='v1',kind='DeleteOptions',preconditions=dict(
            uid=pin['uid'],resourceVersion=pin['resourceVersion']))
        owner.request('DELETE',target,json=options).raise_for_status()
        wait(lambda:owner.get(target).status_code==404,'removed fixture')
        replacement=owner.post(path,json=restore).raise_for_status().json()['metadata']
        require(replacement['uid']!=pin['uid'],'distinct replacement')
        candidate=read()
        require(candidate['metadata']['uid']==replacement['uid'],'replacement readback')
        try:
            pending(candidate,pin)
        except RuntimeError as exc:
            require(str(exc)=='restore UID changed','unexpected rejection')
        else:
            raise RuntimeError('replacement accepted')
        owner.delete(role_path+'rolebindings/reader').raise_for_status()
        wait(lambda:reader.get(target).status_code==403,'withdrawn restore role')
        require(owner.get(target).is_success,'withdrawal removed fixture')
        return result,dict(phase='unreported',controller=False,crds=len(crds['items']),workloads=0,
                           list_denied=403,other_resource=403,restored_data=False,
                           isolation=dict(restarts=1,scoped_reads=2,namespace_denials=2,
                                          name_denials=2,list_denials=2,nodes=0,retired=403,
                                          revision_preserved=True,replacement_rejected=True))
