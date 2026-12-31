"""Standalone loopback Kubernetes audit producer with no nodes or workloads."""
import datetime
import json
import ssl
from uuid import UUID
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cyberengine.relay import read_file
from cyberengine.store import digest, load, txn, verify
from legacy.defense import unique_keys
from scripts.anchor import seal
from cyberengine.collect import submit_batch
from scripts.event_review import manifest, reconcile, record_tag, read_tags

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

from cyberengine.collect import decode_record, normalize, kubernetes_outcome
from cyberengine.stage import write_private
import yaml
from scripts.native_inputs import Inputs
from scripts.lab import BASE, require, address, HOST


OBSERVERS = {'harbor':'observer','summit':'counterpart'}
RESOURCE = '/api/v1/namespaces/default'


def select_receipt(raw,receipt,tenant):
    # Use the response ID and local tenant policy, never the row's claimed routing.
    if tenant not in OBSERVERS or type(receipt) is not str or str(UUID(receipt))!=receipt:
        raise ValueError('invalid receipt scope')
    if type(raw) is not bytes or not raw.endswith(b'\n') or len(raw)>4194304:
        raise ValueError('incomplete audit snapshot')
    matches=[]
    for line in raw.splitlines():
        if len(line)>65536:
            raise ValueError('oversize audit record')
        event=decode_record(line)
        if type(event) is not dict:
            raise ValueError('unexpected audit row')
        if event.get('auditID')==receipt and event.get('stage')=='ResponseComplete':
            matches.append(event)
    if len(matches)!=1:
        raise ValueError('missing or ambiguous receipt')
    row=matches[0]
    user=row.get('user')
    if (type(user) is not dict or user.get('username')!=OBSERVERS[tenant]
            or row.get('verb')!='get' or row.get('requestURI')!=RESOURCE
            or kubernetes_outcome(row)!='container_alert' or row['responseStatus']['code']!=403):
        raise ValueError('wrong audit scope or response')
    return row


def credentials(root):
    at = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'stage-client-ca')])
    def cert(key,subject):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(at-datetime.timedelta(minutes=1))
                .not_valid_after(at+datetime.timedelta(hours=1)))
    ca = cert(ca_key,name).add_extension(x509.BasicConstraints(ca=True,path_length=0),True)
    (root/'clients.pem').write_bytes(ca.sign(ca_key,hashes.SHA256()).public_bytes(ser.Encoding.PEM))
    for f in ['account',*OBSERVERS.values()]:
        key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
        write_private(root/(f+'.key'),key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
        if f!='account':
            client = cert(key,x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,f)]))
            client = client.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),False)
            (root/(f+'.pem')).write_bytes(client.sign(ca_key,hashes.SHA256()).public_bytes(ser.Encoding.PEM))


def control_plane(lab):
    credentials(lab.root)
    peer,kv = 'http://'+address(),'http://'+address()
    lab.start('etcd',[lab.inputs.check('etcd',lab.home/'bin/etcd'),'--name=lab','--data-dir=kv','--listen-client-urls='+kv,
              '--advertise-client-urls='+kv,'--listen-peer-urls='+peer,
              '--initial-advertise-peer-urls='+peer,'--initial-cluster=lab='+peer])
    lab.ready('etcd',lambda:lab.client.get(kv+'/health').is_success)
    audit = lab.root/'audit.jsonl'
    (lab.root/'audit.yaml').write_text('''apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: [RequestReceived]
rules:
- level: Metadata
  users: ["observer","counterpart"]
- level: None
''')
    endpoint = address()
    lab.start('kubernetes',[lab.inputs.check('kube-apiserver',lab.home/'bin/kube-apiserver'),'--etcd-servers='+kv,
        '--bind-address='+HOST,'--advertise-address='+HOST,'--secure-port='+endpoint.split(':')[1],
        '--anonymous-auth=false','--authorization-mode=RBAC','--client-ca-file=clients.pem',
        '--tls-cert-file='+str(lab.ca),'--tls-private-key-file='+str(lab.key),
        '--service-cluster-ip-range=10.250.0.0/24','--service-account-issuer=https://localhost',
        '--service-account-signing-key-file=account.key','--service-account-key-file=account.key',
        '--audit-policy-file=audit.yaml','--audit-log-path='+str(audit),'--audit-log-mode=blocking'])
    receipts={}
    for tenant,actor in OBSERVERS.items():
        ctx = ssl.create_default_context(cafile=str(lab.ca))
        ctx.load_cert_chain(lab.root/(actor+'.pem'),lab.root/(actor+'.key'))
        with httpx.Client(base_url='https://'+endpoint,verify=ctx,trust_env=False,timeout=5) as client:
            lab.ready('kubernetes',lambda:client.get('/readyz').status_code==200)
            response = client.get(RESOURCE)
            require(response.status_code==403,'unprivileged namespace access')
            receipts[tenant],=response.headers.get_list('audit-id')
    # Close the audit writer before taking a bounded, stable snapshot.
    lab.stop('kubernetes')
    lab.stop('etcd')
    audit.chmod(0o600)
    snapshot=read_file(audit,4194304)
    batches={}
    for tenant,receipt in receipts.items():
        peer,=OBSERVERS.keys()-{tenant}
        try:
            select_receipt(snapshot,receipts[peer],tenant)
        except ValueError:
            pass
        else:
            raise RuntimeError('accepted peer receipt')
        event=select_receipt(snapshot,receipt,tenant)
        batches[tenant]=dict(events=[replay(lab,tenant,event)])
    return batches


def replay(lab,tenant,event):
    # Exactly one local audit receipt per invocation. No syscall collection.
    selected = lab.root/(tenant+'.jsonl')
    write_private(selected,(json.dumps(event)+'\n').encode())
    lab.inputs.check('audit_rule',BASE/'ops/falco.yaml')
    lab.inputs.check('k8saudit',lab.home/'bin/libk8saudit.so')
    plugin = dict(name='k8saudit',library_path=str(lab.home/'bin/libk8saudit.so'),
                  init_config='',open_params=str(selected))
    settings = dict(rules_files=[str(BASE/'ops/falco.yaml')],plugins=[plugin],
        load_plugins=['k8saudit'],plugins_hostinfo=False,watch_config_files=False,
        json_output=True,stdout_output={'enabled':True},webserver={'enabled':False},log_syslog=False)
    config = lab.root/'falco.yaml'
    config.write_text(yaml.safe_dump(settings))
    lines = lab.run([lab.inputs.check('falco',lab.home/'bin/falco'),'--enable-source','k8s_audit','-c',config],timeout=15).splitlines()
    alert, = [json.loads(line) for line in lines if line.startswith(b'{')]
    require(alert['source']=='k8s_audit' and alert['rule']=='Staging API denied'
            and alert['output_fields']['ka.user.name']==OBSERVERS[tenant]
            and alert['output_fields']['ka.response.code']=='403','Falco audit rule')
    return normalize('kubernetes',event,'node')


def exercise(lab):
    from cyberengine.stage import issue
    batches=control_plane(lab)
    cfg=load(lab.path)
    signed={}
    require(len({b['events'][0]['uid'] for b in batches.values()})==2,'reused audit ID')
    for tenant,batch in batches.items():
        producer=Ed25519PrivateKey.generate()
        document=manifest(cfg,tenant,'kube',[batch],producer)
        path=lab.root/(tenant+'.manifest')
        write_private(path,json.dumps(document).encode())
        signed[tenant]=path,producer.public_key(),digest(document)

    def reject(tenant,actor,expected):
        headers={'Authorization':'Bearer '+issue(lab.path,actor,'kube')}
        response=lab.client.post(lab.api+'/v1/'+tenant+'/events',json=batches[actor],headers=headers)
        require(response.status_code==expected,'unexpected collector response')
        return response.status_code

    lab.engine()
    receipts={}
    for tenant in OBSERVERS:
        _,tag=submit_batch(lab.client,lab.api+'/v1/'+tenant+'/events',
                           issue(lab.path,tenant,'kube'),batches[tenant]['events'])
        path=lab.root/(tenant+'.tag')
        record_tag(path,tag)
        receipts[tenant]=[path]
    proofs,_=lab.checkpoints(None)
    lab.interrupt_engine()
    tenants={}
    for tenant in OBSERVERS:
        peer,=OBSERVERS.keys()-{tenant}
        auditor=Ed25519PrivateKey.generate()
        checkpoint=seal(cfg,tenant,auditor)
        def review(sender,tags):
            path,key,pin=signed[sender]
            document=json.loads(read_file(path,4096),object_pairs_hook=unique_keys)
            return reconcile(cfg,tenant,'kube',document,key,pin,checkpoint,
                             auditor.public_key(),digest(checkpoint),retention=True, tags=read_tags(tags))
        confirmed=review(tenant,receipts[tenant])
        for sender,tags in ((peer,receipts[tenant]),(tenant,receipts[peer])):
            try:
                review(sender,tags)
            except ValueError:
                continue
            raise RuntimeError('peer history or receipt accepted')
        tenants[tenant]=dict(history=confirmed,peer_manifest_rejected=True,peer_receipt_rejected=True)
    guarded=lab.engine(proofs)
    for tenant in OBSERVERS:
        peer,=OBSERVERS.keys()-{tenant}
        denied=reject(tenant,peer,403)
        duplicate=reject(tenant,tenant,409)
        headers={'Authorization':'Bearer '+issue(lab.path,tenant,'analyst')}
        result=lab.client.get(lab.api+'/v1/'+tenant+'/cases',headers=headers).raise_for_status().json()
        case,=result['data']
        require(result['tenant']==tenant and case['title']=='container_alert' and case['asset']=='node',
                'Kubernetes case')
        with txn(cfg,tenant,False) as db:
            verify(db,cfg,tenant)
            rows=db.execute('SELECT uid,source FROM event').fetchall()
            require([tuple(row) for row in rows]==[(batches[tenant]['events'][0]['uid'],'kube')],
                    'unexpected stored receipt')
        tenants[tenant].update(cross_tenant=denied,duplicate=duplicate,stored_events=len(rows))
    return dict(components=['etcd','kube-apiserver','Falco k8saudit'],falco_alerts=len(batches),
                audit='metadata',rbac_denial=403,cases=len(tenants),duplicate=409,cross_tenant=403,
                workloads=0,runtime_monitoring=False,tenants=tenants,checkpoint_tenants=guarded,
                interruption='after_ack',peer_receipts_rejected=len(batches),
                release='held',customer_acceptance='pending')


if __name__=='__main__':
    import os
    from pathlib import Path
    import tempfile
    from scripts.lab import Lab
    require(os.geteuid()!=0,'unprivileged account required')
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        lab = Lab(Path(tmp))
        try:
            lab.inputs = Inputs('cluster')
            result = exercise(lab)
        finally:
            lab.close()
        result['inputs'] = lab.inputs.finish()
    print(json.dumps(result,indent=2,sort_keys=True))
