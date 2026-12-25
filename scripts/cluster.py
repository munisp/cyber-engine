"""Standalone loopback Kubernetes audit producer with no nodes or workloads."""
import datetime
import json
import ssl

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

from cyberengine.collect import normalize
from cyberengine.stage import write_private
import yaml
from scripts.lab import BASE, require, address, HOST, wait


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
    for f in ['account','observer']:
        key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
        write_private(root/(f+'.key'),key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))
    client = cert(key,x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'observer')]))
    client = client.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),False)
    (root/'observer.pem').write_bytes(client.sign(ca_key,hashes.SHA256()).public_bytes(ser.Encoding.PEM))


def control_plane(lab):
    credentials(lab.root)
    peer,kv = 'http://'+address(),'http://'+address()
    lab.start('etcd',['etcd','--name=lab','--data-dir=kv','--listen-client-urls='+kv,
              '--advertise-client-urls='+kv,'--listen-peer-urls='+peer,
              '--initial-advertise-peer-urls='+peer,'--initial-cluster=lab='+peer])
    lab.ready('etcd',lambda:lab.client.get(kv+'/health').is_success)
    audit = lab.root/'audit.jsonl'
    (lab.root/'audit.yaml').write_text('''apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: [RequestReceived]
rules:
- level: Metadata
  users: ["observer"]
- level: None
''')
    endpoint = address()
    lab.start('kubernetes',['kube-apiserver','--etcd-servers='+kv,
        '--bind-address='+HOST,'--advertise-address='+HOST,'--secure-port='+endpoint.split(':')[1],
        '--anonymous-auth=false','--authorization-mode=RBAC','--client-ca-file=clients.pem',
        '--tls-cert-file='+str(lab.ca),'--tls-private-key-file='+str(lab.key),
        '--service-cluster-ip-range=10.250.0.0/24','--service-account-issuer=https://localhost',
        '--service-account-signing-key-file=account.key','--service-account-key-file=account.key',
        '--audit-policy-file=audit.yaml','--audit-log-path='+str(audit),'--audit-log-mode=blocking'])
    ctx = ssl.create_default_context(cafile=str(lab.ca))
    ctx.load_cert_chain(lab.root/'observer.pem',lab.root/'observer.key')
    with httpx.Client(base_url='https://'+endpoint,verify=ctx,trust_env=False,timeout=5) as client:
        lab.ready('kubernetes',lambda:client.get('/readyz').status_code==200)
        path = '/api/v1/namespaces/default'
        response = client.get(path)
        require(response.status_code==403,'unprivileged namespace access')
        receipt = response.headers['audit-id']
    def events():
        return [r for r in map(json.loads,audit.read_text().splitlines())
                if r['auditID']==receipt and r['stage']=='ResponseComplete']
    wait(events,'audit delivery',5)
    event, = events()
    require(event['requestURI']==path and event['responseStatus']['code']==403
            and 'requestObject' not in event and 'responseObject' not in event,'metadata only')
    # Only replay the one audit receipt. Never enable syscall collection.
    selected = lab.root/'selected.jsonl'
    selected.write_text(json.dumps(event)+'\n')
    plugin = dict(name='k8saudit',library_path=str(lab.home/'bin/libk8saudit.so'),
                  init_config='',open_params=str(selected))
    settings = dict(rules_files=[str(BASE/'ops/falco.yaml')],plugins=[plugin],
        load_plugins=['k8saudit'],plugins_hostinfo=False,watch_config_files=False,
        json_output=True,stdout_output={'enabled':True},webserver={'enabled':False},log_syslog=False)
    config = lab.root/'falco.yaml'
    config.write_text(yaml.safe_dump(settings))
    lines = lab.run(['falco','--enable-source','k8s_audit','-c',config],timeout=15).splitlines()
    alert, = [json.loads(line) for line in lines if line.startswith(b'{')]
    require(alert['source']=='k8s_audit' and alert['rule']=='Staging API denied'
            and alert['output_fields']['ka.response.code']=='403','Falco audit rule')
    return normalize('kubernetes',event,'node')


def exercise(lab):
    from cyberengine.stage import issue
    event = control_plane(lab)
    lab.engine()
    headers = {'Authorization':'Bearer '+issue(lab.path,'harbor','kube')}
    batch = dict(events=[event])
    path = lab.api+'/v1/harbor/'
    lab.client.post(path+'events',json=batch,headers=headers).raise_for_status()
    require(lab.client.post(path+'events',json=batch,headers=headers).status_code==409,'duplicate')
    require(lab.client.post(lab.api+'/v1/summit/events',json=batch,headers=headers).status_code==403,'tenant')
    headers = {'Authorization':'Bearer '+issue(lab.path,'harbor','analyst')}
    case, = lab.client.get(path+'cases',headers=headers).raise_for_status().json()['data']
    require(case['title']=='container_alert' and case['asset']=='node','Kubernetes case')
    return dict(components=['etcd','kube-apiserver','Falco k8saudit'],falco_alerts=1,audit='metadata',rbac_denial=403,
                cases=1, duplicate=409, cross_tenant=403, workloads=0)


if __name__=='__main__':
    import os
    from pathlib import Path
    import tempfile
    from scripts.lab import Lab
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        lab = Lab(Path(tmp))
        try:
            result = exercise(lab)
        finally:
            lab.close()
    print(json.dumps(result,indent=2,sort_keys=True))
