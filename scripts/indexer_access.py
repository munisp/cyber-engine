"""Synthetic client-certificate roles for a dedicated disposable Wazuh Indexer."""
from datetime import datetime,timedelta,timezone
from ipaddress import ip_address
import re
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage,NameOID
import httpx
import yaml

from cyberengine.stage import write_private
from scripts.lab import HOST,require

TENANTS=('harbor','summit')


def index(tenant):
    require(tenant in TENANTS,'unknown staging tenant')
    return 'wazuh-alerts-4.x-'+tenant


def roles(active):
    require(set(active)<=set(TENANTS),'unknown role')
    return {'read_'+name:dict(index_permissions=[dict(index_patterns=[index(name)],
            allowed_actions=['indices:data/read/get'])]) for name in active}


def credentials(root,conf):
    at=datetime.now(timezone.utc)
    issuer=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'staging-issuer')])
    ca=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    def issue(key,subject):
        return (x509.CertificateBuilder().issuer_name(issuer).subject_name(subject)
                .serial_number(x509.random_serial_number()).public_key(key.public_key())
                .not_valid_before(at-timedelta(minutes=1)).not_valid_after(at+timedelta(minutes=30)))
    def save(path,builder):
        write_private(path,builder.sign(ca,hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
    save(conf/'issuer.pem',issue(ca,issuer).add_extension(x509.BasicConstraints(ca=True,path_length=0),True))
    for who in ('node','setup','unassigned',*TENANTS):
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cert=issue(key,x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,who)]))
        folder=root
        purposes=[Usage.CLIENT_AUTH]
        if who=='node':
            folder=conf
            purposes.append(Usage.SERVER_AUTH)
            cert=cert.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address(HOST)),
                                                               x509.DNSName('localhost')]),False)
        save(folder/(who+'.pem'),cert.add_extension(x509.ExtendedKeyUsage(purposes),False))
        write_private(folder/(who+'.key'),key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))


def settings():
    config={'plugins.security.nodes_dn':['CN=node'],'plugins.security.authcz.admin_dn':['CN=setup'],
            'plugins.security.ssl.http.enabled':True,'plugins.security.ssl.http.clientauth_mode':'REQUIRE',
            'plugins.security.ssl.transport.enforce_hostname_verification':True}
    for layer in ('http','transport'):
        for key,file in [('pemcert','node.pem'),('pemkey','node.key'),('pemtrustedcas','issuer.pem')]:
            config[f'plugins.security.ssl.{layer}.{key}_filepath']=file
    return config


def policies(directory,active):
    directory.mkdir(exist_ok=True)
    domain=dict(http_enabled=True,transport_enabled=True,order=0,
                http_authenticator=dict(type='clientcert',challenge=False,config=dict(username_attribute='cn')),
                authentication_backend=dict(type='noop'))
    data={'config':{'config':dict(dynamic=dict(http=dict(anonymous_auth_enabled=False),
                                                authc=dict(cert_auth=domain)))},
          'roles':roles(active),'rolesmapping':{'read_'+t:dict(users=[t]) for t in active},
          'internalusers':{},'actiongroups':{},'tenants':{},'nodesdn':{}}
    for name in ('allowlist','whitelist'):
        data[name]=dict(config=dict(enabled=False,requests={}))
    data['audit']=dict(config=dict(enabled=True,audit=dict(enable_rest=True,log_request_body=False,
                          exclude_sensitive_headers=True)))
    for kind,content in data.items():
        name={'rolesmapping':'roles_mapping','internalusers':'internal_users',
              'actiongroups':'action_groups','nodesdn':'nodes_dn'}.get(kind,kind)
        body={'_meta':dict(type=kind,config_version=2),**content}
        (directory/(name+'.yml')).write_text(yaml.safe_dump(body))


def loopback_port(base):
    match=re.fullmatch(r"https://127\.0\.0\.1:([1-9][0-9]{0,4})",base)
    require(match and 1024<=int(match[1])<=65535,"private staging endpoint required")
    return match[1]


def client(root,base,who):
    loopback_port(base)
    require(who in (None,'setup','unassigned',*TENANTS),'unknown client')
    ctx=ssl.create_default_context(cafile=str(root/'indexer/issuer.pem'))
    if who:
        ctx.load_cert_chain(root/(who+'.pem'),root/(who+'.key'))
    return httpx.Client(base_url=base,verify=ctx,trust_env=False,timeout=12)


def configure(lab,base,active):
    root=lab.root
    conf=root/'indexer'
    directory=root/'roles'
    policies(directory,active)
    tool=root/'secured/plugins/opensearch-security/tools/securityadmin.sh'
    lab.run(['bash',tool,'-h',HOST,'-p',loopback_port(base),'-cn','staging-indexer',
             '-cacert',conf/'issuer.pem','-cert',root/'setup.pem','-key',root/'setup.key',
             '-cd',directory],timeout=45)
