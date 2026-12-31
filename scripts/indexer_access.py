"""Synthetic client-certificate roles for a dedicated disposable Wazuh Indexer."""
from datetime import datetime,timedelta,timezone
from ipaddress import ip_address
import json
import re
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage,NameOID
import httpx
import yaml

from cyberengine.exports import identifier
from cyberengine.stage import write_private
from cyberengine.store import digest
from scripts.lab import HOST,require

TENANTS=('harbor','summit')
OBSERVERS=tuple('generation_'+t for t in TENANTS)
ROTATED=('next_harbor','next_generation_harbor')
SCA_ID=digest(['app','synthetic-sca'])
SCA_FIELDS=('timestamp','agent.id','data.sca.type','data.sca.policy_id','data.sca.check.id','data.sca.check.result')
CTI_INDEX='opencti_stix_domain_objects-000001'
CTI_FIELDS=('internal_id','standard_id','entity_type','created','modified','valid_from','valid_until','revoked')


def index(tenant):
    require(tenant in TENANTS,'unknown staging tenant')
    return 'wazuh-alerts-4.x-'+tenant


def roles(active):
    require(set(active)<=set(TENANTS),'unknown role')
    return {'read_'+name:dict(index_permissions=[dict(index_patterns=[index(name)],
            allowed_actions=['indices:data/read/get'],fls=list(SCA_FIELDS),
            dls=json.dumps({'ids':{'values':[SCA_ID]}}))]) for name in active}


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
    for who in ('node','setup','unassigned','cti_reader','cti_observer','cti_position','cti_epoch',*TENANTS,*OBSERVERS,*ROTATED):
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


def settings(*,service=False):
    config={'plugins.security.nodes_dn':['CN=node'],'plugins.security.authcz.admin_dn':['CN=setup'],
            'plugins.security.ssl.http.enabled':True,'plugins.security.ssl.http.clientauth_mode':'OPTIONAL' if service else 'REQUIRE',
            'plugins.security.ssl.transport.enforce_hostname_verification':True}
    for layer in ('http','transport'):
        for key,file in [('pemcert','node.pem'),('pemkey','node.key'),('pemtrustedcas','issuer.pem')]:
            config[f'plugins.security.ssl.{layer}.{key}_filepath']=file
    return config


def policies(directory,active,*,service_hash=None,indicator=None,position_for=None,rotated=False):
    require(type(rotated) is bool and (not rotated or (active==('harbor',) and service_hash is None
            and indicator is None and position_for is None)),'invalid rotation policy')
    directory.mkdir(mode=0o700,exist_ok=True)
    domain=dict(http_enabled=True,transport_enabled=True,order=0,
                http_authenticator=dict(type='clientcert',challenge=False,config=dict(username_attribute='cn')),
                authentication_backend=dict(type='noop'))
    data={'config':{'config':dict(dynamic=dict(http=dict(anonymous_auth_enabled=False),
                                                authc=dict(cert_auth=domain)))},
          'roles':roles(active),'rolesmapping':{'read_'+t:dict(users=[t]) for t in active},
          'internalusers':{},'actiongroups':{},'tenants':{},'nodesdn':{}}
    for tenant in active:
        observer='generation_'+tenant
        data['rolesmapping'][observer]=dict(users=[observer])
        data['roles'][observer]=dict(index_permissions=[dict(
            index_patterns=[index(tenant)],allowed_actions=['indices:monitor/settings/get'])])
    if rotated:
        data['rolesmapping']['read_harbor']=dict(users=[ROTATED[0]])
        data['rolesmapping']['generation_harbor']=dict(users=[ROTATED[1]])
    if position_for is not None:
        require(not active and service_hash is not None and indicator is None,'mixed position policy')
        identifier(position_for)
        data['rolesmapping']['cti_epoch']=dict(users=['cti_epoch'])
        data['roles']['cti_epoch']=dict(index_permissions=[dict(
            index_patterns=[CTI_INDEX],allowed_actions=['indices:monitor/settings/get'])])
        data['rolesmapping']['cti_position']=dict(users=['cti_position'])
        data['roles']['cti_position']=dict(index_permissions=[dict(
            index_patterns=[CTI_INDEX],allowed_actions=['indices:data/read/get'],
            dls=json.dumps({'ids':{'values':[position_for]}}),fls=['internal_id'])])
    if indicator is not None:
        require(not active and service_hash is None,'mixed evidence policy')
        identifier(indicator)
        data['rolesmapping']['cti_generation']=dict(users=['cti_observer'])
        data['roles']['cti_generation']=dict(index_permissions=[dict(
            index_patterns=[CTI_INDEX],allowed_actions=['indices:monitor/settings/get'])])
        data['rolesmapping']['cti_evidence']=dict(users=['cti_reader'])
        data['roles']['cti_evidence']=dict(index_permissions=[dict(
            index_patterns=[CTI_INDEX],allowed_actions=['indices:data/read/get'],
            dls=json.dumps({'ids':{'values':[indicator]}}),fls=list(CTI_FIELDS))])
    if service_hash is not None:
        require(not active and re.fullmatch(r'\$2[aby]\$12\$[./A-Za-z0-9]{53}',service_hash),
                'invalid dedicated search policy')
        data['config']['config']['dynamic']['authc']['service_auth']=dict(
            http_enabled=True,transport_enabled=False,order=1,
            http_authenticator=dict(type='basic',challenge=True),
            authentication_backend=dict(type='intern'))
        data['internalusers']['cti_service']=dict(hash=service_hash)
        data['rolesmapping']['cti_platform']=dict(users=['cti_service'])
        # Templates, pipelines and lifecycle operations have cluster scope.
        # This disposable search node must never be shared with another application.
        data['roles']['cti_platform']=dict(
            cluster_permissions=['cluster:monitor/*','cluster_composite_ops',
                'indices:admin/template/*','indices:admin/index_template/*',
                'cluster:admin/component_template/*','cluster:admin/ingest/pipeline/*',
                'cluster:admin/opendistro/ism/policy/get','cluster:admin/opendistro/ism/policy/write'],
            index_permissions=[dict(index_patterns=['opencti_*'],
                allowed_actions=['indices:admin/*','indices:data/*','indices:monitor/*'])])
    for name in ('allowlist','whitelist'):
        data[name]=dict(config=dict(enabled=False,requests={}))
    data['audit']=dict(config=dict(enabled=True,audit=dict(enable_rest=True,log_request_body=False,
                          exclude_sensitive_headers=True)))
    for kind,content in data.items():
        name={'rolesmapping':'roles_mapping','internalusers':'internal_users',
              'actiongroups':'action_groups','nodesdn':'nodes_dn'}.get(kind,kind)
        body={'_meta':dict(type=kind,config_version=2),**content}
        pending=directory/(name+'.new')
        write_private(pending,yaml.safe_dump(body).encode())
        pending.replace(directory/(name+'.yml'))


def loopback_port(base):
    match=re.fullmatch(r"https://127\.0\.0\.1:([1-9][0-9]{0,4})",base)
    require(match and 1024<=int(match[1])<=65535,"private staging endpoint required")
    return match[1]


def client(root,base,who):
    loopback_port(base)
    require(who in (None,'setup','unassigned','cti_reader','cti_observer','cti_position','cti_epoch',*TENANTS,*OBSERVERS,*ROTATED),'unknown client')
    ctx=ssl.create_default_context(cafile=str(root/'indexer/issuer.pem'))
    if who:
        ctx.load_cert_chain(root/(who+'.pem'),root/(who+'.key'))
    return httpx.Client(base_url=base,verify=ctx,trust_env=False,timeout=12)


def configure(lab,base,active,*,service_hash=None,indicator=None,position_for=None,rotated=False):
    root=lab.root
    conf=root/'indexer'
    directory=root/'roles'
    policies(directory,active,service_hash=service_hash,indicator=indicator,position_for=position_for,rotated=rotated)
    tool=root/'secured/plugins/opensearch-security/tools/securityadmin.sh'
    lab.inputs.check('securityadmin',tool)
    lab.run(['bash',tool,'-h',HOST,'-p',loopback_port(base),'-cn','staging-indexer',
             '-cacert',conf/'issuer.pem','-cert',root/'setup.pem','-key',root/'setup.key',
             '-cd',directory],timeout=45)
