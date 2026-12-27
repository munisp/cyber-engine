"""Disposable PKI and literal topic permissions for the single-host recovery drill."""
from datetime import datetime,timedelta,timezone
from ipaddress import ip_address
import secrets
from time import sleep

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization as fmt
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage,NameOID

from cyberengine.bridge import TENANTS
from scripts.lab import HOST,require

ROLES=('reader','publisher')
NODES=('broker-1','broker-2','broker-3')
OPERATORS=(*NODES,'setup')


def permissions(topics):
    require(topics=={t:'receipts.'+t for t in TENANTS},'unexpected receipt topics')
    rules=[]
    for tenant in TENANTS:
        for role,op in zip(ROLES,('READ','WRITE'),strict=True):
            principal='User:CN='+tenant+'-'+role
            rules.append((principal,'TOPIC',topics[tenant],op))
            # Manual assignment still issues FindCoordinator. No group reads or commits.
            rules.append((principal,'GROUP',group(tenant,role),'DESCRIBE'))
    return rules


def group(tenant,role):
    require(tenant in TENANTS and role in ROLES,'invalid broker role')
    return ('inbox-' if role=='reader' else 'check-publisher-')+tenant


def credentials(root):
    """One in-memory CA. No caller-provided addresses, signing keys or subjects."""
    require(root.is_dir() and not root.is_symlink() and not root.stat().st_mode & 0o077,
            'private broker lab required')
    password=secrets.token_hex(32)
    encryption=fmt.BestAvailableEncryption(password.encode())
    stamp=datetime.now(timezone.utc)
    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,cn)])
    def builder(subject,key):
        return (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name('local-ca'))
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(stamp-timedelta(minutes=1)).not_valid_after(stamp+timedelta(hours=1)))
    issuer=ec.generate_private_key(ec.SECP256R1())
    ca=(builder('local-ca',issuer).add_extension(x509.BasicConstraints(True,0),True)
        .sign(issuer,hashes.SHA256()))
    def save(filename,content):
        path=root/filename
        with path.open('xb') as stream:
            path.chmod(0o600)
            stream.write(content)
        return str(path)
    trust=save('kafka-trust.p12',pkcs12.serialize_java_truststore(
        [pkcs12.PKCS12Certificate(ca,b'local-ca')],encryption))
    pem=save('kafka-ca.pem',ca.public_bytes(fmt.Encoding.PEM))
    def issue(cn,server=False):
        key=ec.generate_private_key(ec.SECP256R1())
        entry=builder(cn,key).add_extension(x509.BasicConstraints(False,None),True)
        purposes=[Usage.CLIENT_AUTH]
        if server:
            purposes.append(Usage.SERVER_AUTH)
            entry=entry.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address(HOST))]),False)
        cert=entry.add_extension(x509.ExtendedKeyUsage(purposes),False).sign(issuer,hashes.SHA256())
        if server:
            return save(cn+'.p12',pkcs12.serialize_key_and_certificates(cn.encode(),key,cert,[ca],encryption))
        return {'security.protocol':'ssl','ssl.ca.location':pem,
                'ssl.endpoint.identification.algorithm':'https','enable.ssl.certificate.verification':True,
                'ssl.certificate.location':save(cn+'.crt',cert.public_bytes(fmt.Encoding.PEM)),
                'ssl.key.location':save(cn+'.key',key.private_bytes(fmt.Encoding.PEM,fmt.PrivateFormat.PKCS8,encryption)),
                'ssl.key.password':password}
    nodes={}
    for i,cn in enumerate(NODES,1):
        nodes[i]=f"""listener.security.protocol.map=SSL:SSL,CONTROLLER:SSL
inter.broker.listener.name=SSL
ssl.client.auth=required
ssl.endpoint.identification.algorithm=https
ssl.keystore.type=PKCS12
ssl.keystore.location={issue(cn,True)}
ssl.keystore.password={password}
ssl.key.password={password}
ssl.truststore.type=PKCS12
ssl.truststore.location={trust}
ssl.truststore.password={password}
authorizer.class.name=org.apache.kafka.metadata.authorizer.StandardAuthorizer
allow.everyone.if.no.acl.found=false
super.users={';'.join('User:CN='+s for s in OPERATORS)}"""
    return nodes,issue('setup'),{role:{t:issue(t+'-'+role) for t in TENANTS} for role in ROLES}


def reconcile(fetch,expected,*,install=False,removed=None,pause=sleep):
    """Allow only known propagation states immediately after a policy change."""
    require(not (install and removed is not None),'ambiguous broker policy')
    for attempt in range(5):
        active=fetch()
        actual=set(active)
        require(len(active)==len(actual),'duplicate broker rule')
        if actual==expected:
            return
        require((install and actual<expected) or
                (removed is not None and actual==expected|{removed}),'broker permissions differ')
        if attempt<4:
            pause(.25*2**attempt)
    raise RuntimeError('broker policy did not converge')


def policy(admin,topics,*,install=False,withdraw=False):
    from confluent_kafka.admin import (AclBinding,AclBindingFilter,AclOperation as Op,
        AclPermissionType as Permission,ResourcePatternType as Pattern,ResourceType as Resource)
    rules=[AclBinding(Resource[kind],name,Pattern.LITERAL,principal,HOST,Op[op],Permission.ALLOW)
           for principal,kind,name,op in permissions(topics)]
    require(not (install and withdraw),'conflicting policy changes')
    removed=None
    if withdraw:
        revoked=AclBindingFilter(Resource.TOPIC,topics['harbor'],Pattern.LITERAL,
                                 'User:CN=harbor-reader',HOST,Op.READ,Permission.ALLOW)
        removed=AclBinding(Resource.TOPIC,topics['harbor'],Pattern.LITERAL,
                           'User:CN=harbor-reader',HOST,Op.READ,Permission.ALLOW)
        rules.remove(removed)
        deleted=admin.delete_acls([revoked],request_timeout=15)
        require(set(deleted)=={revoked} and deleted[revoked].result(20)==[removed],
                'unexpected broker withdrawal')
    if install:
        created=admin.create_acls(rules,request_timeout=15)
        require(set(created)==set(rules),'incomplete broker grants')
        for result in created.values():
            result.result(20)
    all_rules=AclBindingFilter(Resource.ANY,None,Pattern.ANY,None,None,Op.ANY,Permission.ANY)
    reconcile(lambda:admin.describe_acls(all_rules,request_timeout=15).result(20),
              set(rules),install=install,removed=removed)


def hidden(identity,topic):
    """The peer topic must be denied even at the metadata boundary."""
    from confluent_kafka import KafkaError,KafkaException,TopicCollection
    from confluent_kafka.admin import AdminClient
    admin=AdminClient(identity)
    request=admin.describe_topics(TopicCollection([topic]),request_timeout=10)
    require(set(request)=={topic},'unexpected metadata response')
    try:
        request[topic].result(12)
    except KafkaException as exc:
        if exc.args and isinstance(exc.args[0],KafkaError) and (
                exc.args[0].code()==KafkaError.TOPIC_AUTHORIZATION_FAILED):
            return
        raise
    raise RuntimeError('unapproved topic metadata')


def first(identity,topic,group_id,*,denied):
    from confluent_kafka import Consumer,TopicPartition,KafkaError
    consumer=Consumer(identity|{'group.id':group_id,'enable.auto.commit':False,
                                'enable.auto.offset.store':False,'allow.auto.create.topics':False})
    try:
        consumer.assign([TopicPartition(topic,0,0)])
        event=consumer.poll(12)
        if denied:
            require(event is not None and event.error() is not None and
                    event.error().code()==KafkaError.TOPIC_AUTHORIZATION_FAILED,'missing broker read denial')
        else:
            require(event is not None and not event.error() and event.offset()==0 and
                    event.topic()==topic and event.partition()==0,'missing authorized read')
            return event.key(),event.value()
    finally:
        consumer.close()


def isolation(clients,topics):
    """Require specific broker decisions. A network failure cannot count as a denial."""
    from confluent_kafka import Producer,KafkaError
    def denied_write(identity,topic):
        producer=Producer(identity|{'message.timeout.ms':10000})
        codes=[]
        producer.produce(topic,value=b'synthetic denied record',partition=0,
                         on_delivery=lambda err,_:codes.append(err.code() if err else None))
        require(producer.flush(12)==0 and codes==[KafkaError.TOPIC_AUTHORIZATION_FAILED],
                'missing broker write denial')
    decisions={}
    for tenant in TENANTS:
        other,=[t for t in TENANTS if t!=tenant]
        reader=clients['reader'][tenant]
        publisher=clients['publisher'][tenant]
        hidden(reader,topics[other])
        hidden(publisher,topics[other])
        first(publisher,topics[tenant],group(tenant,'publisher'),denied=True)
        denied_write(reader,topics[tenant])
        decisions[tenant]=['reader_peer_metadata','publisher_peer_metadata','publisher_read','reader_write']
    return decisions
