"""Ephemeral, role-bound PostgreSQL transport for the two loopback recovery drills."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage, NameOID

from cyberengine.bridge import TENANTS
from scripts.lab import HOST, require

OWNER = 'engine_owner'
NODES = ('primary', 'standby')
CLIENTS = (OWNER, *TENANTS, 'replica')


def hostname(node):
    require(node in NODES, 'unknown database node')
    return node + '.invalid'


def provision(root):
    require(root.is_dir() and not root.is_symlink() and not root.stat().st_mode & 0o077,
            'private database lab required')
    folder = root / 'pg-tls'
    folder.mkdir(mode=0o700)

    def save(name, data):
        with (folder / name).open('xb') as stream:
            (folder / name).chmod(0o600)
            stream.write(data)

    stamp = datetime.now(timezone.utc)
    issuer = ec.generate_private_key(ec.SECP256R1())

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def builder(cn, key, ca=False):
        return (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(name('pg-local'))
                .serial_number(x509.random_serial_number()).public_key(key.public_key())
                .not_valid_before(stamp - timedelta(minutes=1)).not_valid_after(stamp + timedelta(hours=1))
                .add_extension(x509.BasicConstraints(ca, 0 if ca else None), True))

    pem = serialization.Encoding.PEM
    ca = builder('pg-local', issuer, True).sign(issuer, hashes.SHA256())
    save('ca.crt', ca.public_bytes(pem))
    for role in (*NODES, *CLIENTS):
        key = ec.generate_private_key(ec.SECP256R1())
        server = role in NODES
        entry = builder(hostname(role) if server else role, key)
        if server:
            entry = entry.add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname(role))]), False)
        usage = Usage.SERVER_AUTH if server else Usage.CLIENT_AUTH
        cert = entry.add_extension(x509.ExtendedKeyUsage([usage]), False).sign(issuer, hashes.SHA256())
        save(role + '.crt', cert.public_bytes(pem))
        save(role + '.key', key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))

    rules = ''.join(f"hostssl {database} {role} {HOST}/32 scram-sha-256 clientcert=verify-full\n"
                    for database, role in policy())
    save('access.conf', rules.encode())
    return folder


def policy():
    return [('replication' if role == 'replica' else 'postgres', role) for role in CLIENTS]


def server_settings(folder, node):
    require(node in NODES, 'unknown database node')
    settings = dict(ssl='on', ssl_min_protocol_version='TLSv1.3', ssl_ca_file=folder/'ca.crt',
                    ssl_cert_file=folder/(node+'.crt'), ssl_key_file=folder/(node+'.key'),
                    hba_file=folder/'access.conf')
    return [arg for k, v in settings.items() for arg in ('-c', f'{k}={v}')]


def client_settings(folder, role, node):
    require(role in CLIENTS, 'unknown database client')
    return dict(host=hostname(node), hostaddr=HOST, sslmode='verify-full', gssencmode='disable',
                ssl_min_protocol_version='TLSv1.3', sslrootcert=str(folder/'ca.crt'),
                sslcert=str(folder/(role+'.crt')), sslkey=str(folder/(role+'.key')))


def check_session(db, role, serial, *, mirror=False):
    require(role in CLIENTS and mirror == (role == 'replica'), 'unexpected database role')
    if mirror:
        query = """SELECT s.ssl,s.version,s.client_dn,s.client_serial,s.issuer_dn,r.usename,host(r.client_addr)
                   FROM pg_stat_ssl s JOIN pg_stat_replication r USING(pid)
                   WHERE r.application_name='mirror' AND r.state='streaming' AND r.sync_state='sync'"""
    else:
        query = """SELECT ssl,version,client_dn,client_serial,issuer_dn,current_user,host(inet_client_addr())
                   FROM pg_stat_ssl WHERE pid=pg_backend_pid()"""
    rows = db.execute(query).fetchall()
    require(rows == [(True, 'TLSv1.3', '/CN='+role, serial, '/CN=pg-local', role, HOST)],
            'unverified database session')


def serial(path):
    return x509.load_pem_x509_certificate(Path(path).read_bytes()).serial_number


def check_policy(db):
    rules = db.execute("""SELECT type,database,user_name,address,netmask,auth_method,options,error
                          FROM pg_hba_file_rules ORDER BY rule_number""").fetchall()
    expected = [('hostssl', [database], [role], HOST, '255.255.255.255', 'scram-sha-256',
                 ['clientcert=verify-full'], None) for database, role in policy()]
    require(rules == expected, 'unexpected database access rules')
