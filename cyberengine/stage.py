"""Local bootstrap and test issuer. Never mount the test issuer key in a serving container."""
from pathlib import Path
import json, secrets, datetime, os, sys, ipaddress
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography import x509
from cryptography.x509.oid import NameOID
import jwt
from .store import now, load, canonical
from .catalog import SOURCES

def write_private(path, data):
    with path.open('xb') as f:
        path.chmod(0o600)
        f.write(data)

def bootstrap(root):
    root = Path(root).resolve()
    root.mkdir(mode=0o700, exist_ok=False)
    issuer = root / 'issuer'
    issuer.mkdir(mode=0o700)
    for dest in [issuer/'signing.key',root/'tls.key']:
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        write_private(dest, key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        if dest.name=='signing.key':
            (root / 'issuer.pub').write_bytes(key.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
    at = datetime.datetime.now(datetime.timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(at-datetime.timedelta(minutes=1))
          .not_valid_after(at+datetime.timedelta(days=7))
          .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1')),x509.DNSName('localhost')]),critical=False)
          .sign(key,hashes.SHA256()))
    (root / 'tls.pem').write_bytes(cert.public_bytes(ser.Encoding.PEM))
    now_at = now()
    cfg = {'mode': 'isolated', 'policy': 'embedded', 'issuer': 'https://localhost/isolated-test-issuer',
        'tenants': {}}
    for t in ('harbor','summit'):
        ids = {t + '-' + r: {'role': r, 'until': now_at + 86400} for r in ('admin', 'analyst', 'owner', 'reviewer', 'worker', 'custodian')}
        # These synthetic identities have no operational or evidence permissions.
        ids.update({t + '-member-' + str(i): {'role':'stakeholder','until':now_at+86400}
                    for i in range(1,5)})
        ids.update({t + '-' + s: {'role': 'collector', 'source': s, 'until': now_at + 86400} for s in SOURCES})
        contacts = {k: t + '-' + k + '-inbox' for k in ('duty', 'alternate', 'owner', 'counsel')}
        assets={k:{'type':kind,'owner':owner,'restore_order':n,'criticality':'high' if n<4 else 'medium'} for k,kind,owner,n in [
            ('db','database','data',1),('app','api','apps',2),('web','gateway','apps',3),('backup','storage','data',1),
            ('repo','repository','dev',4),('branch','desktop','it',5),('phone','mobile','it',5),('node','container','dev',3),
            ('plant','industrial','it',5),('model','ai','dev',4)]}
        scope={'access':ids,'assets':assets,'principals':['svc1','operator','partner'],'owners':['it','data','apps','dev','risk'],
         'sources':SOURCES,'contacts':contacts,'public_routes':['web'],'allowed_paths':[['web','app'],['app','db']],
         'components':{'demo':['1.0','2.0']},'fixes':{'demo':{'DEMO-1':'2.0'}},'advisories':['DEMO-1'],
         'export_limit':1000,'exports':{'batch1':{'principal':'svc1','asset':'db','start':now_at-300,'end':now_at+3600,'limit':10000}},
         'heartbeat_seconds':180,'retention_days':30,'region':'loopback-only','hours':'exercise only',
         'actions':['local gate exercise','internal ticket'],'stop_conditions':['loss of evidence','scope mismatch','policy failure'],
         'exclusions':['external notification','customer changes','24-hour service'],'service':'synthetic-settlement','sponsor':'simulated-owner',
         'rto_seconds':60,'rpo_seconds':0,'fallback':'Pause the simulated queue and reconcile before resuming.',
         'supplier':{'owner':'risk','principal':'partner','until':now_at+86400,'incident_route':contacts['duty'],'exit':'revoke and retest'},
         'acceptance':'pending'}
        cfg['tenants'][t] = scope
    p = root / 'config.json'
    write_private(p, json.dumps(cfg, indent=2).encode())
    return p

def issue(path, t, user, minutes=10, **changes):
    cfg = load(path)
    sub = t + '-' + user
    profile = cfg['tenants'][t]['access'][sub]
    stamp = now()
    claims = {'iss': cfg['issuer'], 'aud': 'cyber-engine', 'tenant': t,
        'sub': sub, 'jti': secrets.token_hex(16), 'iat': stamp, 'nbf': stamp,
        'exp': stamp + minutes * 60}
    if profile['role'] not in ('worker', 'collector'):
        claims['amr'] = ['mfa']  # simulated claim, no real end user
    if profile['role']=='stakeholder':
        from .store import txn, verify
        from .stakeholders import latest
        with txn(cfg,t,False) as db:
            verify(db,cfg,t)
            row=latest(db,'membership').get(sub,{})
            if row.get('state') in ('approved','active'):
                claims['invitation']=row['approval'] if row['state']=='active' else row['tag']
    claims.update(changes)
    return jwt.encode(claims, (cfg['_root'] / 'issuer' / 'signing.key').read_bytes(), algorithm='RS256')

def serve(path, port, *, checkpoints=None, on_listening=None):
    root = Path(path).resolve().parent
    from .checkpoints import RestartDenied, screen_restart
    try:
        if checkpoints is not None:
            screen_restart(load(path), checkpoints)
        # create() reloads configuration and proofs and verifies the complete
        # store even if the CLI already screened the last audit position.
        from .api import create
        app = create(path, checkpoints=checkpoints)
    except RestartDenied:
        print('Restart blocked by audit checkpoint.', file=sys.stderr)
        raise SystemExit(3) from None
    import uvicorn
    options = dict(host='127.0.0.1', port=port, access_log=False, proxy_headers=False,
                   server_header=False, ssl_certfile=str(root/'tls.pem'), ssl_keyfile=str(root/'tls.key'),
                   limit_concurrency=48, timeout_keep_alive=5)
    if on_listening is None:
        return uvicorn.run(app, **options)

    # Only the prepared staging child has a private notification pipe. Lifespan
    # startup alone is too early, since binding the configured port can still fail.
    class GuardedServer(uvicorn.Server):
        async def startup(self, sockets=None):
            await super().startup(sockets=sockets)
            if self.started and not self.should_exit:
                server, = self.servers
                listener, = server.sockets
                if not server.is_serving() or listener.getsockname() != ('127.0.0.1', port):
                    raise RuntimeError('unexpected staging listener')
                on_listening()

    GuardedServer(uvicorn.Config(app, **options)).run()
if __name__=='__main__':
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument('command', choices=['init', 'serve', 'token'])
    p.add_argument('directory', type=Path)
    p.add_argument('--port', type=int, default=8443)
    p.add_argument('--tenant', default='harbor')
    p.add_argument('--subject', default='analyst')
    p.add_argument('--out', type=Path)
    p.add_argument('--checkpoint', action='append', nargs=4,
                   metavar=('TENANT','PUBLIC_KEY','RECEIPT','EXPECTED_DIGEST'))
    a = p.parse_args()
    if a.checkpoint and a.command != 'serve':
        p.error('checkpoints apply only to serve')
    os.umask(0o077)
    if a.command == 'init':
        bootstrap(a.directory)
    if a.command == 'serve':
        serve(a.directory / 'config.json', a.port, checkpoints=a.checkpoint)
    if a.command=='token':
        if not a.out or a.out.suffix != '.token':
            p.error('supply a new .token output path')
        write_private(a.out, issue(a.directory / 'config.json', a.tenant, a.subject).encode())
