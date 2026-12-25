"""Run two local TLS services with short-lived synthetic identities and no outbound calls."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import json, ssl, threading, socket, time, tempfile, subprocess, sys, secrets, statistics, os
import httpx
from cyberengine.stage import bootstrap, issue
from cyberengine.store import canonical, now, load, snapshot, recover, txn, digest
from cyberengine.continuity import reconcile
from cyberengine.collect import local_files, changes, poll, local_inventory, deliver
from cyberengine.catalog import RULES, NAMES, PAIRS
from tests.test_providers import samples
from tests.test_service import ev

def require(condition, label):
    if not condition:
        raise RuntimeError(label)

def run(root):
    cfg_path = bootstrap(root / 'stage')
    cfg = load(cfg_path)
    scope = cfg['tenants']['harbor']
    ca = cfg_path.parent / 'tls.pem'
    context = ssl.create_default_context(cafile=str(ca))
    payloads = samples()
    stamp = now()
    # Intentionally deliver runtime signals before their precursors.
    payloads['falco'][0]['time'] = stamp - 12
    payloads['coraza'][0]['transaction']['time_stamp'] = stamp - 20
    payloads['gitleaks'][0]['Date'] = stamp - 30
    payloads['wazuh'][0]['timestamp'] = stamp - 17
    payloads['keycloak'][0]['time'] = (stamp - 15) * 1000
    source_token = secrets.token_urlsafe(32)

    class Provider(BaseHTTPRequestHandler):

        def log_message(self, *args):
            pass

        def do_GET(self):
            key = self.path.lstrip('/')
            if self.headers.get('Authorization')!='Bearer '+source_token or key not in payloads:
                self.send_error(403)
                return
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(canonical([payloads[key][0]]).encode())

        def do_POST(self):
            if self.path!='/v1/data/cyberengine/allow':
                self.send_error(404)
                return
            data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))['input']
            self.send_response(200)
            self.end_headers()
            self.wfile.write(canonical({'result': data['tenant'] == 'harbor' and data['environment'] == 'isolated' and (data['state'] == 'approved')}).encode())
    provider = ThreadingHTTPServer(('127.0.0.1', 0), Provider)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(ca, cfg_path.parent / 'tls.key')
    provider.socket = tls.wrap_socket(provider.socket, server_side=True)
    th = threading.Thread(target=provider.serve_forever, daemon=True)
    th.start()
    source = 'https://127.0.0.1:' + str(provider.server_port)
    conf = json.loads(cfg_path.read_text())
    conf.update(policy='external', opa_url=source + '/v1/data/cyberengine/allow')
    cfg_path.write_text(canonical(conf))
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    base = f'https://127.0.0.1:{port}'
    proc=subprocess.Popen([sys.executable,'-m','cyberengine.stage','serve',str(cfg_path.parent),'--port',str(port)],
        env=dict(os.environ,SSL_CERT_FILE=str(ca)),stdout=subprocess.DEVNULL)
    client = httpx.Client(verify=context, trust_env=False, timeout=10)
    tokens = {}

    def token(role, t='harbor'):
        if (role, t) not in tokens:
            tokens[role, t] = issue(cfg_path, t, role)
        return tokens[role, t]

    def api(role, op, body=None, t='harbor', expect=200, as_t=None):
        r = client.request('GET' if body is None else 'POST', f'{base}/v1/{t}/{op}',
            headers={'Authorization': 'Bearer ' + token(role, as_t or t)}, json=body)
        require(r.status_code == expect, f'{op} received {r.status_code} expected {expect}')
        if expect == 200:
            return r.json()['data']
    try:
        for _ in range(150):
            try:
                if client.get(base + '/healthz').status_code == 200:
                    break
            except httpx.TransportError:
                time.sleep(0.08)
        else:
            raise RuntimeError('failed to start TLS server')
        for name in payloads:
            events = poll(source + '/' + name, ca, source_token, name, 'app', principal='svc1', peer='web')
            e = events[0]
            role = RULES[e['kind']][0]
            deliver(base + '/v1/harbor/events', ca, token(role), events)
        # Real local events from the filesystem and installed distribution metadata.
        f = root / 'files'
        f.mkdir()
        doc = f / 'mark'
        doc.write_text('A')
        before = local_files(f)
        doc.write_text('B')
        delta = changes(before, local_files(f))
        require(len(delta) == 1, 'file watcher')
        api('storage', 'events', dict(events=delta))
        api('inventory', 'events', dict(events=[local_inventory()]))
        for kind,fields in [('unsupported',dict(asset='phone')),('message_report',{}),('affected',dict(version='1.0',advisory='DEMO-1',component='demo'))]:
            api(RULES[kind][0], 'events', {'events': [ev(kind, kind, **fields)]})
        api('inventory', 'events', dict(events=[ev('inventory', 'demo-2')]), 'summit')
        api('analyst', 'timeline', t='summit', expect=403, as_t='harbor')
        require(len(api('analyst', 'timeline', t='summit')) == 1, 'tenant isolation')
        cases = api('analyst', 'cases')
        require({p[4] for p in PAIRS} <= {r['title'] for r in cases}, 'all pairs')
        target = next((c for c in cases if c['title'] == 'edge_alert'))
        cid = target['id']
        first = json.loads(target['ids'])[0]
        api('analyst', 'decision', dict(case=cid, action='ack', basis='telemetry', evidence=first))
        require(api('analyst', 'assist?id=' + cid)['advisory_only'], 'model')
        api('analyst', 'decision', dict(case=cid, action='escalate', basis='telemetry', evidence=first))
        prop = api('analyst', 'propose', dict(case=cid, action='temporary_gate', ttl=300))
        ref = dict(action_id=prop['id'], scope=prop['scope'])
        api('owner', 'vote', dict(ref, decision='approve'))
        backup = root / 'snapshot.backup'
        head = snapshot(cfg, 'harbor', backup)
        recovered = recover(cfg, 'harbor', backup, head, root / 'restore')
        require(recovered['policy_matches'] and recovered['pending_reconciliation'] == 1, 'restore validation')
        api('worker', 'dispatch', ref)
        require(api('worker', 'dispatch', ref)['reconciled'], 'idempotency')
        check = 'policy-test?asset=app&category='
        require(api('reviewer', check + 'normal')['allow'] and (not api('reviewer', check + 'restricted')['allow']),
            'policy decision')
        api('owner', 'vote', dict(ref, decision='rollback'))
        require(api('reviewer', check + 'restricted')['allow'], 'rollback')
        good = ev('process_ok', 'normal-after')
        api('runtime', 'events', dict(events=[good]))
        for role,action in [('reviewer','verify'),('owner','close')]:
            api(role, 'decision', dict(case=cid, action=action, basis='telemetry', evidence=good['uid']))
        require(api('custodian', 'evidence?id=' + cid)['case']['state'] == 'closed', 'case closure')
        require(len(api('reviewer', 'gaps')) == 32, 'tracking')
        timings = []

        def call(i):
            start = time.perf_counter()
            t = 'summit' if i % 2 else 'harbor'
            answer = api('analyst', 'metrics', t=t)
            require((answer['events'] == 1) == (t == 'summit'), 'wrong scope')
            return round((time.perf_counter() - start) * 1000, 2)
        with ThreadPoolExecutor(8) as pool:
            timings = list(pool.map(call, range(80)))
        return dict(environment='isolated TLS loopback',tenants=2,local_integrations=['filesystem changes','package inventory','API','SQLite backup','TLS policy contract fixture'],
           synthetic_profiles=sorted(payloads),live_vendor_services=[],paired_rules=4,metrics=api('analyst','metrics'),capabilities=len(NAMES),
           policy='test decision, approved local effect, replay, rollback, verified close',
           recovery=recovered,business_recovery=reconcile(root/'business',scope),readiness=api('owner','readiness'),
           sampled_reads={'concurrency':8,'completed':len(timings),'p95_ms':sorted(timings)[75],'errors':0})
    finally:
        client.close()
        proc.terminate()
        proc.wait(timeout=12)
        provider.shutdown()
        provider.server_close()
        th.join()
if __name__=='__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as d:
        print(json.dumps(run(Path(d)), indent=2))
