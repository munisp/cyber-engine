import unittest, tempfile, json, time, sqlite3, concurrent.futures, os, shutil, ssl
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
from cryptography.exceptions import InvalidTag
from cyberengine.api import create
from cyberengine.stage import bootstrap, issue
from cyberengine.store import now, txn, canonical, digest, snapshot, recover, verify, rows
from cyberengine.catalog import RULES, PAIRS
from cyberengine.workflow import dispatch
from cyberengine.types import Dispatch
from cyberengine.collect import normalize, local_files, changes, url_check
from cyberengine.continuity import reconcile

def ev(kind, ident='e1', asset='app', at=None, **kw):
    return dict(schema_version='1.0', uid=digest(ident), asset=asset, at=at or now(), kind=kind, **kw)

class Platform(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        cls.path = bootstrap(cls.root / 'run')
        cls.tokens = {}
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        for k in ('harbor','summit'):
            d = self.path.parent / k
            if d.exists():
                shutil.rmtree(d)
        self.app = create(self.path)
        self.cfg = self.app.state.cfg
        self.scope = self.cfg['tenants']['harbor']
        self.c = TestClient(self.app)
        self.addCleanup(self.c.close)

    def token(self, user, t='harbor'):
        if (user, t) not in self.tokens:
            self.tokens[user, t] = issue(self.path, t, user)
        return self.tokens[user, t]

    def request(self, user, op, body=None, code=200, t='harbor', token=None):
        token = token or self.token(user, t)
        r = self.c.request('GET' if body is None else 'POST', f'/v1/{t}/' + op,
            headers={'Authorization': 'Bearer ' + token}, json=body)
        self.assertEqual(r.status_code, code, (user, op, r.text[:220]))
        self.assertIn('no-store', r.headers['cache-control'])
        if code==200:
            self.assertEqual(r.json()['tenant'], t)
            return r.json()['data']
        return r.text

    def emit(self, e, **kw):
        return self.request(RULES[e['kind']][0], 'events', {'events': [e]}, **kw)

    def cases(self, t='harbor'):
        return self.request('analyst', 'cases', t=t)

    def prep(self, action='temporary_gate'):
        self.emit(ev('edge_alert'))
        return self.request('analyst', 'propose', {'case': self.cases()[0]['id'], 'action': action, 'ttl': 60})

    def ref(self, op):
        return dict(action_id=op['id'], scope=op['scope'])

    def approval(self, op):
        return self.request('owner', 'vote', dict(**self.ref(op), decision='approve'))

    def test_01_service_scope(self):
        scope = self.request('owner', 'scope')
        self.assertEqual(set(scope['contacts']), {'duty', 'alternate', 'owner', 'counsel'})
        self.assertEqual(scope['acceptance'], 'pending')
        self.assertNotIn('access', scope)

    def test_02_privacy(self):
        e = ev('edge_alert')
        for bad in [dict(raw='FORBIDDEN_TEST'),dict(uid='FORBIDDEN_TEST'),dict(peer='FORBIDDEN_TEST'),dict(principal='FORBIDDEN_TEST')]:
            self.assertNotIn('FORBIDDEN_TEST', self.emit({**e, **bad}, code=422))
        self.assertEqual(self.cases(), [])
        self.assertNotIn(b'FORBIDDEN_TEST', (self.path.parent / 'harbor' / 'state.db').read_bytes())

    def test_03_public_feed(self):
        self.assertTrue(all((i.startswith('CVE-') for i in self.cfg['_kev'])))
        self.assertTrue(self.cfg['_version'])

    def test_04_assets(self):
        self.assertLess(self.scope['assets']['db']['restore_order'], self.scope['assets']['app']['restore_order'])
        self.emit(ev('inventory', asset='unknown'), code=422)

    def test_05_objectives(self):
        self.assertGreater(self.scope['rto_seconds'], 0)
        self.assertTrue(self.scope['fallback'])

    def test_06_isolation(self):
        a = ev('edge_alert')
        self.emit(a)
        self.emit(a, code=409)
        self.request('analyst', 'cases', t='summit', token=self.token('analyst'), code=403)
        self.request('custodian', 'evidence?id=' + self.cases()[0]['id'], t='summit', code=404)
        self.request('analyst', 'timeline?tenant=harbor', t='summit', code=422)
        self.assertEqual(self.request('analyst', 'timeline', t='summit'), [])
        self.assertEqual(self.request('reviewer', 'inbox', t='summit'), [])
        self.assertEqual(self.cases('summit'), [])
        self.emit(a, t='summit')
        self.assertEqual(len(self.cases('summit')), 1)

    def test_07_roles_and_token(self):
        self.request('reviewer', 'maintenance', {'source': 'storage', 'expires': now() + 20}, 403)
        self.request('admin', 'timeline', code=403)
        self.request('inventory', 'cases', code=403)
        self.request('inventory', 'events', dict(events=[ev('edge_alert')]), 403)
        self.request('analyst', 'cases', code=401, token=issue(self.path, 'harbor', 'analyst', minutes=-1))
        self.request('analyst', 'cases', code=401, token=issue(self.path, 'harbor', 'analyst', aud='alien'))
        self.request('analyst', 'cases', code=403, token=issue(self.path, 'harbor', 'analyst', amr=[]))

    def test_08_public_gap(self):
        self.emit(ev('unexpected_public'))
        c = self.cases()[0]
        self.assertEqual(c['owner'], 'apps')
        self.assertGreater(c['due'], c['created'])

    def test_09_inputs(self):
        for k in ('inventory','identity_ok','process_ok'):
            self.emit(ev(k, k, principal='svc1'))
        self.assertEqual(len(self.request('analyst', 'timeline')), 3)

    def test_10_maintenance(self):
        self.request('storage', 'events', dict(events=[ev('share_change', at=now() - 300)], dropped=2))
        self.request('admin', 'maintenance', dict(source='storage', expires=now() + 10))

        def read():
            return {s['source']: s for s in self.request('admin', 'source-health')}
        h = read()
        self.assertTrue(h['network']['silent'])
        self.assertTrue(h['storage']['late'])
        self.assertFalse(h['storage']['attention'])
        with patch('cyberengine.engine.now',return_value=now()+25):
            self.assertTrue(read()['storage']['attention'])

    def test_11_redaction(self):
        raw = {'syscheck': {'path': 'DO_NOT_FORWARD'}, 'timestamp': now(), 'id': 'DO_NOT_FORWARD'}
        event = normalize('wazuh', raw, 'backup')
        self.emit(event)
        cid = self.cases()[0]['id']
        for u,op in [('analyst','assist?id='+cid),('custodian','evidence?id='+cid),('custodian','audit')]:
            self.assertNotIn('DO_NOT_FORWARD', canonical(self.request(u, op)))

    def test_12_egress(self):
        for url in ['http://localhost','https://outside.invalid','https://localhost@other.invalid','https://127.0.0.1?q=1']:
            with self.assertRaises(ValueError):
                url_check(url)
        self.assertEqual((self.path.parent / 'harbor' / 'backup.key').stat().st_mode & 0o077, 0)

    def test_13_replacement(self):
        for a in ['app','web']:
            self.emit(ev('affected', a, asset=a, version='1.0', component='demo', advisory='DEMO-1', at=now() - 5))
        self.emit(ev('replacement', 'x', version='2.0', component='demo', advisory='DEMO-1'))
        self.assertEqual({r['asset']: r['state'] for r in self.cases()}, {'app': 'replacement_seen', 'web': 'open'})

    def test_14_gate_and_rollback(self):
        op = self.prep()
        self.approval(op)
        self.request('worker', 'dispatch', self.ref(op))

        def test(k):
            return self.request('reviewer', 'policy-test?asset=app&category=' + k)['allow']
        self.assertTrue(test('normal'))
        self.assertFalse(test('restricted'))
        with patch('cyberengine.workflow.now',return_value=now()+70):
            self.assertTrue(test('restricted'))
        self.request('owner', 'vote', dict(**self.ref(op), decision='rollback'))
        self.assertTrue(test('restricted'))

    def test_15_revoke(self):
        self.request('analyst', 'logout', {})
        self.request('analyst', 'cases', code=401)
        self.scope['access']['harbor-owner']['until'] = now() - 1
        self.request('owner', 'scope', code=403)

    def test_16_four_pairs_late(self):
        stamp = now()
        for i,(a,b,*rest) in enumerate(PAIRS):
            for typ,d in [(b,1),(a,3)]:
                self.emit(ev(typ, str(i) + typ, at=stamp - d, principal='svc1', peer='web' if typ == 'trust_alert' else None))
        self.assertTrue({p[4] for p in PAIRS} <= {r['title'] for r in self.cases()})

    def test_17_storage(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / 'private'
            f.write_bytes(b'a')
            b = local_files(d)
            f.write_bytes(b'b')
            events = changes(b, local_files(d))
            self.assertEqual(len(events), 1)
            self.assertNotIn('private', canonical(events))
            self.emit(events[0])
            self.assertEqual(self.cases()[0]['asset'], 'backup')

    def test_18_network(self):
        self.emit(ev('trust_alert', peer='db'))
        self.assertEqual(self.cases(), [])
        self.emit(ev('flow_ok', 'e2', peer='web'))
        self.assertEqual(self.cases()[0]['title'], 'trust_alert')

    def test_19_exports(self):
        for change in ['batch1',None]:
            self.emit(ev('export_ok', str(change), asset='db', principal='svc1', change=change, count=3900))
        self.assertEqual(len(self.cases()), 1)
        self.assertEqual(self.cases()[0]['p'], 1)

    def test_20_saas_mail(self):
        self.emit(ev('message_report'))
        self.emit(ev('grant_change', 'two', principal='partner'))
        self.assertEqual(len(self.cases()), 2)

    def test_21_endpoint(self):
        for a in ['branch','phone']:
            self.emit(ev('unsupported', a, asset=a))
        self.assertTrue(all((c['owner'] == 'it' for c in self.cases())))

    def test_22_supplier(self):
        from cyberengine.assurance import supplier_active
        self.assertTrue(supplier_active(self.scope, 'partner', now()))
        self.assertFalse(supplier_active(self.scope, 'partner', now() + 90000))

    def test_23_approval(self):
        op = self.prep()
        r = self.ref(op)
        self.request('worker', 'dispatch', r, 403)
        self.request('analyst', 'vote', dict(r, decision='approve'), 403)
        self.request('owner', 'vote', dict(r, decision='approve'), 404, t='summit')
        self.approval(op)
        self.request('worker', 'dispatch', dict(r, scope='changed'), 409)
        with patch('cyberengine.workflow.now',return_value=now()+80):
            self.request('worker', 'dispatch', r, 409)
        self.cfg['policy'] = 'unavailable'
        self.request('worker', 'dispatch', r, 503)
        self.scope['hours'] = 'changed'
        self.request('worker', 'dispatch', r, 409)

    def test_24_reconciliation(self):
        op = self.prep('ticket')
        self.approval(op)
        with txn(self.cfg,'harbor') as db:
            result = dispatch(db, self.cfg, 'harbor', self.scope, 'harbor-worker', Dispatch(**self.ref(op)), True)
            self.assertEqual(result['state'], 'uncertain')
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            data = list(pool.map(lambda _: self.request('worker', 'dispatch', self.ref(op)), range(4)))
        self.assertTrue(all((d['reconciled'] for d in data)))
        with txn(self.cfg,'harbor') as db:
            self.assertEqual(db.execute('SELECT count(*) FROM receipt').fetchone()[0], 1)

    def test_25_ai(self):
        self.emit(ev('secret_flag', principal='svc1'))
        cid = self.cases()[0]['id']
        self.request('analyst', 'decision', dict(case=cid, action='correct', basis='runtime', evidence=digest('e1')))
        s = self.request('analyst', 'assist?id=' + cid)
        self.assertEqual(s['observations'][0]['evidence_id'], digest('e1'))
        self.assertEqual(s['human_override'], 'runtime')
        self.assertEqual(self.request('analyst', 'operations'), [])

    def test_26_hold(self):
        self.emit(ev('inventory'))
        self.request('custodian', 'hold', {'enabled': True})
        self.request('custodian', 'expire', {'enabled': True}, 409)
        self.request('custodian', 'hold', {'enabled': False})
        self.request('analyst', 'evidence?id=no', code=403)
        self.assertIn('head', self.request('custodian', 'audit'))
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE audit SET actor='changed' WHERE seq=1")
        self.request('custodian', 'audit', code=503)

    def test_27_escalate(self):
        self.emit(ev('edge_alert'))
        cid = self.cases()[0]['id']
        self.request('analyst', 'decision', dict(case=cid, action='escalate', basis='telemetry', evidence=digest('e1')))
        self.assertEqual(len(self.request('owner', 'inbox')), 4)

    def test_28_backup(self):
        op = self.prep()
        self.approval(op)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'test.backup'
            head = snapshot(self.cfg, 'harbor', p)
            r = recover(self.cfg, 'harbor', p, head, Path(d) / 'restored')
            self.assertEqual(r['pending_reconciliation'], 1)
            with self.assertRaises(InvalidTag):
                recover(self.cfg, 'summit', p, head, Path(d) / 'wrong')
            p.write_bytes(p.read_bytes() + b'0')
            with self.assertRaises(InvalidTag):
                recover(self.cfg, 'harbor', p, head, Path(d) / 'corrupt')

    def test_29_application(self):
        result = reconcile(self.root / 'drill', self.scope)
        self.assertEqual(result['lost_committed_rows'], 0)
        self.assertTrue(result['unauthorized_read_denied'])

    def test_30_pricing(self):
        self.emit(ev('inventory'))
        x = self.request('owner', 'quote', dict(staff_cents=5000, standby_cents=500, support_cents=500, storage_cents_gb=0, ingest_cents_million=0, monthly_multiplier=30, margin_percent=25))
        self.assertEqual(x['price_floor_cents'], 8000)

    def test_31_release(self):
        from cyberengine.assurance import readiness
        self.assertFalse(readiness(self.scope)['production_ready'])

    def test_32_remediation(self):
        gap = dict(task='NW-032', severity='high', owner='risk', due=now() + 1000, retest='approval', state='open')
        self.request('owner', 'gap', gap)
        self.request('owner', 'gap', dict(gap, state='verified_local'), 403)
        self.assertEqual(len(self.request('reviewer', 'gaps')), 32)

    def test_case_closure(self):
        self.emit(ev('restore_failed'))
        cid = self.cases()[0]['id']

        def step(actor, action, event='e1', code=200):
            return self.request(actor, 'decision', dict(case=cid, action=action, basis='telemetry', evidence=digest(event)),
                code)
        step('analyst', 'ack')
        step('owner', 'close', code=403)
        self.emit(ev('patch_logged', 'bad'))
        step('reviewer', 'verify', 'bad', 422)
        self.emit(ev('restore_ok', 'good'))
        step('reviewer', 'verify', 'good')
        self.assertEqual(step('owner', 'close', 'good')['state'], 'closed')

    def test_atomic_batch(self):
        self.request('gateway', 'events', dict(events=[ev('edge_alert'), ev('edge_alert')]), 409)
        self.assertEqual(self.cases(), [])

    def test_isolated_pairs(self):
        self.emit(ev('secret_flag', 'a', principal='svc1', at=now() - 20))
        self.emit(ev('identity_anomaly', 'b', principal='svc1'), t='summit')
        self.emit(ev('identity_anomaly', 'b', principal='partner'))
        self.assertTrue(all((x['p'] == 2 for x in self.cases() + self.cases('summit'))))

    def test_parallel_replay(self):
        msg = ev('process_alert')
        tok = self.token('runtime')

        def send(_):
            return self.c.post('/v1/harbor/events', json={'events': [msg]}, headers={'Authorization': 'Bearer ' + tok}).status_code
        with concurrent.futures.ThreadPoolExecutor(5) as pool:
            results = list(pool.map(send, range(8)))
        self.assertEqual(sorted(results), [200] + [409] * 7)

    def test_principal_bound_evidence(self):
        self.emit(ev('identity_anomaly', principal='svc1'))
        c = self.cases()[0]
        self.request('analyst', 'decision', dict(case=c['id'], action='ack', basis='identity', evidence=digest('e1')))
        self.emit(ev('identity_ok', 'ok', principal='partner'))
        self.request('reviewer', 'decision', dict(case=c['id'], action='verify', basis='identity', evidence=digest('ok')),
            422)

    def test_signed_event(self):
        self.emit(ev('process_alert'))
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE event SET kind='process_ok'")
        self.request('custodian', 'audit', code=503)

    def test_supplier_identity(self):
        self.scope['supplier']['until'] = now() - 10
        self.emit(ev('identity_ok', principal='partner'))
        self.assertEqual(self.cases()[0]['title'], 'identity_anomaly')

    def test_no_secret_echo(self):
        data = b'{"events":[],"events":[],"raw":"NO_EXPORT"}'
        r = self.c.post('/v1/harbor/events', headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + self.token('runtime')},
            content=data)
        self.assertEqual(r.status_code, 422)
        self.assertNotIn('NO_EXPORT', r.text)

    def test_rate_boundary(self):
        self.cfg['requests_per_minute'] = 1
        self.request('reviewer', 'metrics')
        self.request('reviewer', 'metrics', code=429)
        self.request('reviewer', 'metrics', t='summit')

    def test_prune(self):
        self.emit(ev('inventory'))
        self.emit(ev('process_alert', 'two'))
        with patch('cyberengine.api.now',return_value=now()+32*86400):
            # Exercise retention clock independently from session expiry.
            from cyberengine.api import retention
            from cyberengine.types import Hold
            with txn(self.cfg,'harbor') as db:
                count = retention(db, self.cfg, 'harbor', Hold(enabled=True))
                self.assertEqual(count['pruned'], 1)
                verify(db, self.cfg, 'harbor')

    def test_kev_priority(self):
        cve = next(iter(self.cfg['_kev']))
        self.scope['advisories'].append(cve)
        self.emit(ev('affected', version='1.0', component='demo', advisory=cve))
        self.assertEqual(self.cases()[0]['p'], 1)
