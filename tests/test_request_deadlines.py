"""Exercise request deadlines at lock acquisition, verification and commit."""
from contextlib import contextmanager
from unittest import TestCase
from unittest.mock import patch

from cyberengine import api
from cyberengine.store import now, txn, verify
from cyberengine.stage import issue
from tests import test_service as base


class Deadlines(TestCase):
    setUpClass = classmethod(base.Platform.setUpClass.__func__)
    tearDownClass = classmethod(base.Platform.tearDownClass.__func__)
    setUp = base.Platform.setUp
    token = base.Platform.token
    request = base.Platform.request

    def enroll(self, seconds=800):
        self.end = now()+seconds
        self.plan = self.request('owner','assessment-plan',dict(
            bindings=[dict(control='access-policy',asset='app')],
            interval_seconds=60,expires=self.end))['enrollment']
        self.report = dict(control='access-policy',asset='app',observed_at=now(),
                           enrollment=self.plan,result='unknown')

    def head(self):
        with txn(self.cfg,'harbor',False) as db:
            return verify(db,self.cfg,'harbor')

    def test_grant_ends_with_collector_token(self):
        self.enroll()
        end = now()+90
        token = issue(self.path,'harbor','identity',exp=end)
        result = self.request('identity','assessment-grant',token=token)
        self.assertEqual(result,dict(enrollment=self.plan,bindings=[['access-policy','app']],expires=end))

    def test_grant_ends_with_subject(self):
        end = now()+120
        self.scope['access']['harbor-identity']['until'] = end
        self.enroll()
        self.assertEqual(self.request('identity','assessment-grant')['expires'],end)

    def test_grant_ends_with_shorter_plan(self):
        self.enroll(90)
        self.assertEqual(self.request('identity','assessment-grant')['expires'],self.end)

    def test_collector_expires_during_ledger_check(self):
        self.enroll()
        before = self.head()
        start = now()
        token = issue(self.path,'harbor','identity',exp=start+30)
        with patch('cyberengine.api.now',return_value=start) as clock:
            def advance(*args):
                verify(*args)
                clock.return_value = start+30
            with patch('cyberengine.api.verify',side_effect=advance):
                self.request('identity','assessment-report',self.report,401,token=token)
        self.assertEqual(self.head(),before)
        self.assertTrue(self.request('identity','assessment-report',self.report)['accepted'])

    def test_subject_expires_while_waiting_for_tenant_lock(self):
        start = now()
        self.scope['access']['harbor-identity']['until'] = start+30
        self.enroll()
        before = self.head()
        with patch('cyberengine.api.now',return_value=start) as clock:
            @contextmanager
            def delayed(*args):
                with txn(*args) as db:
                    clock.return_value = start+30
                    yield db
            with patch('cyberengine.api.txn',delayed):
                self.request('identity','assessment-grant',code=403)
        self.assertEqual(self.head(),before)

    def test_expired_plan_rolls_back_after_report_receipt(self):
        self.enroll(90)
        before = self.head()
        with patch('cyberengine.api.now',return_value=now()) as clock:
            original = api.audit
            def delay(*args):
                tag = original(*args)
                clock.return_value = self.end
                return tag
            with patch('cyberengine.api.audit',side_effect=delay):
                self.request('identity','assessment-report',self.report,409)
        self.assertEqual(self.head(),before)
        with txn(self.cfg,'harbor',False) as db:
            for table in ('report','report_history'):
                self.assertEqual(db.execute('SELECT count(*) FROM '+table).fetchone()[0],0)
        self.assertTrue(self.request('identity','assessment-report',self.report)['accepted'])

    def test_expiry_after_receipt_rolls_back_owner_approval(self):
        self.enroll()
        start = now()
        token = issue(self.path,'harbor','owner',exp=start+30)
        before = self.head()
        with patch('cyberengine.api.now',return_value=start) as clock:
            original = api.audit
            def delay(*args):
                tag = original(*args)
                clock.return_value = start+30
                return tag
            with patch('cyberengine.api.audit',side_effect=delay):
                self.request('owner','assessment-command',dict(command='pause',enrollment=self.plan),
                             401,token=token)
        self.assertEqual(self.head(),before)
        self.assertEqual(self.request('analyst','assessment-status')['state'],'active')

    def test_revocation_remains_available_for_expired_enrollment(self):
        self.enroll(90)
        with patch('cyberengine.api.now',return_value=self.end):
            self.assertEqual(self.request('owner','assessment-command',
                dict(command='revoke',enrollment=self.plan)),dict(state='revoked'))

    def test_replaced_scope_cancels_provisional_grant_report_and_command(self):
        self.enroll()
        write = api.audit
        for actor, op, body, code in (
            ('identity', 'assessment-grant', None, 403),
            ('identity', 'assessment-report', self.report, 409),
            ('owner', 'assessment-command', dict(command='pause', enrollment=self.plan), 409),
        ):
            before = self.head()
            def replace(*args):
                tag = write(*args)
                self.cfg['tenants']['harbor'] = dict(self.scope, assets={})
                return tag
            with self.subTest(op=op), patch.dict(self.cfg['tenants']), patch.object(
                    api, 'audit', side_effect=replace):
                self.request(actor, op, body, code)
            self.assertEqual(self.head(), before)
        self.assertTrue(self.request('identity', 'assessment-report', self.report)['accepted'])

    def test_owner_withdrawal_in_place_cancels_grant_after_receipt(self):
        self.enroll()
        before = self.head()
        write = api.audit
        def withdraw(*args):
            tag = write(*args)
            self.scope['access'].pop('harbor-owner')
            return tag
        with patch.dict(self.scope['access']), patch.object(api, 'audit', side_effect=withdraw):
            self.request('identity', 'assessment-grant', code=403)
        self.assertEqual(self.head(), before)
        self.assertEqual(self.request('identity', 'assessment-grant')['enrollment'], self.plan)

    def test_source_withdrawal_during_receipt_rolls_back_the_whole_batch(self):
        before = self.head()
        write = api.audit
        batch = dict(events=[base.ev('inventory', str(i)) for i in range(2)])
        maintenance = dict(source='inventory', expires=now()+120)
        for actor, op, body, field in (
            ('inventory', 'events', batch, 'assets'),
            ('inventory', 'events', batch, 'sources'),
            ('admin', 'maintenance', maintenance, 'sources'),
            ('analyst', 'source-health', None, 'sources'),
        ):
            def withdraw(*args):
                tag = write(*args)
                self.scope[field] = {}
                return tag
            with self.subTest(op=op, field=field), patch.dict(self.scope), patch.object(
                    api, 'audit', side_effect=withdraw):
                self.request(actor, op, body, 403)
            self.assertEqual(self.head(), before)
            with txn(self.cfg, 'harbor', False) as db:
                for table in ('event', 'health', 'maintenance_history'):
                    self.assertEqual(db.execute('SELECT count(*) FROM '+table).fetchone()[0], 0)
        self.assertEqual(self.request('inventory', 'events', batch)['accepted'], 2)

    def test_scope_change_during_replay_stops_before_collection(self):
        self.enroll()
        before = self.head()
        for user, op, body, method, consumer in (
            ('inventory', 'events', dict(events=[base.ev('inventory')]), 'verify_sources', 'ingest'),
            ('identity', 'assessment-report', self.report, 'verify', 'observe'),
        ):
            original = getattr(api, method)
            def remove(*args):
                original(*args)
                self.scope['access'].pop('harbor-'+user)
            target = api if op == 'events' else api.scans
            with self.subTest(op=op), patch.dict(self.scope['access']), patch.object(
                    api, method, side_effect=remove), patch.object(target, consumer) as consume:
                self.request(user, op, body, 403)
                consume.assert_not_called()
            self.assertEqual(self.head(), before)
        self.assertTrue(self.request('identity', 'assessment-report', self.report)['accepted'])
