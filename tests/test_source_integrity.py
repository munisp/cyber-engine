"""Source health and maintenance must match this tenant's audit history."""
from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import patch

from cyberengine.assessment import cycle
from cyberengine.store import now, snapshot, txn, verify
from tests import test_service as base


class SourceIntegrity(TestCase):
    setUpClass = classmethod(base.Platform.setUpClass.__func__)
    tearDownClass = classmethod(base.Platform.tearDownClass.__func__)
    setUp = base.Platform.setUp
    token = base.Platform.token
    request = base.Platform.request
    emit = base.Platform.emit
    cases = base.Platform.cases
    prep = base.Platform.prep
    ref = base.Platform.ref
    approval = base.Platform.approval

    def sample(self):
        return {r['source']:r for r in self.request('analyst','source-health')}['inventory']

    def seed(self):
        self.request('inventory','events',dict(events=[base.ev('inventory',at=now()-300)],dropped=3))
        end = now()+120
        self.request('admin','maintenance',dict(source='inventory',expires=end))
        return end

    def test_each_health_field_and_missing_or_added_row_rejected(self):
        self.seed()
        mutations = ['UPDATE health SET '+field+'='+field+'+1'
                     for field in ('beat','delay','dropped','until')]
        mutations += ["UPDATE health SET source='gateway'", 'DELETE FROM health',
                      "INSERT INTO health VALUES('gateway',0,0,0,0)"]
        for sql in mutations:
            with self.subTest(sql=sql), self.assertRaisesRegex(ValueError,'source health integrity'):
                with txn(self.cfg,'harbor') as db:
                    self.assertEqual(db.execute(sql).rowcount,1)
                    verify(db,self.cfg,'harbor')
        self.assertEqual(self.sample()['dropped'],3)

    def test_empty_heartbeat_preserves_latency_losses_and_maintenance(self):
        end = self.seed()
        first = self.sample()
        self.request('inventory','events',dict(events=[],dropped=1))
        current = self.sample()
        self.assertEqual((current['delay'],current['dropped'],current['until']),
                         (first['delay'],4,end))
        self.assertTrue(current['late'] and current['maintenance'])
        with patch('cyberengine.engine.now',return_value=end):
            self.assertTrue(self.sample()['attention'])

    def test_untrusted_source_stops_renewal_and_snapshot_for_only_that_tenant(self):
        self.seed()
        self.request('owner','assessment-plan',dict(
            bindings=[dict(control='access-policy',asset='app')],interval_seconds=60,expires=now()+600))
        with txn(self.cfg,'harbor') as db:
            head = verify(db,self.cfg,'harbor')
            db.execute('UPDATE health SET dropped=0')
        for user,op,body in [
                ('analyst','source-health',None),('identity','assessment-grant',None),
                ('analyst','assessment-status',None),('analyst','metrics',None),
                ('admin','maintenance',dict(source='inventory',expires=now()+60)),
                ('gateway','events',dict(events=[])),('inventory','events',dict(events=[]))]:
            self.request(user,op,body,503)
        with self.assertRaisesRegex(ValueError,'source health integrity'):
            cycle(self.cfg,'harbor',lambda:now()+70)
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder)/'copy'
            with self.assertRaisesRegex(ValueError,'source health integrity'):
                snapshot(self.cfg,'harbor',target)
            self.assertFalse(target.exists())
        self.emit(base.ev('inventory'),t='summit')
        self.request('analyst','source-health',t='summit')
        with txn(self.cfg,'harbor') as db:
            db.execute('UPDATE health SET dropped=3')
            self.assertEqual(verify(db,self.cfg,'harbor'),head)

    def test_duplicate_batch_cannot_reset_source_or_write_receipt(self):
        self.seed()
        with txn(self.cfg,'harbor',False) as db:
            head = verify(db,self.cfg,'harbor')
        self.request('inventory','events',dict(events=[base.ev('inventory','new'),base.ev('inventory')],
                                                dropped=9),409)
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(verify(db,self.cfg,'harbor'),head)
            self.assertEqual(db.execute('SELECT count(*) FROM event').fetchone()[0],1)
        self.assertEqual(self.sample()['dropped'],3)

    def test_unreceipted_existing_state_is_never_adopted(self):
        with txn(self.cfg,'harbor') as db:
            db.execute("INSERT INTO health VALUES('inventory',0,0,0,0)")
        self.request('inventory','events',dict(events=[]),503)
        self.request('admin','maintenance',dict(source='inventory',expires=now()+120),503)
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM audit WHERE verb='source_state'").fetchone()[0],0)

    def test_window_is_bounded_by_admin_authorization(self):
        end = now()+100
        self.scope['access']['harbor-admin']['until'] = end
        self.request('admin','maintenance',dict(source='inventory',expires=end+1),422)
        self.request('reviewer','maintenance',dict(source='inventory',expires=end),403)
        self.request('admin','maintenance',dict(source='inventory',expires=end))
        self.assertEqual(self.sample()['until'],end)

    def test_failure_to_sign_rolls_back_both_health_and_event(self):
        with patch('cyberengine.engine.record_sources',side_effect=ValueError('receipt failure')):
            self.emit(base.ev('inventory'),code=503)
        with patch('cyberengine.api.record_sources',side_effect=ValueError('receipt failure')):
            self.request('admin','maintenance',dict(source='inventory',expires=now()+100),503)
        self.assertEqual(self.sample()['beat'],0)
        self.assertEqual(self.sample()['until'],0)
        self.emit(base.ev('inventory'))

    def test_rollback_remains_available_during_health_stop(self):
        op = self.prep()
        self.approval(op)
        self.request('worker','dispatch',self.ref(op))
        with txn(self.cfg,'harbor') as db:
            db.execute('DELETE FROM health')
        self.request('owner','operations',code=503)
        self.request('owner','vote',dict(self.ref(op),decision='rollback'))
        self.assertTrue(self.request('reviewer','policy-test?asset=app&category=restricted')['allow'])
        self.request('analyst','source-health',code=503)

    def prime_prefix(self):
        from cyberengine.store import audit
        self.seed()
        with txn(self.cfg,'harbor') as db:
            while db.execute('SELECT max(seq) FROM audit').fetchone()[0] < 518:
                audit(db,self.cfg,'harbor','harbor-analyst','metrics','0'*64)
            head = verify(db,self.cfg,'harbor')
        self.sample()
        self.assertEqual(self.cfg['_source_prefixes']['harbor'][0],518)
        return head

    def test_prefix_interior_boundary_and_tail_are_rechecked(self):
        from cyberengine.store import verify_sources
        self.prime_prefix()
        for seq in (1,255,256,257,512,513,518):
            with self.subTest(seq=seq),self.assertRaisesRegex(ValueError,'audit integrity'):
                with txn(self.cfg,'harbor') as db:
                    self.assertEqual(db.execute('UPDATE audit SET at=at+1 WHERE seq=?',(seq,)).rowcount,1)
                    verify_sources(db,self.cfg,'harbor')
        self.assertEqual(self.sample()['dropped'],3)

    def test_shortened_prefix_or_changed_register_stops_both_writers(self):
        from cyberengine.store import verify_sources
        self.prime_prefix()
        with self.assertRaisesRegex(ValueError,'audit integrity'):
            with txn(self.cfg,'harbor') as db:
                db.execute('DELETE FROM audit WHERE seq>=512')
                verify_sources(db,self.cfg,'harbor')
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE audit SET actor='other' WHERE seq=18")
        self.request('inventory','events',dict(events=[]),503)
        self.request('admin','maintenance',dict(source='inventory',expires=now()+30),503)
        self.request('analyst','source-health',code=503)
        self.request('analyst','source-health',t='summit')

    def test_prefix_is_tenant_local_and_cannot_replace_live_health(self):
        from cyberengine.store import verify_sources
        self.prime_prefix()
        self.emit(base.ev('inventory'),t='summit')
        self.assertEqual(self.cfg['_source_prefixes']['summit'][0],1)
        swapped=dict(self.cfg,_source_prefixes={'harbor':self.cfg['_source_prefixes']['summit']})
        with txn(self.cfg,'harbor',False) as db,self.assertRaisesRegex(ValueError,'audit integrity'):
            verify_sources(db,swapped,'harbor')
        with self.assertRaisesRegex(ValueError,'source health integrity'):
            with txn(self.cfg,'harbor') as db:
                db.execute('UPDATE health SET until=until+1')
                verify_sources(db,self.cfg,'harbor')
        with txn(self.cfg,'harbor',False) as db:
            cold = dict(self.cfg,_source_prefixes={})
            self.assertEqual(verify_sources(db,cold,'harbor'),verify(db,self.cfg,'harbor'))
            self.assertEqual(verify_sources(db,self.cfg,'harbor'),verify(db,self.cfg,'harbor'))
            self.assertEqual(cold['_source_prefixes']['harbor'],self.cfg['_source_prefixes']['harbor'])

    def test_growth_authenticates_new_block_before_remembering_it(self):
        from cyberengine.store import audit,verify_sources
        self.prime_prefix()
        old = self.cfg['_source_prefixes'].copy()
        with self.assertRaisesRegex(ValueError,'audit integrity'):
            with txn(self.cfg,'harbor') as db:
                for _ in range(256):
                    audit(db,self.cfg,'harbor','harbor-analyst','metrics','1'*64)
                db.execute("UPDATE audit SET ref='changed' WHERE seq=601")
                verify_sources(db,self.cfg,'harbor')
        self.assertEqual(old,self.cfg['_source_prefixes'])
        self.sample()

    def test_expiration_during_audit_read_prevents_new_receipt(self):
        from cyberengine.store import verify_sources
        start = now()
        self.prime_prefix()
        with txn(self.cfg,'harbor',False) as db:
            before = verify(db,self.cfg,'harbor')
        self.scope['access']['harbor-inventory']['until'] = start+30
        for elapsed,code in [(30,403),(1000,401)]:
            with self.subTest(elapsed=elapsed),patch('cyberengine.api.now',return_value=start) as clock:
                def advance(*args):
                    verify_sources(*args)
                    clock.return_value = start+elapsed
                with patch('cyberengine.api.verify_sources',side_effect=advance):
                    self.request('inventory','events',dict(events=[]),code)
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(verify(db,self.cfg,'harbor'),before)

    def test_valid_shorter_and_reissued_tails_cannot_replace_observed_history(self):
        from cyberengine.store import audit,verify_sources
        head=self.prime_prefix()
        cached=self.cfg['_source_prefixes'].copy()
        for replace in (False,True):
            with self.subTest(replace=replace),self.assertRaisesRegex(ValueError,'audit integrity'):
                with txn(self.cfg,'harbor') as db:
                    db.execute('DELETE FROM audit WHERE seq>=518')
                    if replace:
                        audit(db,self.cfg,'harbor','harbor-analyst','metrics','f'*64)
                    # A valid history on its own, but inconsistent with the last read.
                    self.assertNotEqual(verify(db,self.cfg,'harbor'),head)
                    verify_sources(db,self.cfg,'harbor')
            self.assertEqual(cached,self.cfg['_source_prefixes'])
        self.sample()

    def test_partial_prefix_growth_matches_cold_and_full_checks(self):
        from cyberengine.store import audit,verify_sources
        self.seed()
        for stop in (255,256,257,511,513,1027):
            with txn(self.cfg,'harbor') as db:
                while db.execute('SELECT max(seq) FROM audit').fetchone()[0] < stop:
                    audit(db,self.cfg,'harbor','audit-α\n"\x00','metrics','0'*64)
            with txn(self.cfg,'harbor',False) as db:
                cold=dict(self.cfg,_source_prefixes={})
                expected=verify(db,self.cfg,'harbor')
                for cfg in (self.cfg,cold):
                    self.assertEqual(verify_sources(db,cfg,'harbor'),expected)
                    self.assertEqual(cfg['_source_prefixes']['harbor'][0],stop)
                self.assertEqual(cold['_source_prefixes']['harbor'],self.cfg['_source_prefixes']['harbor'])

    def test_checkpoint_state_and_new_timestamp_must_authenticate(self):
        from cyberengine.store import verify_sources
        self.prime_prefix()
        original=self.cfg['_source_prefixes']['harbor']
        for pos,value in enumerate([517,'changed',None,False,b'changed']):
            with self.subTest(pos=pos),self.assertRaisesRegex(ValueError,'audit integrity'):
                forged=list(original)
                self.assertNotEqual(forged[pos],value)
                forged[pos]=value
                cfg=dict(self.cfg,_source_prefixes={'harbor':tuple(forged)})
                with txn(cfg,'harbor',False) as db:
                    verify_sources(db,cfg,'harbor')
        with self.assertRaisesRegex(ValueError,'audit integrity'):
            with txn(self.cfg,'harbor') as db:
                db.execute('UPDATE audit SET at=at+0.25 WHERE seq=519')
                verify_sources(db,self.cfg,'harbor')
        self.sample()

    def test_full_batch_reads_signing_material_twice_and_replays(self):
        from cyberengine import store
        events = [base.ev('inventory', str(i)) for i in range(200)]
        with patch.object(store, '_key_version', wraps=store._key_version) as reads:
            answer = self.request('inventory','events',dict(events=events))
            self.assertEqual(answer['accepted'], 200)
            self.assertEqual([call.args[1:] for call in reads.call_args_list],
                             [('harbor','audit'), ('harbor','audit')])
        with txn(self.cfg, 'harbor', False) as db:
            self.assertEqual(verify(db,self.cfg,'harbor'), store.verify_sources(db,self.cfg,'harbor'))
            self.assertEqual(db.execute("SELECT count(*) FROM audit WHERE verb='ingest'").fetchone()[0], 200)
        self.assertIsNone(db.audit_version)

    def test_replaced_file_after_api_receipt_rolls_back_events_and_health(self):
        from cyberengine import api
        from cyberengine.stage import write_private
        from cyberengine.store import source_digest
        self.seed()
        path = self.path.parent/'harbor'/'audit.key'
        original = api.audit
        with txn(self.cfg, 'harbor', False) as db:
            head = verify(db,self.cfg,'harbor')
            health = source_digest(db)
        changed = []

        def replace(*args):
            tag = original(*args)
            copy = path.with_suffix('.replacement')
            write_private(copy, path.read_bytes())
            copy.replace(path)
            changed.append(tag)
            return tag

        batch = dict(events=[base.ev('inventory','new')], dropped=4)
        with patch.object(api, 'audit', side_effect=replace):
            self.request('inventory','events',batch,503)
        self.assertEqual(len(changed), 1)
        with txn(self.cfg, 'harbor', False) as db:
            self.assertEqual(verify(db,self.cfg,'harbor'), head)
            self.assertEqual(source_digest(db), health)
            self.assertEqual(db.execute('SELECT count(*) FROM event').fetchone()[0], 1)
        self.assertEqual(self.request('inventory','events',batch)['accepted'], 1)
        self.assertEqual(self.sample()['dropped'], 7)

    def test_read_transaction_cannot_publish_after_key_replacement(self):
        from cyberengine.store import AuditKeyChanged
        from cyberengine.stage import write_private
        path = self.path.parent/'harbor'/'audit.key'
        with self.assertRaises(AuditKeyChanged):
            with txn(self.cfg, 'harbor', False) as db:
                verify(db,self.cfg,'harbor')
                copy = path.with_suffix('.copy')
                write_private(copy, path.read_bytes())
                copy.replace(path)
        self.assertIsNone(db.audit_version)

    def test_signer_cannot_follow_a_peer_or_a_different_root(self):
        from cyberengine.store import audit
        with txn(self.cfg, 'harbor') as db:
            head = verify(db,self.cfg,'harbor')
            for cfg, name in [(self.cfg,'summit'), (dict(self.cfg,_root=self.root),'harbor')]:
                with self.assertRaisesRegex(ValueError,'wrong audit transaction'):
                    audit(db, cfg, name, 'harbor-owner', 'example', '0'*64)
            self.assertEqual(verify(db,self.cfg,'harbor'), head)

    def test_unsafe_audit_or_backup_file_is_rejected(self):
        from cyberengine.stage import write_private
        from cyberengine.store import key
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root/'harbor'
            folder.mkdir()
            cfg = dict(self.cfg, _root=root)
            for purpose in ('audit', 'backup'):
                path = folder/(purpose+'.key')
                for size in (0, 31, 33):
                    write_private(path, bytes(size))
                    with self.assertRaises(ValueError):
                        key(cfg,'harbor',purpose)
                    path.unlink()
                other = root/purpose
                write_private(other, bytes(32))
                path.symlink_to(other)
                with self.assertRaises(OSError):
                    key(cfg,'harbor',purpose)
                path.unlink()
                path.hardlink_to(other)
                with self.assertRaises(ValueError):
                    key(cfg,'harbor',purpose)
                other.unlink()
                path.chmod(0o644)
                with self.assertRaises(ValueError):
                    key(cfg,'harbor',purpose)

    def test_replay_preserves_canonical_ingest_witness_for_mixed_rows(self):
        import json
        from cyberengine.store import audit, canonical, digest
        with txn(self.cfg, 'harbor') as db:
            for n, kind in enumerate(('inventory', 'inventory', 'posture', 'inventory')):
                event = base.ev(kind, str(n), principal=None, note='a\n"α,[]')
                source = 'test-"α' if n < 3 else 'other'
                body = canonical(event)
                received = now() + n
                db.execute('INSERT INTO event VALUES(?,?,?,?,?,?,?,?,?)',
                           (event['uid'], event['at'], 'app', None, kind, source, received, body, digest(event)))
                audit(db,self.cfg,'harbor','test','ingest',digest([source,kind,event,received]))
            verify(db,self.cfg,'harbor')
            db.execute('UPDATE event SET body=? WHERE uid=?', (json.dumps(event),event['uid']))
            with self.assertRaisesRegex(ValueError,'event integrity'):
                verify(db,self.cfg,'harbor')
