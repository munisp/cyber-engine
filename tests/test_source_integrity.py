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

    def test_superseded_windows_checked_even_with_warm_source_prefix(self):
        from cyberengine.store import verify_sources
        end=self.seed()
        self.request('admin','maintenance',dict(source='inventory',expires=end+30))
        self.sample()
        first=" WHERE tag=(SELECT tag FROM audit WHERE verb='maintenance' ORDER BY seq LIMIT 1)"
        for change in ("UPDATE maintenance_history SET source='gateway'"+first,
                       "UPDATE maintenance_history SET until=until+1"+first,
                       "DELETE FROM maintenance_history"+first,
                       "UPDATE maintenance_history SET tag='wrong'"+first,
                       "INSERT INTO maintenance_history VALUES('extra','inventory',1)"):
            for check in (verify,verify_sources):
                with self.subTest(change=change,check=check),self.assertRaisesRegex(ValueError,'maintenance'):
                    with txn(self.cfg,'harbor') as db:
                        self.assertEqual(db.execute(change).rowcount,1)
                        check(db,self.cfg,'harbor')
        self.assertEqual(self.sample()['until'],end+30)

    def test_signed_health_projection_cannot_change_the_authorized_window(self):
        from cyberengine.store import record_sources, verify_sources
        self.seed()
        for check in (verify,verify_sources):
            with self.subTest(check=check),self.assertRaisesRegex(ValueError,'maintenance history'):
                with txn(self.cfg,'harbor') as db:
                    db.execute('UPDATE health SET until=until+1')
                    record_sources(db,self.cfg,'harbor','harbor-inventory')
                    check(db,self.cfg,'harbor')

    def test_quarantined_recovery_preserves_superseded_receipts(self):
        from contextlib import closing
        import sqlite3
        from cyberengine.store import recover
        end=self.seed()
        self.request('admin','maintenance',dict(source='inventory',expires=end-30))
        with tempfile.TemporaryDirectory() as tmp:
            image=Path(tmp)/'image'
            target=Path(tmp)/'copy'
            head=snapshot(self.cfg,'harbor',image)
            self.request('admin','maintenance',dict(source='inventory',expires=end+10))
            recover(self.cfg,'harbor',image,head,target)
            with closing(sqlite3.connect((target/'recovered.db').as_uri()+'?mode=ro',uri=True)) as db:
                self.assertEqual(verify(db,self.cfg,'harbor'),head)
                self.assertEqual(db.execute('''SELECT m.until FROM maintenance_history m
                    JOIN audit a ON a.tag=m.tag ORDER BY a.seq''').fetchall(),[(end,),(end-30,)])
        self.assertEqual(self.sample()['until'],end+10)

    def test_cannot_replace_missing_history_with_a_new_authorization(self):
        self.seed()
        with txn(self.cfg,'harbor') as db:
            db.execute('DELETE FROM maintenance_history')
        self.request('admin','maintenance',dict(source='inventory',expires=now()+300),503)
        self.request('analyst','source-health',code=503)
        self.request('inventory','events',dict(events=[]),503)
        self.request('analyst','source-health',t='summit')
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM maintenance_history').fetchone()[0],0)
            self.assertEqual(db.execute("SELECT count(*) FROM audit WHERE verb='maintenance'").fetchone()[0],1)

    def test_maintenance_journal_and_health_commit_together(self):
        with txn(self.cfg,'harbor') as db:
            head=verify(db,self.cfg,'harbor')
            db.execute("""CREATE TRIGGER unavailable BEFORE INSERT ON maintenance_history
                          BEGIN SELECT RAISE(IGNORE); END""")
        body=dict(source='inventory',expires=now()+300)
        self.request('admin','maintenance?asset=app',body,422)
        self.request('admin','maintenance',body,503)
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(verify(db,self.cfg,'harbor'),head)
            self.assertIsNone(db.execute('SELECT 1 FROM health').fetchone())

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

    def test_batched_receipts_match_independent_chain_and_read_head_once(self):
        import hmac, json
        from cyberengine import store
        actor = 'collector-α\n"'
        refs = [store.digest(i) for i in range(200)]
        with txn(self.cfg,'harbor') as db:
            prev = store.audit(db,self.cfg,'harbor',actor,'metrics','prefix')
            queries = []
            db.set_trace_callback(queries.append)
            store.audit_ingest(db,self.cfg,'harbor',actor,refs)
            db.set_trace_callback(None)
            self.assertEqual(sum('SELECT seq,tag FROM audit' in sql for sql in queries),1)
            rows = db.execute('SELECT * FROM audit ORDER BY seq DESC LIMIT 200').fetchall()[::-1]
            key = store.key(self.cfg,'harbor','audit')
            for row,ref in zip(rows,refs,strict=True):
                data = [row['seq'],row['at'],actor,'ingest',ref,prev]
                raw = json.dumps(['harbor',data],separators=(',',':')).encode()
                prev = hmac.digest(key,raw,'sha256').hex()
                self.assertEqual(tuple(row),(*data,prev))
            store.audit(db,self.cfg,'harbor',actor,'metrics','suffix')
            self.assertEqual(db.execute('SELECT prev FROM audit ORDER BY seq DESC LIMIT 1').fetchone()[0],prev)

    def test_ignored_middle_receipt_aborts_entire_ingest(self):
        from cyberengine import engine
        from cyberengine.types import Batch
        batch = Batch(events=[base.ev('inventory',str(i)) for i in range(3)])
        def state():
            with txn(self.cfg,'harbor',False) as db:
                return [db.execute('SELECT * FROM '+table).fetchall() for table in ('audit','event','health')]
        before = state()
        with self.assertRaisesRegex(ValueError,'incomplete audit append'):
            with txn(self.cfg,'harbor') as db:
                db.execute("""CREATE TEMP TRIGGER skip_one BEFORE INSERT ON audit
                    WHEN NEW.verb='ingest' AND (SELECT count(*) FROM audit WHERE verb='ingest')=1
                    BEGIN SELECT RAISE(IGNORE); END""")
                engine.ingest(db,self.cfg,'harbor','collector','inventory',
                              batch,self.cfg['_kev'])
        self.assertEqual(state(),before)

    def test_group_requires_one_tenant_and_rejects_invalid_final_reference(self):
        from cyberengine.store import audit_ingest
        with txn(self.cfg,'harbor') as db:
            initial = verify(db,self.cfg,'harbor')
            with self.assertRaisesRegex(ValueError,'wrong audit transaction'):
                audit_ingest(db,self.cfg,'summit','collector',['a'])
            with self.assertRaisesRegex(ValueError,'audit integrity'):
                audit_ingest(db,self.cfg,'harbor','collector',['a',None])
            audit_ingest(db,self.cfg,'harbor','collector',[])
            self.assertEqual(verify(db,self.cfg,'harbor'),initial)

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

    def test_backup_publication_rechecks_both_versions_including_same_bytes(self):
        import os
        from cyberengine import store
        from cyberengine.stage import write_private
        self.seed()
        publish = store._publish_backup
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            image = root/'image'
            head = snapshot(self.cfg, 'harbor', image)
            target = root/'out'

            for purpose in ('audit', 'backup'):
                path = self.cfg['_root']/'harbor'/(purpose+'.key')
                saved = path.read_bytes()
                for material in (saved, os.urandom(32)):
                    def rotate(*args):
                        new = path.with_suffix('.new')
                        write_private(new, material)
                        new.replace(path)
                        publish(*args)

                    for fn, args in [(snapshot, (target,)), (store.recover, (image, head, target))]:
                        with self.subTest(operation=fn.__name__, purpose=purpose, identical=material==saved):
                            try:
                                with patch.object(store, '_publish_backup', rotate):
                                    with self.assertRaisesRegex(ValueError, 'key changed during backup'):
                                        fn(self.cfg, 'harbor', *args)
                                self.assertEqual(list(root.iterdir()), [image])
                            finally:
                                path.write_bytes(saved)
            self.assertEqual(store.recover(self.cfg, 'harbor', image, head, target)['event'], 1)

    def test_backup_read_rejects_aliases_public_files_and_oversize(self):
        import os
        from cyberengine import store
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            image = root/'image'
            head = snapshot(self.cfg, 'harbor', image)
            target = root/'out'

            def rejected(source):
                with self.assertRaises((ValueError, OSError)):
                    store.recover(self.cfg, 'harbor', source, head, target)
                self.assertFalse(target.exists())

            alias = root/'alias'
            alias.symlink_to(image)
            rejected(alias)
            alias.unlink()
            os.link(image, alias)
            rejected(image)
            alias.unlink()
            os.mkfifo(alias, 0o600)
            rejected(alias)
            image.chmod(0o640)
            rejected(image)
            image.chmod(0o600)
            with patch.object(store, 'MAX_ARCHIVE', image.stat().st_size-1):
                rejected(image)
                with self.assertRaisesRegex(ValueError, 'oversized'):
                    snapshot(self.cfg, 'harbor', target)
                self.assertFalse(target.exists())

    def test_backup_sync_failure_before_publish_cleans_staging(self):
        from cyberengine import store
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            image = root/'image'
            head = snapshot(self.cfg, 'harbor', image)
            target = root/'out'
            for fn, args in [(snapshot, (target,)), (store.recover, (image, head, target))]:
                with patch.object(store, '_sync_folder', side_effect=OSError('sync failed')):
                    with self.assertRaisesRegex(OSError, 'sync failed'):
                        fn(self.cfg, 'harbor', *args)
                self.assertEqual(list(root.iterdir()), [image])

    def test_backup_late_sync_failure_leaves_complete_nonreplaceable_copy(self):
        from cyberengine import store
        sync = store._sync_folder
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            image = root/'image'
            target = root/'out'
            with txn(self.cfg, 'harbor', False) as db:
                head = verify(db, self.cfg, 'harbor')

            def fail_parent(path):
                if path == root:
                    raise OSError('uncertain durability')
                sync(path)

            for fn, args in [(snapshot, (image,)), (store.recover, (image, head, target))]:
                with patch.object(store, '_sync_folder', fail_parent):
                    with self.assertRaisesRegex(OSError, 'uncertain durability'):
                        fn(self.cfg, 'harbor', *args)
                with self.assertRaises(FileExistsError):
                    fn(self.cfg, 'harbor', *args)
            self.assertEqual(store._inspect_backup(target/'recovered.db', self.cfg, 'harbor', head)['event'], 0)

    def test_backup_concurrent_writers_have_one_winner_and_private_output(self):
        from concurrent.futures import ThreadPoolExecutor
        from stat import S_IMODE
        from cyberengine import store
        self.seed()
        with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(3) as pool:
            root = Path(tmp)
            image = root/'image'
            target = root/'out'

            def once(fn, *args):
                futures = [pool.submit(fn, self.cfg, 'harbor', *args) for _ in range(3)]
                winners = [f.result() for f in futures if not isinstance(f.exception(), FileExistsError)]
                self.assertEqual(len(winners), 1)
                return winners[0]

            head = once(snapshot, image)
            result = once(store.recover, image, head, target)
            self.assertTrue(result['policy_matches'])
            self.assertEqual(result['event'], 1)
            self.assertEqual(set(root.iterdir()), {image, target})
            self.assertEqual(S_IMODE(target.stat().st_mode), 0o700)
            self.assertEqual({p.name for p in target.iterdir()}, {'recovered.db', 'quarantined-policy.json'})
            for path in [image, *target.iterdir()]:
                self.assertEqual(S_IMODE(path.stat().st_mode), 0o600)

    def test_backup_policy_drift_is_visible_even_for_equal_numeric_values(self):
        from cyberengine.store import recover
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            image = root/'image'
            self.scope['fixture'] = True
            head = snapshot(self.cfg, 'harbor', image)
            self.scope['fixture'] = 1
            result = recover(self.cfg, 'harbor', image, head, root/'out')
            self.assertIs(result['policy_matches'], False)

    def test_authenticated_archive_still_requires_tenant_and_complete_ledger(self):
        # An archival producer can seal a structurally wrong SQLite copy.
        import base64
        from contextlib import closing
        import os
        import sqlite3
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cyberengine.stage import write_private
        from cyberengine.store import canonical, key, recover
        self.seed()
        with txn(self.cfg, 'harbor', False) as db:
            head = verify(db, self.cfg, 'harbor')
        bound = canonical(['harbor', head, 1]).encode()
        cipher = AESGCM(key(self.cfg, 'harbor', 'backup'))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            image = root/'image'
            target = root/'quarantine'
            for sql in ("DELETE FROM meta", "DELETE FROM event", "DELETE FROM audit"):
                with self.subTest(sql=sql), closing(sqlite3.connect(':memory:')) as mem:
                    with txn(self.cfg, 'harbor', False) as db:
                        db.backup(mem)
                    mem.execute(sql)
                    mem.commit()
                    bundle = dict(source='harbor', issuer=self.cfg['issuer'], scope=self.scope,
                                  head=head, db=base64.b64encode(mem.serialize()).decode())
                    nonce = os.urandom(12)
                    write_private(image, nonce + cipher.encrypt(nonce, canonical(bundle).encode(), bound))
                    with self.assertRaises(ValueError):
                        recover(self.cfg, 'harbor', image, head, target)
                    self.assertEqual(list(root.iterdir()), [image])
                    image.unlink()
            self.assertEqual(snapshot(self.cfg, 'harbor', image), head)
            self.assertEqual(recover(self.cfg, 'harbor', image, head, target)['event'], 1)

    def test_source_page_matches_independent_decoding_across_splits(self):
        import json
        from cyberengine.store import _audit_blocks, _decode_audit_page, audit
        with txn(self.cfg,'harbor') as db:
            for i in range(516):
                audit(db,self.cfg,'harbor','\n𐐀"α','metrics',str(i)+'\n],["\r\x00')
            expected = [list(row) for row in db.execute('SELECT * FROM audit ORDER BY seq')]
            for cut in (0,1,255,256,257,513):
                observed = []
                for count,raw in _audit_blocks(db,cut):
                    decoded = _decode_audit_page(count,raw)
                    self.assertEqual(decoded,[json.loads(row) for row in raw.split(b'\n')[:-1]])
                    observed.extend(decoded)
                self.assertEqual(observed,expected)

    def test_source_page_requires_one_seven_field_row_per_delimiter(self):
        from cyberengine.store import _decode_audit_page
        line = b'[1,2,"a","b","c","d","e"]\n'
        for n,raw in ((1,line[:-1]),(1,line*2),(0,b''),(257,line*257),
                      (1,b'{}\n'),(1,b'[1,2]\n'),(1,line[:-1]+b','+line)):
            with self.subTest(n=n),self.assertRaises(ValueError):
                _decode_audit_page(n,raw)

    def test_sql_pages_preserve_every_row_across_prefix_splits(self):
        import json
        from cyberengine.store import _audit_blocks, audit
        with txn(self.cfg, 'harbor') as db:
            for n in range(521):
                audit(db, self.cfg, 'harbor', 'unit-α\n"\x00', 'metrics', str(n))
            rows = [list(row) for row in db.execute('SELECT * FROM audit ORDER BY seq')]
            for cut in (0, 1, 255, 256, 257, 520, 521):
                pages = list(_audit_blocks(db, cut))
                seen = []
                for count, block in pages:
                    self.assertTrue(0 < count <= 256)
                    self.assertEqual(block.count(b'\n'), count)
                    self.assertTrue(block.endswith(b'\n'))
                    self.assertFalse(len(seen) < cut < len(seen)+count)
                    seen.extend(json.loads(line) for line in block.split(b'\n')[:-1])
                self.assertEqual(seen, rows)

    def test_page_bytes_match_individual_sql_rows_for_every_database_encoding(self):
        import sqlite3
        from contextlib import closing
        from cyberengine.store import _audit_blocks
        for encoding in ('UTF-8', 'UTF-16le', 'UTF-16be'):
            with self.subTest(encoding=encoding), closing(sqlite3.connect(':memory:')) as db:
                db.execute(f"PRAGMA encoding='{encoding}'")
                db.execute("CREATE TABLE audit(seq INTEGER PRIMARY KEY,at INTEGER,actor,verb,ref,prev,tag)")
                db.execute('PRAGMA reverse_unordered_selects=ON')
                self.assertEqual(list(_audit_blocks(db,0)),[])
                db.executemany('INSERT INTO audit VALUES(?,?,?,?,?,?,?)',
                    [(i, 1700000000+i, 'alpha-α-𐐀', 'metrics', 'x\x00\t\n"\\'+str(i),
                      str(i-1), str(i)) for i in range(517,0,-1)])
                expected = [r[0].encode()+b'\n' for r in db.execute(
                    'SELECT json_array(seq,at,actor,verb,ref,prev,tag) FROM audit ORDER BY seq')]
                for cut in (0,1,255,256,257,512,517):
                    cursor = 0
                    for count, page in _audit_blocks(db,cut):
                        self.assertIs(type(page), bytes)
                        self.assertEqual(page, b''.join(expected[cursor:cursor+count]))
                        cursor += count
                    self.assertEqual(cursor,517)

    def test_replayed_pages_reject_mutations_in_every_column_without_advancing(self):
        from cyberengine.store import verify_sources
        self.prime_prefix()
        before = self.cfg['_source_prefixes'].copy()
        for field, value in [('at',1.5),('actor','unrelated'),('verb','read'),('ref','x\n'),
                             ('prev','invalid'),('tag','1'*64)]:
            for seq in (255,256,257,518):
                with self.subTest(field=field,seq=seq), self.assertRaisesRegex(ValueError,'audit integrity'):
                    with txn(self.cfg,'harbor') as db:
                        db.execute('UPDATE audit SET '+field+'=? WHERE seq=?',(value,seq))
                        verify_sources(db,self.cfg,'harbor')
                self.assertEqual(self.cfg['_source_prefixes'],before)

    def test_cached_pages_reject_nonpositive_keys_and_missing_interior_rows(self):
        from cyberengine.store import verify_sources
        self.prime_prefix()
        before = self.cfg['_source_prefixes'].copy()
        for change in ('UPDATE audit SET seq=0 WHERE seq=1',
                       'UPDATE audit SET seq=-9223372036854775808 WHERE seq=1',
                       'DELETE FROM audit WHERE seq=256',
                       'UPDATE audit SET at=NULL WHERE seq=517'):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'audit integrity'):
                with txn(self.cfg, 'harbor') as db:
                    db.execute(change)
                    verify_sources(db, self.cfg, 'harbor')
            self.assertEqual(self.cfg['_source_prefixes'], before)

    def test_adjacent_rows_recheck_projection_hash_and_signed_witness(self):
        from cyberengine.store import audit, canonical, digest, digest_canonical
        stamp = now()
        with txn(self.cfg, 'harbor') as db:
            for n in range(7):
                e = base.ev('inventory', str(n), at=stamp, principal=None, note='line\nα')
                body = canonical(e)
                db.execute('INSERT INTO event VALUES(?,?,?,?,?,?,?,?,?)',
                           (e['uid'], stamp, 'app', None, 'inventory', 'inventory', stamp, body, digest(e)))
                audit(db, self.cfg, 'harbor', 'unit', 'ingest', digest(['inventory','inventory',e,stamp]))
            head = verify(db, self.cfg, 'harbor')
            replaced = canonical(dict(e, uid=digest('replacement')))
            for field, value in [('at', stamp+1), ('principal','other'), ('asset','other'),
                                 ('source','other'), ('kind','other'), ('received',stamp+1),
                                 ('uid',digest('replacement')), ('hash',digest('other'))]:
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'event integrity'):
                    db.execute('SAVEPOINT change_row')
                    db.execute('UPDATE event SET '+field+'=? WHERE uid=?', (value,e['uid']))
                    verify(db, self.cfg, 'harbor')
                db.execute('ROLLBACK TO change_row')
                db.execute('RELEASE change_row')
            self.assertEqual(verify(db,self.cfg,'harbor'), head)
            # Consistent replacement bytes and hash still require the original signed witness.
            db.execute('UPDATE event SET uid=?,body=?,hash=? WHERE uid=?',
                       (digest('replacement'), replaced, digest_canonical(replaced), e['uid']))
            with self.assertRaisesRegex(ValueError, 'event integrity'):
                verify(db, self.cfg, 'harbor')

    def test_shape_requires_one_uid_and_canonical_integer_time(self):
        from cyberengine.store import _event_shape, canonical
        e = base.ev('inventory', at=1, principal=None)
        args = (e['uid'], 1, 'app', None)
        self.assertIsNotNone(_event_shape(canonical(e), *args))
        self.assertIsNone(_event_shape(canonical(dict(e, meta={'uid':e['uid']})), *args))
        for stamp in (True, 1.0, '1'):
            with self.assertRaisesRegex(ValueError, 'event integrity'):
                _event_shape(canonical(dict(e, at=stamp)), *args)
        for uid in ('α', 'a"b', 'a\\b', 'a\nb'):
            self.assertIsNone(_event_shape(canonical(dict(e, uid=uid)), uid, *args[1:]))

    def test_fixed_audit_encoding_matches_independent_json(self):
        import json
        from cyberengine.store import _AuditReplay
        import hmac, secrets
        key = secrets.token_bytes(32)
        labels = ('harbor', '', 'a"b', 'x\\y', '[",[]]', 'α中🙂', 'a\x00b',
                  ''.join(map(chr, range(32))), 'line\u2028break', 'end\x7f')
        for label in labels:
            replay = _AuditReplay(key, label)
            previous = 'genesis'
            for i, stamp in enumerate((0, -1, 1 << 53, (1 << 63)-1)):
                fields = [i+1, stamp, label, labels[-1-i//2], label*2, previous]
                expected = json.dumps([label, fields], ensure_ascii=True, allow_nan=False,
                                      separators=(',', ':')).encode()
                tag = hmac.digest(key, expected, 'sha256').hex()
                self.assertEqual(replay.check([*fields, tag], i+1, previous), tag)
                previous = tag

    def test_replay_context_cannot_cross_tenants_or_accept_reused_names(self):
        import hmac, secrets
        from cyberengine.store import _AuditReplay, canonical
        key = secrets.token_bytes(32)
        replay = _AuditReplay(key, 'harbor')
        row = [1, 42, 'inventory', 'ingest', 'ref', 'genesis']
        tag = hmac.digest(key, canonical(['harbor',row]).encode(), 'sha256').hex()
        self.assertEqual(replay.check([*row, tag], 1, 'genesis'), tag)
        for pos in (2, 3):
            changed = row.copy()
            changed[pos] += '-changed'
            with self.assertRaises(ValueError):
                replay.check([*changed, tag], 1, 'genesis')
            self.assertEqual(replay.check([*row, tag], 1, 'genesis'), tag)
        with self.assertRaises(ValueError):
            _AuditReplay(key, 'summit').check([*row, tag], 1, 'genesis')

    def test_replay_requires_exact_record_types(self):
        from cyberengine.store import _AuditReplay
        fields = ('harbor', 1, 1, 'actor', 'verb', 'reference', 'genesis')
        for pos in range(len(fields)):
            for bad in (None, True, 1.0, b'1', '1' if pos in (1, 2) else 1):
                with self.subTest(field=pos, value=bad), self.assertRaisesRegex(ValueError, 'audit integrity'):
                    import hmac
                    from cyberengine.store import canonical
                    tenant, *row = (*fields[:pos], bad, *fields[pos+1:])
                    key = bytes(32)
                    # Even a matching tag over a noncanonical type must fail.
                    tag = ('0'*64 if isinstance(bad, bytes) else
                           hmac.digest(key, canonical([tenant,row]).encode(), 'sha256').hex())
                    _AuditReplay(key, tenant).check([*row, tag], 1, 'genesis')

    def test_audit_writer_refuses_ambiguous_storage_types(self):
        from cyberengine.store import audit
        with txn(self.cfg, 'harbor') as db:
            original = verify(db, self.cfg, 'harbor')
            for args in [(None,'verb','ref'), ('actor',1,'ref'), ('actor','verb',b'ref')]:
                with self.assertRaisesRegex(ValueError, 'audit integrity'):
                    audit(db, self.cfg, 'harbor', *args)
            self.assertEqual(verify(db, self.cfg, 'harbor'), original)

    def test_replay_rechecks_each_field_including_the_ingestion_predecessor(self):
        from cyberengine.store import verify_sources
        self.request('inventory','events',dict(events=[base.ev('inventory', str(i)) for i in range(3)]))
        with txn(self.cfg, 'harbor') as db:
            head = verify(db, self.cfg, 'harbor')
            row = db.execute("SELECT seq FROM audit WHERE verb='ingest' ORDER BY seq LIMIT 1 OFFSET 1").fetchone()
            for column, replacement in [('at',1), ('actor','summit-inventory'), ('verb','metrics'),
                                        ('ref','1'*64), ('prev','2'*64), ('tag','α'*64),
                                        ('ref',None), ('tag',None)]:
                with self.subTest(column=column, replacement=replacement):
                    db.execute('SAVEPOINT altered')
                    db.execute(f'UPDATE audit SET {column}=? WHERE seq=?', (replacement, row[0]))
                    for replay in (verify, verify_sources):
                        with self.assertRaisesRegex(ValueError, 'audit integrity'):
                            replay(db, dict(self.cfg, _source_prefixes={}), 'harbor')
                    db.execute('ROLLBACK TO altered')
                    db.execute('RELEASE altered')
            self.assertEqual(verify(db, self.cfg, 'harbor'), head)

    def test_event_witness_preserves_original_json_and_derived_kind(self):
        from cyberengine.store import audit, canonical, digest, insert_event
        stamp = now()
        with txn(self.cfg, 'harbor') as db:
            for i, (source, kind) in enumerate([('inventory','normalized'), ('assessment','assessment_gap'),
                                                ('source"\\\n','kind-α')]):
                event = base.ev('inventory', str(i), at=stamp, principal=None,
                                note={'v':['α', '\x00', 'x"y', 0, None], 'reported':False})
                ref = insert_event(db, source, kind, event, stamp)
                self.assertEqual(ref, digest([source, kind, event, stamp]))
                audit(db, self.cfg, 'harbor', 'unit', 'ingest', ref)
                saved = db.execute('SELECT body,hash FROM event WHERE uid=?', (event['uid'],)).fetchone()
                self.assertEqual(tuple(saved), (canonical(event), digest(event)))
            verify(db, self.cfg, 'harbor')

    def test_missing_ingestion_receipt_still_blocks_replay(self):
        from cyberengine.store import insert_event
        stamp = now()
        with txn(self.cfg, 'harbor') as db:
            event = base.ev('inventory', at=stamp, principal=None)
            insert_event(db, 'inventory', 'inventory', event, stamp)
            with self.assertRaisesRegex(ValueError, 'event integrity'):
                verify(db, self.cfg, 'harbor')
