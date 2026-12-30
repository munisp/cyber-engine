"""Synthetic plan state transitions, rollback and fault isolation."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cyberengine.assessment import cycle,policy_key
from cyberengine.store import canonical,digest,now,snapshot,txn,verify
from tests import test_assessment as base


class PlanIntegrity(unittest.TestCase):
    setUpClass=classmethod(base.ScanSuite.setUpClass.__func__)
    tearDownClass=classmethod(base.ScanSuite.tearDownClass.__func__)
    setUp=base.ScanSuite.setUp
    token=base.ScanSuite.token
    request=base.ScanSuite.request
    report=base.ScanSuite.report
    enroll=base.ScanSuite.enroll
    act=base.ScanSuite.act
    status=base.ScanSuite.status

    def records(self):
        with txn(self.cfg,'harbor',False) as db:
            return list(map(tuple,db.execute("SELECT actor,ref FROM audit WHERE verb='plan_state' ORDER BY seq")))

    def test_paused_plan_cannot_be_enabled_by_a_storage_edit(self):
        a=self.enroll()
        self.act(a,'pause')
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE plan SET state='active',due=0")
        self.request('identity','assessment-grant',code=503)
        self.report(a,code=503)
        self.act(a,'run',503)
        self.act(a,'revoke',503)
        for op in ('assessment-metrics','assessment-status','assessment-overview','assessment-history'):
            self.request('analyst',op,code=503)
        with self.assertRaisesRegex(ValueError,'assessment plan integrity'):
            cycle(self.cfg,'harbor')
        self.assertEqual(self.status('summit')['state'],'disabled')
        self.assertEqual(len(self.records()),2)

    def test_revoked_register_cannot_be_removed_to_grant_fresh_authority(self):
        a=self.enroll()
        self.act(a,'revoke')
        with txn(self.cfg,'harbor') as db:
            db.execute('DELETE FROM plan')
        self.enroll(code=503)
        self.request('custodian','audit',code=503)
        with tempfile.TemporaryDirectory() as d:
            dst=Path(d)/'private.backup'
            with self.assertRaisesRegex(ValueError,'assessment plan integrity'):
                snapshot(self.cfg,'harbor',dst)
            self.assertFalse(dst.exists())

    def test_all_columns_and_historical_plans_are_protected(self):
        retired=self.enroll()
        self.act(retired,'revoke')
        active=self.enroll()
        for field,value in dict(id=digest('other'),actor='other',scope_hash=digest('other'),
                                started=1,expires=now()+9000,cadence=5,due=0,state='paused',
                                targets='[]',generation=900).items():
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'assessment plan integrity'):
                with txn(self.cfg,'harbor') as db:
                    db.execute('UPDATE plan SET '+field+'=? WHERE id=?',(value,active))
                    verify(db,self.cfg,'harbor')
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE plan SET state='expired' WHERE id=?",(retired,))
        self.request('identity','assessment-grant',code=503)

    def test_recomputed_local_policy_digest_cannot_expand_targets(self):
        a=self.enroll()
        with txn(self.cfg,'harbor') as db:
            p=dict(db.execute('SELECT * FROM plan').fetchone())
            targets=canonical([['access-policy','app'],['host-configuration','app']])
            changed=digest([policy_key(self.scope),p['actor'],a,targets,p['started'],p['expires'],p['cadence']])
            db.execute('UPDATE plan SET scope_hash=?,targets=?',(changed,targets))
        self.request('runtime','assessment-grant',code=503)
        self.act(a,'run',503)

    def test_unwitnessed_legacy_plan_is_never_sealed_on_first_use(self):
        with txn(self.cfg,'harbor') as db:
            db.execute("INSERT INTO plan VALUES(?,?,?,?,?,?,?,'active',?,0)",
                       (digest('legacy'),'harbor-owner',digest('test'),now(),now()+90,60,now(),'[]'))
        self.request('identity','assessment-grant',code=503)
        self.enroll(code=503)
        self.assertEqual(self.records(),[])

    def test_unknown_projection_without_any_report_receipt_is_rejected(self):
        a=self.enroll()
        with txn(self.cfg,'harbor') as db:
            db.execute("INSERT INTO report VALUES(?,'access-policy','app',?,'pass',?,NULL)",
                       (a,now(),digest('unapproved')))
        self.request('identity','assessment-grant',code=503)
        self.report(a,code=503)
        with self.assertRaisesRegex(ValueError,'report projection integrity'):
            cycle(self.cfg,'harbor',lambda:now()+61)

    def test_report_with_ambiguous_stored_body_cannot_replace_evidence(self):
        a=self.enroll()
        self.report(a)
        with txn(self.cfg,'harbor') as db:
            body=db.execute('SELECT body FROM report_history').fetchone()[0]
            altered='{"result":"pass",'+body[1:]
            self.assertEqual(json.loads(body),json.loads(altered))
            db.execute('UPDATE report_history SET body=?',(altered,))
        self.request('analyst','assessment-history',code=503)
        self.act(a,'run',503)

    def test_duplicate_does_not_advance_plan_and_expiry_is_recorded(self):
        a=self.enroll()
        at=now()-2
        self.report(a,at=at)
        before=self.records()
        self.assertTrue(self.report(a,at=at)['duplicate'])
        self.assertEqual(self.records(),before)
        self.act(a,'run')
        self.assertEqual(cycle(self.cfg,'harbor')[0]['result'],'fail')
        self.assertEqual(self.status()['generation'],1)
        cycle(self.cfg,'harbor',lambda:now()+1300)
        self.assertEqual(self.status()['state'],'expired')
        self.assertEqual([r[0] for r in self.records()],
                         ['harbor-owner','harbor-identity','harbor-owner','scheduler','scheduler'])
        self.assertNotEqual(self.enroll(),a)
        self.request('custodian','audit')

    def test_failed_state_receipt_rolls_back_enrollment_report_and_run(self):
        with patch('cyberengine.api.record_plans',side_effect=RuntimeError('interruption')):
            self.enroll(code=503)
        self.assertEqual(self.status()['state'],'disabled')
        a=self.enroll()
        with patch('cyberengine.api.record_plans',side_effect=RuntimeError('interruption')):
            self.report(a,code=503)
            self.act(a,'pause',503)
        self.assertEqual(self.status()['state'],'active')
        self.assertTrue(self.report(a)['accepted'])
        self.act(a,'run')
        with patch('cyberengine.assessment.record_plans',side_effect=RuntimeError('interruption')):
            with self.assertRaises(RuntimeError):
                cycle(self.cfg,'harbor')
        self.assertEqual(self.status()['generation'],0)
        self.assertEqual(self.request('analyst','cases'),[])
        self.assertEqual(cycle(self.cfg,'harbor')[0]['result'],'fail')
        self.assertEqual(self.status()['generation'],1)

    def interrupted_generation(self, change):
        from fastapi import HTTPException
        from cyberengine import assessment
        from copy import deepcopy
        enrollment = self.enroll()
        self.report(enrollment)
        self.act(enrollment, 'run')
        cfg = deepcopy(self.cfg)
        start = now()
        finished = start
        with txn(cfg, 'harbor', False) as db:
            head = verify(db, cfg, 'harbor')
            expires = assessment.current(db)['expires']

        def at_last_receipt(*args):
            nonlocal finished
            assessment_writer(*args)
            finished = change(cfg, start, expires)

        assessment_writer = assessment.record_plans
        with patch.object(assessment, 'record_plans', side_effect=at_last_receipt) as hook:
            with self.assertRaises(HTTPException) as rejected:
                cycle(cfg, 'harbor', lambda: finished)
            self.assertEqual(rejected.exception.status_code, 409)
            hook.assert_called_once()
        with txn(self.cfg, 'harbor', False) as db:
            self.assertEqual(verify(db, self.cfg, 'harbor'), head)
            self.assertEqual(assessment.current(db)['generation'], 0)
            self.assertEqual(db.execute('SELECT count(*) FROM assessment').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT count(*) FROM event').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT count(*) FROM incident').fetchone()[0], 0)
            self.assertIsNotNone(db.execute('SELECT pending_failure FROM report').fetchone()[0])
        return cfg, start, finished

    def test_expiry_after_final_plan_receipt_preserves_pending_evidence(self):
        cfg, _, finished = self.interrupted_generation(lambda cfg, start, end: end)
        self.assertIsNone(cycle(cfg, 'harbor', lambda: finished))
        self.assertEqual(self.status()['state'], 'expired')

    def test_replaced_scope_after_last_receipt_cannot_commit_cases(self):
        def replace(cfg, start, end):
            scope = cfg['tenants']['harbor']
            cfg['tenants']['harbor'] = dict(scope, assets={})
            return start
        cfg, _, finished = self.interrupted_generation(replace)
        self.assertIsNone(cycle(cfg, 'harbor', lambda: finished))
        self.assertEqual(self.status()['state'], 'scope_changed')

    def test_owner_loss_after_last_receipt_blocks_publication(self):
        def withdraw(cfg, start, end):
            del cfg['tenants']['harbor']['access']['harbor-owner']
            return start
        cfg, _, finished = self.interrupted_generation(withdraw)
        self.assertIsNone(cycle(cfg, 'harbor', lambda: finished))
        self.assertEqual(self.status()['state'], 'authorization_lost')

    def test_backward_finish_time_rolls_back_then_allows_one_due_run(self):
        cfg, start, _ = self.interrupted_generation(lambda cfg, start, end: start-1)
        self.assertEqual(cycle(cfg, 'harbor', lambda: start)[0]['result'], 'fail')
        self.assertIsNone(cycle(cfg, 'harbor', lambda: start))
        self.assertEqual(self.status()['generation'], 1)
