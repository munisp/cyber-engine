"""Case state and evidence binding in the disposable two-tenant stage."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cyberengine.assessment import cycle
from cyberengine.store import now,snapshot,txn,verify
from tests import test_assessment as base


class AssessmentCaseIntegrity(unittest.TestCase):
    setUpClass=classmethod(base.ScanSuite.setUpClass.__func__)
    tearDownClass=classmethod(base.ScanSuite.tearDownClass.__func__)
    setUp=base.ScanSuite.setUp
    token=base.ScanSuite.token
    request=base.ScanSuite.request
    report=base.ScanSuite.report
    enroll=base.ScanSuite.enroll
    act=base.ScanSuite.act
    status=base.ScanSuite.status
    run_due=base.ScanSuite.run_due
    verified_report=base.ScanSuite.verified_report
    cases=base.ScanSuite.cases

    def test_binding_case_and_review_edits_fail_closed(self):
        self.verified_report()
        changes=[
            'DELETE FROM control_case',
            "UPDATE control_case SET control='wrong'",
            "UPDATE control_case SET asset='db'",
            "UPDATE control_case SET incident='other'",
            "UPDATE control_case SET verdict='fail'",
            "UPDATE control_case SET last_evidence='other'",
            'DELETE FROM incident',
            "UPDATE incident SET state='closed'",
            "UPDATE incident SET title='inventory'",
            "UPDATE incident SET asset='db'",
            "UPDATE incident SET owner='changed'",
            "UPDATE incident SET verifier='other'",
            "UPDATE incident SET ids='[]'",
            'UPDATE incident SET due=due+1',
            'UPDATE incident SET p=p+1',
            'UPDATE incident SET ack=NULL',
            "UPDATE review SET actor='other'",
            'UPDATE review SET seq=seq+50',
            'UPDATE review SET at=at-1',
            "DELETE FROM review WHERE actor='scheduler'",
            "INSERT INTO review(incident,actor,body,at) SELECT id,'owner','{}',1 FROM incident",
        ]
        for sql in changes:
            with self.subTest(change=sql),self.assertRaisesRegex(ValueError,'assessment case integrity'):
                with txn(self.cfg,'harbor') as db:
                    self.assertGreater(db.execute(sql).rowcount,0)
                    verify(db,self.cfg,'harbor')
        self.assertEqual(self.cases()[0]['state'],'verified')

    def test_damaged_case_blocks_renewal_writes_and_snapshot_only_for_its_tenant(self):
        plan,_,row,decide=self.verified_report()
        peer=self.enroll(tenant='summit')
        self.act(plan,'run')
        with txn(self.cfg,'harbor') as db:
            head=verify(db,self.cfg,'harbor')
            db.execute("UPDATE incident SET state='closed'")
        self.request('identity','assessment-grant',code=503)
        self.request('analyst','cases',code=503)
        self.request('analyst','case?id='+row['incident'],code=503)
        self.request('analyst','metrics',code=503)
        self.request('analyst','assessment-overview',code=503)
        self.request('analyst','propose',dict(case=row['incident'],action='ticket',ttl=60),503)
        decide('analyst','reopen',row,503)
        self.report(plan,code=503)
        self.act(plan,'pause',503)
        with self.assertRaisesRegex(ValueError,'assessment case integrity'):
            cycle(self.cfg,'harbor')
        with tempfile.TemporaryDirectory() as folder:
            target=Path(folder)/'snapshot'
            with self.assertRaisesRegex(ValueError,'assessment case integrity'):
                snapshot(self.cfg,'harbor',target)
            self.assertFalse(target.exists())
        self.assertTrue(self.report(peer,t='summit')['accepted'])
        self.assertEqual(cycle(self.cfg,'summit',lambda:now()+5)[0]['result'],'fail')
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE incident SET state='verified'")
            self.assertEqual(verify(db,self.cfg,'harbor'),head)
        # Restoring the signed case does not complete the interrupted run.
        with patch('cyberengine.engine.now',return_value=self.status()['due']+1):
            decide('owner','close',row,409)
        repeated, = cycle(self.cfg,'harbor')
        self.assertEqual(repeated['evidence'],row['evidence'])
        self.assertEqual(decide('owner','close',row)['state'],'closed')

    def test_superseded_closed_case_cannot_be_reopened_or_removed(self):
        plan,at,proof,decide=self.verified_report()
        decide('owner','close',proof)
        self.report(plan,'fail',at+2)
        current,=self.run_due(plan)
        self.assertNotEqual(current['incident'],proof['incident'])
        decide('analyst','reopen',proof,409)
        with self.assertRaisesRegex(ValueError,'assessment case integrity'):
            with txn(self.cfg,'harbor') as db:
                db.execute("DELETE FROM incident WHERE state='closed'")
                verify(db,self.cfg,'harbor')
        self.assertEqual(sorted(row['state'] for row in self.cases()),['closed','open'])

    def test_ack_requires_current_evidence_and_reopen_requires_fresh_review(self):
        plan=self.enroll()
        at=now()-5
        self.report(plan,'fail',at)
        first,=self.run_due(plan)
        self.report(plan,'pass',at+1)
        latest,=self.run_due(plan)
        def step(actor,action,item,code=200):
            return self.request(actor,'decision',dict(action=action,case=item['incident'],
                evidence=item['evidence'],basis='policy'),code)
        step('analyst','ack',first,409)
        step('analyst','ack',latest)
        step('reviewer','verify',latest)
        step('owner','close',latest)
        step('analyst','reopen',first,409)
        step('analyst','reopen',latest)
        step('analyst','ack',latest)
        step('owner','close',latest,403)
        step('reviewer','verify',latest)
        step('owner','close',latest)
        self.assertEqual(self.cases()[0]['state'],'closed')

    def test_failed_case_receipt_rolls_back_worker_and_reviewer(self):
        plan=self.enroll()
        self.report(plan)
        self.act(plan,'run')
        with patch('cyberengine.assessment.record_case_state',side_effect=RuntimeError('stop')):
            with self.assertRaises(RuntimeError):
                cycle(self.cfg,'harbor')
        self.assertEqual(self.status()['generation'],0)
        self.assertEqual(self.cases(),[])
        row,=cycle(self.cfg,'harbor')
        ack=dict(action='ack',case=row['incident'],evidence=row['evidence'],basis='policy')
        with patch('cyberengine.api.record_case_state',side_effect=RuntimeError('stop')):
            self.request('analyst','decision',ack,503)
        self.assertEqual(self.cases()[0]['state'],'open')
        self.assertEqual(self.request('analyst','case?id='+row['incident'])['reviews'],[])
        self.assertEqual(self.request('analyst','decision',ack)['state'],'acknowledged')

    def test_legacy_cases_require_review_before_any_new_receipt(self):
        plan=self.enroll()
        self.report(plan)
        with patch('cyberengine.assessment.record_case_state',return_value=None):
            self.run_due(plan)
        self.request('analyst','cases',code=503)
        self.act(plan,'run',503)
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM audit WHERE verb='assessment_cases'").fetchone()[0],0)
            with self.assertRaisesRegex(ValueError,'assessment case integrity'):
                verify(db,self.cfg,'harbor')

    def test_integrity_stop_prevents_approval_and_dispatch_but_preserves_local_rollback(self):
        plan=self.enroll()
        self.report(plan)
        case=self.run_due(plan)[0]['incident']
        def propose():
            op=self.request('analyst','propose',dict(case=case,action='temporary_gate',ttl=60))
            return dict(action_id=op['id'],scope=op['scope'])
        active,approved,pending=propose(),propose(),propose()
        for op in (active,approved):
            self.request('owner','vote',dict(op,decision='approve'))
        self.request('worker','dispatch',active)
        check='policy-test?asset=app&category=restricted'
        self.assertFalse(self.request('reviewer',check)['allow'])
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE incident SET owner='different'")
        self.request('owner','vote',dict(pending,decision='approve'),503)
        self.request('worker','dispatch',approved,503)
        self.request('analyst','vote',dict(active,decision='rollback'),403)
        self.request('owner','vote',dict(active,decision='rollback'))
        self.assertTrue(self.request('reviewer',check)['allow'])
        self.request('analyst','cases',code=503)
        with txn(self.cfg,'harbor',False) as db:
            states=dict(db.execute('SELECT id,state FROM operation'))
            self.assertEqual([states[op['action_id']] for op in (active,approved,pending)],
                             ['rolled_back','approved','pending'])
            self.assertEqual(db.execute('SELECT count(*) FROM receipt').fetchone()[0],1)
