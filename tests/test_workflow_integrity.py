"""Isolated receipt, authority and rollback controls."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cyberengine.store import now, recover, snapshot, txn, verify
from tests import test_service as base


class WorkflowIntegrity(unittest.TestCase):
    setUpClass=classmethod(base.Platform.setUpClass.__func__)
    tearDownClass=classmethod(base.Platform.tearDownClass.__func__)
    setUp=base.Platform.setUp
    token=base.Platform.token
    request=base.Platform.request
    cases=base.Platform.cases
    emit=base.Platform.emit
    prep=base.Platform.prep
    ref=base.Platform.ref
    approval=base.Platform.approval

    def test_unsigned_approval_cannot_reach_local_effect_or_backup(self):
        op=self.prep()
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE operation SET state='approved',approver='harbor-owner'")
        self.request('worker','dispatch',self.ref(op),503)
        self.request('owner','vote',dict(self.ref(op),decision='rollback'),503)
        self.request('owner','operations',code=503)
        self.assertEqual(self.request('owner','operations',t='summit'),[])
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'backup'
            with self.assertRaisesRegex(ValueError,'workflow integrity'):
                snapshot(self.cfg,'harbor',path)
            self.assertFalse(path.exists())
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM receipt').fetchone()[0],0)

    def test_all_workflow_columns_and_receipt_removal_are_checked(self):
        op=self.prep()
        self.approval(op)
        self.request('worker','dispatch',self.ref(op))
        for table in ('operation','receipt'):
            with txn(self.cfg,'harbor',False) as db:
                names=[row[1] for row in db.execute('PRAGMA table_info('+table+')')]
            for column in names+[None]:
                with self.subTest(table=table,column=column),self.assertRaisesRegex(ValueError,'workflow integrity'):
                    with txn(self.cfg,'harbor') as db:
                        sql=f"UPDATE {table} SET {column}='changed'" if column else f'DELETE FROM {table}'
                        self.assertEqual(db.execute(sql).rowcount,1)
                        verify(db,self.cfg,'harbor')
        self.assertTrue(self.request('worker','dispatch',self.ref(op))['reconciled'])

    def test_rollback_receipt_cannot_be_reactivated(self):
        op=self.prep()
        self.approval(op)
        self.request('worker','dispatch',self.ref(op))
        self.request('owner','vote',dict(self.ref(op),decision='rollback'))
        path='policy-test?asset=app&category=restricted'
        self.assertTrue(self.request('reviewer',path)['allow'])
        with txn(self.cfg,'harbor') as db:
            db.execute('UPDATE receipt SET until=?',(now()+60,))
        self.request('reviewer',path,code=503)
        self.request('worker','dispatch',self.ref(op),503)

    def test_approval_does_not_transfer_to_another_asset(self):
        op=self.prep()
        self.approval(op)
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE incident SET asset='web' WHERE id=?",(op['incident'],))
        self.request('worker','dispatch',self.ref(op),409)
        self.request('owner','vote',dict(self.ref(op),decision='rollback'))

    def test_requester_expiry_prevents_approval(self):
        at=now()
        self.scope['access']['harbor-analyst']['until']=at+20
        op=self.prep()
        with patch('cyberengine.workflow.now',return_value=at+21):
            self.request('owner','vote',dict(self.ref(op),decision='approve'),403)
        self.assertEqual(self.request('owner','operations')[0]['state'],'pending')

    def test_owner_expiry_while_waiting_for_policy_prevents_effect(self):
        at=now()
        self.scope['access']['harbor-owner']['until']=at+20
        op=self.prep()
        self.approval(op)
        with patch('cyberengine.workflow.now',side_effect=[at,at,at+20]):
            self.request('worker','dispatch',self.ref(op),403)
        with txn(self.cfg,'harbor',False) as db:
            verify(db,self.cfg,'harbor')
            self.assertEqual(db.execute('SELECT count(*) FROM receipt').fetchone()[0],0)

    def test_interruption_before_receipt_is_atomic_and_restore_keeps_scope(self):
        op=self.prep()
        with patch('cyberengine.api.record_workflow',side_effect=RuntimeError('interrupted')):
            self.request('owner','vote',dict(self.ref(op),decision='approve'),503)
        self.assertEqual(self.request('owner','operations')[0]['state'],'pending')
        self.approval(op)
        with patch('cyberengine.workflow.record_workflow',side_effect=RuntimeError('interrupted')):
            self.request('worker','dispatch',self.ref(op),503)
        self.assertFalse(self.request('worker','dispatch',self.ref(op))['reconciled'])
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'backup'
            head=snapshot(self.cfg,'harbor',path)
            result=recover(self.cfg,'harbor',path,head,Path(folder)/'copy')
            self.assertEqual((result['operation'],result['receipt'],result['pending_reconciliation']),(1,1,0))

    def test_unwitnessed_legacy_workflow_is_never_resealed(self):
        with patch('cyberengine.api.record_workflow',return_value=None):
            op=self.prep()
        self.request('owner','vote',dict(self.ref(op),decision='approve'),503)
        self.request('reviewer','policy-test?asset=app&category=normal',code=503)
        with txn(self.cfg,'harbor',False) as db:
            self.assertIsNone(db.execute("SELECT 1 FROM audit WHERE verb='workflow_state'").fetchone())
