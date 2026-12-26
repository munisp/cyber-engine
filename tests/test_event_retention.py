"""Account for every passive event, including events outside investigations."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cyberengine.store import audit, digest, now, recover, snapshot, txn, verify
from tests import test_service as base


class EventRetention(unittest.TestCase):
    setUpClass = classmethod(base.Platform.setUpClass.__func__)
    tearDownClass = classmethod(base.Platform.tearDownClass.__func__)
    setUp = base.Platform.setUp
    token = base.Platform.token
    request = base.Platform.request
    emit = base.Platform.emit

    def expire(self, code=200, tenant='harbor'):
        return self.request('custodian','expire',dict(enabled=True),code,t=tenant)

    def hold(self, value, code=200):
        return self.request('custodian','hold',dict(enabled=value),code)

    def test_missing_unreferenced_event_stops_retention_and_backup(self):
        self.emit(base.ev('inventory'))
        self.emit(base.ev('inventory','other'))
        with txn(self.cfg,'harbor') as db:
            db.execute('DELETE FROM event WHERE uid=?',(digest('other'),))
        self.request('custodian','audit',code=503)
        self.expire(503)
        self.hold(False,503)
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/'backup'
            with self.assertRaisesRegex(ValueError,'missing unretired'):
                snapshot(self.cfg,'harbor',path)
            self.assertFalse(path.exists())
        self.assertEqual(self.expire(tenant='summit')['pruned'],0)

    def test_receipts_bind_retirement_and_survive_quarantine(self):
        for batch in range(2):
            events=[base.ev('inventory',str(batch*150+i)) for i in range(150)]
            self.request('inventory','events',dict(events=events))
        self.emit(base.ev('process_alert','case'))
        with txn(self.cfg,'harbor',False) as db:
            saved=tuple(db.execute('SELECT * FROM event WHERE uid=?',(digest('1'),)).fetchone())
            refs={r[0] for r in db.execute("SELECT ref FROM audit WHERE verb='ingest' ORDER BY seq LIMIT 300")}
        with patch('cyberengine.api.retention_cutoff',return_value=now()+1):
            self.assertEqual(self.expire(),dict(pruned=300,retained_case_evidence=True))
            self.assertEqual(self.expire()['pruned'],0)
        with txn(self.cfg,'harbor',False) as db:
            retired=db.execute("SELECT ref FROM audit WHERE verb='retire_event'").fetchall()
            self.assertEqual(len(retired),300)
            self.assertEqual({r[0] for r in retired},refs)
            self.assertEqual(db.execute('SELECT uid FROM event').fetchone()[0],digest('case'))
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/'backup'
            head=snapshot(self.cfg,'harbor',path)
            self.assertEqual(recover(self.cfg,'harbor',path,head,Path(root)/'restore')['event'],1)
        with txn(self.cfg,'harbor') as db:
            db.execute('INSERT INTO event VALUES(?,?,?,?,?,?,?,?,?)',saved)
        self.request('custodian','audit',code=503)

    def test_release_state_cannot_be_invented_or_removed(self):
        self.hold(True)
        for sql in ("DELETE FROM flags WHERE k='hold'", "UPDATE flags SET v=0 WHERE k='hold'"):
            with txn(self.cfg,'harbor') as db:
                db.execute(sql)
            self.expire(503)
            self.hold(False,503)
            with txn(self.cfg,'harbor') as db:
                db.execute("INSERT OR REPLACE INTO flags VALUES('hold',1)")
        self.expire(409)
        self.hold(False)
        self.assertEqual(self.expire()['pruned'],0)
        with txn(self.cfg,'harbor') as db:
            db.execute("DELETE FROM flags WHERE k='hold'")
        self.expire(503)

    def test_cutoff_boundary_and_secondary_review_reference(self):
        self.emit(base.ev('process_alert','alert'))
        self.emit(base.ev('inventory','linked'))
        self.emit(base.ev('inventory','free'))
        case=self.request('analyst','cases')[0]
        self.request('analyst','decision',dict(case=case['id'],action='ack',evidence=digest('linked'),basis='runtime'))
        with txn(self.cfg,'harbor',False) as db:
            at=db.execute('SELECT received FROM event WHERE uid=?',(digest('free'),)).fetchone()[0]
        with patch('cyberengine.api.retention_cutoff',return_value=at):
            self.assertEqual(self.expire()['pruned'],0)
        with patch('cyberengine.api.retention_cutoff',return_value=now()+1):
            self.assertEqual(self.expire()['pruned'],1)
        self.assertEqual({e['uid'] for e in self.request('analyst','timeline')},
                         {digest('alert'),digest('linked')})

    def test_retirement_and_summary_must_commit_together(self):
        self.emit(base.ev('inventory'))
        def interrupt(db,cfg,tenant,actor,verb,ref):
            if verb=='expire':
                raise RuntimeError('interrupted before receipt')
            return audit(db,cfg,tenant,actor,verb,ref)
        with patch('cyberengine.api.retention_cutoff',return_value=now()+1),patch('cyberengine.api.audit',interrupt):
            self.expire(503)
        with txn(self.cfg,'harbor',False) as db:
            verify(db,self.cfg,'harbor')
            self.assertEqual(db.execute('SELECT count(*) FROM event').fetchone()[0],1)
            self.assertEqual(db.execute("SELECT count(*) FROM audit WHERE verb='retire_event'").fetchone()[0],0)

    def test_incomplete_or_reassigned_receipts_do_not_authorize_deletion(self):
        self.emit(base.ev('inventory'))
        for mode in ('missing','actor','count','duplicate','unknown','legacy'):
            with self.subTest(mode=mode),self.assertRaisesRegex(ValueError,'retirement|retention'):
                with txn(self.cfg,'harbor') as db:
                    ref=db.execute("SELECT ref FROM audit WHERE verb='ingest'").fetchone()[0]
                    db.execute('DELETE FROM event')
                    if mode!='legacy':
                        for _ in range(2 if mode=='duplicate' else 1):
                            audit(db,self.cfg,'harbor','custodian','retire_event',
                                  digest('other') if mode=='unknown' else ref)
                    if mode!='missing':
                        reply=dict(pruned=2 if mode=='count' else 1,retained_case_evidence=True)
                        audit(db,self.cfg,'harbor','peer' if mode=='actor' else 'custodian',
                              'expire',digest([{},dict(enabled=True),reply]))
                    verify(db,self.cfg,'harbor')

    def test_retention_requires_unambiguous_request_and_valid_period(self):
        for route in ('hold','expire'):
            self.request('analyst',route,dict(enabled=True),403)
            self.request('custodian',route+'?offset=0',dict(enabled=True),422)
        for days in (False,0,-1,1.5):
            self.scope['retention_days']=days
            self.expire(409)

    def test_recovered_report_requires_duplicate_receipt_and_both_withdrawals(self):
        import json
        from types import SimpleNamespace
        from scripts.providers import check_retired_copy, recovery_drill
        from tests.test_assessment import ScanSuite
        plan=ScanSuite.enroll(self)
        stamp=now()-1
        ScanSuite.report(self,plan,at=stamp)
        ScanSuite.report(self,plan,at=stamp)
        from cyberengine.assessment import cycle
        ScanSuite.act(self,plan,'run')
        self.assertEqual(cycle(self.cfg,'harbor')[0]['result'],'fail')
        ScanSuite.act(self,plan,'revoke')
        replacement=ScanSuite.enroll(self)
        ScanSuite.act(self,replacement,'revoke')
        plans=[plan,replacement]
        with txn(self.cfg,'harbor',False) as db:
            report=json.loads(db.execute('SELECT body FROM report_history').fetchone()[0])
            first,second=[r[0] for r in db.execute(
                "SELECT tag FROM audit WHERE verb='assessment-report' ORDER BY seq")]
            head=verify(db,self.cfg,'harbor')
            check_retired_copy(db,self.cfg,head,plans,report,second)
            for change in (dict(head=first),dict(tag=first),dict(plans=plans[::-1]),
                           dict(plans=[plan,plan]),dict(plans=[plan,digest('fake')]),
                           dict(report=report|dict(result='pass'))):
                args=dict(head=head,tag=second,report=report,plans=plans)|change
                with self.subTest(change=list(change)),self.assertRaises(RuntimeError):
                    check_retired_copy(db,self.cfg,**args)
        with tempfile.TemporaryDirectory() as root:
            summary=recovery_drill(SimpleNamespace(path=self.path,root=Path(root)),plans,report,second)
            self.assertEqual(summary,dict(history_rows=1,withdrawals=2,duplicate_linked=True,
                             evaluated='fail',case_checked=True,wrong_tenant='denied',
                             rejected=['receipt','reactivation','case']))

    def test_delivered_but_unevaluated_record_cannot_prove_recovery(self):
        import json
        from scripts.providers import check_retired_copy
        from tests.test_assessment import ScanSuite
        plan=ScanSuite.enroll(self)
        stamp=now()-4
        for _ in range(2):
            ScanSuite.report(self,plan,'unknown',stamp)
        ScanSuite.act(self,plan,'revoke')
        replacement=ScanSuite.enroll(self)
        ScanSuite.act(self,replacement,'revoke')
        with txn(self.cfg,'harbor',False) as db:
            report=json.loads(db.execute('SELECT body FROM report_history').fetchone()[0])
            tag=db.execute("SELECT tag FROM audit WHERE verb='assessment-report' ORDER BY seq DESC LIMIT 1").fetchone()[0]
            head=verify(db,self.cfg,'harbor')
            with self.assertRaisesRegex(RuntimeError,'missing restored evaluation'):
                check_retired_copy(db,self.cfg,head,[plan,replacement],report,tag)

    def test_collection_delay_does_not_shorten_the_retention_period(self):
        self.scope['retention_days']=1
        self.emit(base.ev('inventory','late',at=now()-3*86400))
        self.assertEqual(self.expire()['pruned'],0)
        self.assertEqual(len(self.request('analyst','timeline')),1)

    def test_identical_ids_and_expiry_are_isolated_by_tenant(self):
        event=base.ev('inventory','same')
        for tenant in ('harbor','summit'):
            self.emit(event,t=tenant)
        self.hold(True)
        with patch('cyberengine.api.retention_cutoff',return_value=now()+1):
            self.expire(409)
            self.assertEqual(self.expire(tenant='summit')['pruned'],1)
            self.request('custodian','hold',dict(enabled=False),403,token=self.token('custodian','summit'))
            self.expire(409)
            self.assertEqual(len(self.request('analyst','timeline')),1)
            self.hold(False)
            self.assertEqual(self.expire()['pruned'],1)
        for tenant in ('harbor','summit'):
            self.assertEqual(self.request('analyst','timeline',t=tenant),[])
            self.assertIn('head',self.request('custodian','audit',t=tenant))

    def test_corrupt_final_summary_rolls_back_without_a_partial_retirement(self):
        self.emit(base.ev('inventory'))
        def corrupt(db,cfg,tenant,actor,verb,ref):
            return audit(db,cfg,tenant,actor,verb,digest('wrong') if verb=='expire' else ref)
        with patch('cyberengine.api.retention_cutoff',return_value=now()+1),patch('cyberengine.api.audit',corrupt):
            self.expire(503)
        self.assertEqual(len(self.request('analyst','timeline')),1)
        self.assertIn('head',self.request('custodian','audit'))
