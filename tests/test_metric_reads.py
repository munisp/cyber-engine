"""Tenant read isolation and atomic per-caller audit receipts."""
from concurrent.futures import ThreadPoolExecutor
from threading import Event
import time
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from cyberengine.metric_reads import MetricReads
from cyberengine.store import audit, digest, now, txn, verify
from tests import test_service as base


class MetricReadTests(unittest.TestCase):
    setUpClass=classmethod(base.Platform.setUpClass.__func__)
    tearDownClass=classmethod(base.Platform.tearDownClass.__func__)
    setUp=base.Platform.setUp
    token=base.Platform.token
    request=base.Platform.request
    emit=base.Platform.emit

    def entries(self):
        with txn(self.cfg,'harbor',False) as db:
            verify(db,self.cfg,'harbor')
            return list(map(tuple,db.execute(
                "SELECT actor,ref,tag FROM audit WHERE verb='metrics' ORDER BY seq")))

    def overlap(self,readers,before_release=lambda:None):
        # Hold the first caller before opening its transaction so all followers
        # are present for the next group. No time-based grouping assumption.
        queued=MetricReads(self.cfg,'harbor')
        original=queued._read
        entered,release=Event(),Event()
        sizes=[]
        def counted(group):
            sizes.append(len(group))
            if len(sizes)==1:
                entered.set()
                if not release.wait(10):
                    raise TimeoutError()
            return original(group)
        queued._read=counted
        def submit(n,fields):
            fields=fields.copy()
            role=fields.pop('role','analyst')
            token=dict(tenant='harbor',exp=now()+60,jti=str(n))|fields
            try:
                return queued.read('harbor-'+role,role,token,dict(offset=str(n)))
            except HTTPException as exc:
                return exc.status_code
        with ThreadPoolExecutor(max_workers=len(readers)+1) as pool:
            first=pool.submit(submit,0,{})
            try:
                self.assertTrue(entered.wait(5))
                rest=[pool.submit(submit,n,r) for n,r in enumerate(readers,1)]
                until=time.monotonic()+5
                while True:
                    with queued.ready:
                        if len(queued.waiting)==len(readers)+1:
                            break
                    self.assertLess(time.monotonic(),until)
                    time.sleep(.005)
                before_release()
            finally:
                release.set()
            answers=[f.result(timeout=10) for f in [first,*rest]]
        self.assertFalse(queued.waiting)
        return answers,sizes

    def test_overlapping_reads_are_bounded_and_individually_witnessed(self):
        with patch('cyberengine.metric_reads.verify',wraps=verify) as checked:
            replies,sizes=self.overlap([{}]*19)
            self.assertEqual(checked.call_count,3)
        self.assertEqual(sizes,[1,16,3])
        entries=self.entries()
        self.assertEqual(len(entries),20)
        self.assertEqual(len({r['audit_tag'] for r in replies}),20)
        for n,result in enumerate(replies):
            self.assertEqual(result['tenant'],'harbor')
            ref=digest([dict(offset=str(n)),None,result['data']])
            self.assertIn(('harbor-analyst',ref,result['audit_tag']),entries)

    def test_mixed_roles_receive_only_their_own_receipt(self):
        roles=['analyst','owner','reviewer','custodian','admin']
        results,sizes=self.overlap([dict(role=r) for r in roles[1:]])
        self.assertEqual(sizes,[1,4])
        expected=[]
        for n,(role,answer) in enumerate(zip(roles,results,strict=True)):
            ref=digest([dict(offset=str(n)),None,answer['data']])
            expected.append(('harbor-'+role,ref,answer['audit_tag']))
        self.assertCountEqual(self.entries(),expected)
        self.assertEqual(len({r[2] for r in expected}),5)

    def test_logout_expiry_and_wrong_tenant_deny_only_the_affected_callers(self):
        def logout():
            with txn(self.cfg,'harbor') as db:
                db.execute("INSERT INTO revoked VALUES('withdrawn',?)",(now()+60,))
        replies,sizes=self.overlap([dict(jti='withdrawn'),dict(exp=now()-1),dict(tenant='summit'),{}],logout)
        self.assertEqual(sizes,[1,4])
        self.assertEqual(replies[1:4],[401,401,401])
        self.assertEqual({r[2] for r in self.entries()},{replies[0]['audit_tag'],replies[-1]['audit_tag']})

    def test_changed_role_in_queue_is_not_grandfathered(self):
        def change():
            self.scope['access']['harbor-analyst']['role']='collector'
        replies,_=self.overlap([{},{}],change)
        self.assertEqual(replies,[403]*3)
        self.assertEqual(self.entries(),[])

    def test_commit_failure_never_returns_an_unwitnessed_read(self):
        count=0
        def interrupt(*args):
            nonlocal count
            count+=1
            if count==3:
                raise RuntimeError('interrupted')
            return audit(*args)
        with patch('cyberengine.metric_reads.audit',side_effect=interrupt):
            replies,sizes=self.overlap([{}]*4)
        self.assertEqual(sizes,[1,4])
        self.assertEqual(replies[1:],[503]*4)
        self.assertEqual([e[2] for e in self.entries()],[replies[0]['audit_tag']])
        self.request('analyst','metrics')
        self.assertEqual(len(self.entries()),2)

    def test_new_transaction_detects_interior_audit_edit_without_head_change(self):
        self.emit(base.ev('inventory'))
        self.assertEqual(self.request('analyst','metrics')['events'],1)
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE audit SET actor='edited' WHERE seq=1")
        self.request('analyst','metrics',code=503)
        self.assertEqual(self.request('analyst','metrics',t='summit')['events'],0)
