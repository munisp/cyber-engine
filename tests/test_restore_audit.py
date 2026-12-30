"""Independent synthetic API records for the offline Velero audit reviewer."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import UUID

import httpx

from scripts.restore_audit import Audit, capture, reconcile


class RestoreAuditTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.audit = Audit(self.root)
        self.serial = 0
        self.files = []
        self.boot()
        self.pair('default')
        self.pair('control')
        self.boot()
        self.pair('default')
        self.pair('control')
        for _ in range(9):
            self.event('control',cli=True)
        self.audit.record('control','partial',[
            self.event('control','backups',403),self.event('control'),
            self.event('control','backups',403)])
        self.withdraw('control')
        self.boot()
        self.withdraw('control')
        self.pair('default')
        self.audit.record('default','interrupted',self.prefix('default'))
        self.boot()
        self.withdraw('control')
        self.pair('default')
        self.withdraw('default')
        self.boots = self.audit.boots

    def boot(self):
        self.audit.flags()
        self.files.append([])

    def event(self,ns,resource='restores',code=200,*,cli=False,other=False,peer=False):
        self.serial+=1
        uid = str(UUID(int=self.serial))
        actor = 'reader' if ns=='default' else 'peer'
        if peer:
            ns = 'control' if ns=='default' else 'default'
        name = 'review' if resource=='restores' else 'synthetic-backup'
        if other:
            name = 'other'
        self.files[-1].append(dict(
            kind='Event',apiVersion='audit.k8s.io/v1',level='Metadata',stage='ResponseComplete',
            auditID=uid,verb='get',user=dict(username=actor),
            userAgent='velero/v1.19.0 (linux/amd64)' if cli else 'python-httpx/0.28.1',
            objectRef=dict(apiGroup='velero.io',apiVersion='v1',resource=resource,namespace=ns,name=name),
            requestURI=f'/apis/velero.io/v1/namespaces/{ns}/{resource}/{name}',
            requestReceivedTimestamp='2026-01-01T12:00:00Z',stageTimestamp='2026-01-01T12:00:01Z',
            responseStatus=dict(code=code)))
        return uid

    def withdraw(self,ns):
        self.audit.record(ns,'withdrawn',[self.event(ns,code=403),self.event(ns,'backups',403)])

    def prefix(self,ns):
        first = self.event(ns,'backups')
        self.event(ns,cli=True)
        return [first,self.event(ns,'backups')]

    def pair(self,ns):
        tags = []
        for resource in ('restores','backups'):
            tags.append(self.event(ns,resource,403,other=True))
            tags.append(self.event(ns,resource,403,peer=True))
        tags.extend(self.prefix(ns))
        tags.extend([self.event(ns),self.event(ns,'backups')])
        self.audit.record(ns,'pair',tags)

    def save(self):
        for (path,_),rows in zip(self.boots,self.files,strict=True):
            path.write_text(''.join(json.dumps(row)+'\n' for row in rows))

    def test_summary_separates_completed_reads_from_interrupted_read(self):
        self.save()
        self.assertEqual(reconcile(self.boots),dict(
            level='Metadata',boots=4,cli_reads=16,matched_pairs=6,bracketed_cli_reads=6,
            metadata_reads=24,scope_denials=24,partial_denials=2,retained_restore=1,
            withdrawal_denials=8,interrupted_prefixes=1,prefix_reads=3))

    def test_receipt_must_be_unique_on_wire(self):
        for values in ([],['one','two']):
            response = httpx.Response(200,headers=[('Audit-ID',v) for v in values])
            with self.assertRaises(ValueError):
                capture(response,[])

    def test_denials_cannot_be_replaced_by_another_actor_or_positive(self):
        for row in [self.files[0][1],self.files[1][-5],self.files[3][-1]]:
            for patch in [dict(responseStatus=dict(code=200)),dict(user=dict(username='initializer')),
                          dict(responseStatus=dict(code=403.0))]:
                with self.subTest(patch=patch):
                    before = row.copy()
                    row.update(patch)
                    self.save()
                    with self.assertRaises((ValueError,RuntimeError)):
                        reconcile(self.boots)
                    row.update(before)

    def test_cli_identity_and_request_must_match_the_surrounding_backup_reads(self):
        rows = self.files[0]
        original = rows[5]
        for patch in [dict(userAgent='python-httpx/0.28.1'),dict(user=dict(username='peer')),
                      dict(requestURI=original['requestURI']+'?watch=true'),dict(verb='list'),
                      dict(objectRef=original['objectRef']|dict(subresource='status')),
                      dict(level='Request'),dict(stage='RequestReceived'),dict(responseObject={}),
                      dict(impersonatedUser={}),dict(requestObject={})]:
            with self.subTest(fields=list(patch)):
                rows[5] = original|patch
                self.save()
                with self.assertRaises((ValueError,RuntimeError)):
                    reconcile(self.boots)

    def test_swapped_http_ids_and_cross_boot_reuse_rejected(self):
        rows = self.files[0]
        a,b = rows[4],rows[6]
        a['auditID'],b['auditID'] = b['auditID'],a['auditID']
        self.save()
        with self.assertRaisesRegex(RuntimeError,'ID mismatch'):
            reconcile(self.boots)
        self.files[1][5]['auditID'] = rows[5]['auditID']
        a['auditID'],b['auditID'] = b['auditID'],a['auditID']
        self.save()
        with self.assertRaises(ValueError):
            reconcile(self.boots)

    def test_shutdown_prefix_cannot_lose_or_gain_a_confirmation(self):
        rows = self.files[2]
        self.save()
        path = self.boots[2][0]
        data = path.read_bytes()
        for raw in (data[:-1],data.replace(b'"verb":',b'"verb":"get","verb":',1)):
            path.write_bytes(raw)
            with self.assertRaises(ValueError):
                reconcile(self.boots)
        self.event('default')
        extra = self.files[3].pop()
        for replacement in (rows[:-1],rows+[extra]):
            self.files[2] = replacement
            self.save()
            with self.assertRaises(RuntimeError):
                reconcile(self.boots)

    def test_no_recovered_access_for_retired_reader(self):
        for boot,position in [(1,len(self.files[1])),(2,0),(3,0)]:
            self.event('control')
            extra = self.files[3].pop()
            self.files[boot].insert(position,extra)
            self.save()
            with self.assertRaisesRegex(RuntimeError,'access'):
                reconcile(self.boots)
            self.files[boot].pop(position)

    def test_missing_boot_or_missing_scope_exclusions(self):
        self.save()
        with self.assertRaises(RuntimeError):
            reconcile(self.boots[1:])
        del self.files[0][:4]
        self.save()
        with self.assertRaises(RuntimeError):
            reconcile(self.boots)
