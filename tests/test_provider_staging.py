"""Offline checks of provider staging constraints, independent of native service acceptance."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from urllib.parse import urlsplit

from scripts.provision import fetch
from scripts.provision_providers import unpack


class PreparationTests(unittest.TestCase):
    def test_sources_and_python_locks(self):
        rows = json.loads(Path('ops/providers.lock.json').read_text())
        self.assertEqual(len(rows),54)
        self.assertEqual(len({r['sha256'] for r in rows}),len(rows))
        for item in rows:
            url = urlsplit(item['url'])
            self.assertEqual(url.scheme,'https')
            self.assertIn(url.netloc,{'github.com','deb.debian.org','packages.wazuh.com','ghcr.io'})
            self.assertFalse(url.query or url.fragment)
            self.assertRegex(item['sha256'],'^[a-f0-9]{64}$')
            if item['tool']=='misp-core':
                self.assertEqual(url.path,'/v2/misp/misp-docker/misp-core/blobs/sha256:'+item['sha256'])
        for name in ['opencti','misp']:
            pins = Path('ops/'+name+'-wheels.txt').read_text().splitlines()
            self.assertEqual(len(pins),25)
            for line in pins:
                self.assertRegex(line,r'^[A-Za-z0-9._-]+==[A-Za-z0-9.]+ --hash=sha256:[0-9a-f]{64}$')

    def test_reject_unbound_distribution(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for url in ['https://example.invalid/archive','http://example.invalid/']:
                with self.assertRaises(ValueError):
                    fetch(dict(url=url,tool='misp-core',sha256='a'*64),root)
            with self.assertRaises(ValueError):
                unpack(root,dict(tool='deb',prefix='../test'),root/'absent')
            self.assertEqual(list(root.iterdir()),[])

    def test_local_node_bind_and_non_network_rejection(self):
        # Reject an invalid destination before creating a connection.
        source = """
const assert = require('node:assert/strict');
const net = require('node:net');
const server = net.createServer();
server.listen(0, () => {
    assert.equal(server.address().address,'127.0.0.1');
    server.close();
});
assert.throws(() => net.connect({host:'example.invalid',port:1}), /Loopback required/);
"""
        subprocess.run(['node','--require','./scripts/provider-loopback.cjs','-e',source],
                       check=True,timeout=10)


class PinnedRestoreTests(unittest.TestCase):
    def setUp(self):
        self.pin=dict(namespace='default',name='review',creationTimestamp='2026-12-01T00:00:00Z',resourceVersion='123',
                      uid='00000000-0000-4000-8000-000000000001')
        self.record=dict(kind='Restore',apiVersion='velero.io/v1',
                         metadata=self.pin|dict(name='review',namespace='default',
                                                annotations={'note':'excluded'}),
                         spec=dict(backupName='absent-synthetic-backup'))

    def test_pending_projection_keeps_only_creation_time(self):
        from scripts.restore_service import pending
        self.assertEqual(pending(self.record,self.pin),dict(kind='Restore',apiVersion='velero.io/v1',
                         metadata=dict(creationTimestamp='2026-12-01T00:00:00Z')))

    def test_restore_name_cannot_authorize_another_object_or_revision(self):
        from scripts.restore_service import pending
        for field,value in [('uid','00000000-0000-4000-8000-000000000002'),('name','other'),
                            ('namespace','summit'),('creationTimestamp','2026-12-02T00:00:00Z'),
                            ('resourceVersion','124'),('deletionTimestamp','2026-12-03T00:00:00Z')]:
            with self.subTest(field=field),self.assertRaises(RuntimeError):
                pending(self.record|dict(metadata=self.record['metadata']|{field:value}),self.pin)
        for fields in [dict(spec=dict(backupName='other')),dict(kind='Backup'),dict(apiVersion='v1'),
                       dict(status=dict(phase='Completed')),dict(status=dict(warnings=2))]:
            with self.assertRaises(RuntimeError):
                pending(self.record|fields,self.pin)

    def test_single_complete_cli_response_required(self):
        from scripts.restore_service import cli_record
        page=dict(kind='RestoreList',apiVersion='velero.io/v1',items=[self.record])
        for item in (self.record,page,page|dict(metadata=dict(remainingItemCount=0))):
            self.assertEqual(cli_record(json.dumps(item)),self.record)
        for change in (dict(items=[]),dict(items=[self.record,self.record]),dict(items=[None]),
                       dict(metadata={'continue':'next'}),dict(metadata=dict(remainingItemCount=1)),
                       dict(metadata=dict(remainingItemCount=False)),dict(apiVersion='v1'),
                       dict(kind='List')):
            with self.subTest(change=change),self.assertRaises(RuntimeError):
                cli_record(json.dumps(page|change))
        with self.assertRaisesRegex(ValueError,'Repeated key'):
            cli_record('{"kind":"Restore","metadata":{"uid":"a","uid":"b"}}')

    def test_reader_namespace_and_pin_must_agree(self):
        from scripts.restore_service import pending
        peer=self.pin|dict(namespace='control')
        record=self.record|dict(metadata=peer)
        self.assertEqual(pending(record,peer,'control')['metadata'],
                         dict(creationTimestamp=peer['creationTimestamp']))
        for pin,namespace in [(self.pin,'control'),(peer,'default'),(peer,'other'),
                              (peer|dict(name='other'),'control')]:
            with self.assertRaises(RuntimeError):
                pending(record,pin,namespace)
        for field in ('namespace','name'):
            bad=self.pin.copy()
            del bad[field]
            with self.assertRaises(RuntimeError):
                pending(self.record,bad)

    def test_rejection_must_match_expected_control_revision_and_reason(self):
        from scripts.restore_service import reject_changed
        pin=self.pin|dict(namespace='control')
        updated=pin|dict(resourceVersion='124')
        record=self.record|dict(metadata=updated)
        reject_changed(record,pin,updated,'restore revision changed')
        for expected,reason in [(pin,'restore revision changed'),(updated,'restore UID changed')]:
            with self.assertRaises(RuntimeError):
                reject_changed(record,pin,expected,reason)
        with self.assertRaisesRegex(RuntimeError,'changed restore accepted'):
            reject_changed(record,updated,updated,'restore revision changed')

    def test_revoked_before_fixture_or_database_access(self):
        from scripts import misp_service,restore_service
        def revoked():
            raise PermissionError('revoked')
        for service in (misp_service,restore_service):
            with self.assertRaises(PermissionError):
                service.observe(None,None,revoked)
