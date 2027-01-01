"""Offline checks of provider staging constraints, independent of native service acceptance."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from urllib.parse import urlsplit

from scripts.provision import fetch
from scripts.provision_providers import unpack


class OpenBaoInitializationTests(unittest.TestCase):
    def test_first_write_has_a_bounded_read_window_and_no_retry(self):
        import httpx
        from types import SimpleNamespace
        from scripts.services import bootstrap_secrets
        client=self.enterContext(httpx.Client(timeout=10,trust_env=False))
        base='https://127.0.0.1:8443'
        calls=[]
        def limits(method,url):
            request=client.build_request(method,url)
            for hook in client.event_hooks['request']:
                hook(request)
            return request.extensions['timeout']
        normal=client.timeout.as_dict()
        def observe():
            calls.append(1)
            target=base+'/v1/sys/init'
            self.assertEqual(limits('PUT',target),normal|dict(read=45.0))
            for method,url in [('GET',target),('PUT',base+'/v1/sys/unseal'),
                               ('PUT','https://127.0.0.1:8444/v1/sys/init')]:
                self.assertEqual(limits(method,url),normal)
            if len(calls)==1:
                raise httpx.ReadTimeout('uncertain initialization')
            return 'synthetic'
        lab=SimpleNamespace(bao=base,client=client,secrets=observe)
        with self.assertRaises(httpx.ReadTimeout):
            bootstrap_secrets(lab)
        self.assertEqual(calls,[1])
        self.assertEqual(client.event_hooks['request'],[])
        self.assertEqual(bootstrap_secrets(lab),'synthetic')
        self.assertEqual(client.event_hooks['request'],[])
        self.assertEqual(client.timeout.as_dict(),normal)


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


class ReaderFilesTests(unittest.TestCase):
    def setUp(self):
        from cyberengine.stage import write_private
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.inputs=[Path(folder.name)/name for name in ('issuer','certificate','config','key')]
        for path in self.inputs:
            write_private(path,path.name.encode())

    def test_unchanged_inputs_are_stable_and_same_contents_replacement_invalidates_each(self):
        from scripts.restore_service import reader_identity
        from cyberengine.stage import write_private
        for path in self.inputs:
            with self.subTest(path=path.name):
                pinned=reader_identity(*self.inputs)
                self.assertEqual(reader_identity(*self.inputs),pinned)
                replacement=path.with_name('replacement')
                write_private(replacement,path.read_bytes())
                replacement.replace(path)
                self.assertNotEqual(reader_identity(*self.inputs),pinned)

    def test_refuses_public_or_linked_key_before_use(self):
        from scripts.restore_service import reader_identity
        key=self.inputs[-1]
        key.chmod(0o644)
        with self.assertRaises(RuntimeError):
            reader_identity(*self.inputs)
        key.chmod(0o600)
        other=key.with_name('other')
        other.hardlink_to(key)
        with self.assertRaises(RuntimeError):
            reader_identity(*self.inputs)
        key.unlink()
        key.symlink_to(other)
        with self.assertRaises(RuntimeError):
            reader_identity(*self.inputs)

    def test_change_between_file_reads_is_rejected_and_key_contents_are_excluded(self):
        from unittest.mock import patch
        from scripts import restore_service
        from cyberengine.relay import read_file
        calls=[]
        def change(path,limit):
            calls.append(path)
            if path==self.inputs[1]:
                self.inputs[0].write_bytes(b'replaced issuer')
            return read_file(path,limit)
        with patch.object(restore_service,'read_file',change),self.assertRaisesRegex(RuntimeError,'inputs changed'):
            restore_service.reader_identity(*self.inputs)
        self.assertEqual(calls,self.inputs[:3])


class ServerInterruptionTests(unittest.TestCase):
    def child(self,isolated=True):
        import sys
        proc=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'],
                              start_new_session=isolated)
        self.addCleanup(proc.wait,10)
        self.addCleanup(proc.kill)
        return proc

    def test_only_selected_disposable_children_are_interrupted(self):
        from scripts.restore_service import interrupt_plane
        jobs={key:self.child() for key in ('kubernetes','etcd','engine')}
        self.assertEqual(interrupt_plane(jobs),dict(kubernetes=-9,etcd=-9))
        self.assertEqual(list(jobs),['engine'])
        self.assertIsNone(jobs['engine'].poll())

    def test_validate_both_children_before_stopping_either(self):
        from scripts.restore_service import interrupt_plane
        first=self.child()
        exited=self.child()
        exited.terminate()
        exited.wait(10)
        for other in (exited,first,self.child(isolated=False)):
            with self.assertRaisesRegex(RuntimeError,'two isolated'):
                interrupt_plane(dict(kubernetes=first,etcd=other))
            self.assertIsNone(first.poll())


class PinnedRestoreTests(unittest.TestCase):
    def setUp(self):
        self.pin=dict(namespace='default',name='review',creationTimestamp='2026-12-01T00:00:00Z',resourceVersion='123',
                      uid='00000000-0000-4000-8000-000000000001')
        self.record=dict(kind='Restore',apiVersion='velero.io/v1',
                         metadata=self.pin|dict(name='review',namespace='default',
                                                annotations={'note':'excluded'}),
                         spec=dict(backupName='synthetic-backup'))

    def prepare_backup(self):
        self.backup=self.pin|dict(name='synthetic-backup',uid='00000000-0000-4000-8000-000000000003')
        self.document=dict(apiVersion='meta.k8s.io/v1',kind='PartialObjectMetadata',
                           metadata=self.backup|dict(annotations={'private':'excluded'}))

    def failure_fixture(self):
        self.pin['namespace']='control'
        self.prepare_backup()
        created=self.pin['creationTimestamp']
        self.record['metadata']['namespace']='control'
        self.record['status']=dict(phase='Failed',errors=1,startTimestamp=created,
                                   completionTimestamp=created,failureReason='synthetic control detail')

    def test_failure_control_uses_only_minimal_status_and_returns_no_report(self):
        from scripts.restore_service import paired_read,pending
        from cyberengine.reports import timestamp
        from cyberengine import exports
        from unittest.mock import patch
        self.failure_fixture()
        self.record['status']['warnings']=2
        created=self.pin['creationTimestamp']
        grants=[]
        with patch.object(exports,'restore',wraps=exports.restore) as classify:
            outcome=paired_read('control',self.pin,self.backup,lambda ns:json.dumps(self.document),
                                lambda ns:self.record,lambda:grants.append(1),failure_control=True,
                                confirm=lambda ns:json.dumps(self.document|dict(metadata=self.pin)))
        self.assertEqual(len(grants),10)
        self.assertEqual(outcome,('fail',timestamp(created)))
        classify.assert_called_once_with(dict(kind='Restore',apiVersion='velero.io/v1',
            metadata=dict(creationTimestamp=created),status=dict(phase='Failed',errors=1,
            startTimestamp=created,completionTimestamp=created)),timestamp)
        with self.assertRaisesRegex(RuntimeError,'unreported'):
            pending(self.record,self.pin,'control')

    def test_failure_control_cannot_select_the_assessed_namespace(self):
        from scripts.restore_service import paired_read
        self.prepare_backup()
        for option in (True,1,'control'):
            with self.assertRaisesRegex(RuntimeError,'fixture scope'):
                paired_read('default',self.pin,self.backup,self.fail,self.fail,self.fail,
                            confirm=self.fail,failure_control=option)

    def test_failure_control_requires_exact_fixture_and_original_binding(self):
        from scripts.restore_service import failed_control
        self.failure_fixture()
        status=self.record['status']
        def reject(**change):
            with self.subTest(change=change),self.assertRaises(RuntimeError):
                failed_control(self.record|change,self.pin,'control')
        for key in status:
            reject(status={k:v for k,v in status.items() if k!=key})
        for bad in (True,1.0,0,2,'1'):
            reject(status=status|dict(errors=bad))
        for change in (dict(phase='Completed'),dict(failureReason='unrelated'),
                       dict(startTimestamp='earlier'),dict(completionTimestamp='later')):
            reject(status=status|change)
        reject(status=None)
        reject(spec=dict(backupName='other'))
        for change in (dict(namespace='default'),dict(resourceVersion='124'),dict(deletionTimestamp='now')):
            reject(metadata=self.pin|change)

    def test_failure_control_cannot_skip_revocation_or_closing_checks(self):
        from scripts.restore_service import paired_read
        self.failure_fixture()
        for revoke in (True,False):
            grants=[]
            def authorize():
                grants.append(1)
                if revoke and len(grants)==10:
                    raise PermissionError
            def confirm(ns):
                return json.dumps(self.document|dict(metadata=self.pin if revoke else
                                                     self.pin|dict(resourceVersion='124')))
            with self.assertRaises(PermissionError if revoke else RuntimeError):
                paired_read('control',self.pin,self.backup,lambda ns:json.dumps(self.document),
                            lambda ns:self.record,authorize,confirm=confirm,failure_control=True)
            self.assertEqual(len(grants),10 if revoke else 8)

    def test_lost_confirmation_propagates_without_releasing_the_cli_result(self):
        from scripts.restore_service import paired_read
        self.prepare_backup()
        calls=[]
        def fetch(ns):
            calls.append('backup')
            return json.dumps(self.document)
        def read(ns):
            calls.append('cli')
            return self.record
        def lost(ns):
            calls.append('confirm')
            raise ConnectionError('confirmation interrupted')
        with self.assertRaisesRegex(ConnectionError,'confirmation interrupted'):
            paired_read('default',self.pin,self.backup,fetch,read,lambda:None,confirm=lost)
        self.assertEqual(calls,['backup','cli','backup','confirm'])

    def test_pair_reads_pinned_backup_on_both_sides_and_minimizes_result(self):
        from scripts.restore_service import paired_read
        self.prepare_backup()
        calls=[]
        def fetch(namespace):
            calls.append(('backup',namespace))
            return json.dumps(self.document)
        def read(namespace):
            calls.append(('restore',namespace))
            return self.record
        def confirm(ns):
            calls.append(('confirmation',ns))
            return json.dumps(self.document|dict(metadata=self.pin))
        result=paired_read('default',self.pin,self.backup,fetch,read,lambda:calls.append('grant'),confirm=confirm)
        self.assertEqual(calls,['grant',('backup','default'),'grant','grant',('restore','default'),
                                'grant','grant',('backup','default'),'grant','grant',('confirmation','default'),'grant',
                                'grant',('backup','default'),'grant'])
        self.assertEqual(result,dict(kind='Restore',apiVersion='velero.io/v1',
                                     metadata=dict(creationTimestamp=self.pin['creationTimestamp'])))

    def test_backup_identity_scope_and_revision_are_required(self):
        from scripts.restore_service import verify_backup
        self.prepare_backup()
        raw=json.dumps(self.document)
        for field,value in [('uid',self.pin['uid']),('name','other'),('namespace','control'),
                            ('resourceVersion','different'),('creationTimestamp','later'),
                            ('deletionTimestamp','2026-12-01T00:00:30Z')]:
            changed=self.backup|{field:value}
            with self.subTest(field=field),self.assertRaises(RuntimeError):
                verify_backup(raw,changed,'default')
            with self.subTest(field=field),self.assertRaises(RuntimeError):
                verify_backup(json.dumps(self.document|dict(metadata=changed)),self.backup,'default')
        for field in self.backup:
            incomplete=self.backup.copy()
            del incomplete[field]
            with self.subTest(field=field),self.assertRaises((ValueError,RuntimeError)):
                verify_backup(raw,incomplete,'default')

    def test_partial_metadata_rejects_payloads_and_ambiguous_results(self):
        from scripts.restore_service import verify_backup
        self.prepare_backup()
        for change in [dict(spec={}),dict(status={}),dict(kind='Backup'),dict(apiVersion='v1'),
                       dict(metadata=[]),dict(kind='PartialObjectMetadataList',items=[])]:
            with self.subTest(change=change),self.assertRaises(RuntimeError):
                verify_backup(json.dumps(self.document|change),self.backup,'default')
        raw=json.dumps(self.document).replace('"metadata":','"metadata": {}, "metadata":')
        with self.assertRaises(ValueError):
            verify_backup(raw,self.backup,'default')

    def test_changed_backup_during_cli_read_discards_projection(self):
        from scripts.restore_service import paired_read
        self.prepare_backup()
        for change in [dict(resourceVersion='124'),dict(uid=self.pin['uid']),dict(deletionTimestamp='now')]:
            reads=iter([self.document,self.document|dict(metadata=self.backup|change)])
            with self.subTest(change=change),self.assertRaises(RuntimeError):
                paired_read('default',self.pin,self.backup,lambda ns:json.dumps(next(reads)),
                            lambda ns:self.record,lambda:None,confirm=self.fail)

    def test_authorization_loss_stops_before_next_provider_operation(self):
        from scripts.restore_service import paired_read
        self.prepare_backup()
        for limit in range(10):
            calls=[]
            grants=iter(range(limit))
            def grant():
                if next(grants,None) is None:
                    raise PermissionError
            def fetch(ns):
                calls.append('backup')
                return json.dumps(self.document)
            def read(ns):
                calls.append('restore')
                return self.record
            def confirm(ns):
                calls.append('confirmation')
                return json.dumps(self.document|dict(metadata=self.pin))
            with self.subTest(limit=limit),self.assertRaises(PermissionError):
                paired_read('default',self.pin,self.backup,fetch,read,grant,confirm=confirm)
            self.assertEqual(calls,['backup','restore','backup','confirmation','backup'][:(limit+1)//2])

    def test_restore_metadata_must_still_match_after_second_backup_read(self):
        from scripts.restore_service import paired_read
        self.prepare_backup()
        doc=self.document|dict(metadata=self.pin)
        for change in [dict(namespace='control'),dict(name='other'),dict(uid=self.backup['uid']),
                       dict(resourceVersion='124'),dict(deletionTimestamp='now'),dict(creationTimestamp='later')]:
            events=[]
            def fetch(ns):
                events.append('backup')
                return json.dumps(self.document)
            def confirm(ns):
                events.append('confirmation')
                return json.dumps(doc|dict(metadata=self.pin|change))
            with self.subTest(change=change),self.assertRaises(RuntimeError):
                paired_read('default',self.pin,self.backup,fetch,lambda ns:self.record,lambda:None,confirm=confirm)
            self.assertEqual(events,['backup','backup','confirmation'])

    def test_closing_read_never_falls_back_to_cached_cli_payload(self):
        from scripts.restore_service import paired_read
        self.prepare_backup()
        doc=self.document|dict(metadata=self.pin)
        def check(confirm):
            paired_read('default',self.pin,self.backup,lambda ns:json.dumps(self.document),
                        lambda ns:self.record,lambda:None,confirm=confirm)
        for bad in (self.record,self.document,doc|dict(status={}),doc|dict(spec={}),
                    doc|dict(kind='PartialObjectMetadataList'),doc|dict(apiVersion='v1')):
            with self.assertRaises(RuntimeError):
                check(lambda ns:json.dumps(bad))
        with self.assertRaises(ValueError):
            check(lambda ns:json.dumps(doc).replace('"metadata":','"metadata": {}, "metadata":'))
        for exc in (PermissionError,TimeoutError):
            def unavailable(ns):
                raise exc
            with self.assertRaises(exc):
                check(unavailable)

    def test_final_backup_rechecks_identity_after_successful_confirmation(self):
        from scripts.restore_service import paired_read
        self.prepare_backup()
        for change in (dict(uid=self.pin['uid']),dict(resourceVersion='124'),dict(namespace='control'),
                       dict(deletionTimestamp='now'),dict(name='other'),dict(creationTimestamp='later')):
            events=[]
            def fetch(ns):
                if 'confirmed' in events:
                    events.append('final')
                    return json.dumps(self.document|dict(metadata=self.backup|change))
                events.append('backup')
                return json.dumps(self.document)
            def confirm(ns):
                events.append('confirmed')
                return json.dumps(self.document|dict(metadata=self.pin))
            with self.subTest(change=change),self.assertRaises(RuntimeError):
                paired_read('default',self.pin,self.backup,fetch,lambda ns:self.record,lambda:None,confirm=confirm)
            self.assertEqual(events,['backup','backup','confirmed','final'])

    def test_readable_restore_alone_cannot_release_a_pair(self):
        from scripts.restore_service import paired_read
        self.prepare_backup()
        for error in (TimeoutError,PermissionError,FileNotFoundError):
            confirmed=[]
            def fetch(ns):
                if confirmed:
                    raise error
                return json.dumps(self.document)
            def confirm(ns):
                confirmed.append(ns)
                return json.dumps(self.document|dict(metadata=self.pin))
            with self.subTest(error=error),self.assertRaises(error):
                paired_read('default',self.pin,self.backup,fetch,lambda ns:self.record,lambda:None,confirm=confirm)
            self.assertEqual(confirmed,['default'])

    def test_full_object_cannot_substitute_for_last_backup_metadata(self):
        from scripts.restore_service import paired_read
        self.prepare_backup()
        reads=iter([self.document,self.document,self.document|dict(spec={})])
        with self.assertRaisesRegex(RuntimeError,'backup metadata required'):
            paired_read('default',self.pin,self.backup,lambda ns:json.dumps(next(reads)),
                        lambda ns:self.record,lambda:None,
                        confirm=lambda ns:json.dumps(self.document|dict(metadata=self.pin)))

    def test_bad_pins_stop_before_either_provider_read(self):
        from scripts.restore_service import paired_read
        self.prepare_backup()
        for index in (0,1):
            for change in [dict(namespace='control'),dict(resourceVersion=''),dict(creationTimestamp=1),
                           dict(name='other'),dict(uid='invalid'),dict(deletionTimestamp='now')]:
                pins=[self.pin,self.backup]
                pins[index]=pins[index]|change
                with self.subTest(index=index,change=change),self.assertRaises((RuntimeError,ValueError)):
                    paired_read('default',*pins,self.fail,self.fail,lambda:None,confirm=self.fail)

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


class RestoreReceiptTests(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from scripts import restore_pins
        from cyberengine.store import now
        self.pins=restore_pins
        self.key=Ed25519PrivateKey.generate()
        self.path=Path(self.enterContext(tempfile.TemporaryDirectory()))/'record'
        self.grant=dict(tenant='harbor',enrollment='a'*64,bindings=[['restore-report','backup']],
                        expires=now()+300)
        self.source='b'*64
        self.restore=dict(namespace='default',name='review',uid='00000000-0000-4000-8000-000000000001',
                          resourceVersion='123',creationTimestamp='2026-01-01T00:00:00Z')
        self.backup=self.restore|dict(name='synthetic-backup',resourceVersion='120',
                                      uid='00000000-0000-4000-8000-000000000002')
        self.inputs=(self.grant,'default',self.source)
        self.head=restore_pins.seal(self.path,self.key,*self.inputs,
            self.restore|dict(managedFields=[{'private':True}]),
            self.backup|dict(annotations={'excluded':'do not retain'}))
        self.public=self.key.public_key()

    def test_minimal_pair_survives_a_new_verifier_without_replacing_receipt(self):
        from cyberengine.store import canonical,digest
        raw=self.path.read_bytes()
        doc=json.loads(raw)
        expected=dict(restore=self.restore,backup=self.backup)
        self.assertEqual(set(doc),{'body','signature'})
        self.assertEqual(doc['body'],dict(purpose='velero-named-pair-v1',
                         binding=digest(['velero-named-pair-v1',*self.inputs]),pair=expected))
        self.public.verify(bytes.fromhex(doc['signature']),canonical(doc['body']).encode())
        self.assertEqual(digest(doc),self.head['receipt'])
        self.assertEqual(self.path.stat().st_mode & 0o777,0o600)
        with self.assertRaises(FileExistsError):
            self.pins.seal(self.path,self.key,*self.inputs,self.restore,self.backup)
        actual=self.pins.restart(self.path,self.head,self.public,'default',
                                 lambda:self.source,lambda:self.grant)
        self.assertEqual(actual,expected)
        self.assertEqual(self.path.read_bytes(),raw)

    def test_release_rejects_exported_receipts_and_detached_object_metadata(self):
        from scripts.release import check_source
        raw=self.path.read_bytes()
        for name,data in [('private-copy.pair',b'partial'),('other.txt',raw),
                          ('records.jsonl',b'{}\n'+raw),
                          ('metadata.json',json.dumps(self.backup).encode()),
                          ('removed.json',json.dumps({'body':dict(purpose='velero-named-pair-v1')}).encode())]:
            with self.subTest(name=name),self.assertRaises(ValueError):
                check_source(name,data)
        check_source('counts.json',b'{"fresh_process_reads":3,"sealed":2}')

    def test_cross_namespace_source_and_reenrollment_are_rejected(self):
        for change in [dict(tenant='summit'),dict(enrollment='d'*64),dict(expires=self.grant['expires']+1),
                       dict(expires=True),dict(expires=1),dict(bindings=[['restore-report','app']]),
                       dict(bindings=[['restore-report','backup'],['access-policy','web']])]:
            with self.assertRaises(RuntimeError):
                self.pins.reopen(self.path,self.head,self.public,self.grant|change,'default',self.source)
        for ns,source in [('control',self.source),('default','c'*64)]:
            with self.assertRaisesRegex(RuntimeError,'receipt binding'):
                self.pins.reopen(self.path,self.head,self.public,self.grant,ns,source)

    def test_replacement_is_rejected_even_with_recomputed_file_digest(self):
        from cryptography.exceptions import InvalidSignature
        from cyberengine.store import canonical,digest
        doc=json.loads(self.path.read_bytes())
        def rebind(expected):
            # Model a new local file pin so the signature and schema checks
            # below are exercised separately from the replacement check.
            return dict(receipt=expected,revision=digest(self.pins.versions(self.path)))
        doc['body']['pair']['backup']['resourceVersion']='121'
        self.path.write_text(canonical(doc))
        with self.assertRaises(InvalidSignature):
            self.pins.reopen(self.path,rebind(digest(doc)),self.public,*self.inputs)
        doc['signature']=self.key.sign(canonical(doc['body']).encode()).hex()
        self.path.write_text(canonical(doc))
        with self.assertRaisesRegex(RuntimeError,'receipt changed'):
            self.pins.reopen(self.path,rebind(self.head['receipt']),self.public,*self.inputs)
        doc['body']['pair']['restore']['annotations']={'extra':True}
        doc['signature']=self.key.sign(canonical(doc['body']).encode()).hex()
        self.path.write_text(canonical(doc))
        with self.assertRaisesRegex(RuntimeError,'receipt fields'):
            self.pins.reopen(self.path,rebind(digest(doc)),self.public,*self.inputs)

    def test_no_live_object_fallback_for_missing_ambiguous_or_aliased_evidence(self):
        raw=self.path.read_bytes()
        alias=self.path.with_name('alias')
        alias.hardlink_to(self.path)
        with self.assertRaises(ValueError):
            self.pins.reopen(self.path,self.head,self.public,*self.inputs)
        alias.unlink()
        for data in (raw[:-1],raw+b' ',b'{"body":{},'+raw[1:]):
            self.path.write_bytes(data)
            with self.assertRaises((ValueError,RuntimeError)):
                self.pins.reopen(self.path,self.head,self.public,*self.inputs)
        self.path.unlink()
        with self.assertRaisesRegex(RuntimeError,'receipt unavailable'):
            self.pins.restart(self.path,self.head,self.public,'default',lambda:self.source,lambda:self.grant)

    def test_recovery_needs_current_scope_on_both_sides(self):
        def denied():
            raise PermissionError('withdrawn')
        run=self.pins.restart
        args=(self.path,self.head,self.public,'default')
        with self.assertRaises(PermissionError):
            run(*args,self.fail,denied)
        grants=iter([lambda:self.grant,denied])
        with self.assertRaises(PermissionError):
            run(*args,lambda:self.source,lambda:next(grants)())
        for pair,grants in [([self.source,'f'*64],[self.grant]*2),
                            ([self.source]*2,[self.grant,self.grant|dict(enrollment='e'*64)])]:
            sources=iter(pair)
            checks=iter(grants)
            with self.assertRaisesRegex(RuntimeError,'scope changed'):
                run(*args,lambda:next(sources),lambda:next(checks))


    def replace_receipt(self):
        copy=self.path.with_name('replacement')
        copy.write_bytes(self.path.read_bytes())
        copy.chmod(0o600)
        copy.replace(self.path)

    def test_identical_receipt_substitution_denied_locally_and_in_fresh_process(self):
        from cyberengine.store import digest
        self.replace_receipt()
        self.assertEqual(digest(json.loads(self.path.read_bytes())),self.head['receipt'])
        with self.assertRaisesRegex(RuntimeError,'receipt replaced'):
            self.pins.reopen(self.path,self.head,self.public,*self.inputs)
        with self.assertRaisesRegex(RuntimeError,'receipt unavailable'):
            self.pins.restart(self.path,self.head,self.public,'default',lambda:self.source,lambda:self.grant)

    def test_receipt_swapped_at_closing_grant_withholds_verified_result(self):
        calls=[]
        def grant():
            calls.append(1)
            if len(calls)==2:
                self.replace_receipt()
            return self.grant
        with self.assertRaisesRegex(RuntimeError,'receipt replaced'):
            self.pins.restart(self.path,self.head,self.public,'default',lambda:self.source,grant)
        self.assertEqual(len(calls),2)

    def test_reader_cannot_accept_unpinned_or_wrong_directory_revision(self):
        for changed in [self.head['receipt'],dict(receipt=self.head['receipt']),
                        self.head|dict(revision='0'*64),self.head|dict(extra=True)]:
            with self.subTest(pin=type(changed)),self.assertRaisesRegex(RuntimeError,'receipt replaced'):
                self.pins.reopen(self.path,changed,self.public,*self.inputs)
        parent=self.path.parent
        old=parent.with_name(parent.name+'-old')
        parent.rename(old)
        try:
            parent.mkdir(mode=0o700)
            (old/self.path.name).rename(self.path)
            with self.assertRaisesRegex(RuntimeError,'receipt replaced'):
                self.pins.reopen(self.path,self.head,self.public,*self.inputs)
        finally:
            old.rmdir()

    def test_rewritten_receipt_with_restored_mtime_is_rejected(self):
        import os
        state=self.path.stat()
        self.path.write_bytes(self.path.read_bytes())
        os.utime(self.path,ns=(state.st_atime_ns,state.st_mtime_ns))
        with self.assertRaisesRegex(RuntimeError,'receipt replaced'):
            self.pins.reopen(self.path,self.head,self.public,*self.inputs)


class RuntimeSelection(unittest.TestCase):
    def setUp(self):
        self.rows = json.loads(Path('ops/services.lock.json').read_text())

    def test_fixed_provider_subset_includes_no_general_services(self):
        from scripts.provision_providers import runtime_items
        selected = runtime_items(self.rows)
        self.assertEqual(len(selected),12)
        self.assertEqual({r['tool'] for r in selected if r['tool']},{'etcd','kube-apiserver'})
        self.assertEqual({Path(r['url']).name.split('_')[0] for r in selected if not r['tool']},
                         {'redis-server','redis-tools','libcurl4t64','libhiredis1.1.0',
                          'libicu76','libjemalloc2','liblzf1','libxml2','libxslt1.1','liblua5.1-0'})
        self.assertEqual(selected,[r for r in self.rows if r in selected])

    def test_partial_or_ambiguous_runtime_stops_before_installation(self):
        from scripts.provision_providers import runtime_items
        for item in runtime_items(self.rows):
            with self.subTest(tool=Path(item['url']).name):
                with self.assertRaisesRegex(ValueError,'duplicate'):
                    runtime_items(self.rows+[item])
                with self.assertRaisesRegex(ValueError,'incomplete'):
                    runtime_items([r for r in self.rows if r!=item])

    def test_runtime_refuses_repository_or_existing_directory(self):
        from scripts.provision_providers import runtime
        with self.assertRaises(ValueError):
            runtime(Path.cwd()/'invalid')
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises((FileExistsError,ValueError)):
                runtime(Path(root))
            self.assertFalse(list(Path(root).iterdir()))


class ProviderScope(unittest.TestCase):
    """Use the actual staging API with a test callback at the provider boundary."""
    def setUp(self):
        from fastapi.testclient import TestClient
        from cyberengine.api import create
        from cyberengine.stage import bootstrap,issue
        from cyberengine.store import now
        from cyberengine.reports import POLICIES
        from types import SimpleNamespace
        path = bootstrap(Path(self.enterContext(tempfile.TemporaryDirectory()))/'api')
        self.client = self.enterContext(TestClient(create(path)))
        self.lab = SimpleNamespace(client=self.client,api='')
        self.end = now()+300
        self.owner = {'Authorization':'Bearer '+issue(path,'harbor','owner')}
        self.pair = ('restore-report','backup')
        self.token = issue(path,'harbor',POLICIES[self.pair[0]]['source'],exp=self.end)
        plan = dict(bindings=[dict(zip(('control','asset'),self.pair))],interval_seconds=300,
                    expires=self.end+100)
        self.plan = self.client.post('/v1/harbor/assessment-plan',headers=self.owner,
                                     json=plan).raise_for_status().json()['data']['enrollment']
        self.entered = False

    def observe(self,lab,home,authorized):
        self.entered = True
        authorized()
        return 'synthetic'

    def collect(self,**changes):
        from scripts.providers import observe_bound
        options = dict(token=self.token,enrollment=self.plan,control=self.pair[0],
                       asset=self.pair[1],collector_end=self.end)
        return observe_bound(self.lab,None,self,grants=self.client,**(options|changes))

    def test_scoped_checks_bracket_producer_and_each_read(self):
        trail=[]
        self.assertEqual(self.collect(trail=trail),('synthetic',3))
        self.assertEqual(len(set(trail)),3)
        self.assertTrue(all(len(tag)==64 for tag in trail))

    def test_different_scope_or_deadline_stops_before_producer(self):
        for change in [dict(enrollment='0'*64),dict(control='other'),dict(asset='web'),
                       dict(collector_end=self.end+1)]:
            with self.subTest(change=change),self.assertRaisesRegex(RuntimeError,'collector grant'):
                self.collect(**change)
            self.assertFalse(self.entered)

    def test_previous_authorization_cannot_be_reused_during_read(self):
        from unittest.mock import patch
        get = self.client.get
        prior = []
        def repeat(*args,**kwargs):
            if not prior:
                prior.append(get(*args,**kwargs))
            return prior[0]
        with patch.object(self.client,'get',repeat),self.assertRaisesRegex(ValueError,'response binding'):
            self.collect()
        self.assertTrue(self.entered)

    def test_revocation_after_last_read_discards_export(self):
        def withdraw(lab,home,authorized):
            authorized()
            self.client.post('/v1/harbor/assessment-command',headers=self.owner,
                             json=dict(enrollment=self.plan,command='revoke')).raise_for_status()
            return 'discard'
        self.observe = withdraw
        trail=[]
        with self.assertRaises(PermissionError):
            self.collect(trail=trail)
        self.assertEqual(trail,[])

    def test_lost_grant_response_never_retries_or_publishes_partial_trail(self):
        import httpx
        from unittest.mock import patch
        get = self.client.get
        for lost in (1,2,3):
            calls, trail = [], []
            def interrupt(*args,**kwargs):
                response = get(*args,**kwargs)
                calls.append(response.status_code)
                if len(calls) == lost:
                    raise httpx.RemoteProtocolError('synthetic response loss')
                return response
            with patch.object(self.client,'get',interrupt), self.assertRaises(httpx.RemoteProtocolError):
                self.collect(trail=trail)
            self.assertEqual(calls, [200]*lost)
            self.assertEqual(trail, [])

    def test_grant_channel_rejects_other_origins_before_transport(self):
        from scripts.providers import grant_channel
        for url in ('http://127.0.0.1:9000','https://example.invalid:9000',
                    'https://127.0.0.1:9000/other','https://127.0.0.1'):
            self.lab.api = url
            with self.assertRaisesRegex(RuntimeError,'disposable API'), grant_channel(self.lab):
                self.fail('unexpected grant channel')

    def test_native_grant_channel_counts_distinct_tls_streams_and_limits_routes(self):
        import os
        from unittest.mock import patch
        from scripts.lab import Lab
        from scripts.providers import grant_channel, observe_bound
        from cyberengine.reports import POLICIES
        from cyberengine.stage import issue
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {'SVC':folder}):
            lab = Lab(Path(folder))
            try:
                from contextlib import redirect_stderr
                from io import StringIO
                with redirect_stderr(StringIO()):
                    lab.engine()
                control, asset = self.pair
                plan = lab.client.post(lab.api+'/v1/harbor/assessment-plan',
                    headers={'Authorization':'Bearer '+issue(lab.path,'harbor','owner')},
                    json=dict(bindings=[dict(control=control,asset=asset)],interval_seconds=300,
                              expires=self.end+100)).raise_for_status().json()['data']
                token = issue(lab.path,'harbor',POLICIES[control]['source'],exp=self.end)
                with grant_channel(lab) as (grants,count):
                    with self.assertRaisesRegex(RuntimeError,'unexpected grant request'):
                        grants.get(lab.api+'/v1/summit/assessment-grant')
                    with self.assertRaisesRegex(RuntimeError,'unexpected grant request'):
                        grants.post(lab.api+'/v1/harbor/assessment-grant')
                    self.assertEqual(count(),0)
                    result = observe_bound(lab,None,self,token,plan['enrollment'],control,asset,
                                           self.end,grants=grants)
                    self.assertEqual(result,('synthetic',3))
                    self.assertEqual(count(),3)
            finally:
                lab.close()

    def test_skipping_every_provider_check_blocks_export(self):
        self.observe = lambda *args: 'discard'
        with self.assertRaisesRegex(RuntimeError,'did not recheck'):
            self.collect()


class ExportSnapshotTests(unittest.TestCase):
    def setUp(self):
        from cyberengine.stage import write_private
        from cyberengine.store import canonical
        self.path=Path(self.enterContext(tempfile.TemporaryDirectory()))/'export'
        self.body=dict(tenant='harbor',control='restore-report',asset='backup',enrollment='a'*64,
                       observed_at=100,report={'kind':'Restore'})
        self.expected=canonical(self.body).encode()
        write_private(self.path,self.expected)

    def test_both_signatures_bind_the_same_snapshot_even_if_file_changes(self):
        from scripts.providers import sign_export,GENESIS
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key=Ed25519PrivateKey.generate()
        path=self.path
        class RotateDuringSigning:
            def sign(self,data):
                path.write_bytes(b'{}')
                return key.sign(data)
        direct,packet,signature=sign_export(path,self.expected,RotateDuringSigning())
        key.public_key().verify(direct,self.expected)
        key.public_key().verify(signature,packet)
        self.assertEqual(json.loads(packet),self.body|dict(sequence=1,previous=GENESIS))

    def test_export_drift_stops_before_either_signature(self):
        from scripts.providers import sign_export
        from unittest.mock import Mock
        signer=Mock()
        for raw in [self.expected+b' ',self.expected.replace(b'harbor',b'summit'),
                    self.expected.replace(b'Restore',b'Changed')]:
            self.path.write_bytes(raw)
            with self.assertRaisesRegex(RuntimeError,'export changed'):
                sign_export(self.path,self.expected,signer)
        signer.sign.assert_not_called()


class CollectorContract(unittest.TestCase):
    def test_published_header_scope_and_format(self):
        import re
        from scripts.contracts import contract
        index = json.loads(Path('ops/openapi.json').read_bytes())
        self.assertEqual(index,contract())
        bound = set()
        for path,methods in index['paths'].items():
            for method,action in methods.items():
                params = [v for v in action['parameters'] if v['in']=='header'
                          and v['name']=='X-Collector-Nonce']
                headers = action['responses']['200'].get('headers',{})
                self.assertEqual(bool(params),'X-Collector-Receipt' in headers)
                if not params:
                    continue
                request, = params
                self.assertFalse(request['required'])
                reply = headers['X-Collector-Receipt']
                self.assertEqual(request['schema'],reply['schema'])
                pattern = request['schema']['pattern']
                self.assertTrue(re.fullmatch(pattern,'a1'*32))
                for invalid in ('A'*64,'a'*63,'a'*65,' '*64):
                    self.assertIsNone(re.fullmatch(pattern,invalid))
                bound.add((method,path))
        self.assertEqual(bound,{('get','/v1/{tenant}/assessment-grant'),
                                ('post','/v1/{tenant}/assessment-report'),
                                ('post','/v1/{tenant}/events')})


class AuditPreparationTests(unittest.TestCase):
    def test_audit_lab_requires_exactly_four_pinned_inputs(self):
        from scripts.provision import cluster_items
        rows=json.loads(Path('ops/services.lock.json').read_text())
        items=cluster_items(rows)
        self.assertEqual({i['tool'] for i in items},{'falco','kube-apiserver','etcd','libk8saudit.so'})
        self.assertEqual(len({i['sha256'] for i in items}),4)
        for item in items:
            with self.assertRaises(ValueError):
                cluster_items(rows+[item])
            with self.assertRaises(ValueError):
                cluster_items([i for i in rows if i!=item])
