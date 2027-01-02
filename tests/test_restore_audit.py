"""Independent synthetic API records for the offline Velero audit reviewer."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import UUID

import httpx

from scripts.restore_audit import Audit, capture, guarded, reconcile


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
        for _ in range(3):
            self.prefix('control')
        for _ in range(2):
            self.prefix('control')
            self.event('control')
            self.event('control',cli=True)
        self.prefix('control')
        self.prefix('control')
        self.audit.record('control','partial',[
            self.event('control','backups',403),self.event('control'),
            self.event('control','backups',403)])
        self.withdraw('control')
        self.event('control',code=403)
        self.boot()
        self.withdraw('control')
        self.pair('default')
        self.audit.record('default','interrupted',self.prefix('default'))
        self.boot()
        self.withdraw('control')
        self.pair('default')
        self.withdraw('default')
        self.boots = self.audit.boots

    def test_copy_audit_requires_four_distinct_ordered_withdrawn_reads(self):
        from scripts.restore_snapshot import reconcile as check
        ids = [self.event(ns, resource, 403) for ns in ('default','control')
               for resource in ('backups','restores')]
        rows = self.files[-1][-4:]
        def encode(items):
            return ''.join(json.dumps(item)+'\n' for item in items).encode()
        self.assertEqual(check(encode(rows), ids), 4)
        for records, receipts in ((rows[:-1],ids[:-1]), (rows,ids[::-1]),
                                  (rows[::-1],ids[::-1]), (rows+[rows[0]],ids+[ids[0]])):
            with self.assertRaises((RuntimeError,ValueError)):
                check(encode(records),receipts)
        for change in (dict(user=dict(username='peer')),dict(responseStatus=dict(code=200)),
                       dict(requestObject={}),dict(auditID=ids[-1])):
            with self.assertRaises((RuntimeError,ValueError)):
                check(encode([rows[0]|change,*rows[1:]]),ids)

    def test_snapshot_fingerprint_binds_bytes_and_private_revision(self):
        from hashlib import sha256
        from scripts.restore_snapshot import fingerprint
        from cyberengine.stage import write_private
        path = self.root/'synthetic.db'
        data = b'synthetic metadata'
        raw = data + sha256(data).digest()
        write_private(path, raw)
        expected = fingerprint(path)
        self.assertEqual(fingerprint(path), expected)
        copy = self.root/'copy.db'
        write_private(copy, raw)
        copy.replace(path)
        self.assertNotEqual(fingerprint(path), expected)
        for bad in (raw[:-1], b'', sha256(b'').digest(), b'x'+raw[1:]):
            path.write_bytes(bad)
            with self.assertRaises(RuntimeError):
                fingerprint(path)
        path.write_bytes(raw)
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            fingerprint(path)

    def test_recovered_member_identity_rejects_byte_identical_replacement(self):
        from scripts.restore_snapshot import recovered_identity
        from cyberengine.stage import write_private
        directory = self.root/'copy'
        for d in (directory, directory/'member', directory/'member/snap'):
            d.mkdir(mode=0o700)
        db = directory/'member/snap/db'
        fresh = directory/'member/snap/other'
        write_private(db, b'synthetic')
        pin = recovered_identity(directory)
        self.assertEqual(pin, recovered_identity(directory))
        write_private(fresh, db.read_bytes())
        fresh.replace(db)
        self.assertNotEqual(pin, recovered_identity(directory))
        db.rename(fresh)
        db.symlink_to(fresh)
        with self.assertRaises(ValueError):
            recovered_identity(directory)

    def test_snapshot_source_requires_exact_live_local_session(self):
        import sys
        import subprocess
        from scripts.restore_snapshot import check_source
        endpoint = 'http://127.0.0.1:8443'
        for owned in (True,False):
            with subprocess.Popen([sys.executable,'-c','import time; time.sleep(15)',
                                   '--listen-client-urls='+endpoint],start_new_session=owned) as proc:
                try:
                    if owned:
                        check_source(proc,endpoint)
                    else:
                        with self.assertRaises(RuntimeError):
                            check_source(proc,endpoint)
                    for other in ('http://127.0.0.1:8444',endpoint+'/','http://example.invalid:8443'):
                        with self.assertRaises(RuntimeError):
                            check_source(proc,other)
                finally:
                    proc.terminate()
                    proc.wait(5)
                with self.assertRaises(RuntimeError):
                    check_source(proc,endpoint)

    def close_boot(self):
        path = self.audit.boots[-1][0]
        path.write_text(''.join(json.dumps(row)+'\n' for row in self.files[-1]))
        self.audit.close_boot()

    def boot(self):
        if self.files:
            self.close_boot()
        self.audit.flags()
        self.files.append([])

    def event(self,ns,resource='restores',code=200,*,cli=False,other=False,peer=False,listing=False):
        self.serial+=1
        uid = str(UUID(int=self.serial))
        source = ns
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
        row = self.files[-1][-1]
        if listing:
            row['verb'] = 'list'
            del row['objectRef']['name']
            row['requestURI'] = row['requestURI'].rsplit('/',1)[0]
        if cli:
            self.audit.cli(source)
        else:
            request = httpx.Request('GET','https://127.0.0.1'+row['requestURI'])
            self.audit.http(source,httpx.Response(code,request=request,headers={'Audit-ID':uid}))
        return uid

    def withdraw(self,ns):
        self.audit.record(ns,'withdrawn',[self.event(ns,code=403),self.event(ns,'backups',403)])

    def prefix(self,ns):
        first = self.event(ns,'backups')
        self.event(ns,cli=True)
        return [first,self.event(ns,'backups')]

    def pair(self,ns):
        self.event(ns)
        tags = []
        for resource in ('restores','backups'):
            tags.append(self.event(ns,resource,403,other=True))
            tags.append(self.event(ns,resource,403,peer=True))
            tags.append(self.event(ns,resource,403,listing=True))
        tags.extend(self.prefix(ns))
        tags.extend([self.event(ns),self.event(ns,'backups')])
        self.audit.record(ns,'pair',tags)

    def save(self):
        for (path,_,_),rows in zip(self.boots,self.files,strict=True):
            path.write_text(''.join(json.dumps(row)+'\n' for row in rows))

    def recorded(self):
        from scripts.restore_archive import Recorder
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cyberengine.store import now
        self.close_boot()
        folder = self.root/'retained'
        folder.mkdir(mode=0o700)
        observer = Audit(folder)
        self.grant = dict(tenant='harbor', enrollment='a'*64, expires=now()+300,
                          bindings=[['restore-report','backup']])
        recorder = Recorder(observer,lambda:self.grant,dict(default='b'*64,control='c'*64),
                            Ed25519PrivateKey.generate().public_key())
        for path,windows,trace in self.boots:
            observer.flags()
            current, steps, requests = observer.boots[-1]
            current.write_bytes(path.read_bytes())
            steps.extend(windows)
            requests.extend(trace)
            recorder.close_boot()
        return recorder

    def test_offline_replay_after_writer_and_in_memory_trace_loss(self):
        from scripts.restore_archive import fresh
        from cyberengine.store import digest
        recorder = self.recorded()
        live, result = recorder.finish()
        self.assertIsNone(recorder.key)
        self.assertEqual(result,dict(signed_boots=4,verified_http=96,verified_cli=16,matched_pairs=6,
                                     isolated_process=True,wrong_scope_rejected=True,stale_rejected=True,
                                     independent_custody=False,resume_authorized=False))
        recorder.audit.boots.clear()
        saved = fresh(recorder.audit.root, recorder.binding, recorder.public,
                      dict(revision=digest(recorder.original),tip=recorder.tip))
        self.assertEqual(saved,{k:v for k,v in live.items() if k not in ('closed_files','policy_rechecked')})

    def handoff(self):
        from cyberengine.store import digest
        rec = self.recorded()
        live, _ = rec.finish()
        expected = digest({k:v for k,v in live.items() if k not in ('closed_files','policy_rechecked')})
        rec.audit.boots.clear()
        return rec.audit.root, rec.binding, rec.source, rec.pin, expected

    def test_replacement_reviewer_has_only_retained_pins_after_publisher_loss(self):
        from scripts.restore_recovery import replacement_drill
        root, _, source, pin, expected = self.handoff()
        self.assertEqual(set(pin), {'digest','revision'})
        result = replacement_drill(root, lambda:self.grant, source, pin, expected)
        self.assertEqual(result, dict(publisher_exit=86, recovered_boots=4, matched_pairs=6,
                                     replacement_rejected=True, independent_custody=False,
                                     resume_authorized=False))

    def test_missing_checkpoint_cannot_satisfy_replacement_refusal(self):
        from scripts.restore_recovery import receipt, worker
        root, binding, _, pin, _ = self.handoff()
        receipt(root).unlink()
        with self.assertRaisesRegex(RuntimeError,'unconfirmed replacement refusal'):
            worker(root, binding, pin=pin, replaced=True)

    def test_reviewer_requires_original_content_scope_and_file_revision(self):
        from scripts.restore_recovery import ChangedReceipt, receipt, recover
        root, binding, _, pin, _ = self.handoff()
        with self.assertRaisesRegex(RuntimeError,'unconfirmed checkpoint'):
            recover(root, binding, dict(pin,digest='e'*64))
        with self.assertRaisesRegex(RuntimeError,'wrong review grant'):
            recover(root, 'd'*64, pin)
        self.replace_copy(receipt(root))
        with self.assertRaises(ChangedReceipt):
            recover(root, binding, pin)

    def test_reviewer_rechecks_signed_log_instead_of_trusting_counts(self):
        from scripts.restore_recovery import recover
        root, binding, _, pin, _ = self.handoff()
        self.replace_copy(root/'reader-2.jsonl')
        with self.assertRaisesRegex(RuntimeError,'changed Velero evidence'):
            recover(root, binding, pin)

    def test_rehashed_handoff_requires_the_original_signature(self):
        from cryptography.exceptions import InvalidSignature
        from cyberengine.private_files import versions
        from cyberengine.store import canonical, digest
        from scripts.restore_recovery import receipt, recover
        root, binding, _, _, _ = self.handoff()
        path = receipt(root)
        packet = json.loads(path.read_bytes())
        packet['reader_checkpoint']['result'] = 'a'*64
        path.write_text(canonical(packet))
        forged = dict(digest=digest(packet),revision=digest(versions(path)))
        with self.assertRaises(InvalidSignature):
            recover(root, binding, forged)

    def test_existing_handoff_cannot_be_republished(self):
        from scripts.restore_recovery import receipt, worker
        root, binding, _, _, _ = self.handoff()
        raw = receipt(root).read_bytes()
        with self.assertRaisesRegex(RuntimeError,'unconfirmed reviewer interruption'):
            worker(root, binding, packet=json.loads(raw))
        self.assertEqual(receipt(root).read_bytes(), raw)

    def test_withdrawal_during_recovery_withholds_review_and_preserves_original(self):
        from scripts.restore_recovery import recover, replacement_drill
        root, binding, source, pin, expected = self.handoff()
        grants = iter([self.grant, self.grant | dict(expires=0)])
        with self.assertRaisesRegex(RuntimeError, 'inactive restore scope'):
            replacement_drill(root, lambda:next(grants), source, pin, expected)
        self.assertEqual(recover(root, binding, pin)['boots'], 4)

    def test_private_handoff_fields_do_not_enter_public_release(self):
        from scripts.release import check_source
        from scripts.restore_recovery import PURPOSE
        for doc in [dict(reader_checkpoint={}), dict(purpose=PURPOSE)]:
            with self.assertRaises(ValueError):
                check_source('renamed.json', json.dumps(doc).encode())

    def test_identical_trace_replacement_invalidates_the_original_anchor(self):
        from scripts.restore_archive import review
        from cyberengine.store import digest
        rec = self.recorded()
        head = dict(revision=digest(rec.original),tip=rec.tip)
        self.replace_copy(rec.files[2])
        with self.assertRaisesRegex(RuntimeError,'changed Velero evidence'):
            review(rec.audit.root,rec.binding,rec.public,head)
        with self.assertRaisesRegex(RuntimeError,'archive replaced'):
            rec.finish()

    def test_rehashed_trace_cannot_replace_signature_or_server_observations(self):
        from scripts.restore_archive import review
        from cryptography.exceptions import InvalidSignature
        from cyberengine.store import canonical, digest
        from cyberengine.private_files import versions
        rec = self.recorded()
        def reopened():
            head = dict(revision=digest(versions(*rec.files)),tip=rec.tip)
            review(rec.audit.root,rec.binding,rec.public,head)
        path = rec.files[2]
        raw = path.read_bytes()
        obj = json.loads(raw)
        obj['body']['reader_trace'].pop()
        path.write_text(canonical(obj))
        with self.assertRaises(InvalidSignature):
            reopened()
        path.write_bytes(raw)
        rec.files[1].write_bytes(rec.files[3].read_bytes())
        with self.assertRaisesRegex(RuntimeError,'trace binding'):
            reopened()

    def test_resigned_reordered_receipts_still_need_matching_server_ids(self):
        from scripts.restore_archive import review
        from cyberengine.private_files import versions
        from cyberengine.store import canonical, digest
        rec = self.recorded()
        path = rec.files[-1]
        body = json.loads(path.read_bytes())['body']
        rows = body['reader_trace']
        rows[0][0],rows[1][0] = rows[1][0],rows[0][0]
        packet = dict(body=body,signature=rec.key.sign(canonical(body).encode()).hex())
        path.write_text(canonical(packet))
        head = dict(revision=digest(versions(*rec.files)),tip=digest(packet))
        with self.assertRaisesRegex(RuntimeError,'trace or audit ID'):
            review(rec.audit.root,rec.binding,rec.public,head)

    def test_missing_trace_is_not_a_stale_head_refusal(self):
        from scripts.restore_archive import fresh
        from cyberengine.store import digest
        rec = self.recorded()
        rec.files[-1].unlink()
        with self.assertRaisesRegex(RuntimeError,'unconfirmed Velero refusal'):
            fresh(rec.audit.root,rec.binding,rec.public,
                  dict(revision=digest(rec.original),tip=rec.previous),refusal='stale')

    def test_expired_revoked_or_changed_grant_stops_retained_review(self):
        rec = self.recorded()
        good = self.grant
        for changes in [dict(expires=1),dict(tenant='summit'),dict(enrollment='d'*64),dict(bindings=[])]:
            self.grant = good | changes
            with self.assertRaises(RuntimeError):
                rec.finish()

    def test_grant_change_after_stale_refusal_prevents_next_worker(self):
        rec = self.recorded()
        count = 0
        def checked():
            nonlocal count
            count += 1
            if count == 3:
                self.assertIsNone(rec.key)
                return self.grant | dict(enrollment='e'*64)
            return self.grant
        rec.authorized = checked
        with self.assertRaisesRegex(RuntimeError,'scope changed'):
            rec.finish()
        self.assertEqual(count,3)

    def test_trace_material_stays_private_even_without_purpose_or_extension(self):
        from scripts.release import check_source
        rec = self.recorded()
        packet = json.loads(rec.files[-1].read_bytes())
        del packet['body']['purpose']
        for name,raw in [('reader.trace',b'{}'),('renamed',json.dumps(packet).encode()),
                         ('record.json',b'{"reader_windows":[]}'),('data',b'{"reader_trace":[]}')]:
            with self.assertRaises(ValueError):
                check_source(name,raw)

    def test_summary_separates_completed_reads_from_interrupted_read(self):
        self.save()
        self.assertEqual(reconcile(self.boots),dict(
            level='Metadata',boots=4,cli_reads=16,matched_pairs=6,bracketed_cli_reads=6,
            metadata_reads=24,scope_denials=24,list_denials=12,http_receipts=96,
            ready_reads=6,control_reads=26,retry_responses=0,partial_denials=2,retained_restore=1,
            withdrawal_denials=8,interrupted_prefixes=1,prefix_reads=3))

    def test_receipt_must_be_unique_on_wire(self):
        for values in ([],['one','two']):
            response = httpx.Response(200,headers=[('Audit-ID',v) for v in values])
            with self.assertRaises(ValueError):
                capture(response,[])

    def test_denials_cannot_be_replaced_by_another_actor_or_positive(self):
        for row in [self.files[0][1],self.files[1][-6],self.files[3][-1]]:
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
        original = rows[8]
        for patch in [dict(userAgent='python-httpx/0.28.1'),dict(user=dict(username='peer')),
                      dict(requestURI=original['requestURI']+'?watch=true'),dict(verb='list'),
                      dict(objectRef=original['objectRef']|dict(subresource='status')),
                      dict(level='Request'),dict(stage='RequestReceived'),dict(responseObject={}),
                      dict(impersonatedUser={}),dict(requestObject={})]:
            with self.subTest(fields=list(patch)):
                rows[8] = original|patch
                self.save()
                with self.assertRaises((ValueError,RuntimeError)):
                    reconcile(self.boots)

    def test_swapped_http_ids_and_cross_boot_reuse_rejected(self):
        rows = self.files[0]
        a,b = rows[7],rows[9]
        a['auditID'],b['auditID'] = b['auditID'],a['auditID']
        self.save()
        with self.assertRaisesRegex(RuntimeError,'ID mismatch'):
            reconcile(self.boots)
        self.files[1][8]['auditID'] = rows[8]['auditID']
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
            self.boots[3][2].pop()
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

    def test_collections_require_exact_denials_even_with_a_corresponding_client_entry(self):
        for position in (3,6):
            row = self.files[0][position]
            uid,actor,path,code = self.boots[0][2][position]
            for status,uri in [(200,path),(403,path+'?limit=1')]:
                with self.subTest(position=position,status=status):
                    row.update(responseStatus=dict(code=status),requestURI=uri)
                    self.boots[0][2][position] = (uid,actor,uri,status)
                    self.save()
                    with self.assertRaises(ValueError):
                        reconcile(self.boots)
            row.update(responseStatus=dict(code=code),requestURI=path)
            self.boots[0][2][position] = (uid,actor,path,code)
            row['objectRef']['name']=''
            self.save()
            with self.assertRaises(ValueError):
                reconcile(self.boots)
            del row['objectRef']['name']

    def test_extra_correlated_list_denial_outside_read_window_rejected(self):
        self.event('default',code=403,listing=True)
        self.save()
        with self.assertRaisesRegex(RuntimeError,'list count'):
            reconcile(self.boots)

    def test_readiness_and_control_traffic_cannot_disappear_or_move(self):
        self.event('default',code=403)
        rows,trace = self.files[3],self.boots[3][2]
        rows.insert(2,rows.pop())
        trace.insert(2,trace.pop())
        self.save()
        summary = reconcile(self.boots)
        self.assertEqual(summary['http_receipts'],97)
        self.assertEqual(summary['retry_responses'],1)
        observed = trace.pop(2)
        with self.assertRaisesRegex(RuntimeError,'trace'):
            reconcile(self.boots)
        trace.insert(2,observed)
        rows.insert(3,rows.pop(2))
        self.save()
        with self.assertRaisesRegex(RuntimeError,'trace'):
            reconcile(self.boots)
        rows.pop(3)
        self.save()
        with self.assertRaisesRegex(RuntimeError,'trace'):
            reconcile(self.boots)

    def test_control_cli_calls_are_matched_in_order_with_http_receipts(self):
        rows = self.files[1]
        rows[24],rows[25] = rows[25],rows[24]
        self.save()
        with self.assertRaisesRegex(RuntimeError,'trace'):
            reconcile(self.boots)

    def test_grant_loss_blocks_read_or_discards_response(self):
        calls = []
        def read():
            calls.append('read')
            return 'result'
        def lost():
            raise httpx.ConnectError('unavailable')
        with self.assertRaisesRegex(RuntimeError,'grant unavailable'):
            guarded(lost,read)
        for invalid in (None,False,{},dict(tenant='summit')):
            with self.assertRaisesRegex(RuntimeError,'invalid Velero grant'):
                guarded(lambda:invalid,read)
        self.assertEqual(calls,[])
        grants = iter([{'tenant':'harbor','expires':1},{'tenant':'harbor','expires':2}])
        with self.assertRaisesRegex(RuntimeError,'changed Velero grant'):
            guarded(lambda:next(grants),read)
        self.assertEqual(calls,['read'])
        self.assertEqual(guarded(lambda:{'tenant':'harbor'},read),'result')

    def replace_copy(self,path):
        copy = self.root/'copy'
        copy.write_bytes(path.read_bytes())
        copy.chmod(0o600)
        copy.replace(path)

    def test_closed_files_and_policy_are_pinned_through_review(self):
        with self.assertRaisesRegex(RuntimeError,'open Velero audit'):
            self.audit.finish()
        self.close_boot()
        summary = self.audit.finish()
        self.assertEqual(summary['closed_files'],4)
        self.assertIs(summary['policy_rechecked'],True)
        self.replace_copy(self.boots[0][0])
        with self.assertRaisesRegex(RuntimeError,'closed audit changed'):
            self.audit.finish()

    def test_replaced_policy_stops_review(self):
        self.close_boot()
        self.replace_copy(self.audit.policy)
        with self.assertRaisesRegex(RuntimeError,'policy'):
            self.audit.finish()

    def test_replacement_while_server_active_is_refused_on_close(self):
        self.replace_copy(self.boots[-1][0])
        with self.assertRaisesRegex(RuntimeError,'replaced'):
            self.close_boot()

    def test_earlier_boot_change_stops_next_start(self):
        with TemporaryDirectory() as directory:
            audit = Audit(Path(directory))
            audit.flags()
            path = audit.boots[0][0]
            path.write_bytes(b'first')
            audit.close_boot()
            path.write_bytes(b'other')
            with self.assertRaisesRegex(RuntimeError,'closed audit changed'):
                audit.flags()
            self.assertEqual(len(audit.boots),1)

    def test_matching_client_and_server_cannot_omit_revision_control(self):
        self.files[1].pop(24)
        self.boots[1][2].pop(24)
        self.save()
        with self.assertRaisesRegex(RuntimeError,'revision controls'):
            reconcile(self.boots)

    def test_outer_confirmation_is_required_after_nested_withdrawal(self):
        self.files[1].pop()
        self.boots[1][2].pop()
        self.save()
        with self.assertRaisesRegex(RuntimeError,'final window'):
            reconcile(self.boots)
