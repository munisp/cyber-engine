import json
import httpx
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.store import canonical, digest, txn
from scripts.anchor import confirm, seal
from scripts.event_review import manifest, reconcile, record_tag, read_tags
from cyberengine.collect import submit_batch
from cyberengine.types import Batch
from scripts.release import check_source
from tests import test_service as base


class CollectorReview(unittest.TestCase):
    setUpClass = classmethod(base.Platform.setUpClass.__func__)
    tearDownClass = classmethod(base.Platform.tearDownClass.__func__)
    token = base.Platform.token
    request = base.Platform.request

    def setUp(self):
        base.Platform.setUp(self)
        self.sender = Ed25519PrivateKey.generate()
        self.auditor = Ed25519PrivateKey.generate()
        self.batches = [dict(events=[base.ev('inventory', str(i)) for i in group])
                        for group in ((1, 2), (3,))]
        self.packet = self.sign(self.batches)
        self.tags = [self.submit(batch['events'])[1] for batch in self.batches]
        self.receipt = seal(self.cfg, 'harbor', self.auditor)

    def submit(self, events, dropped=0, url='https://127.0.0.1/v1/harbor/events'):
        return submit_batch(self.c, url, self.token('inventory'), events, dropped)

    def sign(self, batches):
        return manifest(self.cfg, 'harbor', 'inventory', batches, self.sender)

    def review(self, **overrides):
        args = dict(tenant='harbor', source='inventory', packet=self.packet,
                    producer=self.sender.public_key(), expected=digest(self.packet),
                    receipt=self.receipt, auditor=self.auditor.public_key(),
                    checkpoint=digest(self.receipt))
        return reconcile(self.cfg, **(args | overrides))

    def restart_inputs(self):
        from scripts.anchor import save
        path = self.root/'restart.receipt'
        path.unlink(missing_ok=True)
        pin = save(path, self.receipt)
        proof = ('harbor', self.auditor.public_key(), path, pin)
        return proof, self.packet['body']['entries'], self.tags

    def test_restart_rebuilds_each_batch_independently_of_row_order(self):
        from scripts.stream import verified_prefix
        with txn(self.cfg, 'harbor') as db:
            db.execute('UPDATE event SET rowid=-rowid')
        point, rebuilt = verified_prefix(self.cfg, 'harbor', *self.restart_inputs())
        self.assertEqual(rebuilt, dict(batches=2, events=3))
        self.assertEqual(point['tag'], self.tags[-1])
        self.assertEqual(self.retained()['retention']['reverified_batches'], rebuilt['batches'])

    def test_restart_rejects_redistributed_counts_even_with_correct_tags(self):
        from scripts.stream import match_prefix
        proof, entries, tags = self.restart_inputs()
        for left, right in ((1,2), (2.0,1), (2,True), (3,0), (0,3)):
            with self.subTest(counts=(left,right)), self.assertRaises(RuntimeError):
                match_prefix(self.cfg,'harbor',proof,[(left,entries[0][1]),(right,entries[1][1])],tags)

    def test_restart_cannot_rebuild_a_retired_batch_from_its_digest(self):
        from scripts.stream import match_prefix
        with patch('cyberengine.api.retention_cutoff', return_value=base.now()+1):
            self.assertEqual(self.request('custodian','expire',dict(enabled=True))['pruned'], 3)
        later = dict(events=[base.ev('inventory','post-expiry')])
        self.batches.append(later)
        self.tags.append(self.submit(later['events'])[1])
        self.packet = self.sign(self.batches)
        self.receipt = seal(self.cfg,'harbor',self.auditor)
        self.assertEqual(self.retained()['retention']['fully_retired_batches'],2)
        with self.assertRaisesRegex(RuntimeError, 'prefix could not be verified'):
            match_prefix(self.cfg, 'harbor', *self.restart_inputs())

    def test_restart_requires_current_collector_assignment(self):
        from scripts.stream import match_prefix
        actor = self.cfg['tenants']['harbor']['access']['harbor-inventory']
        for changes in [dict(source='identity'),dict(role='analyst')]:
            with patch.dict(actor, changes), self.assertRaisesRegex(RuntimeError,'inactive inventory'):
                match_prefix(self.cfg, 'harbor', *self.restart_inputs())

    def test_inventory_replay_requires_a_read_only_snapshot(self):
        from cyberengine.store import verify_inventory_cut
        _, entries, tags = self.restart_inputs()
        with txn(self.cfg,'harbor') as db, self.assertRaisesRegex(ValueError,'read-only'):
            verify_inventory_cut(db,self.cfg,'harbor',self.receipt['body']['seq'],entries,tags)

    def test_inventory_cut_requires_exact_order_even_for_intact_events(self):
        from cyberengine.store import _InventoryCut
        _, entries, tags = self.restart_inputs()
        with txn(self.cfg, 'harbor', False) as db:
            audit = [tuple(r) for r in db.execute('SELECT seq,actor,verb,ref,tag FROM audit ORDER BY seq')]
        refs = [r[3] for r in audit if r[2]=='ingest']
        bodies = [canonical(e.model_dump()) for batch in self.batches for e in Batch.model_validate(batch).events]
        for order in ((1,0,2),(0,2,1),(2,1,0)):
            cut = _InventoryCut('harbor',self.receipt['body']['seq'],entries,tags)
            for row in audit:
                cut.observe(*row)
            for ref,index in zip(refs,order,strict=True):
                cut.retain(ref,'inventory',bodies[index])
            with self.assertRaisesRegex(ValueError,'payload mismatch'):
                cut.finish()

    def test_inventory_cut_rejects_wrong_source_or_repeated_witness(self):
        from cyberengine.store import _InventoryCut
        _, entries, tags = self.restart_inputs()
        cut = _InventoryCut('harbor',self.receipt['body']['seq'],entries,tags)
        first = (1,'harbor-inventory','ingest','sample','tag')
        cut.observe(*first)
        with self.assertRaisesRegex(ValueError,'unexpected inventory source'):
            cut.retain('sample','network','{}')
        with self.assertRaisesRegex(ValueError,'unexpected inventory witness'):
            cut.observe(*first)

    def test_first_live_audit_read_matches_exact_sender_cut(self):
        from scripts.stream import match_prefix, match_live_tail
        point = match_prefix(self.cfg, 'harbor', *self.restart_inputs())
        self.assertEqual(point['tag'], self.tags[-1])
        response = self.request('custodian', 'audit?offset='+str(point['seq']-1))
        match_live_tail(point, response)

    def live_reads(self):
        from scripts.stream import match_prefix
        point = match_prefix(self.cfg, 'harbor', *self.restart_inputs())
        reads = []
        for actor, op, params in [('custodian', 'audit', {'offset': str(point['seq']-1)}),
                                  ('analyst', 'metrics', {'id':'before'}),
                                  ('analyst', 'metrics', {'id':'after'})]:
            reply = self.c.get('/v1/harbor/'+op, params=params,
                               headers={'Authorization':'Bearer '+self.token(actor)})
            self.assertEqual(reply.status_code, 200)
            data = reply.json()
            reads.append((data['audit_tag'], digest([params, None, data['data']])))
        return point, reads

    def watched_reads(self):
        # Match the private file mode of the disposable stream processes.
        for tenant in ('harbor','summit'):
            (self.cfg['_root']/tenant/'state.db').chmod(0o600)
        return self.live_reads()

    def test_release_watch_refuses_nonprivate_database(self):
        from contextlib import ExitStack
        from scripts.stream import watch_reads
        point, reads = self.watched_reads()
        (self.cfg['_root']/'harbor'/'state.db').chmod(0o640)
        with ExitStack() as stack, self.assertRaises(ValueError):
            watch_reads(stack,self.cfg,'harbor',point,reads)

    def test_release_watch_allows_peer_activity_and_rollback(self):
        from contextlib import ExitStack
        from scripts.stream import watch_reads, verify_restart_reads
        from concurrent.futures import ThreadPoolExecutor
        point, reads = self.watched_reads()
        with ExitStack() as stack, ThreadPoolExecutor(1) as workers:
            check = workers.submit(watch_reads,stack,self.cfg,'harbor',point,reads).result()
            self.assertEqual(verify_restart_reads(self.cfg,'harbor',point,reads),3)
            self.request('analyst','metrics',t='summit')
            with self.assertRaises(InterruptedError):
                with txn(self.cfg,'harbor') as db:
                    db.execute('CREATE TABLE rolled_back(id INTEGER)')
                    raise InterruptedError
            check()
            check()

    def test_release_watch_rejects_later_authenticated_read(self):
        from contextlib import ExitStack
        from scripts.stream import watch_reads
        point, reads = self.watched_reads()
        with ExitStack() as stack:
            check = watch_reads(stack,self.cfg,'harbor',point,reads)
            self.request('analyst','metrics')
            with self.assertRaises(RuntimeError):
                check()

    def test_release_watch_rejects_commit_even_if_the_audit_tail_is_unchanged(self):
        from contextlib import ExitStack
        from scripts.stream import watch_reads
        point, reads = self.watched_reads()
        with ExitStack() as stack:
            check = watch_reads(stack,self.cfg,'harbor',point,reads)
            with txn(self.cfg,'harbor') as db:
                db.execute('CREATE TABLE new_generation(id INTEGER)')
            with self.assertRaises(RuntimeError):
                check()

    def test_release_watch_refuses_byte_identical_key_replacement(self):
        from contextlib import ExitStack
        from scripts.stream import watch_reads
        from cyberengine.stage import write_private
        point, reads = self.watched_reads()
        with ExitStack() as stack:
            check = watch_reads(stack,self.cfg,'harbor',point,reads)
            key = self.cfg['_root']/'harbor'/'audit.key'
            replacement = key.with_suffix('.copy')
            write_private(replacement,key.read_bytes())
            replacement.replace(key)
            with self.assertRaises(RuntimeError):
                check()

    def test_release_watch_requires_matching_terminal_position_and_scope(self):
        from contextlib import ExitStack
        from scripts.stream import watch_reads
        point, reads = self.watched_reads()
        with ExitStack() as stack:
            for tenant,cut,samples in [('summit',point,reads),('harbor',point,reads[::-1]),
                    ('harbor',point,reads[:2]),('harbor',point|dict(seq=point['seq']-1),reads)]:
                with self.subTest(tenant=tenant),self.assertRaises(RuntimeError):
                    watch_reads(stack,self.cfg,tenant,cut,samples)
            with self.assertRaises(RuntimeError):
                watch_reads(stack,self.cfg|dict(mode='other'),'harbor',point,reads)

    def test_release_watch_rechecks_earlier_seals_even_when_replaced_identically(self):
        from scripts.stream import check_seals
        from scripts.anchor import save
        from cyberengine.private_files import versions
        with tempfile.TemporaryDirectory() as folder:
            archives = {}
            for tenant in ('harbor','summit'):
                archives[tenant] = []
                for cut in (66,133):
                    path = Path(folder)/(tenant+str(cut))
                    archives[tenant].append((path,save(path,[tenant,cut])))
            before = versions(*(p for group in archives.values() for p,_ in group))
            check_seals(archives,before)
            first = archives['harbor'][0][0]
            tmp = first.with_suffix('.replacement')
            save(tmp,['harbor',66])
            tmp.replace(first)
            with self.assertRaises(RuntimeError):
                check_seals(archives,before)
            fresh = versions(*(p for group in archives.values() for p,_ in group))
            archives['harbor'][0] = (first,archives['summit'][0][1])
            with self.assertRaises(RuntimeError):
                check_seals(archives,fresh)

    def test_restart_requires_distinct_ordered_reads_at_the_exact_cut(self):
        from scripts.stream import verify_restart_reads
        point, reads = self.live_reads()
        self.assertEqual(verify_restart_reads(self.cfg, 'harbor', point, reads), 3)
        wrong_ref = (reads[-1][0], digest('different response'))
        for bad in [reads[:2], reads[::-1], reads[:2]+[reads[1]], reads[:2]+[wrong_ref],
                    reads[:2]+[(reads[1][0], reads[2][1])]]:
            with self.subTest(reads=bad), self.assertRaises(RuntimeError):
                verify_restart_reads(self.cfg, 'harbor', point, bad)
        for change in [dict(seq=point['seq']-1), dict(tag=digest('other prefix'))]:
            with self.assertRaises(RuntimeError):
                verify_restart_reads(self.cfg, 'harbor', point | change, reads)
        with self.assertRaises(RuntimeError):
            verify_restart_reads(self.cfg, 'summit', point, reads)

    def archive_fixture(self):
        from hashlib import sha256
        from cyberengine.store import snapshot
        from scripts import stream_archive
        from scripts.stream import retain_reads
        point, reads = self.live_reads()
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        data, trust = root/'data', root/'trust'
        for folder in (data,trust):
            folder.mkdir(mode=0o700)
        path, image = root/'read.receipt', root/'encrypted'
        pin = retain_reads(path, self.auditor, 'harbor', 2, point, reads)
        head = snapshot(self.cfg, 'harbor', image)
        from scripts.anchor import save
        plan = root/'producer'
        sender = (plan, self.sender.public_key(), save(plan, self.packet))
        paths = [root/f'{n}.tag' for n in range(len(self.tags))]
        for target, tag in zip(paths, self.tags, strict=True):
            record_tag(target, tag)
        args = (data,trust,'harbor',self.cfg,image,sha256(image.read_bytes()).hexdigest(),
                head,self.auditor,(2,),sender,paths,[(path,pin)])
        self.archive_pin = stream_archive.retain(*args)
        return args

    def publication_inputs(self):
        args = self.archive_fixture()
        data, trust = (args[0].parent/name for name in ('copies','private'))
        for path in (data, trust):
            path.mkdir(mode=0o700)
        return (data,trust,*args[2:])

    def test_interrupted_archive_publication_uses_real_worker_exits(self):
        from scripts import stream_archive
        result = stream_archive.publication_drill(*self.archive_fixture()[2:])
        self.assertEqual(result, dict(exits=dict(partial=71,synced=72,linked=73,published=74),
                                     incomplete_rejected=2, replacement_rejected=True,
                                     reconstructed={phase:dict(events=3,batches=2,receipts=2)
                                                    for phase in ('linked','published')},
                                     resume_authorized=False))

    def test_archive_publication_digest_is_distinct_and_read_only(self):
        from scripts import stream_archive
        from cyberengine.private_files import versions
        args = self.publication_inputs()
        marker = args[1]/'harbor'/'anchor.pin'
        pins = []
        def accept(pin):
            self.assertFalse(marker.exists())
            pins.append(pin)
        anchor = stream_archive.retain(*args, prepared=accept)
        publication, = pins
        self.assertNotEqual(publication, anchor)
        review = (*args[:3], (2,))
        before = versions(marker)
        result = stream_archive.confirm_publication(*review, publication)
        self.assertEqual(result, stream_archive.review(*review, anchor))
        self.assertFalse(result['resume_authorized'])
        with self.assertRaises(ValueError):
            stream_archive.confirm_publication(*review, anchor)
        with self.assertRaises(ValueError):
            stream_archive.review(*review, publication)
        self.assertEqual(versions(marker), before)

    def test_archive_publication_requires_original_file_revisions(self):
        from scripts import stream_archive
        args = self.publication_inputs()
        pins = []
        stream_archive.retain(*args, prepared=pins.append)
        self.substitute(args[0]/'harbor'/'scope.receipt')
        with patch.object(stream_archive, 'recover') as recover, self.assertRaises(ValueError):
            stream_archive.confirm_publication(*args[:3], (2,), pins[0])
        recover.assert_not_called()

    def test_archive_publication_refusal_leaves_no_anchor_or_staging_name(self):
        from scripts import stream_archive
        args = self.publication_inputs()
        def refuse(pin):
            raise RuntimeError('unavailable witness')
        with self.assertRaisesRegex(RuntimeError, 'unavailable witness'):
            stream_archive.retain(*args, prepared=refuse)
        self.assertEqual(sorted(p.name for p in (args[1]/'harbor').iterdir()), ['audit.key','backup.key'])
        with self.assertRaises(FileExistsError):
            stream_archive.retain(*args)

    def test_archive_publication_change_before_link_blocks_commit(self):
        from scripts import stream_archive
        args = self.publication_inputs()
        def replace(pin):
            self.substitute(args[-1][0][0])
        with self.assertRaises(ValueError):
            stream_archive.retain(*args, prepared=replace)
        self.assertFalse((args[1]/'harbor'/'anchor.pin').exists())

    def test_archive_publication_rechecks_marker_after_recovery(self):
        from scripts import stream_archive
        args = self.publication_inputs()
        pins = []
        stream_archive.retain(*args, prepared=pins.append)
        original = stream_archive.review
        def replace(*inputs):
            result = original(*inputs)
            self.substitute(args[1]/'harbor'/'anchor.pin')
            return result
        with patch.object(stream_archive, 'review', side_effect=replace) as run, self.assertRaises(ValueError):
            stream_archive.confirm_publication(*args[:3], (2,), pins[0])
        run.assert_called_once()

    def test_recovery_refuses_another_genuine_anchor_for_the_same_ledger(self):
        from cyberengine.store import snapshot
        from hashlib import sha256
        from scripts import stream_archive
        args = self.archive_fixture()
        data, trust = args[:2]
        other = data.parent/'other'
        other.mkdir(mode=0o700)
        keys = data.parent/'new-pins'
        keys.mkdir(mode=0o700)
        image = data.parent/'second'
        head = snapshot(self.cfg,'harbor',image)
        pin = stream_archive.retain(other,keys,'harbor',self.cfg,image,
                                    sha256(image.read_bytes()).hexdigest(),head,*args[7:])
        self.assertEqual(head,args[6])
        self.assertNotEqual(pin,self.archive_pin)
        with self.assertRaises(ValueError):
            stream_archive.review(other,keys,'harbor',(2,),self.archive_pin)
        self.assertEqual(stream_archive.review(other,keys,'harbor',(2,),pin)['events'],3)

    def journal_fixture(self, *phases):
        from scripts import review_journal as journal
        data, trust = self.archive_fixture()[:2]
        folder = data.parent/'review'
        folder.mkdir(mode=0o700)
        inputs = (data, trust, 'harbor', (2,), self.archive_pin)
        for phase in phases:
            journal.run(folder,phase,'stream',inputs)
        return folder, inputs

    def substitute(self,path):
        copy = path.with_name('replacement')
        copy.write_bytes(path.read_bytes())
        copy.chmod(0o600)
        copy.replace(path)

    def pinned_fixture(self):
        from scripts import review_journal as journal
        folder, inputs = self.journal_fixture('prepare')
        owner = folder.parent/'witness'
        owner.mkdir(mode=0o700)
        ack = owner/'review.pin'
        status = journal.run(folder,'record-pinned','stream',inputs,ack=ack)
        self.assertIs(status['confirmed'],False)
        self.assertIs(status['resume_authorized'],False)
        return folder, inputs, ack

    def test_pinned_confirmation_replays_and_private_files_never_ship(self):
        from scripts import review_journal as journal, stream_archive
        folder, inputs, ack = self.pinned_fixture()
        expected = stream_archive.review(*inputs)
        with patch.object(stream_archive,'review',wraps=stream_archive.review) as replay:
            actual = journal.run(folder,'confirm-pinned','stream',inputs,ack=ack)
            replay.assert_called_once_with(*inputs)
        self.assertEqual(actual,expected)
        self.assertFalse(actual['resume_authorized'])
        for file in (folder/'intent.pin',folder/'result.receipt',ack):
            self.assertEqual(file.stat().st_mode & 0o777,0o600)
            packet = json.loads(file.read_bytes())
            for stripped in (False,True):
                if stripped:
                    del packet['purpose']
                with self.subTest(file=file.name,stripped=stripped),self.assertRaises(ValueError):
                    check_source('renamed.json',canonical([packet]).encode())

    def test_changed_archive_stops_before_decryption(self):
        from scripts import review_journal as journal, stream_archive
        folder, inputs = self.journal_fixture('prepare')
        self.substitute(inputs[0]/'harbor'/'ledger.backup')
        with patch.object(stream_archive,'recover',side_effect=AssertionError('early decrypt')):
            with self.assertRaises(journal.Replaced):
                journal.run(folder,'record','stream',inputs)
        self.assertFalse((folder/'result.receipt').exists())

    def test_pinned_journal_cannot_downgrade_or_use_a_copied_ack(self):
        from scripts import review_journal as journal, stream_archive
        folder, inputs, ack = self.pinned_fixture()
        with patch.object(stream_archive,'recover',side_effect=AssertionError('early decrypt')):
            for phase,path in [('confirm',None),('confirm-pinned',None),('confirm',ack)]:
                with self.subTest(phase=phase,path=path),self.assertRaises(ValueError):
                    journal.run(folder,phase,'stream',inputs,ack=path)
            self.substitute(ack)
            with self.assertRaises(journal.Replaced):
                journal.run(folder,'confirm-pinned','stream',inputs,ack=ack)

    def test_ack_is_exclusive_and_requires_a_separate_private_directory(self):
        from scripts import review_journal as journal
        folder, inputs = self.journal_fixture('prepare')
        owner = folder.parent/'witness'
        owner.mkdir(mode=0o700)
        existing = owner/'review.pin'
        existing.write_bytes(b'preserve')
        for path in (existing,folder/'new.pin',inputs[0]/'harbor'/'new.pin'):
            with self.subTest(path=path),self.assertRaises(ValueError):
                journal.run(folder,'record-pinned','stream',inputs,ack=path)
            self.assertFalse((folder/'result.receipt').exists())
        self.assertEqual(existing.read_bytes(),b'preserve')

    def test_credential_free_confirmation_checks_ack_after_archive_replay(self):
        from scripts import review_journal as journal, stream_archive
        folder, inputs, ack = self.pinned_fixture()
        read = stream_archive.review
        def change(*args):
            result = read(*args)
            self.substitute(ack)
            return result
        with patch.object(stream_archive,'review',side_effect=change) as replay:
            with self.assertRaises(ValueError):
                journal.run(folder,'confirm-pinned','stream',inputs,ack=ack)
            replay.assert_called_once()

    def test_loss_before_ack_publication_leaves_no_confirmation_or_retry(self):
        from scripts import review_journal as journal
        folder, inputs = self.journal_fixture('prepare')
        owner = folder.parent/'witness'
        owner.mkdir(mode=0o700)
        ack = owner/'review.pin'
        def stop(point):
            if point=='ack_synced':
                raise InterruptedError()
        with self.assertRaises(InterruptedError):
            journal._run(folder,'record-pinned','stream',inputs,stop,ack=ack)
        self.assertEqual(list(owner.iterdir()),[])
        self.assertTrue((folder/'result.receipt').exists())
        for phase,path in [('confirm',None),('confirm-pinned',ack),('record-pinned',ack)]:
            with self.subTest(phase=phase),self.assertRaises((ValueError,FileNotFoundError)):
                journal.run(folder,phase,'stream',inputs,ack=path)

    def test_pinned_review_recovers_after_link_before_ack_directory_sync(self):
        from multiprocessing import get_context
        from scripts import review_journal as journal
        folder, inputs = self.journal_fixture('prepare')
        owner = folder.parent/'witness'
        owner.mkdir(mode=0o700)
        ack = owner/'review.pin'
        exit_code = journal._writer(get_context('spawn'),folder,'record-pinned','stream',
                                    inputs,'ack_linked',87,ack=ack)
        self.assertEqual(exit_code,87)
        before = ack.stat()
        result = journal.run(folder,'confirm-pinned','stream',inputs,ack=ack)
        self.assertEqual(result['events'],3)
        self.assertIs(result['resume_authorized'],False)
        self.assertEqual(before.st_ctime_ns,ack.stat().st_ctime_ns)

    def test_identical_archive_copy_requires_a_new_journal(self):
        from scripts import review_journal as journal
        folder, inputs = self.journal_fixture('prepare')
        self.substitute(inputs[0]/'harbor'/'ledger.backup')
        with self.assertRaises(journal.Replaced):
            journal.run(folder,'record','stream',inputs)
        self.assertFalse((folder/'result.receipt').exists())
        fresh = folder.parent/'fresh'
        fresh.mkdir(mode=0o700)
        for phase in ('prepare','record','confirm'):
            result = journal.run(fresh,phase,'stream',inputs)
        self.assertEqual(result['events'],3)
        self.assertIs(result['resume_authorized'],False)

    def test_replaced_anchor_refuses_confirmation_after_record(self):
        from scripts import review_journal as journal
        folder, inputs = self.journal_fixture('prepare','record')
        self.substitute(inputs[1]/'harbor'/'anchor.pin')
        with self.assertRaises(journal.Replaced):
            journal.run(folder,'confirm','stream',inputs)

    def test_intent_copy_cannot_advance(self):
        from scripts import review_journal as journal
        folder, inputs = self.journal_fixture('prepare')
        self.substitute(folder/'intent.pin')
        with self.assertRaises(journal.Replaced):
            journal.run(folder,'record','stream',inputs)
        self.assertFalse((folder/'result.receipt').exists())

    def test_intent_revision_is_bound_in_result(self):
        from scripts import review_journal as journal
        folder, inputs = self.journal_fixture('prepare','record')
        path = folder/'intent.pin'
        path.write_bytes(path.read_bytes())
        with self.assertRaisesRegex(journal.Replaced,'result'):
            journal.run(folder,'confirm','stream',inputs)

    def test_relocated_intent_cannot_advance(self):
        from scripts import review_journal as journal
        folder, inputs = self.journal_fixture('prepare')
        other = folder.parent/'other-review'
        other.mkdir(mode=0o700)
        (folder/'intent.pin').rename(other/'intent.pin')
        with self.assertRaises(journal.Replaced):
            journal.run(other,'record','stream',inputs)

    def test_late_source_change_withholds_acknowledgement_and_review(self):
        from scripts import review_journal as journal
        folder, inputs = self.journal_fixture('prepare')
        def change(point):
            if point=='linked':
                self.substitute(inputs[0]/'harbor'/'2.receipt')
        with self.assertRaises(ValueError):
            journal._run(folder,'record','stream',inputs,change)
        self.assertEqual({p.name for p in folder.iterdir()},{'intent.pin','result.receipt'})
        with self.assertRaises(journal.Replaced):
            journal.run(folder,'confirm','stream',inputs)

    def test_late_unknown_file_blocks_acknowledgement(self):
        from scripts import review_journal as journal
        folder, inputs = self.journal_fixture()
        def change(point):
            if point=='linked':
                (folder/'unrelated').touch(mode=0o600)
        with self.assertRaises(ValueError):
            journal._run(folder,'prepare','stream',inputs,change)
        self.assertEqual({p.name for p in folder.iterdir()},{'intent.pin','unrelated'})

    def test_legacy_intent_never_upgraded_in_place(self):
        from scripts import review_journal as journal, stream_archive
        folder, inputs = self.journal_fixture()
        old = dict(purpose='offline-review-intent-v1',profile='stream',
                   request=digest(['stream',*inputs[2:]]),result=digest(stream_archive.review(*inputs)))
        path = folder/'intent.pin'
        path.write_text(canonical(old))
        path.chmod(0o600)
        with self.assertRaises(journal.Replaced):
            journal.run(folder,'record','stream',inputs)
        self.assertEqual(path.read_text(),canonical(old))
        self.assertFalse((folder/'result.receipt').exists())

    def test_private_journal_interruptions_leave_only_completed_phases(self):
        from scripts import review_journal as journal, stream_archive
        data, trust = self.archive_fixture()[:2]
        inputs = (data, trust, 'harbor', (2,), self.archive_pin)
        expected = stream_archive.review(*inputs)
        proof = journal.drill(data.parent, 'stream', inputs, expected)
        self.assertEqual(proof['unpublished_exits'], {
            'prepare': {'partial': 80, 'synced': 82},
            'record': {'partial': 81, 'synced': 83}})
        self.assertEqual(proof['writer_exits'], [78, 79])
        self.assertEqual(proof['linked'],dict(exits=[84,85],read_only_confirmation=True,copy_rejected=True))
        self.assertEqual(proof['pinned'],dict(writer_exit=86,confirmed=True,downgrade_rejected=True,
                                              rewrite_rejected=True,independent_custody=False))
        self.assertIs(proof['resume_authorized'], False)

    def test_journal_rechecks_sources_at_publication(self):
        from scripts import review_journal as journal
        data, trust = self.archive_fixture()[:2]
        inputs = (data, trust, 'harbor', (2,), self.archive_pin)
        folder = data.parent/'review'
        folder.mkdir(mode=0o700)
        journal.run(folder, 'prepare', 'stream', inputs)
        intent = folder/'intent.pin'
        original = intent.stat()
        source = trust/'harbor'/'anchor.pin'
        seen = []

        def change(point):
            seen.append(point)
            self.assertEqual(list(folder.iterdir()), [intent])
            if point == 'synced':
                replacement = source.with_suffix('.next')
                replacement.write_bytes(source.read_bytes())
                replacement.chmod(0o600)
                replacement.replace(source)

        with self.assertRaises(ValueError):
            journal._run(folder, 'record', 'stream', inputs, change)
        self.assertEqual(seen, ['partial', 'synced'])
        self.assertEqual(list(folder.iterdir()), [intent])
        self.assertEqual(original.st_ctime_ns, intent.stat().st_ctime_ns)
        with self.assertRaises(journal.Incomplete):
            journal.run(folder, 'confirm', 'stream', inputs)

    def test_loss_between_link_and_directory_sync_requires_read_only_confirmation(self):
        from multiprocessing import get_context
        from scripts import review_journal as journal
        data, trust = self.archive_fixture()[:2]
        inputs = (data, trust, 'harbor', (2,), self.archive_pin)
        folder = data.parent/'review'
        folder.mkdir(mode=0o700)
        journal.run(folder, 'prepare', 'stream', inputs)
        peer = get_context('spawn')
        self.assertEqual(journal._writer(peer, folder, 'record', 'stream', inputs, 'linked', 84), 84)
        receipt = folder/'result.receipt'
        before = receipt.stat()
        with self.assertRaises(ValueError):
            journal.run(folder, 'record', 'stream', inputs)
        replay = journal.run(folder, 'confirm', 'stream', inputs)
        self.assertEqual(replay['events'], 3)
        self.assertIs(replay['resume_authorized'], False)
        self.assertEqual(before.st_ctime_ns, receipt.stat().st_ctime_ns)

    def test_journal_directory_change_prevents_acknowledgement(self):
        from scripts import review_journal as journal
        directory = self.root/'new'
        directory.mkdir(mode=0o700)
        old = self.root/'old'

        def changed(point):
            if point == 'linked':
                directory.rename(old)
                directory.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            journal._publish(directory, 'intent.pin', {'n': 1}, lambda: None, changed)
        self.assertEqual(list(directory.iterdir()), [])
        self.assertEqual((old/'intent.pin').read_text(), canonical({'n': 1}))

    def test_simultaneous_publications_keep_one_original(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        from scripts import review_journal as journal
        folder = self.root/'race'
        folder.mkdir(mode=0o700)
        barrier = Barrier(2, timeout=10)

        def attempt(index):
            def observe(point):
                if point == 'synced':
                    barrier.wait()
            try:
                journal._publish(folder, 'intent.pin', {'writer': index}, lambda: None, observe)
                return index
            except FileExistsError:
                return None

        with ThreadPoolExecutor(2) as pool:
            outcomes = list(pool.map(attempt, (1, 2)))
        self.assertEqual(outcomes.count(None), 1)
        winner = next(x for x in outcomes if x is not None)
        path = folder/'intent.pin'
        self.assertEqual(list(folder.iterdir()), [path])
        self.assertEqual(path.read_bytes(), canonical({'writer': winner}).encode())
        self.assertEqual(path.stat().st_nlink, 1)
        self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_incomplete_review_never_returns_findings_or_overwrites_receipts(self):
        from scripts import review_journal as journal
        data, trust = self.archive_fixture()[:2]
        inputs = (data,trust,'harbor',(2,),self.archive_pin)
        folder = data.parent/'review'
        folder.mkdir(mode=0o700)
        def run(phase):
            return journal.run(folder,phase,'stream',inputs)
        for phase in ('record','confirm'):
            with self.assertRaises(ValueError):
                run(phase)
        self.assertEqual(run('prepare'), dict(phase='prepare',confirmed=False,resume_authorized=False))
        with self.assertRaises(journal.Incomplete):
            run('confirm')
        with self.assertRaises(ValueError):
            run('prepare')
        with self.assertRaises(ValueError):
            journal.run(folder,'record','stream',inputs[:-1]+('0'*64,))
        self.assertFalse((folder/'result.receipt').exists())
        self.assertFalse(run('record')['confirmed'])
        with self.assertRaises(ValueError):
            run('record')
        self.assertEqual(run('confirm')['events'],3)
        for name in ('intent.pin','result.receipt'):
            path = folder/name
            original = path.read_bytes()
            for bad in (original+b' ', b'{}'):
                path.write_bytes(bad)
                with self.assertRaises(ValueError):
                    run('confirm')
            path.write_bytes(original)
        (folder/'intent.pin').unlink()
        with self.assertRaises(ValueError):
            run('confirm')

    def test_changed_journal_during_replay_refuses_confirmation(self):
        from scripts import review_journal as journal, stream_archive
        data, trust = self.archive_fixture()[:2]
        inputs = (data,trust,'harbor',(2,),self.archive_pin)
        folder = data.parent/'review'
        folder.mkdir(mode=0o700)
        for phase in ('prepare','record'):
            journal.run(folder,phase,'stream',inputs)
        review = stream_archive.review
        def replace(*args):
            result = review(*args)
            path = folder/'intent.pin'
            swap = folder/'swap'
            swap.write_bytes(path.read_bytes())
            swap.chmod(0o600)
            swap.replace(path)
            return result
        with patch.object(stream_archive, 'review', side_effect=replace) as hook:
            with self.assertRaises(ValueError):
                journal.run(folder,'confirm','stream',inputs)
            hook.assert_called_once()

    def test_restart_archive_needs_no_original_sender_or_database(self):
        from scripts import stream_archive
        args = self.archive_fixture()
        with self.assertRaises(FileExistsError):
            stream_archive.retain(*args)
        args[4].unlink()
        args[-1][0][0].unlink()
        args[-3][0].unlink()
        for path in args[-2]:
            path.unlink()
        data, trust = args[:2]
        self.request('analyst', 'metrics')  # Live ledger has moved beyond this archive.
        result = stream_archive.review(data, trust, 'harbor', (2,), self.archive_pin)
        self.assertEqual(result, dict(tenant='harbor',events=3,rechecked_files=7,rebuilt=dict(batches=2,events=3,receipts=2),
            windows=[dict(after_batch=2,verified_reads=3)],promoted=False,
            resume_authorized=False,independent_custody=False))
        for wrong in [(data, data, 'harbor', (2,)), (data, trust, 'summit', (2,)),
                      (data, trust, 'harbor', (True,)), (data,trust,'harbor',(2,2))]:
            with self.assertRaises((OSError,ValueError)):
                stream_archive.review(*wrong, self.archive_pin)

    def archived_variant(self, data, trust, update):
        """Pin a genuine new reviewer signature so inner provenance checks run."""
        from scripts.queue_custody import sign
        target = data/'harbor'/'manifest.receipt'
        body = json.loads(target.read_bytes())['body']
        update(body)
        signed = sign(self.auditor, body)
        target.write_text(canonical(signed))
        anchor = dict(public=self.auditor.public_key().public_bytes_raw().hex(), pin=digest(signed))
        (trust/'harbor'/'anchor.pin').write_text(canonical(anchor))
        return digest(anchor)

    def witnessed_inputs(self):
        from scripts.event_spool import WitnessedOutbox
        args = list(self.publication_inputs())
        folder, journal, pins, captures = [args[0].parent/name for name in
                                           ('sender','journal','pins','captures')]
        for path in (folder, journal, pins, captures):
            path.mkdir(mode=0o700)
        key = Ed25519PrivateKey.generate()
        box = WitnessedOutbox(folder, journal, pins, self.cfg, 'harbor', args[9], key,
                              captures=captures, create=True)
        for i, batch in enumerate(self.batches):
            box.capture(i, batch)
            box.reserve(i)
            box.record(i, self.tags[i])
        args[10] = [folder/f'{i}.tag' for i in range(len(self.tags))]
        return args, (journal, pins, key.public_key(), box.tip), key

    def test_offline_replays_signed_delivery_without_sender_files(self):
        from scripts import stream_archive
        args, source, _ = self.witnessed_inputs()
        pin = stream_archive.retain(*args, delivery=source)
        for path in (*source[:2], args[10][0].parent):
            for item in path.iterdir():
                item.unlink()
            path.rmdir()
        args[9][0].unlink()
        result = stream_archive.review(*args[:3], (2,), pin)
        self.assertEqual(result['delivery'], dict(verified_captures=2, signed_records=5, final_tip_matched=True))
        self.assertFalse(result['resume_authorized'])
        self.assertNotIn('delivery', stream_archive.review(args[0].parent/'data', args[0].parent/'trust',
                                                            'harbor', (2,), self.archive_pin))

    def test_delivery_rejects_unconfirmed_sources_before_publication(self):
        from scripts import stream_archive
        args, source, _ = self.witnessed_inputs()
        journal, pins, public, tip = source
        for key, final in [(self.sender.public_key(),tip), (self.auditor.public_key(),tip),
                           (public,digest('other')), (Ed25519PrivateKey.generate().public_key(),tip)]:
            with self.assertRaises((ValueError,InvalidSignature)):
                stream_archive.retain(*args, delivery=(journal,pins,key,final))
        (pins/'3.pin').write_text(tip)
        with self.assertRaises(ValueError):
            stream_archive.retain(*args, delivery=source)
        (pins/'3.pin').unlink()
        with self.assertRaises(FileNotFoundError):
            stream_archive.retain(*args, delivery=source)
        self.assertFalse((args[1]/'harbor'/'anchor.pin').exists())

    def test_reviewer_signature_cannot_replace_missing_or_changed_delivery_proof(self):
        from scripts import stream_archive
        args, source, _ = self.witnessed_inputs()
        stream_archive.retain(*args, delivery=source)
        path = args[0]/'harbor'/'manifest.receipt'
        original = path.read_bytes()
        for change in [lambda p:p['records'].pop(), lambda p:p['records'].reverse(),
                       lambda p:p.update(final_tip=digest('other')), lambda p:p['capture_seals'].reverse(),
                       lambda p:p['records'][2].update(signature='00'*64),
                       lambda p:p.update(witness_public=self.sender.public_key().public_bytes_raw().hex())]:
            path.write_bytes(original)
            pin = self.archived_variant(*args[:2], lambda body:change(body['delivery']))
            with self.assertRaises((ValueError,InvalidSignature)):
                stream_archive.review(*args[:3], (2,), pin)
        with self.assertRaises(ValueError):
            check_source('evidence/copy.json', canonical(dict(purpose=stream_archive.WITNESSED)).encode())

    def test_authentic_sender_signature_still_requires_consistent_positions(self):
        from scripts import stream_archive, queue_custody
        args, source, key = self.witnessed_inputs()
        stream_archive.retain(*args, delivery=source)
        path = args[0]/'harbor'/'manifest.receipt'
        original = path.read_bytes()
        for update in [dict(capture_floor=1), dict(capture_floor=True), dict(sequence=4.0),
                       dict(previous=digest('other')), dict(position=[2,digest('other')]), dict(phase='intent')]:
            def replace(body):
                proof = body['delivery']
                last = proof['records'][-1]
                packet = queue_custody.sign(key, last['body'] | update)
                proof['records'][-1] = packet
                proof['final_tip'] = digest(packet)
            path.write_bytes(original)
            pin = self.archived_variant(*args[:2], replace)
            with self.subTest(update=update), self.assertRaises(ValueError):
                stream_archive.review(*args[:3], (2,), pin)

    def test_offline_inventory_requires_pinned_full_head_and_read_only_snapshot(self):
        from cyberengine.store import verify_archived_inventory
        self.live_reads()
        head = seal(self.cfg, 'harbor', self.auditor)['body']['head']
        with txn(self.cfg, 'harbor', False) as db:
            def replay(pin):
                return verify_archived_inventory(db, self.cfg, 'harbor', pin,
                                                 self.packet['body']['entries'], self.tags)
            with self.assertRaisesRegex(ValueError, 'read-only'):
                replay(head)
            db.execute('PRAGMA query_only=ON')
            with self.assertRaisesRegex(ValueError, 'head mismatch'):
                replay(self.tags[-1])
            self.assertEqual(replay(head), dict(events=3, batches=2, receipts=2))

    def test_legacy_read_archive_cannot_claim_inventory_rebuild(self):
        from scripts import stream_archive
        data, trust = self.archive_fixture()[:2]
        def legacy(body):
            del body['inventory']
            body['purpose'] = stream_archive.LEGACY
        pin = self.archived_variant(data, trust, legacy)
        with self.assertRaises(ValueError):
            stream_archive.review(data, trust, 'harbor', (2,), self.archive_pin)
        result = stream_archive.review(data, trust, 'harbor', (2,), pin)
        self.assertNotIn('rebuilt', result)
        self.assertFalse(result['resume_authorized'])

    def test_reviewer_signature_cannot_replace_original_producer(self):
        from scripts import stream_archive
        data, trust = self.archive_fixture()[:2]
        def changed(body):
            packet = body['inventory']['packet']
            packet['body']['entries'][0][0] = 1
            body['inventory']['pin'] = digest(packet)
        pin = self.archived_variant(data, trust, changed)
        with self.assertRaises(InvalidSignature):
            stream_archive.review(data, trust, 'harbor', (2,), pin)

    def test_new_valid_plan_must_still_match_recovered_events(self):
        from scripts import stream_archive
        data, trust = self.archive_fixture()[:2]
        def changed(body):
            packet = self.sign(list(reversed(self.batches)))
            body['inventory'].update(packet=packet, pin=digest(packet))
        pin = self.archived_variant(data, trust, changed)
        with self.assertRaises(ValueError):
            stream_archive.review(data, trust, 'harbor', (2,), pin)

    def test_signed_archive_rejects_missing_swapped_and_repeated_tags(self):
        from scripts import stream_archive
        data, trust = self.archive_fixture()[:2]
        for tags in (self.tags[:1], self.tags[::-1], self.tags[:1]*2):
            pin = self.archived_variant(data, trust, lambda b: b['inventory'].update(tags=tags))
            with self.assertRaises(ValueError):
                stream_archive.review(data, trust, 'harbor', (2,), pin)

    def test_archive_producer_and_reviewer_cannot_share_the_key(self):
        from scripts import stream_archive
        data, trust = self.archive_fixture()[:2]
        def same(body):
            packet = manifest(self.cfg, 'harbor', 'inventory', self.batches, self.auditor)
            body['inventory'].update(packet=packet, pin=digest(packet),
                                     producer=self.auditor.public_key().public_bytes_raw().hex())
        pin = self.archived_variant(data, trust, same)
        with self.assertRaises(ValueError):
            stream_archive.review(data, trust, 'harbor', (2,), pin)

    def test_archive_replacement_during_copy_prevents_anchor_publication(self):
        from scripts import stream_archive
        args = self.archive_fixture()
        root = args[0].parent
        data, trust = root/'second-data', root/'second-trust'
        for folder in (data, trust):
            folder.mkdir(mode=0o700)
        original = stream_archive.read_file
        def replace(path, limit):
            raw = original(path, limit)
            if path == args[4]:
                tag = args[-2][0]
                tag.unlink()
                record_tag(tag, self.tags[0])
            return raw
        with patch.object(stream_archive, 'read_file', side_effect=replace), self.assertRaises(ValueError):
            stream_archive.retain(data, trust, *args[2:])
        self.assertFalse((trust/'harbor'/'anchor.pin').exists())

    def test_private_archive_rejected_even_under_json_name(self):
        from scripts import stream_archive
        with self.assertRaises(ValueError):
            check_source('evidence/copy.json', canonical(dict(purpose=stream_archive.PURPOSE)).encode())

    def test_restart_archive_refuses_reencrypted_image_and_changed_receipt(self):
        from cyberengine.store import snapshot
        from scripts import stream_archive
        args = self.archive_fixture()
        data, trust = args[:2]
        new = data/'second'
        self.assertEqual(snapshot(self.cfg, 'harbor', new),args[6])
        for name, bad in [('ledger.backup',new.read_bytes()), ('2.receipt',b'{}'),
                          ('scope.receipt',b'{}'), ('manifest.receipt',b'{}')]:
            path = data/'harbor'/name
            original = path.read_bytes()
            self.assertNotEqual(original,bad)
            path.write_bytes(bad)
            with self.subTest(name=name), self.assertRaises(ValueError):
                stream_archive.review(data,trust,'harbor',(2,),self.archive_pin)
            path.write_bytes(original)

    def test_restart_archive_rechecks_every_input_across_recovery(self):
        from scripts import stream_archive
        data, trust = self.archive_fixture()[:2]
        recover = stream_archive.recover
        files = list((data/'harbor').iterdir()) + list((trust/'harbor').iterdir())
        self.assertEqual(len(files), 7)
        for source in files:
            def replace(*args):
                result = recover(*args)
                swap = source.with_suffix('.swap')
                swap.write_bytes(source.read_bytes())
                swap.chmod(0o600)
                swap.replace(source)
                return result
            with self.subTest(file=source.name), patch.object(stream_archive, 'recover', side_effect=replace) as hook:
                with self.assertRaises(ValueError):
                    stream_archive.review(data,trust,'harbor',(2,),self.archive_pin)
                hook.assert_called_once()

    def test_retained_reads_replay_independently_of_the_running_sender(self):
        from scripts.stream import recovered_reads, retain_reads
        point, reads = self.live_reads()
        path = self.root/(self._testMethodName+'.receipt')
        public = self.auditor.public_key()
        pin = retain_reads(path, self.auditor, 'harbor', 2, point, reads)
        with self.assertRaises(FileExistsError):
            retain_reads(path, self.auditor, 'harbor', 2, point, reads)
        with self.assertRaises(ValueError):
            check_source(path.name, path.read_bytes())
        with txn(self.cfg, 'harbor', False) as db:
            def review(key=public, expected=pin, tenant='harbor', cuts=(2,)):
                return recovered_reads(db, tenant, key, cuts, [(path,expected)])
            self.assertEqual(review(), [dict(after_batch=2,verified_reads=3)])
            with self.assertRaises(InvalidSignature):
                review(key=self.sender.public_key())
            for changes in [dict(expected='0'*64), dict(cuts=(1,)), dict(cuts=(1,2)),
                            dict(tenant='summit'), dict(cuts=(True,))]:
                with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                    review(**changes)
            path.write_bytes(path.read_bytes()+b' ')
            with self.assertRaises(RuntimeError):
                review()

    def test_signed_but_unmatched_restart_proofs_fail_recovery(self):
        from scripts.stream import recovered_reads, retain_reads
        point, reads = self.live_reads()
        for i, (tenant, tail, samples) in enumerate([
                ('summit', point, reads), ('harbor', point, reads[::-1]),
                ('harbor', point, [*reads[:2], (reads[2][0], digest('wrong'))]),
                ('harbor', point | dict(seq=point['seq']+1), reads),
                ('harbor', point | dict(tag=digest('wrong')), reads)]):
            path = self.root/f'{self._testMethodName}-{i}.receipt'
            pin = retain_reads(path, self.auditor, tenant, 2, tail, samples)
            with txn(self.cfg, 'harbor', False) as db, self.assertRaises(RuntimeError):
                recovered_reads(db, 'harbor', self.auditor.public_key(), (2,), [(path,pin)])

    def test_recovery_rejects_an_unaccounted_valid_read(self):
        from scripts.stream import recovered_reads, retain_reads
        point, reads = self.live_reads()
        path = self.root/(self._testMethodName+'.receipt')
        pin = retain_reads(path, self.auditor, 'harbor', 2, point, reads)
        self.request('analyst', 'metrics')
        with txn(self.cfg, 'harbor', False) as db, self.assertRaisesRegex(RuntimeError, 'unaccounted'):
            recovered_reads(db, 'harbor', self.auditor.public_key(), (2,), [(path,pin)])

    def test_extra_valid_read_withholds_both_senders(self):
        from scripts.stream import verify_restart_reads
        point, reads = self.live_reads()
        self.request('analyst', 'metrics')
        with self.assertRaises(RuntimeError):
            verify_restart_reads(self.cfg, 'harbor', point, reads)

    def test_restart_rechecks_old_evidence_before_release(self):
        from scripts.stream import verify_restart_reads
        point, reads = self.live_reads()
        with txn(self.cfg, 'harbor') as db:
            db.execute("UPDATE event SET body='{}'")
        with self.assertRaises(ValueError):
            verify_restart_reads(self.cfg, 'harbor', point, reads)

    def test_newer_valid_ledger_requires_another_checkpoint(self):
        from scripts.stream import match_prefix
        inputs = self.restart_inputs()
        self.request('analyst', 'metrics')
        with self.assertRaises(RuntimeError):
            match_prefix(self.cfg, 'harbor', *inputs)

    def test_sender_and_checkpoint_must_share_every_receipt(self):
        from scripts.stream import match_prefix
        proof, entries, tags = self.restart_inputs()
        for records, receipts in ((entries[::-1], tags), (entries[1:], tags[1:]),
                                  (entries, [tags[1], tags[1]]), (entries, tags[::-1]),
                                  (entries, tags[1:])):
            with self.subTest(receipts=receipts), self.assertRaises(RuntimeError):
                match_prefix(self.cfg, 'harbor', proof, records, receipts)

    def test_peer_or_unpinned_checkpoint_cannot_resume_sender(self):
        from scripts.stream import match_prefix
        proof, entries, tags = self.restart_inputs()
        for wrong in [('summit', *proof[1:]), (*proof[:3], digest('another'))]:
            with self.assertRaises(RuntimeError):
                match_prefix(self.cfg, 'harbor', wrong, entries, tags)
        with self.assertRaises(RuntimeError):
            match_prefix(self.cfg, 'summit', proof, entries, tags)

    def test_checkpoint_read_rejects_ambiguous_or_substituted_tail(self):
        from scripts.stream import match_prefix, match_live_tail
        point = match_prefix(self.cfg, 'harbor', *self.restart_inputs())
        page = self.request('custodian', 'audit?offset='+str(point['seq']-1))
        rows = page['audit']
        for value in [[], rows*2, *[[rows[0] | {k:v}] for k,v in
                [('seq', float(point['seq'])), ('seq', 1), ('actor', 'summit-inventory'),
                 ('verb', 'ingest'), ('ref', digest('other')), ('tag', self.tags[0])]]]:
            with self.assertRaises(RuntimeError):
                match_live_tail(point, page | dict(audit=value))
        with self.assertRaises(RuntimeError):
            match_live_tail(point, page | dict(head=self.tags[0]))

    def test_exact_history_is_read_only_and_bound_to_origin(self):
        self.assertEqual(self.review(), dict(matched_batches=2, matched_events=3,
                                            release='held', customer_acceptance='pending'))
        self.assertEqual(seal(self.cfg,'harbor',self.auditor)['body']['head'],
                         self.receipt['body']['head'])
        for args in [dict(tenant='summit'), dict(expected='0'*64), dict(checkpoint='0'*64),
                     dict(auditor=self.sender.public_key()), dict(source='identity')]:
            with self.assertRaises((KeyError, ValueError)):
                self.review(**args)
        with self.assertRaises(InvalidSignature):
            self.review(producer=Ed25519PrivateKey.generate().public_key())
        with self.assertRaises(ValueError):
            check_source('sample.json', canonical([self.packet]).encode())

    def test_valid_signatures_do_not_excuse_changed_payload_order_or_boundary(self):
        first, last = self.batches
        a,b = first['events']
        for batches in [[last, first], [first], [dict(events=[a,b,*last['events']])],
                        [dict(events=[b,a]), last], [dict(events=[dict(a, asset='web'),b]), last],
                        [first,last,dict(events=[base.ev('inventory','more')])]]:
            packet = self.sign(batches)
            with self.assertRaises(ValueError):
                self.review(packet=packet, expected=digest(packet))
        for batches in [[],[dict(events=[])],[dict(first,dropped=1)],[first,first]]:
            with self.assertRaises(ValueError):
                self.sign(batches)

    def test_stale_head_and_change_between_reads_block_review(self):
        def advanced(*args):
            result = confirm(*args)
            self.request('analyst','metrics')
            return result
        with patch('scripts.event_review.confirm',side_effect=advanced):
            with self.assertRaises(ValueError):
                self.review()
        with self.assertRaises(ValueError):
            self.review()
        point = seal(self.cfg, 'harbor', self.auditor)
        self.assertEqual(self.review(receipt=point,checkpoint=digest(point))['matched_events'],3)
        with txn(self.cfg,'harbor') as db:
            db.execute('DELETE FROM event')
        with self.assertRaises(ValueError):
            self.review(receipt=point,checkpoint=digest(point))

    def test_extra_commit_after_manifest_requires_reconciliation(self):
        self.request('inventory','events',dict(events=[base.ev('inventory','later')]))
        point = seal(self.cfg,'harbor',self.auditor)
        with self.assertRaises(ValueError):
            self.review(receipt=point,checkpoint=digest(point))

    def test_cli_requires_original_capture_pins_for_new_journals(self):
        from scripts.event_spool import WitnessedOutbox
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            paths = tuple(root/name for name in ('outbox', 'journal', 'pins'))
            captures = root/'captures'
            for path in (*paths, captures):
                path.mkdir(mode=0o700)
            witness = Ed25519PrivateKey.generate()
            files = [root/name for name in ('sender','producer','checkpoint','auditor','witness')]
            for path, raw in zip(files, (canonical(self.packet).encode(),
                    self.sender.public_key().public_bytes_raw(), canonical(self.receipt).encode(),
                    self.auditor.public_key().public_bytes_raw(), witness.public_key().public_bytes_raw()), strict=True):
                path.write_bytes(raw)
                path.chmod(0o600)
            sender = files[0], self.sender.public_key(), digest(self.packet)
            box = WitnessedOutbox(*paths, self.cfg, 'harbor', sender, witness, create=True, captures=captures)
            for i,batch in enumerate(self.batches):
                box.capture(i,batch)
                box.reserve(i)
                box.record(i,self.tags[i])
            args = [sys.executable,'-m','scripts.inventory_review',self.path,'harbor',
                    *files[:4],*paths,files[4],'--expected',digest(self.packet),
                    '--checkpoint',digest(self.receipt)]
            opts = ['--capture-pins',captures]
            valid = subprocess.run(args+opts,capture_output=True,timeout=25,check=True)
            report = json.loads(valid.stdout)
            self.assertEqual(report['verified_capture_pins'],2)
            self.assertEqual(report['verified_capture_seals'],2)
            self.assertEqual(report['witnessed_capture_floor'],2)
            seal_path = paths[2]/'1.seal'
            original = seal_path.read_bytes()
            seal_path.write_bytes((paths[2]/'0.seal').read_bytes())
            blocked = subprocess.run(args+opts,capture_output=True,timeout=25)
            self.assertEqual((blocked.returncode,blocked.stdout),(2,b''))
            seal_path.write_bytes(original)
            self.assertFalse(report['resume_authorized'])
            for option in ([], ['--capture-pins',paths[2]], opts):
                if option==opts:
                    (captures/'1.pin').write_bytes((captures/'0.pin').read_bytes())
                with self.subTest(option=option):
                    blocked = subprocess.run(args+option,capture_output=True,timeout=25)
                    self.assertEqual((blocked.returncode,blocked.stdout),(2,b''))
                    self.assertNotIn(folder.encode(),blocked.stderr)

    def stopped_sender(self, confirmed=2, *, open_claim=False, retain_prefix=False):
        from scripts.event_spool import WitnessedOutbox
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        paths = tuple(root/name for name in ('outbox', 'journal', 'pins'))
        captures = root/'captures'
        for path in (*paths, captures):
            path.mkdir(mode=0o700)
        witness = Ed25519PrivateKey.generate()
        batches = self.batches + [dict(events=[base.ev('inventory', uid)]) for uid in ('saved', 'later')]
        packet = self.sign(batches)
        path = root/'manifest'
        path.write_bytes(canonical(packet).encode())
        path.chmod(0o600)
        sender = path, self.sender.public_key(), digest(packet)
        box = WitnessedOutbox(*paths, self.cfg, 'harbor', sender, witness, create=True, captures=captures)
        for i, batch in enumerate(batches[:3]):
            box.capture(i, batch)
        for i in range(confirmed):
            box.reserve(i)
            box.record(i, self.tags[i])
        if open_claim:
            box.reserve(confirmed)
        return dict(cfg=self.cfg, tenant='harbor', sender=sender, receipt=self.receipt,
                    auditor=self.auditor.public_key(), checkpoint=digest(self.receipt),
                    paths=paths, witness=witness.public_key(), captures=captures,
                    stopped_after=None if open_claim else confirmed, witness_tip=box.tip,
                    interrupted_at=confirmed+1 if open_claim else None,
                    **({'prefix':box.prefix_pin(stopped=True)} if retain_prefix else {}))

    def stopped_image(self):
        from hashlib import sha256
        from cyberengine.store import snapshot
        from scripts.inventory_review import review
        args = self.stopped_sender(retain_prefix=True)
        prefix = args.pop('prefix')
        report = review(**args)
        args.pop('interrupted_at')
        image = args['sender'][0].parent/'image'
        self.assertEqual(snapshot(self.cfg, 'harbor', image), self.receipt['body']['head'])
        return dict(**args, image=image, image_sha256=sha256(image.read_bytes()).hexdigest(),
                    prefix=prefix, report=report, path=image.parent/'stop',
                    signer=Ed25519PrivateKey.generate())

    def retained_stop(self):
        from scripts.inventory_stop import retain
        inputs = self.stopped_image()
        expected = retain(**inputs)
        args = {k:inputs[k] for k in ('cfg','tenant','paths','captures','image','path')}
        return inputs, dict(**args, expected=expected, manifest=inputs['sender'][0],
                            public=inputs['signer'].public_key().public_bytes_raw())

    def test_stopped_image_without_original_database_or_signing_keys(self):
        from scripts.inventory_stop import review
        inputs, args = self.retained_stop()
        db = self.cfg['_root']/'harbor'/'state.db'
        db.rename(db.with_suffix('.offline'))
        expected = inputs['report']
        del inputs
        self.assertEqual(review(**args), expected)
        self.assertFalse(db.exists())
        self.assertTrue(expected['review_required'])
        self.assertFalse(expected['resume_authorized'])
        self.assertEqual(expected['matched_receipts'], 2)
        self.assertEqual(expected['unverified_batches'], 1)

    def test_stopped_image_binds_review_scope_counts_and_all_pins_before_publication(self):
        from scripts.inventory_stop import retain
        from scripts.release import check_document
        args = self.stopped_image()
        for update in (dict(signer=self.sender), dict(signer=self.auditor), dict(prefix='a'*64),
                       dict(checkpoint='0'*64), dict(image_sha256='0'*64), dict(witness_tip='0'*64),
                       dict(stopped_after=True), dict(stopped_after=1), dict(tenant='summit'),
                       dict(report=dict(args['report'],resume_authorized=True))):
            with self.subTest(fields=list(update)), self.assertRaises(ValueError):
                retain(**(args | update))
            self.assertFalse(args['path'].exists())
        retain(**args)
        with self.assertRaises(FileExistsError):
            retain(**args)
        with self.assertRaises(ValueError):
            check_document([json.loads(args['path'].read_bytes())])

    def test_stopped_image_requires_external_trust_and_original_files(self):
        from scripts.inventory_stop import review
        inputs, args = self.retained_stop()
        for update in (dict(public=self.sender.public_key().public_bytes_raw()),
                       dict(tenant='summit'), dict(expected=digest('other')),
                       dict(cfg=dict(self.cfg, issuer='changed'))):
            with self.subTest(fields=list(update)), self.assertRaises((InvalidSignature, ValueError)):
                review(**(args | update))
        path = inputs['paths'][0]/'2.batch'
        swap = path.with_suffix('.copy')
        swap.write_bytes(path.read_bytes())
        swap.chmod(0o600)
        swap.replace(path)
        with self.assertRaises(ValueError):
            review(**args)

    def test_stopped_image_rechecks_after_ledger_comparison(self):
        from scripts import inventory_stop, inventory_review
        inputs, args = self.retained_stop()
        original = inventory_review.review

        def replace(*a, **kw):
            report = original(*a, **kw)
            path = inputs['paths'][1]/'1.witness'
            swap = path.with_suffix('.copy')
            swap.write_bytes(path.read_bytes())
            swap.chmod(0o600)
            swap.replace(path)
            return report

        with patch.object(inventory_review, 'review', side_effect=replace) as check:
            with self.assertRaises(ValueError):
                inventory_stop.review(**args)
            check.assert_called_once()

    def test_stopped_image_rejects_resigned_wrong_result_and_duplicate_keys(self):
        from scripts import inventory_stop
        from scripts.anchor import save
        from scripts.queue_custody import sign
        inputs, args = self.retained_stop()
        path = args['path']
        body = json.loads(path.read_bytes())['body']
        for change in (dict(result=digest({})), dict(confirmed=2.0),
                       dict(purpose='other'), dict(witness=body['producer'])):
            other = path.parent/next(iter(change))
            pin = save(other, sign(inputs['signer'], body | change))
            with self.subTest(fields=list(change)), self.assertRaises(ValueError):
                inventory_stop.review(**(args | dict(path=other, expected=pin)))
        raw = path.read_bytes().replace(b'"confirmed":2', b'"confirmed":2,"confirmed":2')
        self.assertNotEqual(path.read_bytes(), raw)
        path.write_bytes(raw)
        with self.assertRaises(ValueError):
            inventory_stop.review(**args)

    def supervise(self):
        from scripts import inventory_stop as stop
        inputs, args = self.retained_stop()
        trusted = Path(self.enterContext(tempfile.TemporaryDirectory()))/'request'
        authority = Ed25519PrivateKey.generate()
        path = args['path']
        packet = json.loads(path.read_bytes())
        registered = stop.register(trusted, authority, packet['body'])
        handoff = path.parent/'endorsement'
        public, expected = args.pop('public'), args.pop('expected')
        stop.endorse(handoff, authority, trusted, registered, path, expected, public)
        return inputs, authority, args | dict(trusted=trusted, handoff=handoff)

    def test_recover_endorsed_history_after_both_signers_exit(self):
        from scripts.inventory_stop import recover_review
        inputs, authority, args = self.supervise()
        report = inputs['report']
        del authority, inputs
        db = self.cfg['_root']/'harbor'/'state.db'
        db.rename(db.with_suffix('.offline'))
        for _ in range(2):
            self.assertEqual(recover_review(**args), report)
        self.assertFalse(db.exists())
        self.assertFalse(report['resume_authorized'])
        self.assertTrue(report['review_required'])
        for field in ('trusted','handoff'):
            with self.assertRaises(ValueError):
                check_source('record', args[field].read_bytes())

    def test_endorsement_is_exclusive_and_requires_original_channel(self):
        from scripts import inventory_stop as stop
        inputs, authority, args = self.supervise()
        handoff, trusted, path = (args[k] for k in ('handoff','trusted','path'))
        original = handoff.read_bytes()
        packet = json.loads(path.read_bytes())
        registered = digest(json.loads(trusted.read_bytes()))
        public = inputs['signer'].public_key().public_bytes_raw()
        with self.assertRaises(FileExistsError):
            stop.register(trusted, authority, packet['body'])
        with self.assertRaises(FileExistsError):
            stop.endorse(handoff, authority, trusted, registered, path, digest(packet), public)
        self.assertEqual(handoff.read_bytes(), original)
        target = handoff.with_name('again')
        for signer, request, expected in ((inputs['signer'], registered, digest(packet)),
                                          (authority, '0'*64, digest(packet)),
                                          (authority, registered, '0'*64)):
            with self.assertRaises(ValueError):
                stop.endorse(target, signer, trusted, request, path, expected, public)
            self.assertFalse(target.exists())

    def test_endorsed_history_rejects_new_valid_snapshot_of_same_ledger(self):
        from hashlib import sha256
        from cyberengine.store import snapshot
        from scripts import inventory_stop as stop
        from scripts.anchor import save
        from scripts.queue_custody import sign
        inputs, authority, args = self.supervise()
        image = args['image'].with_name('new-image')
        self.assertEqual(snapshot(self.cfg, 'harbor', image), self.receipt['body']['head'])
        new_hash = sha256(image.read_bytes()).hexdigest()
        self.assertNotEqual(new_hash, inputs['image_sha256'])
        receipt = json.loads(args['path'].read_bytes())['body'] | dict(image=new_hash)
        path = image.with_name('new-stop')
        pin = save(path, sign(inputs['signer'], receipt))
        # Both signatures and the replacement archive are genuine. The original
        # pre-registered intent still selects only the original ciphertext.
        endorsed = json.loads(args['handoff'].read_bytes())['body'] | dict(pin=pin)
        handoff = image.with_name('new-endorsement')
        save(handoff, sign(authority, endorsed))
        with self.assertRaises(ValueError):
            stop.recover_review(**(args | dict(image=image, path=path, handoff=handoff)))
        self.assertEqual(stop.recover_review(**args), inputs['report'])

    def test_endorsed_history_rejects_missing_malformed_and_colocated_trust(self):
        from scripts import inventory_stop as stop
        _, _, args = self.supervise()
        for name in ('trusted', 'handoff'):
            path = args[name]
            raw = path.read_bytes()
            for data in (raw[:-1],raw+b' ',b'{"duplicate":1,"duplicate":1}',b'[]'):
                path.write_bytes(data)
                with self.assertRaises(ValueError):
                    stop.recover_review(**args)
            path.unlink()
            with self.assertRaises(FileNotFoundError):
                stop.recover_review(**args)
            path.write_bytes(raw)
            path.chmod(0o600)
        other = args['path'].parent/'colocated'
        other.write_bytes(args['trusted'].read_bytes())
        other.chmod(0o600)
        with self.assertRaises(ValueError):
            stop.recover_review(**(args | dict(trusted=other)))

    def test_supervisor_cannot_be_any_other_signer(self):
        from scripts import inventory_stop as stop
        inputs, _, args = self.supervise()
        body = json.loads(args['path'].read_bytes())['body']
        target = args['trusted'].with_name('second')
        for signer in (self.sender, self.auditor):
            with self.assertRaises(ValueError):
                stop.register(target, signer, body)
            self.assertFalse(target.exists())
        registered = stop.register(target, inputs['signer'], body)
        with self.assertRaises(ValueError):
            stop.endorse(args['handoff'].with_name('again'), inputs['signer'], target, registered,
                         args['path'], digest(json.loads(args['path'].read_bytes())),
                         inputs['signer'].public_key().public_bytes_raw())

    def test_endorsed_history_rechecks_private_files_after_recovery(self):
        from scripts import inventory_stop as stop
        original = stop._compare
        _, _, args = self.supervise()
        for field in ('trusted','handoff','path','image'):
            def replace(*a, **kw):
                result = original(*a, **kw)
                path = args[field]
                swap = path.with_suffix('.copy')
                swap.write_bytes(path.read_bytes())
                swap.chmod(0o600)
                swap.replace(path)
                return result
            with self.subTest(field=field), patch.object(stop, '_compare', side_effect=replace) as check:
                with self.assertRaises(ValueError):
                    stop.recover_review(**args)
                check.assert_called_once()

    def provisional_sender(self, confirmed=1):
        params = self.stopped_sender(confirmed, open_claim=True)
        params['provisional_at'] = params.pop('interrupted_at')
        tag = params['paths'][0]/f'{confirmed}.tag'
        record_tag(tag, self.tags[-1])
        return params

    def test_provisional_is_corroborated_without_signing_or_releasing(self):
        from scripts.inventory_review import review
        params = self.provisional_sender()
        root = params['captures'].parent
        def state():
            return {p:(p.stat().st_ctime_ns, p.read_bytes()) for p in root.rglob('*') if p.is_file()}
        before = state()
        result = review(**params)
        self.assertEqual(state(), before)
        self.assertEqual(result['committed_batches'], 2)
        self.assertEqual(result['matched_receipts'], 1)
        self.assertEqual(result['verified_witness_records'], 4)
        self.assertEqual(result['captured_not_attempted'], 1)
        self.assertEqual(result['unverified_batches'], 1)
        self.assertEqual(result['ledger_status'], 'committed')
        self.assertEqual(result['receipt_status'], 'unknown')
        self.assertIs(result['provisional_tag_matched'], True)
        self.assertIs(result['review_required'], True)
        self.assertIs(result['resume_authorized'], False)
        for private in (*self.tags, params['witness_tip'], str(root)):
            self.assertNotIn(private, canonical(result))

    def test_provisional_requires_exact_commit_and_claim_position(self):
        from scripts.inventory_review import review
        for confirmed in (0, 2):
            with self.subTest(confirmed=confirmed), self.assertRaises(ValueError):
                review(**self.provisional_sender(confirmed))
        params = self.provisional_sender()
        tag = params['paths'][0]/'1.tag'
        for value in (self.tags[0], 'f'*64, self.tags[1][:63], self.tags[1].upper()):
            tag.write_text(value)
            with self.assertRaises(ValueError):
                review(**params)
        tag.unlink()
        with self.assertRaises((ValueError, OSError)):
            review(**params)

    def test_provisional_cannot_be_downgraded_to_untagged_or_complete(self):
        from scripts.inventory_review import review
        params = self.provisional_sender()
        for change in (dict(provisional_at=None, interrupted_at=2), dict(interrupted_at=2),
                       dict(provisional_at=True), dict(stopped_after=1), dict(witness_tip=None),
                       dict(witness_tip=digest('wrong')), dict(final_tip=params['witness_tip']),
                       dict(captures=None), dict(tenant='summit'), dict(witness=params['auditor']),
                       dict(cfg=dict(self.cfg, mode='disabled'))):
            with self.subTest(change=list(change)), self.assertRaises((ValueError, OSError, KeyError)):
                review(**(params | change))

    def test_provisional_rejects_identical_file_replacement_during_comparison(self):
        from scripts.inventory_review import review
        params = self.provisional_sender()
        data, journal, pins = params['paths']
        for target in (data/'1.tag', data/'1.claim', journal/'3.witness', pins/'3.pin',
                       params['sender'][0], params['captures']/'1.pin'):
            def replace(*args, **kwargs):
                result = reconcile(*args, **kwargs)
                copy = params['captures'].parent/'copy'
                copy.write_bytes(target.read_bytes())
                copy.chmod(0o600)
                copy.replace(target)
                return result
            with self.subTest(file=target.name), patch('scripts.inventory_review.reconcile', replace), \
                    self.assertRaises(ValueError):
                review(**params)

    def test_provisional_rejects_later_audit_activity(self):
        from scripts.inventory_review import review
        params = self.provisional_sender()
        def change(*args, **kwargs):
            result = reconcile(*args, **kwargs)
            self.request('analyst','cases')
            return result
        with patch('scripts.inventory_review.reconcile', change), self.assertRaises(ValueError):
            review(**params)

    def test_provisional_review_distinguishes_retired_payloads(self):
        from scripts.inventory_review import review
        params = self.provisional_sender()
        with patch('cyberengine.api.retention_cutoff', return_value=base.now()+1):
            self.assertEqual(self.request('custodian','expire',dict(enabled=True))['pruned'], 3)
        params['receipt'] = seal(self.cfg, 'harbor', self.auditor)
        params['checkpoint'] = digest(params['receipt'])
        result = review(**params)
        self.assertEqual(result['retention']['fully_retired_batches'], 2)
        self.assertEqual(result['retention']['reverified_batches'], 0)
        self.assertIs(result['provisional_tag_matched'], True)
        self.assertEqual(result['receipt_status'], 'unknown')
        self.assertIs(result['resume_authorized'], False)

    def test_provisional_requires_pinned_custodian_when_review_policy_exists(self):
        from scripts.inventory_review import review
        params = self.provisional_sender()
        def policy():
            return dict(custodian=Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex(),
                        reviewer=Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex(),
                        baseline=params['checkpoint'])
        policies = {tenant:policy() for tenant in self.cfg['tenants']}
        params['cfg'] = dict(self.cfg, checkpoint_reviewers=policies)
        with self.assertRaisesRegex(ValueError, 'untrusted checkpoint'):
            review(**params)
        policies['harbor']['custodian'] = params['auditor'].public_bytes_raw().hex()
        self.assertIs(review(**params)['provisional_tag_matched'], True)

    def test_provisional_requires_retention_and_an_unresolved_position(self):
        for changes in (dict(interrupted_at=2, tags=self.tags[:1]),
                        dict(retention=True, tags=self.tags),
                        dict(retention=True, tags=self.tags[:1], stopped_after=1)):
            with self.subTest(options=list(changes)), self.assertRaises(ValueError):
                self.review(**changes, provisional_tag=self.tags[-1])

    def test_provisional_cli_returns_review_required_and_no_pins(self):
        self.partial_cli(self.provisional_sender(), '--provisional-at')

    def test_partial_intent_distinguishes_commit_from_receipt(self):
        from scripts.inventory_review import review
        for confirmed,status in [(1,'committed'),(2,'absent_at_checkpoint')]:
            params = self.stopped_sender(confirmed, open_claim=True)
            with self.subTest(confirmed=confirmed):
                result = review(**params)
                self.assertEqual(result['interrupted_at'], confirmed + 1)
                self.assertEqual(result['committed_batches'], 2)
                self.assertEqual(result['matched_receipts'], confirmed)
                self.assertEqual(result['captured_not_attempted'], 2-confirmed)
                self.assertEqual(result['unverified_batches'], 1)
                self.assertEqual(result['receipt_status'], 'unknown')
                self.assertEqual(result['ledger_status'], status)
                self.assertTrue(result['witness_tip_matched'])
                self.assertFalse(result['resume_authorized'])
                self.assertFalse((params['paths'][0]/f'{confirmed}.tag').exists())

    def test_partial_intent_requires_exact_tip_and_no_later_commit(self):
        from scripts.inventory_review import review
        params = self.stopped_sender(1, open_claim=True)
        old_tip = (params['paths'][2]/'2.pin').read_text()
        for changes in [dict(witness_tip=old_tip), dict(witness_tip=None),
                        dict(witness_tip='a'*64), dict(captures=None),
                        dict(interrupted_at=True), dict(interrupted_at=1),
                        dict(interrupted_at=None), dict(stopped_after=1)]:
            with self.subTest(changes=changes), self.assertRaises((ValueError,OSError)):
                review(**(params | changes))
        # The first intent cannot explain both commits in this tenant's ledger.
        with self.assertRaises(ValueError):
            review(**self.stopped_sender(0, open_claim=True))

    def test_partial_intent_cannot_infer_captures_from_surviving_files(self):
        from scripts.inventory_review import review
        params = self.stopped_sender(1, open_claim=True)
        data, _, pins = params['paths']
        for path in (data/'2.batch', pins/'2.seal', params['captures']/'2.pin'):
            path.unlink()
        with self.assertRaises(ValueError):
            review(**params)

    def test_partial_intent_rechecks_claim_after_ledger_comparison(self):
        from scripts.inventory_review import review
        params = self.stopped_sender(1, open_claim=True)
        def change(*args, **kwargs):
            result = reconcile(*args, **kwargs)
            (params['paths'][0]/'1.claim').write_bytes(b'0'*64)
            return result
        with patch('scripts.inventory_review.reconcile', side_effect=change) as check:
            with self.assertRaises(ValueError):
                review(**params)
            check.assert_called_once()

    def test_stopped_export_preserves_files_and_reports_only_proven_counts(self):
        from scripts.inventory_review import review
        params = self.stopped_sender()
        def snapshot():
            return {p:(p.stat().st_ctime_ns, p.read_bytes()) for folder in
                    (*params['paths'], params['captures']) for p in folder.iterdir()}
        before = snapshot()
        self.assertEqual(review(**params), dict(
            verified_witness_records=5, verified_capture_pins=3, verified_capture_seals=3,
            witnessed_capture_floor=3, captured_batches=3, planned_batches=4, matched_receipts=2,
            captured_without_receipt=1, unverified_batches=1, witness_tip_matched=True,
            committed_batches=2, committed_events=3, review_required=True, resume_authorized=False,
            release='held', customer_acceptance='pending', retention=self.review(tags=self.tags,
            retention=True)['retention']))
        self.assertEqual(snapshot(), before)

    def test_stopped_export_cannot_hide_commits_or_a_later_intent(self):
        from scripts.inventory_review import review
        # Both batches reached the API, but this journal stops at the first receipt.
        with self.assertRaises(ValueError):
            review(**self.stopped_sender(1))
        params = self.stopped_sender()
        self.submit([base.ev('inventory', 'saved')])
        newer = seal(self.cfg, 'harbor', self.auditor)
        for change in [{}, dict(receipt=newer, checkpoint=digest(newer))]:
            with self.assertRaises(ValueError):
                review(**(params | change))

    def test_partial_capture_requires_its_exact_mode_and_retained_witness_tip(self):
        from scripts.inventory_review import review
        params = self.stopped_sender()
        for change in [dict(captures=None), dict(stopped_after=None), dict(witness_tip=None),
                       dict(witness_tip='b'*64), dict(stopped_after=True), dict(stopped_after=2.0),
                       dict(stopped_after=0), dict(stopped_after=4), dict(interrupted_at=3),
                       dict(witness=params['auditor']), dict(tenant='summit'),
                       dict(witness_tip=None, stopped_after=None)]:
            with self.subTest(change=change), self.assertRaises((OSError, ValueError)):
                review(**(params | change))

    def test_stopped_export_rechecks_unsent_tail_after_ledger_review(self):
        from scripts.inventory_review import review
        params = self.stopped_sender()
        data, journal, pins = params['paths']
        for path in (data/'2.batch', params['captures']/'2.pin', pins/'2.seal',
                     data/'1.tag', journal/'4.witness', pins/'4.pin'):
            original = path.read_bytes()
            def damage(*args, **kwargs):
                result = reconcile(*args, **kwargs)
                path.unlink()
                return result
            with patch('scripts.inventory_review.reconcile', side_effect=damage) as check:
                with self.subTest(name=path.name), self.assertRaises((OSError, ValueError)):
                    review(**params)
                check.assert_called_once()
            path.write_bytes(original)
            path.chmod(0o600)

    def test_stopped_export_refuses_extra_claim_and_loss_of_complete_unsent_batch(self):
        from scripts.inventory_review import review
        params = self.stopped_sender()
        data, _, pins = params['paths']
        claim = data/'2.claim'
        record_tag(claim, 'a'*64)
        with self.assertRaises(ValueError):
            review(**params)
        claim.unlink()
        for path in (data/'2.batch', params['captures']/'2.pin', pins/'2.seal'):
            path.unlink()
        with self.assertRaises(ValueError):
            review(**params)

    def test_partial_capture_cli_never_returns_success_or_exposes_a_private_pin(self):
        self.partial_cli(self.stopped_sender(), '--stopped-after')

    def test_partial_intent_cli_leaves_receipt_unknown(self):
        self.partial_cli(self.stopped_sender(1, open_claim=True), '--interrupted-at')

    def partial_cli(self, params, mode):
        root = params['captures'].parent
        files = [root/name for name in ('producer', 'checkpoint', 'auditor', 'witness')]
        path, producer, pin = params['sender']
        for file, raw in zip(files, (producer.public_bytes_raw(), canonical(self.receipt).encode(),
                                     params['auditor'].public_bytes_raw(), params['witness'].public_bytes_raw()),
                             strict=True):
            file.write_bytes(raw)
            file.chmod(0o600)
        args = [sys.executable, '-m', 'scripts.inventory_review', self.path, 'harbor', path,
                *files[:3], *params['paths'], files[3], '--capture-pins', params['captures'],
                '--expected', pin, '--checkpoint', params['checkpoint'], mode, '2']
        for extra, code in [([],2), (['--witness-tip','f'*64],2),
                            (['--witness-tip',params['witness_tip']],3)]:
            proc = subprocess.run(args+extra, capture_output=True, timeout=25)
            self.assertEqual(proc.returncode, code)
            for value in (str(root), pin, params['witness_tip']):
                self.assertNotIn(value.encode(), proc.stderr + proc.stdout)
            if code == 3:
                if mode == '--provisional-at':
                    self.assertIs(json.loads(proc.stdout)['provisional_tag_matched'], True)
                if mode in ('--interrupted-at','--provisional-at'):
                    self.assertEqual(json.loads(proc.stdout)['receipt_status'], 'unknown')
                self.assertTrue(json.loads(proc.stdout)['review_required'])
                self.assertFalse(json.loads(proc.stdout)['resume_authorized'])
            else:
                self.assertEqual(proc.stdout,b'')

    def test_interrupted_review_requires_signature_even_on_the_unsent_tail(self):
        from scripts.event_spool import WitnessedOutbox
        from scripts.inventory_review import review
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            paths = tuple(root/name for name in ('outbox', 'journal', 'pins'))
            captures = root/'captures'
            for path in (*paths, captures):
                path.mkdir(mode=0o700)
            witness = Ed25519PrivateKey.generate()
            batches = self.batches + [dict(events=[base.ev('inventory', 'unsent')])]
            packet = self.sign(batches)
            source = root/'manifest'
            source.write_bytes(canonical(packet).encode())
            source.chmod(0o600)
            sender = source, self.sender.public_key(), digest(packet)
            box = WitnessedOutbox(*paths, self.cfg, 'harbor', sender, witness, create=True, captures=captures)
            for i, batch in enumerate(batches):
                box.capture(i, batch)
            box.reserve(0)
            box.record(0, self.tags[0])
            box.reserve(1)
            args = (self.cfg, 'harbor', sender, self.receipt, self.auditor.public_key(),
                    digest(self.receipt), paths, witness.public_key())
            result = review(*args, interrupted_at=2, captures=captures)
            self.assertEqual((result['verified_capture_seals'], result['matched_receipts'],
                              result['committed_batches']), (3, 1, 2))
            self.assertFalse(result['resume_authorized'])
            (paths[2]/'2.seal').write_bytes((paths[2]/'1.seal').read_bytes())
            with self.assertRaises(InvalidSignature):
                review(*args, interrupted_at=2, captures=captures)
            self.assertFalse((paths[0]/'2.claim').exists())

    def inventory_image(self, *, interrupted_at=None):
        from hashlib import sha256
        from scripts.anchor import advance, approve, review, save
        from scripts.event_spool import WitnessedOutbox
        from cyberengine.store import snapshot

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        reviewer, witness = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        policy = dict(custodian=self.auditor.public_key().public_bytes_raw().hex(),
                      reviewer=reviewer.public_key().public_bytes_raw().hex(), baseline=digest(self.receipt))
        cfg = dict(self.cfg, tenants={'harbor': self.scope}, checkpoint_reviewers={'harbor': policy})
        source = root/'manifest'
        batches = list(self.batches)
        if interrupted_at is not None:
            batches.extend(dict(events=[base.ev('inventory', uid)]) for uid in ('saved', 'later'))
        sender = source, self.sender.public_key(), save(source, self.sign(batches))
        paths = tuple(root/name for name in ('outbox', 'journal', 'pins'))
        captures = root/'captures'
        for path in (*paths, captures):
            path.mkdir(mode=0o700)
        box = WitnessedOutbox(*paths, cfg, 'harbor', sender, witness, create=True, captures=captures)
        for i, batch in enumerate(batches):
            box.capture(i, batch)
            if interrupted_at is None:
                box.reserve(i)
                box.record(i, self.tags[i])
        if interrupted_at is not None:
            for i in range(interrupted_at):
                box.reserve(i)
                if i + 1 < interrupted_at:
                    box.record(i, self.tags[i])
            endpoint = dict(interrupted_at=interrupted_at, intent_tip=box.tip)
        else:
            endpoint = dict(final_tip=box.tip)
        self.request('custodian', 'hold', dict(enabled=True))
        prior = (self.receipt, self.auditor.public_key(), digest(self.receipt))
        decision = review(cfg, 'harbor', *prior)['review_digest']
        approval = approve(cfg, 'harbor', self.receipt, reviewer, prior[2], decision)
        current = advance(cfg, 'harbor', self.receipt, self.auditor, prior[2], decision, approval=approval)
        image = root/'copy'
        self.assertEqual(snapshot(cfg, 'harbor', image), current['body']['head'])
        return dict(cfg=cfg, tenant='harbor', sender=sender, receipt=current, auditor=prior[1],
                    checkpoint=digest(current), paths=paths, witness=witness.public_key(),
                    captures=captures, **endpoint, image=image,
                    image_sha256=sha256(image.read_bytes()).hexdigest())

    def test_open_intent_images_distinguish_commit_from_absence_without_original(self):
        from scripts.inventory_review import review_image
        args = self.inventory_image(interrupted_at=2)
        # The initial ledger already holds two batches. Build a second sender
        # with a third attempt that never reached it.
        other = self.inventory_image(interrupted_at=3)
        original = self.cfg['_root']/'harbor'/'state.db'
        original.rename(original.with_suffix('.offline'))
        for inputs, status in [(args,'committed'),(other,'absent_at_checkpoint')]:
            n = inputs['interrupted_at']
            with self.subTest(status=status):
                result = review_image(**inputs)
                self.assertEqual(result['ledger_status'], status)
                self.assertEqual(result['receipt_status'], 'unknown')
                self.assertEqual(result['matched_receipts'], n-1)
                self.assertEqual(result['committed_batches'], 2)
                self.assertEqual(result['captured_not_attempted'], 4-n)
                self.assertEqual(result['retention']['reverified_batches'], 2)
                self.assertTrue(result['retention']['tenant_hold'])
                for key in ['reviewer_signed','image_verified','intent_tip_matched','review_required']:
                    self.assertIs(result[key], True)
                self.assertFalse(result['resume_authorized'] or result['promoted'])
                self.assertFalse((inputs['paths'][0]/f'{n-1}.tag').exists())
                self.assertFalse(original.exists())

    def test_open_intent_image_needs_exact_terminal_pin_and_exclusive_mode(self):
        from scripts.inventory_review import review_image
        args = self.inventory_image(interrupted_at=2)
        prior = (args['paths'][2]/'2.pin').read_text()
        for change in [dict(intent_tip=prior), dict(intent_tip=None), dict(final_tip=args['intent_tip']),
                       dict(interrupted_at=None), dict(interrupted_at=True), dict(interrupted_at=3),
                       dict(captures=None), dict(image_sha256='0'*64), dict(tenant='summit'),
                       dict(receipt=self.receipt, checkpoint=digest(self.receipt))]:
            with self.subTest(fields=list(change)), self.assertRaises(ValueError):
                review_image(**(args | change))

    def test_open_intent_image_rejects_extra_tag_and_changed_unsent_capture(self):
        from scripts.inventory_review import review_image
        args = self.inventory_image(interrupted_at=2)
        folder = args['paths'][0]
        record_tag(folder/'1.tag', self.tags[1])
        with self.assertRaises(ValueError):
            review_image(**args)
        (folder/'1.tag').unlink()
        (folder/'3.batch').write_bytes((folder/'2.batch').read_bytes())
        with self.assertRaises(ValueError):
            review_image(**args)

    def test_image_rechecks_inputs_after_quarantine_even_for_identical_replacements(self):
        from scripts.inventory_review import review_image, review
        for stop in (2, None):
            args = self.inventory_image(interrupted_at=stop)
            for file in (args['image'], args['paths'][2]/'1.seal', args['sender'][0],
                         self.cfg['_root']/'harbor'/'backup.key'):
                def replace(*a, **kw):
                    result = review(*a, **kw)
                    new = file.with_suffix('.replacement')
                    new.write_bytes(file.read_bytes())
                    new.chmod(0o600)
                    new.replace(file)
                    return result
                with self.subTest(file=file.name,stop=stop), patch('scripts.inventory_review.review', replace), \
                        self.assertRaises(ValueError):
                    review_image(**args)

    def test_open_intent_image_command_withholds_incomplete_and_mixed_proof(self):
        from cyberengine.stage import write_private
        args = self.inventory_image(interrupted_at=3)
        manifest_path, producer, pin = args['sender']
        root = manifest_path.parent
        config = self.path.parent/'offline.json'
        self.addCleanup(config.unlink, missing_ok=True)
        profile = json.loads(self.path.read_bytes())
        profile['tenants'] = {'harbor':profile['tenants']['harbor']}
        profile['checkpoint_reviewers'] = args['cfg']['checkpoint_reviewers']
        write_private(config, canonical(profile).encode())
        write_private(root/'receipt', canonical(args['receipt']).encode())
        for name, public in [('producer',producer),('witness',args['witness']),('auditor',args['auditor'])]:
            write_private(root/name, public.public_bytes_raw())
        original = self.cfg['_root']/'harbor'/'state.db'
        original.rename(original.with_suffix('.offline'))
        command = [sys.executable, '-m', 'scripts.inventory_review', config, 'harbor', manifest_path,
                   root/'producer', root/'receipt', root/'auditor', *args['paths'], root/'witness',
                   '--expected',pin,'--checkpoint',args['checkpoint'],'--capture-pins',args['captures'],
                   '--image',args['image'],'--image-sha256',args['image_sha256']]
        tip = ['--intent-tip',args['intent_tip']]
        stop = ['--interrupted-at','3']
        result = subprocess.run(command+tip+stop, capture_output=True, timeout=20)
        self.assertEqual(result.returncode,3)
        self.assertEqual(json.loads(result.stdout)['ledger_status'],'absent_at_checkpoint')
        self.assertNotIn(str(root).encode(),result.stdout)
        for opts in [tip, stop, tip+stop+['--final-tip',pin], tip+stop+['--witness-tip',pin],
                     stop+['--intent-tip',pin]]:
            with self.subTest(flags=opts[::2]):
                result = subprocess.run(command+opts, capture_output=True, timeout=20)
                self.assertEqual((result.returncode,result.stdout),(2,b''))
                self.assertNotIn(str(root).encode(),result.stderr)
        self.assertFalse(original.exists())

    def test_inventory_snapshot_needs_no_original_database_and_preserves_hold(self):
        from scripts.inventory_review import review_image
        args = self.inventory_image()
        folder = self.cfg['_root']/'harbor'
        (folder/'state.db').rename(folder/'offline.db')
        result = review_image(**args)
        self.assertEqual(result['retention']['reverified_batches'], 2)
        self.assertEqual(result['matched_events'], 3)
        self.assertTrue(result['retention']['tenant_hold'])
        for field in ('reviewer_signed', 'image_verified', 'final_tip_matched'):
            self.assertIs(result[field], True)
        self.assertFalse(result['promoted'] or result['resume_authorized'])
        self.assertFalse((folder/'state.db').exists())

    def test_inventory_snapshot_rejects_unbound_inputs_even_with_a_matching_live_store(self):
        from scripts.inventory_review import review_image
        args = self.inventory_image()
        stale = (args['paths'][2]/'2.pin').read_text()
        for change in [dict(final_tip=stale), dict(final_tip=None), dict(captures=None),
                       dict(image_sha256='a'*64), dict(checkpoint=digest(self.receipt)),
                       dict(receipt=self.receipt, checkpoint=digest(self.receipt)), dict(tenant='summit'),
                       dict(auditor=self.sender.public_key()), dict(witness=self.sender.public_key())]:
            with self.subTest(fields=list(change)), self.assertRaises((ValueError, InvalidSignature)):
                review_image(**(args | change))

    def test_inventory_snapshot_requires_original_reviewer_even_with_new_custodian_signature(self):
        from scripts.inventory_review import review_image
        args = self.inventory_image()
        body = args['receipt']['body']
        body['approval']['signature'] = '0'*128
        packet = dict(body=body, signature=self.auditor.sign(canonical(body).encode()).hex())
        with self.assertRaises(InvalidSignature):
            review_image(**(args | dict(receipt=packet, checkpoint=digest(packet))))

    def test_inventory_snapshot_rejects_rehashed_corruption_and_missing_sender_proof(self):
        from hashlib import sha256
        from cryptography.exceptions import InvalidTag
        from scripts.inventory_review import review_image
        args = self.inventory_image()
        seal_path = args['paths'][2]/'1.seal'
        seal_path.unlink()
        with self.assertRaises(ValueError):
            review_image(**args)
        image = args['image']
        image.write_bytes(image.read_bytes()[:-1])
        with self.assertRaises(InvalidTag):
            review_image(**(args | dict(image_sha256=sha256(image.read_bytes()).hexdigest())))

    def test_read_only_replay_checks_every_signed_capture_count_and_legacy_absence(self):
        from scripts.event_spool import WitnessedOutbox
        from scripts.inventory_review import review
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            paths = tuple(root/name for name in ('outbox', 'journal', 'pins'))
            captures = root/'captures'
            for path in (*paths, captures):
                path.mkdir(mode=0o700)
            witness = Ed25519PrivateKey.generate()
            source = root/'manifest'
            source.write_bytes(canonical(self.packet).encode())
            source.chmod(0o600)
            sender = source, self.sender.public_key(), digest(self.packet)
            box = WitnessedOutbox(*paths, self.cfg, 'harbor', sender, witness, create=True, captures=captures)
            for i, batch in enumerate(self.batches):
                box.capture(i, batch)
            for i, tag in enumerate(self.tags):
                box.reserve(i)
                box.record(i, tag)
            args = (self.cfg, 'harbor', sender, self.receipt, self.auditor.public_key(),
                    digest(self.receipt), paths, witness.public_key())
            bodies = [json.loads((paths[1]/f'{i}.witness').read_bytes())['body'] for i in range(5)]

            def resign(counts):
                previous = sender[2]
                for i, value in enumerate(counts):
                    body = dict(bodies[i], previous=previous)
                    if value is None:
                        del body['capture_floor']
                    else:
                        body['capture_floor'] = value
                    doc = dict(body=body, signature=witness.sign(canonical(body).encode()).hex())
                    (paths[1]/f'{i}.witness').write_bytes(canonical(doc).encode())
                    previous = digest(doc)
                    (paths[2]/f'{i}.pin').write_text(previous)

            for sequence in ([1,2,2,2,2],[0,0,2,2,2],[0,2,1,2,2],[0,2,2,2,3],
                             [0,True,2,2,2],[0,2,None,2,2],[None,2,2,2,2]):
                resign(sequence)
                with self.subTest(sequence=sequence),self.assertRaises(ValueError):
                    review(*args,captures=captures)
            resign([None]*5)
            older = review(*args,captures=captures)
            self.assertEqual(older['verified_capture_seals'],2)
            self.assertIsNone(older['witnessed_capture_floor'])
            self.assertFalse(older['resume_authorized'])
            with self.assertRaises(ValueError):
                WitnessedOutbox(*paths,self.cfg,'harbor',sender,witness,captures=captures)

    def test_digest_only_journal_is_reviewable_but_cannot_resume_as_sealed(self):
        from scripts.event_spool import WitnessedOutbox
        from scripts.inventory_review import review
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            paths = tuple(root/name for name in ('outbox', 'journal', 'pins'))
            captures = root/'captures'
            for path in (*paths, captures):
                path.mkdir(mode=0o700)
            witness = Ed25519PrivateKey.generate()
            source = root/'manifest'
            source.write_bytes(canonical(self.packet).encode())
            source.chmod(0o600)
            sender = source, self.sender.public_key(), digest(self.packet)
            box = WitnessedOutbox(*paths, self.cfg, 'harbor', sender, witness, create=True, captures=captures)
            for i,batch in enumerate(self.batches):
                box.capture(i,batch)
                box.reserve(i)
                box.record(i,self.tags[i])
            args = (self.cfg, 'harbor', sender, self.receipt, self.auditor.public_key(),
                    digest(self.receipt), paths, witness.public_key())
            for p in paths[2].glob('*.seal'):
                p.unlink()
            with self.assertRaises(ValueError):
                review(*args, captures=captures)
            previous = sender[2]
            for i in range(box.sequence):
                path = paths[1]/f'{i}.witness'
                body = json.loads(path.read_bytes())['body']
                del body['capture_seals']
                del body['capture_floor']
                body['previous'] = previous
                doc = dict(body=body, signature=witness.sign(canonical(body).encode()).hex())
                path.write_bytes(canonical(doc).encode())
                previous = digest(doc)
                (paths[2]/f'{i}.pin').write_text(previous)
            report = review(*args, captures=captures)
            self.assertEqual(report['verified_capture_seals'],0)
            self.assertIsNone(report['witnessed_capture_floor'])
            self.assertEqual(report['verified_capture_pins'],len(self.batches))
            self.assertFalse(report['resume_authorized'])
            with self.assertRaises(ValueError):
                WitnessedOutbox(*paths, self.cfg, 'harbor', sender, witness, captures=captures)

    def test_public_witness_review_matches_acknowledged_and_unresolved_batches(self):
        from scripts.event_spool import WitnessedOutbox
        from scripts.inventory_review import review
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            paths = tuple(root/name for name in ('events','journal','pins'))
            for path in paths:
                path.mkdir(mode=0o700)
            witness = Ed25519PrivateKey.generate()
            files = [root/name for name in ('sender','producer','checkpoint','auditor','witness')]
            for path, raw in zip(files, (canonical(self.packet).encode(),
                    self.sender.public_key().public_bytes_raw(), canonical(self.receipt).encode(),
                    self.auditor.public_key().public_bytes_raw(), witness.public_key().public_bytes_raw()), strict=True):
                path.write_bytes(raw)
                path.chmod(0o600)
            source = (files[0], self.sender.public_key(), digest(self.packet))
            box = WitnessedOutbox(*paths, self.cfg, 'harbor', source, witness, create=True)
            for i,batch in enumerate(self.batches):
                box.capture(i,batch)
            box.reserve(0)
            box.record(0,self.tags[0])
            box.reserve(1)
            args = [sys.executable,'-m','scripts.inventory_review',self.path,'harbor',
                    *files[:4],*paths,files[4],'--expected',digest(self.packet),
                    '--checkpoint',digest(self.receipt)]
            partial = subprocess.run(args+['--interrupted-at','2'],capture_output=True,timeout=25)
            self.assertEqual(partial.returncode,3,partial.stderr)
            self.assertEqual(json.loads(partial.stdout),dict(
                self.review(tags=self.tags[:1],retention=True,interrupted_at=2),
                verified_witness_records=4,captured_batches=2))
            box.record(1,self.tags[1])
            for option in ('--image', '--image-sha256', '--final-tip'):
                blocked = subprocess.run(args+[option, 'a'*64], capture_output=True, timeout=25)
                self.assertEqual((blocked.returncode, blocked.stdout), (2, b''))
                self.assertEqual(blocked.stderr, b'Review blocked. Preserve the stopped histories.\n')
            good = subprocess.run(args,capture_output=True,timeout=25)
            self.assertEqual(good.returncode,0,good.stderr)
            self.assertEqual(json.loads(good.stdout),dict(
                self.review(tags=self.tags,retention=True),verified_witness_records=5,
                captured_batches=2,resume_authorized=False))
            params = (self.cfg,'harbor',source,self.receipt,self.auditor.public_key(),
                      digest(self.receipt),paths)
            for key in (self.sender,self.auditor):
                with self.assertRaises(ValueError):
                    review(*params,key.public_key())
            for path in (paths[0]/'1.claim', paths[0]/'0.batch', paths[1]/'1.witness', paths[2]/'3.pin'):
                original = path.read_bytes()
                path.write_bytes(original+b' ')
                with self.subTest(name=path.name),self.assertRaises(ValueError):
                    review(*params,witness.public_key())
                path.write_bytes(original)
            (paths[0]/'2.tag').write_bytes(b'unknown')
            bad = subprocess.run(args,capture_output=True,timeout=25)
            self.assertEqual((bad.returncode,bad.stdout),(2,b''))
            self.assertNotIn(folder.encode(),bad.stderr)

    def test_command_returns_counts_only_or_generic_stop(self):
        with tempfile.TemporaryDirectory() as folder:
            paths=[Path(folder)/name for name in ('packet','sender','receipt','auditor')]
            for path, data in zip(paths, [canonical(self.packet).encode(),
                    self.sender.public_key().public_bytes_raw(), canonical(self.receipt).encode(),
                    self.auditor.public_key().public_bytes_raw()], strict=True):
                path.write_bytes(data)
                path.chmod(0o600)
            args=[sys.executable,'-m','scripts.event_review',self.path,'harbor','inventory',
                  *paths,'--expected',digest(self.packet),'--checkpoint',digest(self.receipt)]
            good=subprocess.run(args,capture_output=True,timeout=20)
            self.assertEqual(good.returncode,0,good.stderr)
            self.assertEqual(json.loads(good.stdout),self.review())
            files = [Path(folder)/str(i) for i in range(2)]
            for path, tag in zip(files, self.tags, strict=True):
                record_tag(path, tag)
            result = subprocess.run(args + ['--tags', *files], capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), dict(self.review(), matched_receipts=2))
            detailed = subprocess.run(args + ['--retention','--tags',*files],
                                      capture_output=True,timeout=20)
            self.assertEqual(detailed.returncode,0,detailed.stderr)
            self.assertEqual(json.loads(detailed.stdout),self.review(tags=self.tags,retention=True))
            bad = subprocess.run(args + ['--tags', *reversed(files)], capture_output=True, timeout=20)
            self.assertEqual((bad.returncode, bad.stdout), (2, b''))
            partial = args + ['--interrupted-at','2','--tags',files[0]]
            stopped = subprocess.run(partial,capture_output=True,timeout=20)
            self.assertEqual(stopped.returncode,3,stopped.stderr)
            self.assertEqual(json.loads(stopped.stdout),self.review(tags=self.tags[:1],interrupted_at=2))
            files[0].chmod(0o644)
            bad = subprocess.run(partial,capture_output=True,timeout=20)
            self.assertEqual((bad.returncode,bad.stdout),(2,b''))
            self.assertNotIn(folder.encode(),bad.stderr)
            paths[0].chmod(0o644)
            bad=subprocess.run(args,capture_output=True,timeout=20)
            self.assertEqual((bad.returncode,bad.stdout),(2,b''))
            self.assertNotIn(folder.encode(),bad.stderr)

    def test_receipt_sequence_matches_only_the_signed_actor_history(self):
        a, b = self.tags
        self.assertEqual(self.review(tags=[a,b])['matched_receipts'], 2)
        for wrong in ([], [a], [a,b,a], [a,a], [b,a], [a,'0'*64], [a,True], {a,b}):
            with self.subTest(wrong=type(wrong)), self.assertRaises(ValueError):
                self.review(tags=wrong)

    def test_private_receipts_are_exclusive_and_bounded(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/'first'
            record_tag(path, self.tags[0])
            with self.assertRaises(FileExistsError):
                record_tag(path, self.tags[1])
            self.assertEqual(read_tags([path]), self.tags[:1])
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                read_tags([path])
            path.chmod(0o600)
            path.write_bytes(b'0'*65)
            with self.assertRaises(ValueError):
                read_tags([path])

    def test_batch_receipt_includes_loss_count_and_canonical_defaults(self):
        events = [base.ev('inventory','loss')]
        with patch.object(self.c,'post',wraps=self.c.post) as post:
            data, tag = self.submit(events, 3)
        self.assertEqual(data, {'accepted':1, 'dropped':3})
        self.assertNotIn('peer', post.call_args.kwargs['json']['events'][0])
        model = Batch(events=events, dropped=3).model_dump()
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(db.execute('SELECT ref FROM audit WHERE tag=?',(tag,)).fetchone()[0],
                             digest([{},model,data]))

    def test_reordered_request_and_stale_equal_count_reply_do_not_confirm(self):
        real = self.c.post
        replies = []
        def swap(url, **kw):
            kw['json']['events'].reverse()
            replies.append(real(url, **kw))
            return replies[-1]
        events = [base.ev('inventory',i) for i in ('one','two')]
        with patch.object(self.c,'post',side_effect=swap) as post, self.assertRaises(ValueError):
            self.submit(events)
        self.assertEqual(post.call_count, 1)
        self.assertEqual(replies[0].status_code, 200)
        with patch.object(self.c,'post',return_value=replies[0]), self.assertRaises(ValueError):
            self.submit(events[::-1])

    def test_bad_envelopes_and_counts_even_with_matching_header(self):
        events = [base.ev('inventory','counts')]
        model = Batch(events=events).model_dump()
        tag = self.tags[0]
        for tenant, data, copies in [
                ('summit',dict(accepted=1,dropped=0),1), ('harbor',dict(accepted=True,dropped=0),1),
                ('harbor',dict(accepted=1,dropped=False),1), ('harbor',dict(accepted=0,dropped=1),1),
                ('harbor',dict(accepted=1,dropped=1),1), ('harbor',dict(accepted=1,dropped=0),0),
                ('harbor',dict(accepted=1,dropped=0),2)]:
            def reply(url, **kw):
                nonce = kw['headers']['X-Collector-Nonce']
                value = digest(['collector-response-v1','harbor','events',nonce,digest([{},model,data]),tag])
                return httpx.Response(200, json=dict(tenant=tenant,data=data,audit_tag=tag),
                                      headers=[('X-Collector-Receipt',value)]*copies)
            with patch.object(self.c,'post',side_effect=reply), self.assertRaises(ValueError):
                self.submit(events)

    def test_ambiguous_endpoints_are_rejected_before_delivery(self):
        with patch.object(self.c,'post') as post:
            for path in ('harbor/events?x=1','harbor/events#x','harbor/../summit/events',
                         'harbor/%65vents','harbor/events\n','harbor/assessment-report'):
                with self.assertRaises(ValueError):
                    self.submit([], url='https://localhost/v1/'+path)
            post.assert_not_called()

    def test_malformed_confirmation_requests_leave_sender_history_unchanged(self):
        path = '/v1/harbor/events'
        auth = [('Authorization','Bearer '+self.token('inventory'))]
        header = ('X-Collector-Nonce','a'*64)
        body = dict(events=[base.ev('inventory','pending')])
        for target, headers in [(path,[header,header]), (path+'?offset=1',[header]),
                                (path,[('X-Collector-Nonce','A'*64)])]:
            response = self.c.post(target, headers=auth+headers, json=body)
            self.assertEqual(response.status_code, 422)
            self.assertNotIn('X-Collector-Receipt', response.headers)
        self.assertEqual(self.review(tags=self.tags)['matched_receipts'], 2)
        legacy = self.c.post(path, headers=auth, json=body)
        self.assertEqual(legacy.status_code, 200)
        self.assertNotIn('X-Collector-Receipt', legacy.headers)

    def test_bound_heartbeat_is_not_a_complete_export(self):
        data, tag = self.submit([])
        self.assertEqual(data, dict(accepted=0,dropped=0))
        self.assertNotIn(tag, self.tags)
        with self.assertRaises(ValueError):
            self.sign([dict(events=[])])
        point = seal(self.cfg, 'harbor', self.auditor)
        with self.assertRaises(ValueError):
            self.review(tags=self.tags, receipt=point, checkpoint=digest(point))

    def test_lost_last_reply_never_issues_a_receipt_or_permission(self):
        before = self.receipt['body']['head']
        result = self.review(interrupted_at=2, tags=self.tags[:1])
        self.assertEqual(result, dict(interrupted_at=2, planned_batches=2,
            committed_batches=2, committed_events=3, matched_receipts=1,
            receipt_status='unknown', ledger_status='committed', review_required=True,
            resume_authorized=False, release='held', customer_acceptance='pending'))
        self.assertEqual(seal(self.cfg, 'harbor', self.auditor)['body']['head'], before)
        with self.assertRaises(ValueError):
            self.review(tags=self.tags[:1])

    def test_planned_tail_without_commit_stays_under_review(self):
        third = dict(events=[base.ev('inventory','third')])
        packet = self.sign(self.batches + [third, dict(events=[base.ev('inventory','fourth')])])
        args = dict(packet=packet, expected=digest(packet), tags=self.tags)
        result = self.review(**args, interrupted_at=3)
        self.assertEqual(result['ledger_status'], 'absent_at_checkpoint')
        self.assertEqual(result['receipt_status'], 'unknown')
        self.assertEqual(result['planned_batches'], 4)
        self.assertFalse(result['resume_authorized'])
        with self.assertRaises(ValueError):
            self.review(**args)
        with self.assertRaises(ValueError):
            self.review(**args, interrupted_at=4)
        self.submit(third['events'])
        with self.assertRaises(ValueError):
            self.review(**args, interrupted_at=3)

    def test_first_send_requires_an_explicit_empty_prefix(self):
        packet = manifest(self.cfg, 'summit', 'inventory', self.batches, self.sender)
        point = seal(self.cfg, 'summit', self.auditor)
        args = dict(tenant='summit', packet=packet, expected=digest(packet),
                    receipt=point, checkpoint=digest(point), interrupted_at=1)
        with self.assertRaises(ValueError):
            self.review(**args)
        result = self.review(**args, tags=[])
        self.assertEqual((result['committed_events'],result['matched_receipts']), (0,0))
        self.assertEqual(result['ledger_status'], 'absent_at_checkpoint')
        with self.assertRaises(ValueError):
            self.review(**args, tags=self.tags[:1])

    def test_interruption_cannot_hide_changed_order_or_multiple_missing_tags(self):
        a, b = self.tags
        for index, tags in [(True,[]), (1,[]), (0,[]), (2.0,[a]), (2,None), (2,[b]),
                            (2,[a,b]), (2,[]), (2,['0'*64]), (3,[a,b])]:
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.review(interrupted_at=index, tags=tags)
        wrong = self.sign([self.batches[0], dict(events=[base.ev('inventory','different')])])
        with self.assertRaises(ValueError):
            self.review(interrupted_at=2, tags=[a], packet=wrong, expected=digest(wrong))

    def test_incomplete_history_requires_distinct_signers_and_current_pins(self):
        for changes in (dict(checkpoint='0'*64), dict(expected='0'*64),
                        dict(tenant='summit'), dict(source='identity')):
            with self.assertRaises((KeyError, ValueError)):
                self.review(interrupted_at=2, tags=self.tags[:1], **changes)
        same = seal(self.cfg, 'harbor', self.sender)
        with self.assertRaises(ValueError):
            self.review(interrupted_at=2, tags=self.tags[:1], receipt=same,
                        checkpoint=digest(same), auditor=self.sender.public_key())

    def retained(self, **changes):
        point = seal(self.cfg, 'harbor', self.auditor)
        options = dict(receipt=point, checkpoint=digest(point), tags=self.tags, retention=True)
        return self.review(**(options | changes))

    def test_review_separates_retired_batches_from_stored_payloads(self):
        base.Platform.emit(self, base.ev('process_alert', 'case'))
        case = self.request('analyst', 'cases')[0]
        # A secondary reference must have been observed after case creation.
        linked = [base.ev('inventory', ident) for ident in ('linked', 'free')]
        self.batches.append(dict(events=linked))
        self.packet = self.sign(self.batches)
        self.tags.append(self.submit(linked)[1])
        self.request('analyst', 'decision', dict(case=case['id'], action='ack',
                     evidence=digest('linked'), basis='runtime'))
        # Move only the synthetic eligibility cutoff. The referenced row stays.
        with patch('cyberengine.api.retention_cutoff', return_value=base.now()+1):
            self.assertEqual(self.request('custodian','expire',dict(enabled=True))['pruned'], 4)
        self.request('custodian','hold',dict(enabled=True))
        result = self.retained()
        self.assertEqual(result['matched_events'], 5)
        self.assertEqual(result['retention'], dict(stored_events=1, retired_events=4,
                         reverified_batches=0, partially_retired_batches=1,
                         fully_retired_batches=2, tenant_hold=True))
        stopped = self.retained(tags=self.tags[:2], interrupted_at=3)
        self.assertEqual(stopped['retention'], result['retention'])
        self.assertEqual(stopped['receipt_status'], 'unknown')
        self.assertIs(stopped['resume_authorized'], False)
        self.assertNotIn(digest('linked'), canonical(stopped))

    def test_review_rebuilds_in_audit_order_and_needs_tags(self):
        with txn(self.cfg, 'harbor') as db:
            db.execute('UPDATE event SET rowid=-rowid')
        result = self.retained()
        self.assertEqual(result['retention'], dict(stored_events=3, retired_events=0,
                         reverified_batches=2, partially_retired_batches=0,
                         fully_retired_batches=0, tenant_hold=False))
        for invalid in [dict(tags=None), dict(tags=self.tags[::-1]), dict(retention=1)]:
            with self.assertRaises(ValueError):
                self.retained(**invalid)

    def test_stored_content_must_reproduce_signed_batch_boundary(self):
        from scripts.event_review import retention_summary
        with txn(self.cfg, 'harbor', False) as db:
            refs = [r[0] for r in db.execute("SELECT ref FROM audit WHERE verb='ingest' ORDER BY seq")]
            a, b, c = refs
            for groups in [[[b,a],[c]], [[a,c],[b]], [[a,b],[a]], [[a,b],['0'*64]]]:
                with self.assertRaises(ValueError):
                    retention_summary(db, self.scope, 'inventory', groups, self.packet['body']['entries'])

    def test_retention_decision_needs_custodian_in_pinned_policy(self):
        from cyberengine.store import audit
        with txn(self.cfg,'harbor') as db:
            audit(db,self.cfg,'harbor','harbor-analyst','expire',
                  digest([{},dict(enabled=True),dict(pruned=0,retained_case_evidence=True)]))
        with self.assertRaises(ValueError):
            self.retained()

    def test_review_omits_uncommitted_tail_and_counts_no_peer_content(self):
        packet = manifest(self.cfg, 'summit', 'inventory', self.batches, self.sender)
        point = seal(self.cfg, 'summit', self.auditor)
        result = self.review(tenant='summit', packet=packet, expected=digest(packet),
                             receipt=point, checkpoint=digest(point), interrupted_at=1,
                             tags=[], retention=True)
        self.assertEqual(result['retention'], dict(stored_events=0, retired_events=0,
                         reverified_batches=0, partially_retired_batches=0,
                         fully_retired_batches=0, tenant_hold=False))


class RetainedReadHistory(unittest.TestCase):
    def setUp(self):
        from scripts.stream import ReadHistory
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.key = Ed25519PrivateKey.generate()
        self.history = ReadHistory()
        self.tenants = ('harbor','summit')
        self.tails = {t: dict(seq=20, tag=digest(t)) for t in self.tenants}
        self.reads = {t: [(digest([t,i]),digest(i)) for i in range(3)] for t in self.tenants}

    def publish(self, count):
        self.history.publish(self.root,self.key,count,self.tails,self.reads)

    def replace(self, tenant, count):
        from scripts.anchor import save
        path = self.root / f'{tenant}.{count}.reads.receipt'
        other = path.with_suffix('.copy')
        save(other,json.loads(path.read_bytes()))
        self.assertEqual(other.read_bytes(),path.read_bytes())
        other.replace(path)

    def test_original_pairs_survive_all_recovery_boundaries(self):
        self.publish(66)
        self.assertEqual(self.history.check(),2)
        self.publish(133)
        for phase in ('before_archive','after_archive','before_recovery_start',
                      'after_recovery_start','closing'):
            self.history.confirm(phase)
            self.assertEqual(self.history.evidence[phase],4)
        for tenant in self.tenants:
            rows = self.history.records(tenant)
            self.assertEqual([p.name for p,_ in rows],
                             [f'{tenant}.{n}.reads.receipt' for n in (66,133)])
            rows.clear()
            self.assertEqual(self.history.check(),4)

    def test_second_cut_cannot_adopt_replaced_first_receipt(self):
        self.publish(66)
        self.replace('summit',66)
        with self.assertRaisesRegex(RuntimeError,'changed read receipt files'):
            self.publish(133)
        self.assertFalse(list(self.root.glob('*.133.reads.receipt')))

    def test_receipt_replacement_during_archive_stops_recovery(self):
        self.publish(66)
        self.publish(133)
        self.history.confirm('before_archive')
        self.replace('harbor',133)
        with self.assertRaisesRegex(RuntimeError,'changed read receipt files'):
            self.history.confirm('after_archive')
        self.assertEqual(self.history.evidence,dict(before_archive=4))

    def test_cannot_skip_a_cut_or_reuse_a_recovery_check(self):
        with self.assertRaises(RuntimeError):
            self.publish(133)
        self.publish(66)
        with self.assertRaises(RuntimeError):
            self.history.confirm('before_archive')
        self.publish(133)
        with self.assertRaises(RuntimeError):
            self.history.confirm('before_recovery_start')
        self.history.confirm('before_archive')
        with self.assertRaises(RuntimeError):
            self.history.confirm('before_archive')
