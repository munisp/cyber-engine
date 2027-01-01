"""Synthetic grant histories joined to the staging API, queue and audit checkpoint."""
import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.assessment import cycle
from cyberengine.store import now, digest, txn
from scripts import anchor, grant_history, review_cadence, review_provider, queue_custody as custody
from scripts.release import check_document
from scripts.review_delivery import review_chain
from tests import test_signed_queue as queue


class GrantReview(unittest.TestCase):
    setUpClass=classmethod(queue.Intake.setUpClass.__func__)
    tearDownClass=classmethod(queue.Intake.tearDownClass.__func__)
    token=queue.Intake.token
    request=queue.Intake.request
    enroll=queue.Intake.enroll
    act=queue.Intake.act
    select=queue.Intake.select
    send=queue.Intake.send
    seal_batch=queue.Intake.seal_batch
    packets=queue.Intake.packets
    issue=queue.Intake.issue
    write=queue.Intake.write

    def setUp(self):
        queue.base.Platform.setUp(self)
        self.at=now()-60
        self.inputs=queue.test_assessment.fixtures(self.at)
        self.plan=self.enroll()
        self.key=Ed25519PrivateKey.generate()
        self.observer=Ed25519PrivateKey.generate()
        self.reader=self.observer.public_key().public_bytes_raw()
        self.select('access-policy')
        self.tags=self.grants()
        self.first=self.issue()
        self.docs=[self.witness()]

    def grants(self):
        tags=[]
        for _ in range(4):
            response=self.c.get('/v1/harbor/assessment-grant',
                headers={'Authorization':'Bearer '+self.auth.read_text()}).raise_for_status().json()
            self.end=response['data']['expires']
            tags.append(response['audit_tag'])
        return tags

    def witness(self,n=1,previous='0'*64):
        return grant_history.attest(self.cfg,self.binding,self.pin.read_bytes(),self.observer,
            n,previous,*self.packets()[n-1],self.end,self.tags)

    def finish(self,second=False):
        self.assertEqual(self.send()['state'],'accepted')
        if second:
            self.tags=self.grants()
            self.issue(2,previous=self.first)
            self.docs.append(self.witness(2,self.first))
            self.assertEqual(self.send()['state'],'accepted')
        archive=self.seal_batch()
        self.act(self.plan,'run')
        cycle(self.cfg,'harbor')
        self.act(self.plan,'revoke')
        self.auth.unlink()
        for path in self.inbox.iterdir():
            path.unlink()
        auditor=Ed25519PrivateKey.generate()
        receipt=anchor.seal(self.cfg,'harbor',auditor)
        self.args=(self.cfg,self.binding,self.public,self.second,archive,digest(archive),
                   self.state,auditor.public_key().public_bytes_raw(),receipt,digest(receipt))

    def review(self,docs,observer=None,pin=None):
        return review_chain(*self.args,grants=(observer or self.reader,docs,pin or digest(docs)))

    def cadence_trial(self, manual=0, changed=False, reader='analyst', *, delay=0, revoked_delay=0):
        from scripts.provider_cadence import stopped_checkpoint, read_status

        def status():
            return read_status(self.c, '', self.token(reader))

        self.send()
        self.act(self.plan,'run')
        cycle(self.cfg,'harbor')
        first = status()
        due = first['due']
        self.clock = Ed25519PrivateKey.generate()
        with patch('cyberengine.checkpoints.now',return_value=due-55):
            prior = stopped_checkpoint(self.cfg,first,self.clock)
        if changed:
            status()
        with patch('cyberengine.checkpoints.now',return_value=due+3):
            overdue = stopped_checkpoint(self.cfg,first,self.clock)
        if manual == 1:
            self.act(self.plan,'run')
        # Advance the audit clock with the simulated scheduler. Vary only the
        # signed read timestamp when exercising clock disagreement.
        with patch('cyberengine.store.now', return_value=due+5) as clock:
            cycle(self.cfg,'harbor',lambda:due+5)
            with patch("cyberengine.api.now", return_value=due+5):
                clock.return_value = due+5+delay
                second = status()
            if manual == 2:
                self.act(self.plan,'run')
            clock.return_value = second['due']+1
            cycle(self.cfg,'harbor',lambda:second['due']+1)
            with patch("cyberengine.api.now", return_value=second['due']+1):
                third = status()
                self.act(self.plan,'revoke')
                clock.return_value += revoked_delay
                revoked = status()
        checkpoint = anchor.seal(self.cfg,'harbor',Ed25519PrivateKey.generate())
        return checkpoint['body']['head'], ('lifespan_complete',first,second,third,revoked,prior,overdue)

    def retained(self, manual=0):
        head, trial = self.cadence_trial(manual=manual)
        self.enterContext(patch('cyberengine.checkpoints.now', return_value=trial[1]['due']+80))
        signer = Ed25519PrivateKey.generate()
        terminal = anchor.seal(self.cfg, 'harbor', signer)
        witness = self.clock.public_key().public_bytes_raw()
        archive = self.inbox.parent/'cadence.json'
        pin = review_cadence.retain(archive, self.binding, trial, terminal, signer, witness)
        return head, trial, signer, archive, (self.cfg, self.binding, json.loads(archive.read_bytes()),
                                             pin, signer.public_key().public_bytes_raw(), witness)

    def recovery_inputs(self):
        _, _, _, _, args = self.retained()
        manifest = custody.attest(self.binding,self.key,self.packets())
        custodian = Ed25519PrivateKey.generate()
        producer = self.pin.read_bytes()
        backup = custody.seal(self.cfg,self.binding,producer,manifest,self.state,custodian,
                              grants=(self.reader,self.docs,digest(self.docs)))
        keys = dict(producer=producer,observer=self.reader,auditor=args[4],clock=args[5],
                    custodian=custodian.public_key().public_bytes_raw())
        return (self.inbox.parent/'recovery',self.cfg,self.binding,keys,args[2:4],
                (backup,digest(backup)),(self.docs,digest(self.docs)))

    def snapshot_inputs(self):
        from hashlib import sha256
        from cyberengine.store import snapshot
        args = self.recovery_inputs()
        pin = review_provider.retain(*args)
        image = args[0].parent/'snapshot'
        snapshot(self.cfg,'harbor',image)
        return (image.parent/'pair', self.cfg, self.binding, args[0], pin,
                image, sha256(image.read_bytes()).hexdigest(), Ed25519PrivateKey.generate())

    @staticmethod
    def replace_copy(path):
        swap = path.with_suffix('.copy')
        swap.write_bytes(path.read_bytes())
        swap.chmod(0o600)
        swap.replace(path)

    def offline_inputs(self):
        """Use a closed backup, never the fixture's working tenant directory."""
        import sqlite3
        from contextlib import closing
        args = self.recovery_inputs()
        bundle = args[0]
        pin = review_provider.retain(*args)
        config = bundle.parent/'offline'/'settings'
        folder = config.parent/'harbor'
        config.parent.mkdir(mode=0o700)
        folder.mkdir(mode=0o700)
        self.write(config, self.path.read_bytes())
        source = self.cfg['_root']/'harbor'
        self.write(folder/'audit.key', (source/'audit.key').read_bytes())
        ledger = folder/'state.db'
        with closing(sqlite3.connect((source/'state.db').as_uri()+'?mode=ro', uri=True)) as src, \
                closing(sqlite3.connect(ledger)) as dst:
            src.backup(dst)
        ledger.chmod(0o600)
        archive = bundle.parent/'cadence.json'
        auditor, clock = (bundle.parent/name for name in ('auditor.pub','clock.pub'))
        self.write(auditor, args[3]['auditor'])
        self.write(clock, args[3]['clock'])
        return ((config, self.binding, bundle, pin),
                (config, self.binding, archive, args[4][1], auditor, clock), folder)

    def test_offline_review_opens_only_detached_ledger_and_removes_copy(self):
        from cyberengine.private_files import versions
        bundle, schedule, folder = self.offline_inputs()
        originals = (bundle[0], bundle[2], schedule[2], *schedule[4:], folder/'state.db', folder/'audit.key')
        before = versions(*originals)
        roots = []
        original = review_cadence.reconcile
        def observe(cfg, *args):
            roots.append(cfg['_root'])
            self.assertNotEqual(cfg['_root'], folder.parent)
            self.assertEqual(list(cfg['tenants']), ['harbor'])
            self.assertEqual((cfg['_root']/'harbor'/'state.db').read_bytes(), (folder/'state.db').read_bytes())
            return original(cfg, *args)
        with patch.object(review_cadence, 'reconcile', observe):
            history = review_cadence.review_files(*schedule)
            result = review_provider.review_files(*bundle)
        self.assertEqual((history['rechecked_files'],result['rechecked_files']), (6,4))
        self.assertEqual(history['cadence'], result['cadence'])
        self.assertEqual(result['release'], 'held')
        self.assertEqual(result['customer_acceptance'], 'pending')
        self.assertEqual(versions(*originals), before)
        self.assertEqual(len(roots), 2)
        self.assertFalse(any(p.exists() for p in roots))

    def test_offline_review_refuses_sidecars_before_opening_copy(self):
        bundle, schedule, folder = self.offline_inputs()
        with patch.object(review_cadence, 'reconcile') as replay:
            for suffix in ('-wal','-shm','-journal'):
                path = folder/('state.db'+suffix)
                for dangling in (False, True):
                    if dangling:
                        path.symlink_to(folder/'absent')
                    else:
                        self.write(path, b'')
                    for module, args in ((review_provider,bundle), (review_cadence,schedule)):
                        with self.subTest(suffix=suffix, dangling=dangling), self.assertRaises(ValueError):
                            module.review_files(*args)
                    path.unlink()
            replay.assert_not_called()

    def test_offline_review_rechecks_files_even_on_identical_replacement(self):
        bundle, schedule, folder = self.offline_inputs()
        for module, args, inputs in ((review_cadence,schedule,(schedule[2],*schedule[4:])),
                                     (review_provider,bundle,(bundle[0],bundle[2],folder/'audit.key',folder/'state.db'))):
            original = module.reconcile
            for source in inputs:
                def change(*values):
                    result = original(*values)
                    self.replace_copy(source)
                    return result
                with self.subTest(name=source.name), patch.object(module,'reconcile',side_effect=change) as hook:
                    with self.assertRaises(ValueError):
                        module.review_files(*args)
                    hook.assert_called_once()

    def test_offline_review_blocks_transient_source_write_during_delivery_check(self):
        bundle, _, folder = self.offline_inputs()
        original = custody.confirm
        def change(*args, **kwargs):
            result = original(*args, **kwargs)
            sidecar = folder/'state.db-wal'
            self.write(sidecar,b'')
            sidecar.unlink()
            return result
        with patch.object(custody,'confirm',side_effect=change) as hook:
            with self.assertRaises(ValueError):
                review_provider.review_files(*bundle)
            hook.assert_called_once()

    def test_offline_review_blocks_nonprivate_and_nonstaging_inputs(self):
        bundle, _, folder = self.offline_inputs()
        config = bundle[0]
        with patch.object(review_provider, 'reconcile') as replay:
            for source in (config, folder/'state.db', folder/'audit.key', bundle[2]):
                source.chmod(0o644)
                with self.assertRaises(ValueError):
                    review_provider.review_files(*bundle)
                source.chmod(0o600)
            policy = json.loads(config.read_bytes())
            for key, value in [('acceptance','accepted'), ('region','external'), ('assets',[])]:
                changed = json.loads(json.dumps(policy))
                changed['tenants']['harbor'][key] = value
                self.write(config,json.dumps(changed).encode())
                with self.assertRaises(ValueError):
                    review_provider.review_files(*bundle)
            self.write(config, b'{"mode":"isolated","mode":"isolated"}')
            with self.assertRaises(ValueError):
                review_provider.review_files(*bundle)
            replay.assert_not_called()

    def test_snapshot_refuses_ineligible_policy_before_pair_publication(self):
        from scripts import provider_image
        args = self.snapshot_inputs()
        scope = self.cfg['tenants']['harbor']
        for change in [dict(acceptance='unverified'), dict(region='unknown'), dict(assets={})]:
            config = dict(self.cfg, tenants={'harbor': scope | change})
            with self.subTest(policy=change), self.assertRaises(ValueError):
                provider_image.retain(args[0], config, *args[2:])
            self.assertFalse(args[0].exists())
        provider_image.retain(*args)

    def test_recovery_with_unresolved_work_never_issues_pair(self):
        from scripts import provider_image
        from cyberengine.store import recover
        args = self.snapshot_inputs()
        for count in (1, False, 0.0):
            def incomplete(*inputs):
                return recover(*inputs) | dict(pending_reconciliation=count)
            with patch.object(provider_image, 'recover', side_effect=incomplete) as hook:
                with self.subTest(count=count), self.assertRaises(ValueError):
                    provider_image.retain(*args)
                hook.assert_called_once()
            self.assertFalse(args[0].exists())

    def test_snapshot_publication_requires_uninterrupted_files(self):
        from scripts import provider_image
        args = self.snapshot_inputs()
        inspect = provider_image.inspect
        keys = self.cfg['_root']/'harbor'
        for source in (args[3], args[5], keys/'backup.key', keys/'audit.key'):
            def replace(*inputs):
                result = inspect(*inputs)
                self.replace_copy(source)
                return result
            with self.subTest(file=source.name), patch.object(provider_image, 'inspect', side_effect=replace) as hook:
                with self.assertRaises(ValueError):
                    provider_image.retain(*args)
                hook.assert_called_once()
                self.assertFalse(args[0].exists())
        provider_image.retain(*args)

    def test_provider_review_cli_recovers_without_reissuing_receipt(self):
        from scripts import provider_image
        receipt, cfg, binding, bundle, pin, image, image_pin, signer = self.snapshot_inputs()
        expected = provider_image.retain(receipt,cfg,binding,bundle,pin,image,image_pin,signer)
        public = receipt.with_name('image-public')
        self.write(public, signer.public_key().public_bytes_raw())
        folder = receipt.with_name('offline-review')
        folder.mkdir(mode=0o700)

        def run(phase, selected=expected, ok=True, ack=None):
            # The synthetic cadence advances the fixture clock. Exercise the CLI
            # in that same clock domain. Native drills use elapsed wall time.
            from contextlib import redirect_stderr, redirect_stdout
            from io import StringIO
            argv = ['provider_image',self.path,*binding,bundle,image,receipt,public,
                    '--bundle-pin',pin,'--expected',selected,'--journal',folder,'--phase',phase]
            if ack is not None:
                argv.extend(['--journal-ack',ack])
            out, err = StringIO(), StringIO()
            with patch.object(sys,'argv',list(map(str,argv))), redirect_stdout(out), redirect_stderr(err):
                if ok:
                    provider_image.main()
                    return json.loads(out.getvalue())
                with self.assertRaises(SystemExit) as stopped:
                    provider_image.main()
            self.assertEqual(stopped.exception.code,2)
            self.assertEqual(out.getvalue(),'')
            self.assertTrue(err.getvalue().startswith('Review blocked.'))

        self.assertEqual(run('prepare'),dict(phase='prepare',confirmed=False,resume_authorized=False))
        run('confirm',ok=False)
        run('record','0'*64,ok=False)
        self.assertFalse((folder/'result.receipt').exists())
        self.assertEqual(run('record'),dict(phase='record',confirmed=False,resume_authorized=False))
        saved = folder/'result.receipt'
        before = saved.stat()
        run('record',ok=False)
        result = run('confirm')
        self.assertEqual(result['snapshot']['result'],'fail')
        self.assertEqual(result['release'],'held')
        self.assertEqual(before.st_ctime_ns,saved.stat().st_ctime_ns)
        saved.write_bytes(b'{}')
        run('confirm',ok=False)

        folder = receipt.with_name('pinned-review')
        folder.mkdir(mode=0o700)
        owner = receipt.with_name('witness-directory')
        owner.mkdir(mode=0o700)
        ack = owner/'review.pin'
        run('prepare')
        run('record-pinned',ok=False)
        self.assertFalse(run('record-pinned',ack=ack)['confirmed'])
        run('confirm',ok=False)
        self.assertEqual(run('confirm-pinned',ack=ack),result)
        self.replace_copy(ack)
        run('confirm-pinned',ok=False,ack=ack)

    def test_snapshot_review_checks_seven_original_files_after_replay(self):
        from scripts import provider_image
        receipt, cfg, binding, bundle, pin, image, image_pin, signer = self.snapshot_inputs()
        expected = provider_image.retain(receipt, cfg, binding, bundle, pin, image,
                                         image_pin, signer)
        public = receipt.with_name('image-public')
        self.write(public, signer.public_key().public_bytes_raw())
        args = (self.path, binding, bundle, pin, image, receipt, expected, public)
        review = provider_image.review
        keys = cfg['_root']/'harbor'
        for source in (self.path, public, bundle, image, receipt, keys/'audit.key', keys/'backup.key'):
            def replace(*inputs):
                result = review(*inputs)
                self.replace_copy(source)
                return result
            with self.subTest(file=source.name), patch.object(provider_image, 'review', side_effect=replace) as hook:
                with self.assertRaises(ValueError):
                    provider_image.review_files(*args)
                hook.assert_called_once()
        result = provider_image.review_files(*args)
        self.assertEqual(result['snapshot']['rechecked_files'], 7)
        self.assertFalse(result['snapshot']['resume_authorized'])

    def test_snapshot_review_stops_on_identical_receipt_replacement(self):
        from scripts import provider_image
        args = self.snapshot_inputs()
        expected = provider_image.retain(*args)
        inspect = provider_image.inspect

        def replace(*inputs):
            result = inspect(*inputs)
            self.replace_copy(args[0])
            return result

        with patch.object(provider_image, 'inspect', side_effect=replace) as hook:
            with self.assertRaises(ValueError):
                provider_image.review(*args[1:6],args[0],expected,args[7].public_key().public_bytes_raw())
            hook.assert_called_once()

    def test_image_pair_without_original_store_queue_or_inbox(self):
        from scripts import provider_image
        import shutil
        args = self.snapshot_inputs()
        expected = provider_image.retain(*args)
        path = self.cfg['_root']/'harbor'/'state.db'
        path.rename(path.with_suffix('.stopped'))
        self.auth.unlink()
        shutil.rmtree(self.inbox)
        shutil.rmtree(self.state)
        result = provider_image.review(*args[1:6],args[0],expected,args[7].public_key().public_bytes_raw())
        self.assertEqual(result['snapshot'],dict(revoked_plans=1, result='fail', pending_operations=0,
                         promoted=False, resume_authorized=False, distinct_keys=6))
        self.assertEqual(result['provenance']['matched_grants'], 4)
        self.assertEqual(result['cadence']['matched_status_reads'], 4)
        self.assertEqual(result['release'], 'held')
        self.assertFalse(path.exists())

    def test_image_pair_checks_replacement_enrollment_separately(self):
        from scripts import provider_image
        from cyberengine.store import verify

        self.recovery_inputs()
        replacement = self.enroll()

        def check():
            with txn(self.cfg, 'harbor', False) as db:
                head = verify(db, self.cfg, 'harbor')
            return provider_image.withdrawals(self.cfg, self.binding, head)

        with self.assertRaises(ValueError):
            check()
        self.act(replacement, 'pause')
        with self.assertRaises(ValueError):
            check()
        self.act(replacement, 'revoke')
        self.assertEqual(check(), dict(revoked_plans=2, result='fail'))

    def test_image_pair_requires_both_original_pins_and_separate_signer(self):
        from scripts import provider_image
        args = self.snapshot_inputs()
        for i,value in [(4, '1'*64), (6, '0'*64), (7, self.observer), (7, self.clock)]:
            with self.subTest(index=i), self.assertRaises(ValueError):
                provider_image.retain(*args[:i], value, *args[i+1:])
            self.assertFalse(args[0].exists())
        provider_image.retain(*args)
        with self.assertRaises(FileExistsError):
            provider_image.retain(*args)
        with self.assertRaises(ValueError):
            check_document(json.loads(args[0].read_bytes()))

    def test_image_pair_rejects_another_valid_snapshot_of_the_same_head(self):
        from scripts import provider_image
        from cyberengine.store import snapshot
        args = self.snapshot_inputs()
        expected = provider_image.retain(*args)
        replacement = args[0].parent/'replacement'
        head = snapshot(self.cfg,'harbor',replacement)
        self.assertEqual(head, json.loads(args[0].read_bytes())['body']['head'])
        public = args[7].public_key().public_bytes_raw()
        with self.assertRaises(ValueError):
            provider_image.review(*args[1:5], replacement, args[0], expected, public)
        with self.assertRaises(InvalidSignature):
            provider_image.review(*args[1:6], args[0], expected, self.reader)

    def test_image_pair_refuses_changed_policy_scope_and_resigned_head(self):
        from scripts import provider_image
        args = self.snapshot_inputs()
        expected = provider_image.retain(*args)
        public = args[7].public_key().public_bytes_raw()
        inputs = (*args[1:6],args[0],expected,public)
        for i, value in [(0, dict(self.cfg, issuer='different')),
                         (1, ['summit',*self.binding[1:]]), (3, '0'*64),(6,'f'*64)]:
            with self.subTest(index=i), self.assertRaises(ValueError):
                provider_image.review(*inputs[:i],value,*inputs[i+1:])
        body = json.loads(args[0].read_bytes())['body']
        other = args[0].parent/'changed'
        pin = custody.save(other, custody.sign(args[7], dict(body, head='1'*64)))
        with self.assertRaises(ValueError):
            provider_image.review(*inputs[:5],other,pin,public)

    def test_image_pair_refuses_a_later_ledger_even_with_a_new_image_pin(self):
        from hashlib import sha256
        from scripts import provider_image
        from cyberengine.store import snapshot
        from cryptography.exceptions import InvalidTag
        args = self.snapshot_inputs()
        self.request('analyst','assessment-status')
        image = args[0].parent/'later'
        snapshot(self.cfg,'harbor',image)
        with self.assertRaises(InvalidTag):
            provider_image.retain(*args[:5],image,sha256(image.read_bytes()).hexdigest(),args[7])
        self.assertFalse(args[0].exists())

    def test_combined_review_after_original_journal_and_inputs_removed(self):
        import shutil
        args = self.recovery_inputs()
        pin = review_provider.retain(*args)
        path = args[0]
        self.auth.unlink()
        shutil.rmtree(self.inbox)
        shutil.rmtree(self.state)
        result = review_provider.review(self.cfg,self.binding,path,pin)
        self.assertEqual(result['provenance'],dict(matched_grants=4,distinct_keys=5,deliveries=1,
                         same_terminal_head=True,journal_required=False,independent_custody=False))
        self.assertEqual(result['cadence']['matched_status_reads'],4)
        self.assertEqual((result['release'],result['customer_acceptance']),('held','pending'))
        self.request('analyst','assessment-status')
        with self.assertRaises(ValueError):
            review_provider.review(self.cfg,self.binding,path,pin)

    def test_recovery_requires_each_original_pin_and_separate_roles(self):
        args = self.recovery_inputs()
        for i in (4,5,6):
            with self.subTest(input=i),self.assertRaises(ValueError):
                review_provider.retain(*args[:i],(args[i][0],'0'*64),*args[i+1:])
            self.assertFalse(args[0].exists())
        keys = args[3]
        for role in keys:
            changed = keys | {role:keys['clock' if role!='clock' else 'observer']}
            with self.subTest(role=role),self.assertRaises(ValueError):
                review_provider.retain(*args[:3],changed,*args[4:])
            self.assertFalse(args[0].exists())

    def test_recovery_refuses_resigned_grant_order_even_with_matching_archive(self):
        args = self.recovery_inputs()
        self.signer = Ed25519PrivateKey.generate()
        keys = args[3] | dict(custodian=self.signer.public_key().public_bytes_raw())
        altered = [custody.sign(self.observer,self.docs[0]['body'] | dict(tags=self.tags[::-1]))]
        grant_pin = digest([custody.DRAINED,self.reader.hex(),digest(altered)])
        backup = custody.sign(self.signer,args[5][0]['body'] | dict(grant_pin=grant_pin))
        with self.assertRaises(grant_history.GrantMismatch):
            review_provider.retain(*args[:3],keys,args[4],(backup,digest(backup)),(altered,digest(altered)))
        self.assertFalse(args[0].exists())

    def test_new_audit_entry_between_schedule_and_delivery_blocks_review(self):
        args = self.recovery_inputs()
        path = args[0]
        pin = review_provider.retain(*args)
        original = review_cadence.reconcile
        def advance(*inputs):
            result = original(*inputs)
            self.request('analyst','assessment-status')
            return result
        with patch.object(review_cadence,'reconcile',advance),self.assertRaises(ValueError):
            review_provider.review(self.cfg,self.binding,path,pin)

    def test_signed_delivery_cannot_use_an_authentic_grant_as_its_receipt(self):
        args = self.recovery_inputs()
        signer = Ed25519PrivateKey.generate()
        keys = args[3] | dict(custodian=signer.public_key().public_bytes_raw())
        body = args[5][0]['body']
        entry, = body['entries']
        changed = entry.copy()
        changed[3] = self.tags[-1]
        backup = custody.sign(signer,body | dict(entries=[changed]))
        with self.assertRaises(ValueError):
            review_provider.retain(*args[:3],keys,args[4],(backup,digest(backup)),args[6])
        self.assertFalse(args[0].exists())

    def test_recovery_bundle_is_exclusive_canonical_and_private(self):
        args = self.recovery_inputs()
        path = args[0]
        pin = review_provider.retain(*args)
        with self.assertRaises(FileExistsError):
            review_provider.retain(*args)
        raw = path.read_bytes()
        with self.assertRaises(ValueError):
            check_document(dict(purpose=review_provider.PURPOSE))
        with self.assertRaises(ValueError):
            review_provider.review(self.cfg,self.binding,path,'0'*64)
        with self.assertRaises(ValueError):
            review_provider.review(self.cfg,['summit',*self.binding[1:]],path,pin)
        for bad in (raw+b' ',raw[:-1],b'{"keys":{},'+raw[1:]):
            path.write_bytes(bad)
            with self.assertRaises(ValueError):
                review_provider.review(self.cfg,self.binding,path,pin)
        path.write_bytes(raw)
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            review_provider.review(self.cfg,self.binding,path,pin)

    def test_offline_schedule_matches_history_after_removing_inputs(self):
        head, trial, signer, archive, args = self.retained()
        self.auth.unlink()
        for item in self.inbox.iterdir():
            item.unlink()
        self.assertNotIn(self.plan.encode(), archive.read_bytes())
        with self.assertRaises(FileExistsError):
            review_cadence.retain(archive, self.binding, trial, args[2]['body']['terminal'], signer, args[-1])
        self.assertEqual(review_cadence.reconcile(*args),
                         dict(cadence=self.replay_trial(head,trial), release='held', customer_acceptance='pending'))
        self.request('analyst','assessment-status')
        with self.assertRaises(ValueError):
            review_cadence.reconcile(*args)

    def test_four_real_status_responses_span_owner_withdrawal(self):
        head, trial, _, archive, args = self.retained()
        statuses = trial[1:5]
        self.assertEqual([s['state'] for s in statuses], ['active']*3 + ['revoked'])
        self.assertIsNone(statuses[-1]['due'])
        self.assertEqual(len({s['_read']['request'] for s in statuses}), 4)
        self.assertEqual(len({s['_read']['tag'] for s in statuses}), 4)
        self.assertEqual(self.replay_trial(head, trial)['matched_status_reads'], 4)
        self.assertEqual(review_cadence.reconcile(*args)['cadence']['matched_status_reads'], 4)
        self.assertNotIn(b'report_ref', archive.read_bytes())
        for private in (args[2], statuses[0]['_read'], {'status_reads': args[2]['body']['status_reads']},
                        {'purpose': 'cyber-engine/provider-cadence/v1'}):
            with self.assertRaises(ValueError):
                check_document(private)

    def test_valid_owner_status_does_not_count_as_analyst_receipt(self):
        head, trial = self.cadence_trial(reader='owner')
        with self.assertRaisesRegex(RuntimeError, 'unmatched analyst receipt'):
            self.replay_trial(head, trial)

    def test_resigned_reads_cannot_change_request_actor_or_worker(self):
        _, _, signer, _, args = self.retained()
        body = args[2]['body']
        reads = body['status_reads']
        for change in (dict(tag=reads[0]['tag']), dict(request='e'*32),
                       dict(worker=dict(checked=1, retry_after=None)),
                       dict(worker=dict(checked=True, retry_after=None)),
                       dict(worker=dict(checked=1, retry_after=3)), dict(actor='owner')):
            changed = [reads[0], reads[1] | change, *reads[2:]]
            packet = custody.sign(signer, body | dict(status_reads=changed))
            with self.subTest(change=change), self.assertRaises((ValueError, RuntimeError)):
                review_cadence.reconcile(*args[:2], packet, digest(packet), *args[4:])

    def test_reordered_duplicate_or_incomplete_status_reads_are_refused(self):
        _, _, signer, _, args = self.retained()
        body = args[2]['body']
        reads = body['status_reads']
        for changed in (reads[:3], reads + reads[:1], reads[:2] + reads[2:][::-1],
                        reads[:1]*2 + reads[2:], reads[::-1]):
            packet = custody.sign(signer, body | dict(status_reads=changed))
            with self.assertRaises((ValueError, RuntimeError)):
                review_cadence.reconcile(*args[:2], packet, digest(packet), *args[4:])

    def test_unapproved_worker_fields_never_reach_private_archive(self):
        _, trial, signer, archive, args = self.retained()
        proof = trial[1]['_read']
        proof['worker'] = dict(checked=1, retry_after=None, extra='unrelated')
        other = archive.with_name('other')
        with self.assertRaises(RuntimeError):
            review_cadence.retain(other, self.binding, trial, args[2]['body']['terminal'], signer, args[-1])
        self.assertFalse(other.exists())

    def test_active_reply_cannot_stand_in_for_revoked_read(self):
        head, trial = self.cadence_trial()
        with self.assertRaisesRegex(RuntimeError, 'withdrawn response'):
            self.replay_trial(head, trial[:4] + (trial[3],) + trial[-2:])

    def test_recovered_pass_is_unknown_to_analyst_after_owner_withdrawal(self):
        # Leave a real gap case open before a corrective synthetic report arrives.
        self.act(self.plan, 'run')
        cycle(self.cfg, 'harbor')
        gap, = self.request('analyst', 'assessment-status')['results']
        self.assertEqual(gap['reason'], 'missing')
        self.issue(report={'result': True})
        _, trial, _, _, args = self.retained()
        current, = trial[3]['results']
        after, = trial[4]['results']
        self.assertEqual(current['result'], 'pass')
        self.assertEqual(current['incident'], gap['incident'])
        self.assertEqual((after['result'], after['reason']), ('unknown', 'revoked'))
        self.assertNotIn('report_ref', after)
        self.assertIsNone(after['evidence'])
        result = review_cadence.reconcile(*args)
        self.assertEqual(result['cadence']['matched_status_reads'], 4)
        self.assertEqual(result['cadence']['generation'], 4)

    def test_withdrawal_removes_positive_claim_and_preserves_history(self):
        from scripts.provider_cadence import withdrawn
        proof = dict(request='a'*32, tag='b'*64, worker=None)
        item = dict(result='pass', reason='reported', report_ref='r', evidence='e',
                    signal_ref='s', summary={}, incident='prior')
        last = dict(bindings=[['access-policy','app']], state='active', due=37, results=[item])
        result = withdrawn(last, proof)
        self.assertEqual(result['results'], [dict(incident='prior', result='unknown',
                                                  reason='revoked', evidence=None)])
        self.assertEqual(last['results'][0]['result'], 'pass')
        self.assertEqual(last['due'], 37)

    def test_offline_schedule_requires_bound_scope_and_distinct_pins(self):
        _, _, _, _, args = self.retained()
        cfg, binding, packet, pin, auditor, witness = args
        for pos, bad in [(1,['summit',*binding[1:]]), (1,[*binding[:3],'other']),
                         (3,'0'*64), (4,self.reader), (5,self.reader), (5,auditor)]:
            with self.subTest(pos=pos), self.assertRaises((ValueError,RuntimeError,InvalidSignature)):
                review_cadence.reconcile(*args[:pos],bad,*args[pos+1:])

    def test_resigned_schedule_requires_measured_history(self):
        _, _, signer, _, args = self.retained()
        body = args[2]['body']
        for field, value in [('shutdown','interrupted'), ('observations',body['observations'][::-1]),
                             ('stopped',body['stopped'][::-1]), ('stopped',body['stopped'][:1]*2),
                             ('witness',digest('other')), ('binding',digest('other'))]:
            packet = custody.sign(signer,body | {field:value})
            with self.subTest(field=field), self.assertRaises((ValueError,RuntimeError,InvalidSignature)):
                review_cadence.reconcile(*args[:2],packet,digest(packet),*args[4:])

    def test_offline_schedule_refuses_manual_run(self):
        *_, args = self.retained(manual=2)
        with self.assertRaisesRegex(RuntimeError,'intervening command'):
            review_cadence.reconcile(*args)

    def replay_trial(self, head, trial, key=None):
        from scripts.provider_cadence import confirm
        with patch('cyberengine.checkpoints.now',return_value=trial[1]['due']+80):
            return confirm(self.cfg,head,trial,(key or self.clock).public_key(),
                           terminal_at=trial[1]['due']+80)

    def test_signed_active_read_before_scheduler_receipt_is_refused(self):
        head, trial = self.cadence_trial(delay=-1)
        with self.assertRaisesRegex(RuntimeError, 'outside generation'):
            self.replay_trial(head, trial)

    def test_signed_active_read_at_next_deadline_is_refused(self):
        head, trial = self.cadence_trial(delay=60)
        with self.assertRaisesRegex(RuntimeError, 'outside generation'):
            self.replay_trial(head, trial)

    def test_signed_withdrawal_read_predating_owner_action_is_refused(self):
        head, trial = self.cadence_trial(revoked_delay=-1)
        with self.assertRaisesRegex(RuntimeError, 'outside checkpoint history'):
            self.replay_trial(head, trial)

    def test_signed_withdrawal_read_after_terminal_checkpoint_is_refused(self):
        head, trial = self.cadence_trial(revoked_delay=15)
        with self.assertRaisesRegex(RuntimeError, 'outside checkpoint history'):
            self.replay_trial(head, trial)

    def test_readback_matches_scheduled_rereference_after_revocation(self):
        head, trial = self.cadence_trial(delay=59)
        timing = self.replay_trial(head,trial)
        first, recovered, following = timing.pop('active_read_lag_seconds')
        self.assertTrue(0 <= first <= 5)
        self.assertEqual((recovered, following), (59, 0))
        self.assertEqual(timing, dict(
            shutdown='lifespan_complete', interval_seconds=60, elapsed_seconds=65,
            late_seconds=5, generation=3, same_report=True, same_open_case=True,
            before_due_seconds=55, offline_past_due_seconds=3, recovery_seconds=2,
            following_seconds=61, verified_stopped_checkpoints=2,
            case_history=dict(report_events=1,gap_events=0,reused_reports=2,
                              passes_before_case=0,scheduler_updates=0),
            manual_run=False, new_observations=0, matched_status_reads=4))

    def test_elapsed_time_alone_cannot_prove_automatic_execution(self):
        head, trial = self.cadence_trial(manual=1)
        with self.assertRaisesRegex(RuntimeError,'intervening command'):
            self.replay_trial(head,trial)

    def test_manual_followup_cannot_count_as_a_second_recurrence(self):
        head, trial = self.cadence_trial(manual=2)
        with self.assertRaisesRegex(RuntimeError,'intervening command'):
            self.replay_trial(head,trial)

    def test_signed_heads_must_match_across_the_outage(self):
        head, trial = self.cadence_trial(changed=True)
        with self.assertRaisesRegex(RuntimeError,'unproven offline'):
            self.replay_trial(head,trial)

    def test_recovery_requires_distinct_ordered_checkpoints_and_original_key(self):
        head, trial = self.cadence_trial()
        prior, overdue = trial[-2:]
        for pair in [(overdue,prior),(prior,prior),(overdue,overdue)]:
            with self.assertRaisesRegex(RuntimeError,'unproven offline'):
                self.replay_trial(head,trial[:-2]+pair)
        with self.assertRaises(InvalidSignature):
            self.replay_trial(head,trial,Ed25519PrivateKey.generate())
        with self.assertRaisesRegex(ValueError,'unexpected receipt'):
            self.replay_trial(head,trial[:-1]+((overdue[0],prior[1]),))

    def test_stopped_checkpoint_rejects_changed_deadline(self):
        from scripts.provider_cadence import stopped_checkpoint
        self.send()
        cycle(self.cfg,'harbor')
        status = self.request('analyst','assessment-status')
        with self.assertRaisesRegex(RuntimeError,'persisted deadline'):
            stopped_checkpoint(self.cfg,status | dict(due=now()+90),self.key)

    def test_cadence_review_rejects_mixed_generations_and_changed_reports(self):
        head, trial = self.cadence_trial()
        first, second, third = trial[1:4]
        for changes in [dict(generation=3),dict(enrollment='different'),dict(results=[]),
                        dict(last_run=first['due']-1),dict(due=second['due']+1),
                        dict(last_run=first['due'],due=first['due']+60)]:
            with self.subTest(change=next(iter(changes))),self.assertRaises(RuntimeError):
                self.replay_trial(head,trial[:2]+(second|changes,)+trial[3:])
        for changes in [dict(generation=4),dict(state='revoked'),dict(results=[]),
                        dict(last_run=second['due']-1,due=second['due']+59)]:
            with self.subTest(change=next(iter(changes))),self.assertRaises(RuntimeError):
                self.replay_trial(head,trial[:3]+(third|changes,)+trial[4:])
        self.request('analyst','assessment-status')
        with self.assertRaisesRegex(RuntimeError,'checkpoint changed'):
            self.replay_trial(head,trial)

    def test_chain_quality_distinguishes_received_and_unevaluated_failures(self):
        self.finish(second=True)
        result = review_chain(*self.args,grants=(self.reader,self.docs,digest(self.docs)),quality=True)
        self.assertEqual(result['history']['reports'],2)
        self.assertEqual(result['history']['outstanding_adverse'],1)
        quality = result['history']['quality']
        self.assertEqual(quality['distinct_references'],1)
        self.assertEqual(quality['repeat_references'],0)
        self.assertEqual(quality['outcomes'],{'pass':0,'fail':1,'unknown':0,'deferred':0})
        self.assertEqual(result['grant_history']['matched_grants'],8)

    def test_offline_multiple_packets_after_withdrawal_and_expiry(self):
        self.finish(second=True)
        with patch('scripts.grant_history.now',return_value=self.end+1):
            result=self.review(self.docs)
        self.assertEqual(result['grant_history'],dict(packets=2,matched_grants=8,ordered=True,release='held'))
        # One evaluation consumes one adverse observation. Both deliveries
        # can be fully witnessed while the second still awaits assessment.
        self.assertEqual(result['history'],dict(reports=2,failures=1,unknowns=0,
                                                outstanding_adverse=1,latest_referenced=False))
        self.assertEqual(result['customer_acceptance'],'pending')
        for documents in (self.docs[::-1],self.docs[:1],self.docs[:1]*2):
            with self.assertRaises(ValueError):
                self.review(documents)
        changed=custody.sign(self.observer,self.docs[1]['body']|dict(tags=self.docs[0]['body']['tags']))
        with self.assertRaises(grant_history.GrantMismatch):
            self.review([self.docs[0],changed])

    def test_signed_claims_must_match_original_scope_order_and_clock(self):
        self.finish()
        for change in [dict(tags=self.tags[::-1]),dict(tags=self.tags[:1]+self.tags[2:]),
                       dict(tags=self.tags[:2]*2),dict(tags=['f'*64]*4),dict(deadline=self.end-1),
                       dict(issued=self.end),dict(issued=True),dict(sequence=True),dict(packet='f'*64),
                       dict(observation='0'*64),dict(tenant_scope='0'*64),dict(scope='0'*64)]:
            changed=custody.sign(self.observer,self.docs[0]['body']|change)
            with self.subTest(field=next(iter(change))),self.assertRaises(grant_history.GrantMismatch):
                self.review([changed])

    def test_observer_signature_archive_pin_and_distinct_roles(self):
        self.finish()
        with self.assertRaises(ValueError):
            self.review(self.docs,pin='0'*64)
        for key in (self.public,self.second,self.args[7]):
            with self.assertRaisesRegex(ValueError,'distinct'):
                self.review(self.docs,key)
        with self.assertRaises(InvalidSignature):
            self.review(self.docs,Ed25519PrivateKey.generate().public_key().public_bytes_raw())
        with self.assertRaises(ValueError):
            check_document(self.docs)

    def test_capture_blocks_stale_grants_changed_plan_and_retroactive_attestation(self):
        self.grants()
        with self.assertRaises(grant_history.GrantMismatch):
            self.witness()
        self.act(self.plan,'pause')
        self.act(self.plan,'resume')
        self.tags=self.tags[:2]+self.grants()[-2:]
        with self.assertRaises(grant_history.GrantMismatch):
            self.witness()
        self.tags=self.grants()
        self.send()
        self.tags=self.grants()
        with self.assertRaises(grant_history.GrantMismatch):
            self.witness()

    def test_block_untrusted_producer_or_expired_authority_before_signing(self):
        with patch('scripts.grant_history.now',return_value=self.end),self.assertRaises(ValueError):
            self.witness()
        with patch.object(self,'observer',self.key),self.assertRaises(ValueError):
            self.witness()
        self.write(self.inbox/'00000001.sig',bytes(64))
        with self.assertRaises(InvalidSignature):
            self.witness()

    def test_review_detects_a_commit_between_archive_and_grant_checks(self):
        self.finish()
        original=grant_history.match
        def later(*args):
            self.request('analyst','assessment-status')
            return original(*args)
        with patch.object(grant_history,'match',later),self.assertRaises(grant_history.GrantMismatch):
            self.review(self.docs)

    def console_command(self, command, enrollment=None):
        from assurance.service import dispatch, seats
        session = dict(exp=now()+300, jti='local-owner',
                       seats=seats(self.cfg, {'harbor':'harbor-owner'}))
        return dispatch(self.cfg, session, 'harbor', 'assessment-command',
                        dict(command=command, enrollment=enrollment or self.plan))

    def test_console_pause_breaks_collection_even_when_resumed_before_delivery(self):
        self.console_command('pause')
        self.console_command('resume')
        with self.assertRaises(grant_history.GrantMismatch):
            self.witness()
        fresh = self.grants()
        self.tags = self.tags[-2:] + fresh
        with self.assertRaises(grant_history.GrantMismatch):
            self.witness()
        self.tags = fresh
        current = self.witness()
        self.finish()
        with self.assertRaises(grant_history.GrantMismatch):
            self.review(self.docs)
        self.assertEqual(self.review([current])['grant_history']['matched_grants'], 4)

    def test_console_resume_does_not_reauthorize_pending_recovery(self):
        args = self.interruption()
        self.console_command('pause')
        self.act(self.plan, 'resume')
        with self.assertRaises(grant_history.GrantMismatch):
            custody.confirm(*args, pending=True, grants=self.grants)
        with self.assertRaises(grant_history.GrantMismatch):
            custody.seal(*self.seal_args, pending=True, grants=self.grants)

    def test_console_only_interruption_denies_pending_recovery(self):
        args = self.interruption()
        self.console_command('pause')
        self.console_command('resume')
        with self.assertRaises(grant_history.GrantMismatch):
            custody.recover(*args, self.state.parent, pending=True, grants=self.grants)

    def test_console_manual_run_does_not_prove_scheduled_cadence(self):
        with patch.object(self, 'act', side_effect=lambda plan, op: self.console_command(op, plan)):
            head, trial = self.cadence_trial(manual=2)
        with self.assertRaisesRegex(RuntimeError, 'intervening command'):
            self.replay_trial(head, trial)

    def test_console_withdrawal_preserves_earlier_scheduled_history(self):
        from scripts import provider_image
        with patch.object(self, 'act', side_effect=lambda plan, op: self.console_command(op, plan)):
            head, trial = self.cadence_trial()
        self.assertEqual(self.replay_trial(head, trial)['matched_status_reads'], 4)
        self.assertEqual(provider_image.withdrawals(self.cfg, self.binding, head),
                         dict(revoked_plans=1, result='fail'))

    def test_withdrawal_receipt_requires_exact_surface_owner_and_unique_command(self):
        import sqlite3
        from contextlib import closing
        command = dict(enrollment=self.plan, command='revoke')
        result = dict(state='revoked')
        api = ('harbor-owner', 'assessment-command', digest([{}, command, result]))
        console = ('harbor-owner', 'desk.assessment-command', digest([command, result]))
        with closing(sqlite3.connect(':memory:')) as db:
            db.execute('CREATE TABLE audit(seq INTEGER PRIMARY KEY,actor,verb,ref)')
            for rows in ([api], [console], [api, console], [('summit-owner', *console[1:])],
                         [(api[0], api[1], console[2])], [(console[0], console[1], api[2])], []):
                with self.subTest(rows=rows):
                    db.execute('DELETE FROM audit')
                    db.executemany('INSERT INTO audit(actor,verb,ref) VALUES(?,?,?)', rows)
                    if rows in ([api], [console]):
                        self.assertEqual(grant_history.owner_withdrawal(db, 'harbor', self.plan), 1)
                    else:
                        with self.assertRaises(grant_history.GrantMismatch):
                            grant_history.owner_withdrawal(db, 'harbor', self.plan)

    def test_replaced_tenant_during_attestation_withholds_signature(self):
        write = custody.sign
        def replace(*args):
            doc = write(*args)
            self.cfg['tenants']['harbor'] = dict(self.scope, assets={})
            return doc
        with patch.dict(self.cfg['tenants']), patch.object(custody, 'sign', side_effect=replace):
            with self.assertRaises(grant_history.GrantMismatch):
                self.witness()
        self.assertEqual(self.witness()['body']['tags'], self.tags)

    def test_pause_before_delivery_invalidates_prior_collection_window(self):
        self.act(self.plan,'pause')
        self.act(self.plan,'resume')
        self.finish()
        # The relay obtained a live grant after resumption. The earlier
        # observation window still cannot support uninterrupted authority.
        ordinary=review_chain(*self.args)
        self.assertEqual(ordinary['acknowledged_rows'],1)
        self.assertNotIn('grant_history',ordinary)
        with self.assertRaises(grant_history.GrantMismatch):
            self.review(self.docs)

    def test_other_tenant_receipts_do_not_establish_coverage(self):
        self.enroll(tenant='summit')
        peer=self.c.get('/v1/summit/assessment-grant',
            headers={'Authorization':'Bearer '+self.token('identity','summit')}).raise_for_status().json()
        self.finish()
        changed=custody.sign(self.observer,self.docs[0]['body']|
                             dict(tags=[peer['audit_tag'],*self.tags[1:]]))
        with self.assertRaises(grant_history.GrantMismatch):
            self.review([changed])

    def test_grants_after_original_acceptance_cannot_replace_capture(self):
        self.send()
        tags=self.grants()
        with txn(self.cfg,'harbor',False) as db:
            head=db.execute('SELECT tag FROM audit ORDER BY seq DESC LIMIT 1').fetchone()[0]
        entries=self.seal_batch()['body']['entries']
        bogus=[custody.sign(self.observer,self.docs[0]['body']|dict(tags=tags,issued=now()))]
        with self.assertRaises(grant_history.GrantMismatch):
            grant_history.match(self.cfg,self.binding,self.public,self.reader,bogus,digest(bogus),entries,head)

    def test_private_cli_requires_all_proofs_and_prints_only_summary(self):
        self.finish()
        root=self.state.parent
        def file(name,data):
            path=root/name
            self.write(path,data if type(data) is bytes else json.dumps(data).encode())
            return path
        args=[sys.executable,'-m','scripts.review_delivery',self.path,*self.binding,self.pin,
              file('custodian',self.second),file('archive',self.args[4]),self.state,'--expected',self.args[5],
              '--audit-public',file('audit',self.args[7]),'--audit-receipt',file('receipt',self.args[8]),
              '--audit-expected',self.args[9],'--grant-public',file('observer',self.reader),
              '--grant-history',file('grants',self.docs)]
        def run(*extra):
            return subprocess.run(args+list(extra),capture_output=True,timeout=20)
        self.assertEqual(run().returncode,2)
        self.assertEqual(run('--grant-expected','0'*64).returncode,2)
        ok=run('--grant-expected',digest(self.docs))
        self.assertEqual(ok.returncode,0)
        self.assertEqual(json.loads(ok.stdout),self.review(self.docs))
        reviewed=run('--grant-expected',digest(self.docs),'--quality')
        self.assertEqual(reviewed.returncode,0)
        result=json.loads(reviewed.stdout)
        self.assertEqual(result['history']['quality']['reasons']['reported'],1)
        self.assertEqual(result['grant_history']['matched_grants'],4)
        self.assertNotIn(self.plan.encode(),reviewed.stdout)
        self.assertNotIn(self.tags[0].encode(),reviewed.stdout)
        incomplete=subprocess.run(args[:args.index('--audit-public')]+['--quality'],
                                    capture_output=True,timeout=20)
        self.assertEqual((incomplete.returncode,incomplete.stdout),(2,b''))
        self.assertNotIn(self.tags[0].encode(),ok.stdout)
        self.assertNotIn(self.plan.encode(),ok.stdout)

    def interruption(self,committed=False):
        if committed:
            queue.Intake.lost_receipt(self)
        else:
            queue.Intake.reserve(self)
        self.signer=Ed25519PrivateKey.generate()
        self.public=self.pin.read_bytes()
        self.second=self.signer.public_key().public_bytes_raw()
        manifest=custody.attest(self.binding,self.key,self.packets())
        self.seal_args=(self.cfg,self.binding,self.public,manifest,self.state,self.signer)
        self.grants=(self.reader,self.docs,digest(self.docs))
        archive=custody.seal(*self.seal_args,pending=True,grants=self.grants)
        return self.cfg,self.binding,self.public,self.second,archive,digest(archive)

    def test_reservation_restores_an_empty_receipt_then_accepts_original(self):
        from scripts.review_delivery import compare
        args=self.interruption()
        self.assertEqual(args[4]['body']['purpose'],custody.WITNESSED)
        with self.assertRaises(ValueError):
            check_document(args[4])
        self.state=custody.recover(*args,self.state.parent,pending=True,grants=self.grants)
        summary=compare(*args,self.state,pending=True,grants=self.grants)
        self.assertEqual(summary['server_state'],'reserved')
        self.assertEqual(summary['acknowledged_rows'],0)
        self.assertEqual(summary['grant_history']['matched_grants'],4)
        self.assertEqual(queue.Intake.entries(self),[(self.first,None,None)])
        self.assertEqual(self.send()['state'],'accepted')
        with self.assertRaises(ValueError):
            custody.confirm(*args,pending=True,grants=self.grants)

    def test_partial_batch_restores_prefix_and_pending_observation(self):
        self.send()
        self.tags=self.grants()
        self.issue(2,previous=self.first)
        self.docs.append(self.witness(2,self.first))
        args=self.interruption()
        self.assertEqual(args[4]['body']['interruption']['grant_history']['matched_grants'],8)
        self.state=custody.recover(*args,self.state.parent,pending=True,grants=self.grants)
        first,second=queue.Intake.entries(self)
        self.assertIsNotNone(first[1])
        self.assertEqual(second[1:],(None,None))
        self.assertEqual(self.send(),dict(sequence=2,state='accepted'))

    def test_grant_history_expiry_and_resumption_block_unsubmitted_tail(self):
        args=self.interruption()
        with patch('scripts.grant_history.now',return_value=self.end),self.assertRaises(ValueError):
            custody.recover(*args,self.state.parent,pending=True,grants=self.grants)
        self.act(self.plan,'pause')
        self.act(self.plan,'resume')
        with self.assertRaises(grant_history.GrantMismatch):
            custody.confirm(*args,pending=True,grants=self.grants)
        with self.assertRaises(grant_history.GrantMismatch):
            custody.seal(*self.seal_args,pending=True,grants=self.grants)

    def test_committed_tail_prior_to_withdrawal_is_historical_only(self):
        from scripts.review_delivery import compare
        args=self.interruption(committed=True)
        self.act(self.plan,'revoke')
        with patch('scripts.grant_history.now',return_value=self.end+60):
            self.state=custody.recover(*args,self.state.parent,pending=True,grants=self.grants)
            result=compare(*args,self.state,pending=True,grants=self.grants)
        self.assertEqual(result['server_state'],'committed')
        self.assertEqual(result['acknowledged_rows'],0)
        self.assertEqual(queue.Intake.entries(self),[(self.first,None,None)])
        with self.assertRaises(PermissionError):
            self.send()

    def test_failed_proof_cannot_be_downgraded_to_an_unwitnessed_archive(self):
        args=self.interruption()
        parent=self.state.parent
        original=set(parent.iterdir())
        for value in (None,(self.reader,self.docs,'0'*64),(self.second,self.docs,digest(self.docs)),
                      (self.public,self.docs,digest(self.docs)),(self.reader,[],digest([]))):
            with self.assertRaises(ValueError):
                custody.recover(*args,parent,pending=True,grants=value)
        self.assertEqual(set(parent.iterdir()),original)
        legacy=custody.seal(*self.seal_args,pending=True)
        with self.assertRaises(ValueError):
            custody.confirm(*args[:4],legacy,digest(legacy),pending=True,grants=self.grants)
        with self.assertRaises(ValueError):
            custody.seal(*self.seal_args,grants=self.grants)
        with self.assertRaises(ValueError):
            custody.seal(*self.seal_args,pending=True,grants=(self.second,self.docs,digest(self.docs)))

    def test_intervening_withdrawal_removes_inactive_restore_directory(self):
        args=self.interruption()
        parent=self.state.parent
        original=set(parent.iterdir())
        sync=custody.sync_dir
        def withdraw(path):
            sync(path)
            if path==parent:
                self.act(self.plan,'revoke')
        with patch.object(custody,'sync_dir',withdraw),self.assertRaises(grant_history.GrantMismatch):
            custody.recover(*args,parent,pending=True,grants=self.grants)
        self.assertEqual(set(parent.iterdir()),original)
        self.assertEqual(queue.Intake.entries(self),[(self.first,None,None)])

    def test_resigned_grants_do_not_replace_authorization_before_interruption(self):
        args=self.interruption()
        for change in [dict(sequence=False),dict(tags=self.tags[::-1]),dict(deadline=self.end-1),
                       dict(observation='a'*64),dict(packet='b'*64),dict(tags=self.tags[1:2]*4)]:
            docs=[custody.sign(self.observer,self.docs[0]['body']|change)]
            with self.subTest(field=next(iter(change))),self.assertRaises(grant_history.GrantMismatch):
                custody.seal(*self.seal_args,pending=True,grants=(self.reader,docs,digest(docs)))
        bad=args[4]['body']
        bad['interruption']['grant_history']['packets']=True
        forged=custody.sign(self.signer,bad)
        with self.assertRaises(ValueError):
            custody.confirm(*args[:4],forged,digest(forged),pending=True,grants=self.grants)

    def test_witnessed_cli_requires_matching_grants_across_all_steps(self):
        from pathlib import Path
        self.interruption(committed=True)
        root=self.state.parent
        def file(name,data):
            path=root/name
            self.write(path,data if type(data) is bytes else json.dumps(data).encode())
            return path
        private=file('custodian-private',self.signer.private_bytes_raw())
        public=file('custodian-public',self.second)
        manifest=file('manifest',self.seal_args[3])
        output=root/'sealed'
        flags=['--grant-public',file('observer',self.reader),'--grant-history',file('history',self.docs),
               '--grant-expected',digest(self.docs)]
        def run(op,key,*extra):
            cmd=['scripts.review_delivery'] if op=='compare' else ['scripts.queue_custody',op]
            return subprocess.run([sys.executable,'-m',*cmd,self.path,*self.binding,
                                   self.pin,key,output,*extra],capture_output=True,text=True,timeout=30)
        args=['--pending','--state',self.state,'--manifest',manifest]
        self.assertNotEqual(run('seal',private,*args,*flags[:-2]).returncode,0)
        self.assertFalse(output.exists())
        sealed=run('seal',private,*args,*flags)
        self.assertEqual(sealed.returncode,0)
        private.unlink()
        pending=['--pending','--expected',sealed.stdout.strip()]
        for incomplete in ([],flags[:-2],flags[:-1]+['0'*64]):
            rejected=run('check',public,*pending,*incomplete)
            self.assertNotEqual(rejected.returncode,0)
            self.assertFalse(rejected.stdout)
            self.assertNotIn(str(root),rejected.stderr)
        checked=json.loads(run('check',public,*pending,*flags).stdout)
        self.assertEqual(checked['server_state'],'committed')
        self.assertEqual(checked['grant_history']['matched_grants'],4)
        origin=set(root.iterdir())
        self.assertNotEqual(run('restore',public,*pending,'--parent',root).returncode,0)
        self.assertEqual(set(root.iterdir()),origin)
        result=run('restore',public,*pending,'--parent',root,*flags)
        self.assertEqual(result.returncode,0)
        self.state=Path(result.stdout.strip())
        compared=run('compare',public,self.state,*pending,*flags)
        self.assertEqual(json.loads(compared.stdout)['grant_history'],checked['grant_history'])
        self.assertNotIn(self.tags[0],compared.stdout)
        self.assertEqual(self.send()['state'],'duplicate')

    def bound_backup(self,second=False):
        self.finish(second=second)
        self.grants=(self.reader,self.docs,digest(self.docs))
        archive=custody.seal(self.cfg,self.binding,self.public,self.proof,self.state,
                             self.signer,grants=self.grants)
        self.args=(*self.args[:4],archive,digest(archive),*self.args[6:])
        return archive

    def test_drained_grants_recover_without_authority_or_original_queue(self):
        from scripts.restore_delivery import rehearse
        from cyberengine.store import snapshot
        from hashlib import sha256
        archive=self.bound_backup(second=True)
        self.assertEqual(archive['body']['purpose'],'cyber-engine/delivery-backup/v2')
        with self.assertRaises(ValueError):
            check_document(archive)
        original=self.review(self.docs)
        self.assertIs(original['grant_bound'],True)
        self.assertEqual(original['grant_history']['matched_grants'],8)
        image=self.state.parent/'sealed-image'
        self.assertEqual(snapshot(self.cfg,'harbor',image),self.args[8]['body']['head'])
        self.state.rename(self.state.parent/'retired')
        for path in (self.cfg['_root']/'harbor').glob('state.db*'):
            path.rename(self.state.parent/path.name)
        args=(*self.args[:6],*self.args[7:],image,sha256(image.read_bytes()).hexdigest())
        with self.assertRaises(ValueError):
            rehearse(*args)
        with patch('scripts.grant_history.now',return_value=self.end+1):
            restored=rehearse(*args,grants=self.grants)
        self.assertTrue(restored['revoked'])
        self.assertFalse(restored['promoted'])
        self.assertEqual({k:restored[k] for k in original},original)

    def test_drained_proof_cannot_be_omitted_replaced_or_repurposed(self):
        archive=self.bound_backup()
        other=Ed25519PrivateKey.generate()
        documents=[custody.sign(other,self.docs[0]['body'])]
        parent=self.state.parent
        before=set(parent.iterdir())
        for proof in (None,(self.reader,self.docs,'0'*64),
                      (other.public_key().public_bytes_raw(),documents,digest(documents))):
            with self.assertRaises(ValueError):
                custody.recover(*self.args[:6],parent,grants=proof)
            with self.assertRaises(ValueError):
                review_chain(*self.args,grants=proof)
            self.assertEqual(set(parent.iterdir()),before)
        with self.assertRaises(ValueError):
            custody.confirm(*self.args[:6],grants=self.grants,pending=True)
        legacy=custody.seal(self.cfg,self.binding,self.public,self.proof,self.state,self.signer)
        with self.assertRaises(ValueError):
            custody.confirm(*self.args[:4],legacy,digest(legacy),grants=self.grants)
        with self.assertRaises(ValueError):
            custody.confirm(*self.args[:4],legacy,digest(archive))

    def test_drained_summary_recomputed_even_after_custodian_resigns(self):
        body=self.bound_backup()['body']
        for field,value in [('packets',True),('matched_grants',4.0),('ordered',1),('release','accepted')]:
            forged=custody.sign(self.signer,body|dict(grant_history=body['grant_history']|{field:value}))
            with self.subTest(field=field),self.assertRaises(ValueError):
                custody.confirm(*self.args[:4],forged,digest(forged),grants=self.grants)

    def test_drained_restoration_rechecks_proofs_before_return(self):
        self.bound_backup()
        parent=self.state.parent
        before=set(parent.iterdir())
        sync=custody.sync_dir
        def change(path):
            sync(path)
            if path==parent:
                self.docs.clear()
        with patch.object(custody,'sync_dir',change),self.assertRaises(ValueError):
            custody.recover(*self.args[:6],parent,grants=self.grants)
        self.assertEqual(set(parent.iterdir()),before)

    def test_completed_archive_cli_requires_original_observer_through_restore(self):
        from pathlib import Path
        from hashlib import sha256
        from cyberengine.store import snapshot
        self.finish()
        root=self.state.parent
        def file(name,data):
            path=root/name
            self.write(path,data if type(data) is bytes else json.dumps(data).encode())
            return path
        def run(module,*args):
            return subprocess.run([sys.executable,'-m','scripts.'+module,*args],
                                  text=True,capture_output=True,timeout=30)
        private=file('private',self.signer.private_bytes_raw())
        public=file('custodian',self.second)
        flags=['--grant-public',file('observer',self.reader),'--grant-history',file('proof',self.docs),
               '--grant-expected',digest(self.docs)]
        common=[self.path,*self.binding,self.pin]
        target=root/'completed'
        seal=run('queue_custody','seal',*common,private,target,'--manifest',file('manifest',self.proof),
                 '--state',self.state,*flags)
        self.assertEqual(seal.returncode,0)
        private.unlink()
        inputs=[*common,public,target]
        expected=['--expected',seal.stdout.strip()]
        for wrong in [[],flags[:-2],flags[:-1]+['0'*64]]:
            deny=run('queue_custody','check',*inputs,*expected,*wrong)
            self.assertNotEqual(deny.returncode,0)
            self.assertFalse(deny.stdout)
        checked=run('queue_custody','check',*inputs,*expected,*flags)
        self.assertEqual(json.loads(checked.stdout)['grant_history']['matched_grants'],4)
        restored=run('queue_custody','restore',*inputs,*expected,'--parent',root,*flags)
        self.assertEqual(restored.returncode,0)
        compared=run('review_delivery',*inputs,Path(restored.stdout.strip()),*expected,*flags)
        self.assertIs(json.loads(compared.stdout)['grant_bound'],True)
        image=root/'snapshot'
        snapshot(self.cfg,'harbor',image)
        recovery=[*inputs,file('auditor',self.args[7]),file('receipt',self.args[8]),image,
                  *expected,'--audit-expected',self.args[9],'--image-sha256',sha256(image.read_bytes()).hexdigest()]
        blocked=run('restore_delivery',*recovery)
        self.assertEqual(blocked.returncode,2)
        self.assertFalse(blocked.stdout)
        verified=run('restore_delivery',*recovery,*flags)
        self.assertEqual(verified.returncode,0)
        self.assertIs(json.loads(verified.stdout)['grant_bound'],True)
        self.assertNotIn(self.tags[0],verified.stdout)
        self.assertNotIn(self.plan,verified.stdout)
