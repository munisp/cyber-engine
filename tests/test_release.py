from scripts.release import build, activate, verify
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pathlib import Path
import tempfile, unittest

class SignedRelease(unittest.TestCase):

    def test_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            key = Ed25519PrivateKey.generate()
            p = Path(d)
            first = p / 'one.zip'
            second = p / 'two.zip'
            sig = build({'sample': 'a'.encode()}, first, key)
            sig2 = build({'sample': b'b'}, second, key)
            old = activate(p, first, sig, key.public_key())
            new = activate(p, second, sig2, key.public_key())
            self.assertNotEqual(old, new)
            with self.assertRaises(InvalidSignature):
                activate(p, first, sig2, key.public_key())
            self.assertEqual((p / 'active').read_text(), new)
            activate(p, first, sig, key.public_key())
            self.assertEqual((p / 'active').read_text(), old)

    def test_private_delivery_state_cannot_be_packaged(self):
        import json
        from scripts.queue_custody import PRODUCER,INTERRUPTED,CUSTODY
        files=[('journal.id',b'0'*64),('sub/delivery.sqlite-wal',b'x'),('notes',b'SQLite format 3\x00'),
               ('logs/engine.log',b'staging'),('reports/00000001.json',b'{}'),('00000001.sig',b'x'*64),
               ('renamed',json.dumps(dict(tenant='harbor',enrollment='stub',control='access-policy',
                    asset='app',sequence=1,previous='0'*64,report={})).encode())]
        for purpose in (PRODUCER,INTERRUPTED,CUSTODY):
            files.append(('renamed.json',json.dumps(dict(body=dict(purpose=purpose))).encode()))
        with tempfile.TemporaryDirectory() as d:
            key=Ed25519PrivateKey.generate()
            out=Path(d)/'staging.zip'
            for name,raw in files:
                with self.subTest(name=name),self.assertRaises(ValueError):
                    build({'source.txt':b'allowed',name:raw},out,key)
                self.assertFalse(out.exists())
            build({'evidence/providers.json':b'{"checks":{}}'},out,key)
            self.assertTrue(out.exists())

    def test_force_added_queue_material_stops_inventory(self):
        import subprocess
        from scripts.release import contents
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            subprocess.run(['git','init','-q'],cwd=root,check=True)
            (root/'.gitignore').write_text('journal.id\n')
            (root/'journal.id').write_text('0'*64)
            subprocess.run(['git','add','-f','.gitignore','journal.id'],cwd=root,check=True)
            with self.assertRaises(ValueError):
                contents(root)

    def test_renamed_report_files_stay_out_of_releases(self):
        import json
        from scripts.release import check_source
        sample=dict(tenant='harbor',control='access-policy',asset='app',observed_at=1)
        check_source('summary.json',json.dumps(sample|dict(state='unknown')).encode())
        for metadata in ({},dict(enrollment='a'*64),dict(enrollment='a'*64,signature='synthetic')):
            body=sample|metadata|dict(report=dict(result=False))
            for content in (body,dict(records=[body])):
                with self.assertRaisesRegex(ValueError,'private staging evidence'):
                    check_source('renamed',json.dumps(content).encode())

    def test_private_review_and_audit_metadata_do_not_enter_archives(self):
        import json
        from scripts.release import check_source
        for purpose in ('staging-audit','cyber-engine-staging-review-v1',
                        'cyber-engine/interrupted-delivery/v1'):
            record=dict(purpose=purpose,tenant='harbor')
            for value in (record,[record],dict(history=[dict(body=record)])):
                with self.subTest(purpose=purpose),self.assertRaises(ValueError):
                    check_source('renamed',b'\xef\xbb\xbf'+json.dumps(value).encode())
        for raw in (b'{"purpose":"staging-audit","purpose":"example"}',b'{"incomplete":'):
            with self.assertRaises(ValueError):
                check_source('nested/export.json',raw)
        check_source('example.json',b'{"status":"unknown","review":"pending"}')

    def test_archive_signing_does_not_reopen_output(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'sample.zip'
            key=Ed25519PrivateKey.generate()
            files={'example':b'synthetic'}
            with patch.object(Path,'read_bytes',side_effect=AssertionError('unexpected path read')):
                signature=build(files,path,key)
            verify(path,signature,key.public_key(),files)

    def test_activation_uses_exact_verified_snapshot(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            archive=root/'source.zip'
            key=Ed25519PrivateKey.generate()
            sig=build({'example':b'synthetic'},archive,key)
            original=archive.read_bytes()
            read=Path.read_bytes
            def replace_after_read(path):
                data=read(path)
                if path==archive:
                    archive.write_bytes(b'changed')
                return data
            with patch.object(Path,'read_bytes',replace_after_read):
                digest=activate(root,archive,sig,key.public_key())
            self.assertEqual((root/(digest+'.zip')).read_bytes(),original)
            self.assertEqual(archive.read_bytes(),b'changed')

    def test_interrupted_activation_preserves_prior_selection_and_retries(self):
        from unittest.mock import patch
        for failure in ('os.link','os.replace','os.fsync'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory() as d:
                root=Path(d)
                archive=root/'source.zip'
                key=Ed25519PrivateKey.generate()
                sig=build({'example':b'synthetic'},archive,key)
                active=root/'active'
                active.write_text('prior')
                digest=verify(archive,sig,key.public_key())
                with patch('scripts.release.'+failure,side_effect=OSError('interrupted')):
                    with self.assertRaises(OSError):
                        activate(root,archive,sig,key.public_key())
                self.assertEqual(active.read_text(),'prior')
                self.assertLessEqual({f.name for f in root.iterdir()},{'active','source.zip',digest+'.zip'})
                self.assertEqual(activate(root,archive,sig,key.public_key()),digest)
                self.assertEqual(active.read_text(),digest)

    def test_existing_wrong_or_linked_artifact_cannot_be_selected(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            key=Ed25519PrivateKey.generate()
            archive=root/'source.zip'
            sig=build({'example':b'synthetic'},archive,key)
            cached=root/(verify(archive,sig,key.public_key())+'.zip')
            cached.write_bytes(b'wrong')
            with self.assertRaises(ValueError):
                activate(root,archive,sig,key.public_key())
            self.assertEqual(cached.read_bytes(),b'wrong')
            cached.unlink()
            cached.symlink_to(archive)
            with self.assertRaises(ValueError):
                activate(root,archive,sig,key.public_key())
            self.assertFalse((root/'active').exists())

    def test_provider_authentication_documents_are_private(self):
        import json
        from scripts.release import check_source
        for item in ({'kind':'Config','users':[],'clusters':[],'contexts':[]},
                     {'AuthKey':{'authkey_raw':'synthetic'}},{'client-key-data':'synthetic'},
                     {'client-key':'key','client-certificate':'certificate'}):
            with self.assertRaises(ValueError):
                check_source('renamed',json.dumps([item]).encode())

    def test_source_directory_link_cannot_redirect_review(self):
        import subprocess
        from scripts.release import contents,check_source
        for path in ('../a','/a','a//b','a/./b','a/../b','a\\b','a'+chr(0)+'b'):
            with self.assertRaises(ValueError):
                check_source(path,b'synthetic')
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'lab'
            folder=root/'evidence'
            folder.mkdir(parents=True)
            (folder/'record').write_bytes(b'synthetic')
            subprocess.run(['git','init','-q'],cwd=root,check=True)
            subprocess.run(['git','add','evidence/record'],cwd=root,check=True)
            self.assertEqual(contents(root),{'evidence/record':b'synthetic'})
            elsewhere=Path(d)/'elsewhere'
            folder.rename(elsewhere)
            folder.symlink_to(elsewhere,target_is_directory=True)
            with self.assertRaises(ValueError):
                contents(root)

    def test_every_export_record_is_checked_before_packaging(self):
        import json
        from scripts.release import check_source
        public=b'{"state":"unknown"}'
        report=json.dumps(dict(tenant='harbor',enrollment='local',asset='app',
                               control='access-policy',report={})).encode()
        for name in ('stream.jsonl','stream.ndjson','renamed.txt'):
            check_source(name,public+b'\n'+public)
            for row in (report,b'{"auditID":"synthetic"}',b'{"audit_id":"synthetic"}',b'{"purpose":"staging-audit"}',b'{"token":"synthetic"}',
                        b'{"a":1,"a":2}',b'{"truncated"'):
                with self.subTest(name=name,row=row),self.assertRaises(ValueError):
                    check_source(name,b'\xef\xbb\xbf'+public+b'\n'+row+b'\n'+public)

    def test_private_configuration_and_key_material_block_build(self):
        from scripts.release import check_source
        docs=b'kind: ConfigMap\n---\n'
        check_source('policy.yaml',docs+b'kind: Pod\n')
        check_source('keys.json',b'{"keys":[{"kty":"OKP","x":"public"}]}')
        for name,body in [
            ('private/note',b'local'),('work/.env.dev/config',b'local'),('stage/copy',b'local'),
            ('settings.secrets',b'local'),('renamed',bytes([255,1])),('data',b'opaque\x00'),
            ('keys.json',b'{"keys":[{"kty":"OKP","d":"synthetic"}]}'),
            ('keys.json',b'{"kty":"oct","k":"synthetic"}'),
            ('token.json',b'[{"client-secret":"synthetic"}]'),
            ('config.yaml',docs+b'kind: Secret\n'),('config.yml',docs+b'user:\n  access_token: local'),
            ('config.yaml',b'kind: Secret\nkind: Pod'),('policy.yaml',b'a: &ref local\nb: *ref'),
            ('config.yaml',b'users:\n  - user:\n      client-key-data: synthetic'),
            ('export.yaml',b'tenant: harbor\nasset: app\ncontrol: policy\nreport: {}\nobserved_at: 1')]:
            with self.subTest(name=name),self.assertRaises(ValueError):
                check_source(name,body)
        for kind in ('RSA','EC','OPENSSH','ENCRYPTED',''):
            header='-----BEGIN '+(kind+' ' if kind else '')+'PRIVATE KEY-----'
            with self.subTest(kind=kind),self.assertRaises(ValueError):
                check_source('notes.txt',header.encode())
