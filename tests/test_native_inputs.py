"""Non-executable file fixtures for the staging input guard."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import native_inputs as native


class NativeInputs(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.file = self.root/'fixture'
        self.data = b'original'
        self.file.write_bytes(self.data)
        self.file.chmod(0o600)
        self.pin = (len(self.data), hashlib.sha256(self.data).hexdigest())
        self.enterContext(patch.dict(native.FILES, fixture=self.pin))
        self.enterContext(patch.dict(native.CHECKS, sample={'fixture': 2}))
        self.guard = native.Inputs('sample')

    def check(self):
        self.assertEqual(self.guard.check('fixture',self.file),self.file)

    def test_recheck_and_close_once(self):
        self.check()
        self.check()
        self.assertEqual(self.guard.finish(), {'fixture':dict(sha256=self.pin[1],before_use=2,after_stop=1)})
        with self.assertRaises(ValueError):
            self.guard.finish()

    def test_wrong_length_and_same_size_substitution(self):
        for data in (b'original!', b'replaced'):
            self.file.write_bytes(data)
            with self.assertRaises(ValueError):
                native.measure(self.file,self.pin)

    def test_identity_across_restart_and_stop(self):
        for count in (1,2):
            guard = native.Inputs('sample')
            for _ in range(count):
                guard.check('fixture',self.file)
            other = self.root/'same'
            other.write_bytes(self.data)
            other.replace(self.file)
            with self.subTest(after=count), self.assertRaises(ValueError):
                if count==1:
                    guard.check('fixture',self.file)
                else:
                    guard.finish()

    def test_failed_or_incomplete_sample_never_released(self):
        self.check()
        with self.assertRaises(ValueError):
            self.guard.finish()
        with self.assertRaises(ValueError):
            self.check()
        guard = native.Inputs('sample')
        for _ in range(2):
            guard.check('fixture',self.file)
        with self.assertRaises(ValueError):
            guard.check('fixture',self.file)
        with self.assertRaises(ValueError):
            guard.finish()

    def test_links_permissions_and_nonregular_files(self):
        alias = self.root/'alias'
        alias.symlink_to(self.file)
        link = self.root/'directory'
        link.symlink_to(self.root)
        pipe = self.root/'pipe'
        os.mkfifo(pipe)
        for path in (alias,link/'fixture',pipe,self.root):
            with self.subTest(name=path.name), self.assertRaises(ValueError):
                native.measure(path,self.pin)
        self.file.chmod(0o620)
        with self.assertRaises(ValueError):
            native.measure(self.file,self.pin)
        self.file.chmod(0o600)
        (self.root/'hard').hardlink_to(self.file)
        with self.assertRaises(ValueError):
            self.check()

    def test_replacement_during_hash_is_rejected(self):
        real = hashlib.file_digest
        def swap(stream, method):
            result = real(stream,method)
            other = self.root/'other'
            other.write_bytes(self.data)
            other.replace(self.file)
            return result
        with patch.object(hashlib,'file_digest',swap), self.assertRaises(ValueError):
            self.check()

    def test_two_installations_share_the_same_control_plane_pins(self):
        cluster=native.expected_inputs('cluster')
        restore=native.expected_inputs('velero')
        for key in ('etcd','kube-apiserver'):
            self.assertEqual(cluster[key]['sha256'],restore[key]['sha256'])
            self.assertEqual((cluster[key]['before_use'],restore[key]['before_use']),(1,5))
        self.assertEqual(set(native.FILES)-{'fixture'},set().union(
            *(set(v) for k,v in native.CHECKS.items() if k!='sample')))
