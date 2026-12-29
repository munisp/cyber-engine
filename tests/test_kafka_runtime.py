"""Offline archive and evidence checks. Actual brokers run in services and resilience."""
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import tarfile
import tempfile
import unittest

from scripts import kafka_runtime as broker
from scripts.preflight import check_kafka_origin, match_kafka
from scripts.provision import provision


class BrokerInputs(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder = self.root/'distribution'
        self.folder.mkdir(mode=0o700)

    def fixture(self, prefix='opt/kafka/', extra=()):
        buf = BytesIO()
        with tarfile.open(fileobj=buf, mode='w:gz') as archive:
            for name in sorted(broker.REQUIRED | {'config/local', 'bin/windows/local.bat'}):
                entry = tarfile.TarInfo(prefix+name)
                entry.mode = 0o777
                entry.size = len(name)
                archive.addfile(entry, BytesIO(name.encode()))
            archive.addfile(tarfile.TarInfo('unrelated/file'))
            for name, kind in extra:
                entry = tarfile.TarInfo(prefix+name)
                entry.type = kind
                archive.addfile(entry)
        return buf.getvalue()

    def test_only_selected_regular_files_are_materialized_under_both_prefixes(self):
        for prefix in ('opt/kafka/', broker.VERSION+'/'):
            target = self.folder/prefix.split('/')[0]
            target.mkdir(mode=0o700)
            data = self.fixture(prefix)
            expected = broker.unpack(data, prefix)
            self.assertEqual(broker.unpack(data, prefix, target), expected)
            self.assertEqual(set(expected), broker.REQUIRED | {'config/local', 'bin/windows/local.bat'})
            self.assertFalse((target/'unrelated').exists())
            self.assertEqual((target/'bin/kafka-storage.sh').stat().st_mode & 0o777, 0o700)
            self.assertEqual((target/'libs/kafka-server-4.0.0.jar').stat().st_mode & 0o777, 0o600)
            broker.check_files(target, expected)

    def test_wrong_source_or_incompatible_mode_fails_before_download(self):
        blob = self.root/'synthetic'
        blob.write_bytes(self.fixture())
        for source in ('archive', 'layer', 'unknown'):
            with self.assertRaises(ValueError):
                broker.install(self.folder, blob, source)
            self.assertFalse(list(self.folder.iterdir()))
        with self.assertRaises(ValueError):
            provision(self.root/'unused', cluster_only=True, kafka_layer=blob)
        self.assertFalse((self.root/'unused').exists())
        with self.assertRaises(ValueError):
            provision(self.root/'bad', kafka_layer=blob)
        self.assertFalse((self.root/'bad'/'complete').exists())

    def test_nonregular_inputs_are_never_followed(self):
        source = self.root/'source'
        source.write_bytes(b'example')
        link = self.root/'link'
        link.symlink_to(source)
        fifo = self.root/'pipe'
        os.mkfifo(fifo)
        for path in (fifo, link, self.folder):
            with self.subTest(name=path.name), self.assertRaises((OSError,ValueError)):
                broker.snapshot(path)

    def test_reject_ambiguous_members_and_incomplete_distribution(self):
        for extra in [('bin/kafka-storage.sh',tarfile.REGTYPE), ('libs/extra',tarfile.SYMTYPE),
                      ('config/extra',tarfile.LNKTYPE), ('bin/extra',tarfile.FIFOTYPE),
                      ('bin/../extra',tarfile.REGTYPE), ('libs//other',tarfile.REGTYPE)]:
            with self.subTest(member=extra), self.assertRaises(ValueError):
                broker.unpack(self.fixture(extra=[extra]), 'opt/kafka/')
        with self.assertRaises(ValueError):
            broker.unpack(self.fixture(), broker.VERSION+'/')

    def test_content_mode_links_and_missing_files_are_checked_on_each_read(self):
        rows = broker.unpack(self.fixture(), 'opt/kafka/', self.folder)
        item = self.folder/'libs/kafka-server-4.0.0.jar'
        original = item.read_bytes()
        item.write_bytes(b'x'*len(original))
        with self.assertRaises(ValueError):
            broker.check_files(self.folder, rows)
        item.write_bytes(original)
        broker.check_files(self.folder, rows)
        item.chmod(0o644)
        with self.assertRaises(ValueError):
            broker.check_files(self.folder, rows)
        item.chmod(0o600)
        peer = self.root/'peer'
        os.link(item, peer)
        with self.assertRaises(ValueError):
            broker.check_files(self.folder, rows)
        item.unlink()
        with self.assertRaises(ValueError):
            broker.check_files(self.folder, rows)
        item.symlink_to(peer)
        with self.assertRaises(ValueError):
            broker.check_files(self.folder, rows)

    def test_unlisted_file_and_directory_replacement_block_reuse(self):
        rows = broker.unpack(self.fixture(), 'opt/kafka/', self.folder)
        extra = self.folder/'libs/unlisted.jar'
        extra.write_bytes(b'new')
        with self.assertRaises(ValueError):
            broker.check_files(self.folder, rows)
        extra.unlink()
        lib = self.folder/'libs'
        lib.rename(self.root/'other')
        lib.symlink_to(self.root/'other')
        with self.assertRaises(ValueError):
            broker.check_files(self.folder, rows)

    def test_inventory_is_order_independent_and_binds_paths(self):
        rows = {'libs/z':'1'*64, 'bin/a':'2'*64}
        expected = sha256(('2'*64+'  bin/a\n'+'1'*64+'  libs/z\n').encode()).hexdigest()
        self.assertEqual(broker.inventory(rows), expected)
        self.assertNotEqual(broker.inventory({'libs/b':'1'*64,'bin/a':'2'*64}), expected)


class BrokerReports(unittest.TestCase):
    def test_two_valid_records_must_describe_the_same_distribution(self):
        single = dict(source='layer', sha256=broker.LAYER, files=199, inventory=broker.LAYER_INVENTORY,
                      checks=['format','standalone','shutdown'])
        quorum = single | dict(checks=['format','broker-1','broker-2','broker-3','broker-1','shutdown'])
        match_kafka(dict(kafka_origin=single), dict(kafka_origin=quorum))
        for change in [dict(files=True),dict(files=199.0),dict(files=198),dict(inventory='0'*64),
                       dict(sha256='0'*64),dict(source='other'),dict(extra=True),
                       dict(checks=quorum['checks'][:-2]+['shutdown'])]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_kafka_origin(quorum | change, True)
        other = quorum | dict(source='archive', sha256=broker.PINS['archive'])
        check_kafka_origin(other, True)
        with self.assertRaises(ValueError):
            match_kafka(dict(kafka_origin=single), dict(kafka_origin=other))
