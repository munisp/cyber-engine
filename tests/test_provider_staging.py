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
