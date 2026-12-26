import json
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
from scripts.event_review import manifest, reconcile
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
        for batch in self.batches:
            self.request('inventory', 'events', batch)
        self.receipt = seal(self.cfg, 'harbor', self.auditor)

    def sign(self, batches):
        return manifest(self.cfg, 'harbor', 'inventory', batches, self.sender)

    def review(self, **overrides):
        args = dict(tenant='harbor', source='inventory', packet=self.packet,
                    producer=self.sender.public_key(), expected=digest(self.packet),
                    receipt=self.receipt, auditor=self.auditor.public_key(),
                    checkpoint=digest(self.receipt))
        return reconcile(self.cfg, **(args | overrides))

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
            paths[0].chmod(0o644)
            bad=subprocess.run(args,capture_output=True,timeout=20)
            self.assertEqual((bad.returncode,bad.stdout),(2,b''))
            self.assertNotIn(folder.encode(),bad.stderr)
