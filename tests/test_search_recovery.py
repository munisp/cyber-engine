"""Receipt validation and refusal cases. Native process tests run separately in make services."""
import json
from pathlib import Path
import unittest

from cyberengine.bridge import ProjectionMismatch, index_path, receipt, revision, validate
from scripts.search_recovery import identity, only_hit
from scripts.preflight import check_services


class SearchReceipts(unittest.TestCase):
    def setUp(self):
        self.item = receipt('harbor', dict(id='a'*64, p=1, created=12))
        self.hit = dict(_id=self.item['ref'], _index='receipts-harbor', _source=self.item,
                        _version=1, _seq_no=0, _primary_term=1)
        self.doc = self.hit | dict(found=True)
        self.page = dict(timed_out=False, _shards=dict(total=1, successful=1, failed=0),
                         hits=dict(total=dict(value=1, relation='eq'), hits=[self.hit]))

    def test_exact_receipt_from_direct_read_and_search(self):
        self.assertEqual(revision(self.doc, self.item), (1, 0, 1))
        self.assertEqual(only_hit(self.page, self.item), (1, 0, 1))

    def test_read_must_bind_the_key_and_index(self):
        for change in [dict(_id='b'*64), dict(_index='receipts-summit'), dict(found=1),
                       dict(found=False), dict(_source=self.item | dict(tenant='summit'))]:
            with self.subTest(change=change), self.assertRaises(ValueError) as raised:
                revision(self.doc | change, self.item)
            self.assertNotIsInstance(raised.exception, ProjectionMismatch)

    def test_projection_conflict_requires_a_valid_different_value(self):
        with self.assertRaises(ProjectionMismatch):
            revision(self.doc, self.item | dict(priority=2))
        for delta in [dict(priority=True), dict(priority=1.0), dict(created=12.0),
                      dict(owner='extra'), dict(ref='x'), dict(created=2**63)]:
            other = self.item | delta
            with self.assertRaises(ValueError):
                validate(other)
            with self.assertRaises(ValueError) as raised:
                revision(self.doc | dict(_source=other), self.item)
            self.assertNotIsInstance(raised.exception, ProjectionMismatch)

    def test_even_an_identical_body_must_belong_to_the_original_version(self):
        for change in [dict(_version=2), dict(_version=True), dict(_seq_no=False),
                       dict(_seq_no=-1), dict(_primary_term=0), dict(_primary_term=1.0)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                revision(self.doc | change, self.item)

    def test_partial_search_cannot_confirm_recovery(self):
        for field, value in [('total', 2), ('successful', True), ('failed', 1)]:
            shards = self.page['_shards'] | {field:value}
            with self.assertRaises(RuntimeError):
                only_hit(self.page | dict(_shards=shards), self.item)
        with self.assertRaises(RuntimeError):
            only_hit(self.page | dict(timed_out=True), self.item)

    def test_total_requires_single_exact_hit(self):
        for change in [dict(total=dict(value=1, relation='gte')), dict(hits=[]),
                       dict(total=dict(value=True, relation='eq')), dict(hits=[self.hit]*2)]:
            with self.assertRaises(RuntimeError):
                only_hit(self.page | dict(hits=self.page['hits'] | change), self.item)

    def test_identity_excludes_an_unassigned_cluster(self):
        self.assertEqual(identity('a'*22), 'a'*22)
        for value in ['_na_', None, 'a'*21, '/'*22]:
            with self.assertRaises(RuntimeError):
                identity(value)

    def test_projection_can_only_use_the_canonical_lab_endpoint(self):
        base = 'http://127.0.0.1:4321'
        self.assertEqual(index_path(base, self.item), base+'/receipts-harbor')
        for url in [base+'?', base+'#', base+'/', base+'0\n', base+'00', base+'@example.invalid']:
            with self.assertRaises(ValueError):
                index_path(url, self.item)


class SearchEvidence(unittest.TestCase):
    def test_release_review_requires_both_unchanged_revisions(self):
        services = json.loads(Path('evidence/services.json').read_bytes())
        cluster = json.loads(Path('evidence/cluster.json').read_bytes())
        check_services(services, cluster)
        recovery = services['search_recovery']
        tenants = recovery['tenants']
        for tenant in tenants:
            for field, value in [('version', True), ('version', 2), ('replay_status', 201),
                                 ('changed_rejected', False), ('same_index', 1), ('same_revision', False)]:
                changed = tenants | {tenant:tenants[tenant] | {field:value}}
                with self.subTest(tenant=tenant, field=field), self.assertRaises(ValueError):
                    check_services(services | dict(search_recovery=recovery | dict(tenants=changed)), cluster)

    def test_durations_and_order_cannot_be_removed_or_retyped(self):
        services = json.loads(Path('evidence/services.json').read_bytes())
        cluster = json.loads(Path('evidence/cluster.json').read_bytes())
        for field, value in [('migration_restart', False), ('cluster_preserved', False),
                             ('read_before_replay', 1), ('recovery_ms', 0), ('recovery_ms', True),
                             ('distinct_indexes', 1), ('tenants', {})]:
            changed = services['search_recovery'] | {field:value}
            with self.subTest(field=field), self.assertRaises(ValueError):
                check_services(services | dict(search_recovery=changed), cluster)
