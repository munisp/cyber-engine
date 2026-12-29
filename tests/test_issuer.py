"""Local file and metadata invariants. Actual imports run in the three native suites."""
import json
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric import rsa
import httpx
import jwt

from cyberengine.stage import write_private
from scripts.issuer_identity import document, realm_url, signing_key, verify_metadata
from scripts.issuer_runtime import RECEIPT, VERSION, clone, distribution, fingerprint


class LocalMetadata(unittest.TestCase):
    def test_realm_is_an_exact_ephemeral_loopback_origin(self):
        for realm in ('engine', 'assurance'):
            self.assertEqual(realm_url('https://127.0.0.1:8451', realm),
                             'https://127.0.0.1:8451/realms/' + realm)
        for origin in ('https://localhost:8451', 'https://127.0.0.1:443',
                       'https://127.0.0.1:8451/', 'http://127.0.0.1:8451', 'https://other.invalid'):
            with self.assertRaises(RuntimeError):
                realm_url(origin, 'engine')
        with self.assertRaises(RuntimeError):
            realm_url('https://127.0.0.1:8451', 'other')

    def test_every_published_endpoint_must_belong_to_the_same_realm(self):
        issuer = realm_url('https://127.0.0.1:8451', 'engine')
        base = issuer + '/protocol/openid-connect/'
        metadata = dict(issuer=issuer, authorization_endpoint=base+'auth',
                        token_endpoint=base+'token', jwks_uri=base+'certs')
        verify_metadata(metadata, issuer)
        for field, value in metadata.items():
            for bad in (None, value.replace('engine', 'assurance'), value+'?other', value.replace('8451','8452')):
                with self.subTest(field=field), self.assertRaises(RuntimeError):
                    verify_metadata(metadata | {field:bad}, issuer)

    def test_documents_reject_repeated_members_redirects_and_excess_bytes(self):
        def parse(data, status=200, mime='application/json'):
            return document(httpx.Response(status, content=data, headers={'content-type':mime}))
        self.assertEqual(parse(b'{}', mime='application/json;charset=UTF-8'), {})
        for args in [(b'{}',302), (b'{}',200,'text/html'), (b'[]',),
                     (b'{"keys":[{"kid":"one","kid":"two"}]}',), (b'{}'+b' '*65535,)]:
            with self.assertRaises((RuntimeError, ValueError)):
                parse(*args)

    def test_only_one_unambiguous_public_signing_key(self):
        public = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        signing = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(public))
        signing.update(kid='current', alg='RS256', use='sig')
        other = dict(signing, kid='other', use='enc', alg='RSA-OAEP')
        self.assertEqual(signing_key(dict(keys=[other, signing])), signing)
        for keys in ([], [other], [signing, dict(signing,kid='next')],
                     [signing, dict(other,kid='current')], [dict(signing,kid='')],
                     [dict(signing,d='forbidden')], [dict(signing,key_ops=['sign'])],
                     [dict(signing,jku='https://other.invalid')], [signing]*33):
            with self.assertRaises(RuntimeError):
                signing_key(dict(keys=keys))


class PreparedImage(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.folder = self.root / VERSION
        self.folder.mkdir(mode=0o700)
        self.item = self.folder/'sample'
        write_private(self.item, b'synthetic')
        self.receipt = dict(source=distribution(), image=fingerprint(self.folder), build_ms=50)
        write_private(self.root/RECEIPT, json.dumps(self.receipt).encode())

    def test_copies_have_no_shared_data_or_reused_destination(self):
        for label in ('first','second'):
            target = self.root/label
            self.assertEqual(clone(self.root,target),50)
            self.assertFalse((target/'data').exists())
            (target/'data').mkdir()
            (target/'sample').write_bytes(b'local')
            self.assertEqual(self.item.read_bytes(), b'synthetic')
            with self.assertRaises(FileExistsError):
                clone(self.root,target)

    def test_changed_content_mode_or_source_pin_stops_before_copy(self):
        target = self.root/'target'
        for edit in (dict(source='f'*64), dict(build_ms=True), dict(image='0'*64)):
            (self.root/RECEIPT).write_text(json.dumps(self.receipt | edit))
            with self.assertRaises(ValueError):
                clone(self.root,target)
        (self.root/RECEIPT).write_text(json.dumps(self.receipt))
        self.item.chmod(0o700)
        with self.assertRaises(ValueError):
            clone(self.root,target)
        self.item.chmod(0o600)
        self.item.write_bytes(b'different')
        with self.assertRaises(ValueError):
            clone(self.root,target)
        self.assertFalse(target.exists())

    def test_unused_image_excludes_links_and_realm_data_even_if_resealed(self):
        alias = self.folder/'alias'
        alias.symlink_to(self.item)
        with self.assertRaises(ValueError):
            fingerprint(self.folder)
        alias.unlink()
        alias.hardlink_to(self.item)
        with self.assertRaises(ValueError):
            fingerprint(self.folder)
        alias.unlink()
        (self.folder/'data').mkdir()
        with self.assertRaises(ValueError):
            fingerprint(self.folder)
