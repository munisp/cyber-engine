"""Verify the two disposable realms before allowing the lab to use their signing keys."""
import json
import re
import time

import jwt

from legacy.defense import unique_keys
from scripts.issuer_runtime import HEAP, JVM, clone, distribution
from scripts.lab import HOST, require


def realm_url(origin, realm):
    require(realm in ('assurance', 'engine') and type(origin) is str and
            re.fullmatch(r'https://127[.]0[.]0[.]1:[1-9][0-9]{3,4}', origin)
            and 1024 <= int(origin.rsplit(':', 1)[1]) <= 65535, 'invalid local realm')
    return origin + '/realms/' + realm


def document(response):
    require(response.status_code == 200 and len(response.content) <= 65536
            and response.headers.get('content-type','').partition(';')[0].strip().lower() == 'application/json',
            'invalid issuer response')
    result = json.loads(response.content, object_pairs_hook=unique_keys)
    require(type(result) is dict, 'invalid issuer document')
    return result


def verify_metadata(metadata, issuer):
    expected = dict(issuer=issuer)
    for field, path in [('authorization_endpoint','auth'), ('token_endpoint','token'), ('jwks_uri','certs')]:
        expected[field] = issuer + '/protocol/openid-connect/' + path
    require(all(metadata.get(k) == value for k, value in expected.items()), 'wrong realm metadata')


def signing_key(jwks):
    keys = jwks.get('keys')
    require(type(keys) is list and 1 <= len(keys) <= 32, 'invalid realm key set')
    seen = set()
    candidates = []
    for key in keys:
        require(type(key) is dict and type(key.get('kid')) is str
                and re.fullmatch('[A-Za-z0-9_-]{1,128}', key['kid']) and key['kid'] not in seen
                and not {'d','p','q','dp','dq','qi','oth','k','jku','x5u'}.intersection(key),
                'ambiguous or nonpublic realm key')
        seen.add(key['kid'])
        if key.get('alg') == 'RS256' and key.get('use') == 'sig':
            candidates.append(key)
    require(len(candidates) == 1, 'expected one signing key')
    key = candidates[0]
    require(key.get('kty') == 'RSA' and key.get('key_ops', ['verify']) == ['verify']
            and jwt.PyJWK.from_dict(key).key.key_size in (2048, 3072, 4096), 'unexpected signing key')
    return key


def prepare_copy(lab, install):
    started = time.monotonic_ns()
    build_ms = clone(lab.home, install)
    elapsed = (time.monotonic_ns() - started) // 1_000_000
    lab.issuer_start = dict(build_ms=build_ms, copy_ms=elapsed, distribution=distribution())


def launch(lab, install, origin, realm):
    issuer = realm_url(origin, realm)
    started = time.monotonic_ns()
    lab.start('keycloak', [install/'bin/kc.sh', 'start', '--optimized', '--import-realm',
              '--http-enabled=false', '--http-host='+HOST, '--https-port='+origin.rsplit(':',1)[1],
              '--hostname='+origin, '--https-certificate-file='+str(lab.ca),
              '--https-certificate-key-file='+str(lab.key), '--cache=local'],
              JAVA_OPTS_APPEND=JVM, JAVA_OPTS_KC_HEAP=HEAP)
    signing = None

    def ready():
        nonlocal signing
        # Always construct both paths locally. Never follow an advertised URL or redirect.
        response = lab.client.get(issuer+'/.well-known/openid-configuration', follow_redirects=False)
        if response.status_code == 503:
            return False
        verify_metadata(document(response), issuer)
        keys = lab.client.get(issuer+'/protocol/openid-connect/certs', follow_redirects=False)
        if keys.status_code == 503:
            return False
        signing = signing_key(document(keys))
        return True

    lab.ready('keycloak', ready)
    elapsed = time.monotonic_ns() - started
    require(signing is not None and 0 < elapsed <= 90_000_000_000, 'issuer startup deadline')
    lab.issuer_start.update(realm=realm, ready_ms=elapsed // 1_000_000, metadata_bound=True,
                            signing_bits=jwt.PyJWK.from_dict(signing).key.key_size)
    return signing
