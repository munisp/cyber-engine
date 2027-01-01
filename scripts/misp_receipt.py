"""Private revision receipt for the selected synthetic MISP Core record."""
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import subprocess
import sys
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from cyberengine.private_files import read_file, versions
from cyberengine.store import canonical, digest, now
from legacy.defense import unique_keys
from scripts.anchor import save
from scripts.lab import BASE, require
from scripts.misp_core import Revision

PURPOSE = 'cyber-engine/misp-revision/v1'


@dataclass(frozen=True)
class Witness:
    path: Path
    expected: str
    public: str
    source: str
    identity: str


def file_identity(path):
    """Keep the original private file and directory revision across process boundaries."""
    try:
        return digest(versions(Path(path)))
    except (ValueError, OSError) as exc:
        raise RuntimeError('MISP input unavailable') from exc


def source_id(organization, event, attribute):
    ids = (organization, event, attribute)
    require(all(type(v) is str and str(UUID(v)) == v and UUID(v).version == 4 for v in ids)
            and len(set(ids)) == 3, 'invalid MISP fixture identity')
    return digest([PURPOSE, 101, organization, event, '0', attribute])


def binding(grant, source, attr):
    require(type(grant) is dict and set(grant) == {'tenant', 'bindings', 'enrollment', 'expires'}
            and grant['tenant'] == 'harbor' and grant['bindings'] == [['misp-attribute', 'web']]
            and type(grant['expires']) is int and now() < grant['expires']
            and all(type(v) is str and re.fullmatch('[0-9a-f]{64}', v)
                    for v in (grant['enrollment'], source)), 'inactive MISP grant or source')
    require(type(attr) is dict and set(attr) == {'uuid', 'timestamp', 'deleted', 'to_ids',
                                                'value', 'type', 'category', 'comment'}
            and attr['deleted'] is False and attr['to_ids'] is False
            and attr['value'] == 'synthetic record' and attr['type'] == 'text'
            and attr['category'] == 'Other' and attr['comment'] == '', 'invalid MISP projection')
    return digest([PURPOSE, grant, source, attr])


def body(scope, revision, timestamp):
    require(type(revision) is dict and set(revision) == set(Revision.__annotations__)
            and revision['distribution'] in ('0', '5') and revision['row_time'] == timestamp
            and all(type(revision[k]) is str and re.fullmatch('[1-9][0-9]{0,9}', revision[k])
                    for k in ('event_id', 'event_time', 'row_id', 'row_time')), 'invalid MISP revision')
    return dict(purpose=PURPOSE, binding=scope, revision=revision)


def seal(path, authorized, organization, event, attr, revision):
    source = source_id(organization, event, attr['uuid'])
    scope = binding(authorized(), source, attr)
    data = body(scope, asdict(revision), attr['timestamp'])
    signer = Ed25519PrivateKey.generate()
    public = signer.public_key().public_bytes_raw().hex()
    doc = dict(body=data, signature=signer.sign(canonical(data).encode()).hex())
    expected = save(path, doc)
    identity = file_identity(path)
    require(binding(authorized(), source, attr) == scope, 'MISP grant changed during capture')
    require(file_identity(path) == identity and read_file(path,4096) == canonical(doc).encode(),
            'MISP receipt changed during capture')
    return Witness(path, expected, public, source, identity)


def reopen(path, expected, public, source, grant, attr, identity):
    require(file_identity(path) == identity, 'MISP receipt replaced')
    scope = binding(grant, source, attr)
    raw = read_file(path, 4096)
    doc = json.loads(raw, object_pairs_hook=unique_keys)
    require(type(doc) is dict and set(doc) == {'body', 'signature'} and digest(doc) == expected
            and canonical(doc).encode() == raw and type(doc['body']) is dict
            and type(doc['signature']) is str and re.fullmatch('[0-9a-f]{128}', doc['signature']),
            'invalid MISP receipt')
    data = doc['body']
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public))
    key.verify(bytes.fromhex(doc['signature']), canonical(data).encode())
    require(data == body(scope, data.get('revision'), attr['timestamp']), 'MISP receipt mismatch')
    require(file_identity(path) == identity, 'MISP receipt replaced')
    return doc


def recover(witness, authorized, attr):
    """Reconstruct the revision without passing the signer or the former pin to the child."""
    grant = authorized()
    scope = binding(grant, witness.source, attr)
    require(file_identity(witness.path) == witness.identity, 'MISP receipt replaced')
    request = dict(asdict(witness), path=str(witness.path), grant=grant, attr=attr)
    result = subprocess.run([sys.executable, '-m', 'scripts.misp_receipt'], cwd=BASE,
                            input=canonical(request).encode(), capture_output=True, timeout=15)
    require(result.returncode == 0, 'MISP receipt unavailable')
    doc = json.loads(result.stdout, object_pairs_hook=unique_keys)
    require(digest(doc) == witness.expected and read_file(witness.path, 4096) == result.stdout
            and binding(authorized(), witness.source, attr) == scope
            and file_identity(witness.path) == witness.identity, 'MISP recovery changed')
    return Revision(**doc['body']['revision'])


if __name__ == '__main__':
    try:
        raw = sys.stdin.buffer.read(8193)
        require(len(raw) <= 8192, 'oversized request')
        request = json.loads(raw, object_pairs_hook=unique_keys)
        receipt = reopen(**request)
    except (InvalidSignature, KeyError, TypeError, OSError, RuntimeError, ValueError):
        raise SystemExit(1) from None
    sys.stdout.write(canonical(receipt))
