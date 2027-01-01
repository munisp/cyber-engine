"""Private, grant-bound OpenCTI lifecycle record for the isolated provider drill."""
from dataclasses import dataclass
from datetime import datetime
import json
from pathlib import Path
import re
import subprocess
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from cyberengine.exports import identifier
from cyberengine.private_files import read_file, versions
from cyberengine.store import canonical, digest, now
from legacy.defense import unique_keys
from scripts.anchor import save
from scripts.indexer_access import CTI_INDEX
from scripts.lab import BASE, require

PURPOSE = 'cyber-engine/opencti-lifecycle/v1'
TIMES = ('created', 'modified', 'valid_from', 'valid_until')


@dataclass(frozen=True)
class Witness:
    path: Path
    expected: str
    public: str
    original: tuple


def binding(grant, row):
    require(type(grant) is dict and set(grant) == {'tenant','bindings','enrollment','expires'}
            and grant['tenant'] == 'harbor' and grant['bindings'] == [['indicator-lifetime','web']]
            and type(grant['expires']) is int and now() < grant['expires']
            and type(grant['enrollment']) is str and re.fullmatch('[0-9a-f]{64}', grant['enrollment']),
            'inactive OpenCTI grant')
    require(type(row) is dict and set(row) == {'id','standard_id'}
            and type(row['standard_id']) is str and row['standard_id'].startswith('indicator--'),
            'invalid indicator identity')
    identifier(row['id'])
    identifier(row['standard_id'][11:])
    return digest([PURPOSE, grant, CTI_INDEX, row])


def body(grant, row, generation, revision, lifecycle):
    scope = binding(grant, row)
    require(type(generation) is str and re.fullmatch('[a-zA-Z0-9_-]{22}', generation)
            and type(revision) is list and len(revision) == 3
            and all(type(n) is int and lo <= n < 2**63 for n,lo in zip(revision,(1,0,1))),
            'invalid OpenCTI position')
    require(type(lifecycle) is dict and set(lifecycle) == {'type','spec_version','id','revoked',*TIMES}
            and lifecycle['id'] == row['standard_id'] and lifecycle['spec_version'] == '2.1'
            and lifecycle['type'] == 'indicator' and type(lifecycle['revoked']) is bool
            and all(type(lifecycle[k]) is str and lifecycle[k].endswith('Z') for k in TIMES),
            'invalid OpenCTI projection')
    created, modified, start, end = (datetime.fromisoformat(lifecycle[k]) for k in TIMES)
    require(created <= modified and start < end, 'invalid lifecycle bounds')
    return dict(purpose=PURPOSE, binding=scope, generation=generation,
                revision=revision, lifecycle=lifecycle)


def seal(path, authorized, row, position, lifecycle):
    generation, (index, uid, version, sequence, term) = position
    require(index == CTI_INDEX and uid == row['id'], 'wrong OpenCTI document')
    data = body(authorized(), row, generation, [version, sequence, term], lifecycle)
    signer = Ed25519PrivateKey.generate()
    signature = signer.sign(canonical(data).encode()).hex()
    expected = save(path, dict(body=data, signature=signature))
    witness = Witness(path, expected, signer.public_key().public_bytes_raw().hex(), versions(path))
    require(binding(authorized(), row) == data['binding'] and versions(path) == witness.original,
            'OpenCTI capture changed')
    return witness


def reopen(path, public, expected, grant, row):
    binding(grant, row)
    raw = read_file(Path(path), 4096)
    doc = json.loads(raw, object_pairs_hook=unique_keys)
    require(type(doc) is dict and set(doc) == {'body','signature'} and digest(doc) == expected
            and canonical(doc).encode() == raw and type(doc['body']) is dict
            and type(doc['signature']) is str and re.fullmatch('[0-9a-f]{128}',doc['signature']),
            'invalid OpenCTI receipt')
    data = doc['body']
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public))
    key.verify(bytes.fromhex(doc['signature']), canonical(data).encode())
    require(data == body(grant, row, data['generation'], data['revision'], data['lifecycle']),
            'OpenCTI receipt mismatch')
    return doc


def recover(witness, authorized, row):
    """Give a new process only the trust inputs and current authorization."""
    grant = authorized()
    scope = binding(grant, row)
    require(versions(witness.path) == witness.original, 'replaced OpenCTI receipt')
    request = dict(path=str(witness.path), public=witness.public, expected=witness.expected,
                   grant=grant, row=row)
    result = subprocess.run([sys.executable, '-m', 'scripts.cti_receipt'], cwd=BASE,
                            input=canonical(request).encode(), capture_output=True, timeout=15)
    require(result.returncode == 0, 'OpenCTI receipt unavailable')
    doc = reopen(**request)
    require(canonical(doc).encode() == result.stdout and binding(authorized(), row) == scope
            and versions(witness.path) == witness.original, 'OpenCTI recovery changed')
    data = doc['body']
    return (data['generation'], (CTI_INDEX, row['id'], *data['revision'])), data['lifecycle']


if __name__ == '__main__':
    try:
        raw = sys.stdin.buffer.read(8193)
        require(len(raw) <= 8192, 'oversized request')
        request = json.loads(raw, object_pairs_hook=unique_keys)
        receipt = reopen(**request)
    except (InvalidSignature, KeyError, TypeError, OSError, RuntimeError, ValueError, OverflowError):
        raise SystemExit(1) from None
    sys.stdout.write(canonical(receipt))
