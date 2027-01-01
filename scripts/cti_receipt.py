"""Private, grant-bound OpenCTI lifecycle record for the isolated provider drill."""
from dataclasses import dataclass
from datetime import datetime
import json
import os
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


def reopen(path, public, expected, grant, row, identity):
    path = Path(path)
    require(digest(versions(path)) == identity, 'replaced OpenCTI receipt')
    binding(grant, row)
    raw = read_file(path, 4096)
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
    require(digest(versions(path)) == identity, 'replaced OpenCTI receipt')
    return doc


def recover(witness, authorized, row):
    """Give a new process only the trust inputs and current authorization."""
    grant = authorized()
    scope = binding(grant, row)
    require(versions(witness.path) == witness.original, 'replaced OpenCTI receipt')
    request = dict(path=str(witness.path), public=witness.public, expected=witness.expected,
                   grant=grant, row=row, identity=digest(witness.original))
    result = subprocess.run([sys.executable, '-m', 'scripts.cti_receipt'], cwd=BASE,
                            input=canonical(request).encode(), capture_output=True, timeout=15)
    require(result.returncode == 0, 'OpenCTI receipt unavailable')
    doc = reopen(**request)
    require(canonical(doc).encode() == result.stdout and binding(authorized(), row) == scope
            and versions(witness.path) == witness.original, 'OpenCTI recovery changed')
    data = doc['body']
    return (data['generation'], (CTI_INDEX, row['id'], *data['revision'])), data['lifecycle']


CHECKPOINT = 'cyber-engine/opencti-checkpoint/v1'
EXITS = {'before_checkpoint': 73, 'after_checkpoint': 74}


def checkpoint(path):
    return path.with_name(path.name + '.checkpoint')


def _write(path, grant, row, position, lifecycle, phase):
    """Disposable signer. Announce the trust pin before committing the checkpoint."""
    path = Path(path)
    require(phase in EXITS, 'invalid interruption phase')
    witness = seal(path, lambda: grant, row, position, lifecycle)
    record = dict(purpose=CHECKPOINT, receipt=witness.expected, public=witness.public,
                  identity=digest(witness.original))
    sys.stdout.write(digest(record))
    sys.stdout.flush()
    if phase == 'after_checkpoint':
        save(checkpoint(path), record)
    os._exit(EXITS[phase])


def resume(path, pin):
    """Reconstruct verification inputs only. The receipt still needs a live grant."""
    mark = checkpoint(path)
    before = versions(path, mark)
    raw = read_file(mark, 1024)
    record = json.loads(raw, object_pairs_hook=unique_keys)
    require(type(record) is dict and set(record) == {'purpose','receipt','public','identity'}
            and record['purpose'] == CHECKPOINT and raw == canonical(record).encode()
            and digest(record) == pin and all(type(record[k]) is str and
                re.fullmatch('[0-9a-f]{64}',record[k]) for k in ('public','receipt','identity')),
            'untrusted OpenCTI checkpoint')
    original = versions(path)
    require(digest(original) == record['identity'] and before == versions(path, mark),
            'changed OpenCTI handoff')
    return Witness(path, record['receipt'], record['public'], original)


def interrupt(path, authorized, row, position, lifecycle, phase):
    """Exercise both writer exits against a previously authorized GraphQL result."""
    require(phase in EXITS, 'invalid interruption phase')
    grant = authorized()
    generation, (index, uid, *revision) = position
    require(index == CTI_INDEX and uid == row['id'], 'wrong OpenCTI document')
    expected = body(grant, row, generation, revision, lifecycle)
    request = dict(path=str(path), grant=grant, row=row, position=position,
                   lifecycle=lifecycle, phase=phase)
    child = subprocess.run([sys.executable, '-m', 'scripts.cti_receipt', '--interrupt'],
                           cwd=BASE, input=canonical(request).encode(), capture_output=True, timeout=15)
    require(child.returncode == EXITS[phase] and re.fullmatch(b'[0-9a-f]{64}', child.stdout),
            'unexpected OpenCTI signer exit')
    pin = child.stdout.decode('ascii')
    current = authorized()
    require(binding(current,row) == expected['binding'], 'OpenCTI signer grant changed')
    if phase == 'before_checkpoint':
        # Absence of the receipt itself is a setup failure, not a successful refusal.
        versions(path)
        require(not os.path.lexists(checkpoint(path)), 'unexpected OpenCTI checkpoint')
        try:
            resume(path, pin)
        except FileNotFoundError:
            versions(path)
            return None, child.returncode
        raise RuntimeError('accepted incomplete OpenCTI handoff')
    witness = resume(path, pin)
    doc = reopen(path, witness.public, witness.expected, current, row, digest(witness.original))
    require(doc['body'] == expected, 'OpenCTI signer changed projection')
    return pin, child.returncode


if __name__ == '__main__':
    try:
        raw = sys.stdin.buffer.read(8193)
        require(len(raw) <= 8192, 'oversized request')
        request = json.loads(raw, object_pairs_hook=unique_keys)
        if sys.argv[1:] == ['--interrupt']:
            _write(**request)
        require(len(sys.argv) == 1, 'unexpected arguments')
        receipt = reopen(**request)
    except (InvalidSignature, KeyError, TypeError, OSError, RuntimeError, ValueError, OverflowError):
        raise SystemExit(1) from None
    sys.stdout.write(canonical(receipt))
