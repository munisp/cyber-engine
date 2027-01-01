"""Private replay of one completed synthetic MISP Core export under its original grant."""
from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import subprocess
import sys

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cyberengine.private_files import read_file
from cyberengine.store import canonical, digest
from legacy.defense import unique_keys
from scripts import misp_receipt
from scripts.misp_receipt import file_identity
from scripts.anchor import save
from scripts.lab import BASE, require

PURPOSE = 'cyber-engine/misp-export/v1'


@dataclass(frozen=True)
class Archive:
    path: Path
    pin: str
    identity: str
    key: bytes = field(repr=False)


def context(witness, grant):
    return canonical([PURPOSE, witness.source, witness.expected, witness.public, grant]).encode()


def check(witness, grant, attr):
    misp_receipt.reopen(witness.path, witness.expected, witness.public, witness.source, grant, attr, witness.identity)


def retain(path, witness, authorized, attr):
    grant = authorized()
    check(witness, grant, attr)
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    encrypted = AESGCM(key).encrypt(nonce, canonical(attr).encode(), context(witness, grant))
    packet = dict(purpose=PURPOSE, nonce=nonce.hex(), ciphertext=encrypted.hex())
    pin = save(path, packet)
    identity = file_identity(path)
    check(witness, authorized(), attr)
    packet_at(path, pin)
    require(file_identity(path) == identity, 'MISP export changed')
    return Archive(path, pin, identity, key)


def packet_at(path, pin):
    raw = read_file(path, 4096)
    packet = json.loads(raw, object_pairs_hook=unique_keys)
    require(type(packet) is dict and set(packet) == {'purpose','nonce','ciphertext'}
            and packet['purpose'] == PURPOSE and canonical(packet).encode() == raw
            and digest(packet) == pin, 'MISP export changed')
    return packet


def decrypt(path, pin, identity, key, receipt, grant):
    require(file_identity(path) == identity, 'MISP export changed')
    witness = misp_receipt.Witness(**(receipt | dict(path=Path(receipt['path']))))
    packet = packet_at(Path(path), pin)
    nonce = bytes.fromhex(packet['nonce'])
    require(len(nonce) == 12 and len(key) == 64, 'invalid MISP export key or nonce')
    raw = AESGCM(bytes.fromhex(key)).decrypt(nonce, bytes.fromhex(packet['ciphertext']),
                                             context(witness, grant))
    attr = json.loads(raw, object_pairs_hook=unique_keys)
    require(canonical(attr).encode() == raw, 'invalid MISP export')
    check(witness, grant, attr)
    require(file_identity(path) == identity, 'MISP export changed')
    return attr


def restore(archive, witness, authorized):
    """Pass private inputs only over stdin. Recheck both files and authority on return."""
    grant = authorized()
    require(file_identity(archive.path) == archive.identity and
            file_identity(witness.path) == witness.identity, 'MISP recovery inputs changed')
    request = dict(path=str(archive.path), pin=archive.pin, identity=archive.identity, key=archive.key.hex(),
                   receipt=asdict(witness) | dict(path=str(witness.path)), grant=grant)
    result = subprocess.run([sys.executable, '-m', 'scripts.misp_export'], cwd=BASE,
                            input=canonical(request).encode(), capture_output=True, timeout=30)
    require(result.returncode == 0, 'MISP export unavailable')
    attr = json.loads(result.stdout, object_pairs_hook=unique_keys)
    check(witness, authorized(), attr)
    packet_at(archive.path, archive.pin)
    require(file_identity(archive.path) == archive.identity and
            file_identity(witness.path) == witness.identity, 'MISP export changed')
    return attr


if __name__ == '__main__':
    try:
        raw = sys.stdin.buffer.read(8193)
        require(len(raw) <= 8192, 'oversized MISP export request')
        answer = decrypt(**json.loads(raw, object_pairs_hook=unique_keys))
    except (InvalidSignature, InvalidTag, KeyError, TypeError, OSError, RuntimeError, ValueError):
        raise SystemExit(1) from None
    sys.stdout.write(canonical(answer))
