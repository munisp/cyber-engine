"""Resume only an offline review of closed synthetic Velero audit files."""
import json
import os
from pathlib import Path
import subprocess
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cyberengine.private_files import read_file, versions
from cyberengine.store import canonical, digest
from legacy.defense import unique_keys
from scripts.anchor import save
from scripts.lab import BASE, require
from scripts.restore_pins import scope


PURPOSE = 'cyber-engine/velero-review-handoff/v1'
INTERRUPTED = 86


class ChangedReceipt(RuntimeError):
    pass


def receipt(root):
    return root/'reader-review.receipt'


def reconcile(root, binding, packet):
    from scripts.restore_archive import review
    body = packet['reader_checkpoint']
    require(body['scope'] == binding, 'wrong review grant')
    require(set(packet) == {'reader_checkpoint','signature'}, 'unexpected checkpoint fields')
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(body['key']))
    public.verify(bytes.fromhex(packet['signature']), canonical(body).encode())
    result = review(root, binding, public, body['head'])
    expected = dict(purpose=PURPOSE, key=public.public_bytes_raw().hex(), scope=binding,
                    head=body['head'], result=digest(result))
    require(canonical(body) == canonical(expected), 'inconsistent audit checkpoint')
    return result


def recover(root, binding, pin):
    path = receipt(root)
    before = versions(path)
    if digest(before) != pin['revision']:
        raise ChangedReceipt
    raw = read_file(path,4096)
    packet = json.loads(raw, object_pairs_hook=unique_keys)
    require(raw == canonical(packet).encode() and digest(packet) == pin['digest'],
            'unconfirmed checkpoint')
    result = reconcile(root, binding, packet)
    if versions(path) != before:
        raise ChangedReceipt
    return result


def worker(root, binding, *, packet=None, pin=None, replaced=False):
    request = dict(root=str(root), binding=binding, packet=packet, pin=pin)
    child = subprocess.run([sys.executable,'-m','scripts.restore_recovery'], cwd=BASE,
                           input=canonical(request).encode(), capture_output=True, timeout=30,
                           env={'PYTHONNOUSERSITE':'1','PYTHONDONTWRITEBYTECODE':'1'})
    if replaced:
        require(child.returncode == 5 and not child.stdout, 'unconfirmed replacement refusal')
        return
    if packet is not None:
        require(child.returncode == INTERRUPTED, 'unconfirmed reviewer interruption')
        # Only the file revision crosses the witness channel before abrupt exit.
        # The expected content digest is fixed by the supervisor before launch.
        require(child.stdout == digest(versions(receipt(root))).encode(), 'revision mismatch')
        return child.stdout.decode()
    require(child.returncode == 0, 'review unavailable')
    return json.loads(child.stdout, object_pairs_hook=unique_keys)


def binding_for(grant, source):
    return digest([scope(grant, ns, source) for ns in ('default','control')])


def replacement_drill(root, authorized, source, pin, expected):
    binding = binding_for(authorized(), source)
    result = worker(root, binding, pin=pin)
    require(binding_for(authorized(), source) == binding and digest(result) == expected,
            'unconfirmed recovered review')
    path = receipt(root)
    require(digest(versions(path)) == pin['revision'], 'changed before replacement')
    # Substitute an identical, newly created file only in the disposable lab.
    copy = root/'copy-review.receipt'
    original = read_file(path,4096)
    require(save(copy, json.loads(original, object_pairs_hook=unique_keys)) == pin['digest'],
            'wrong replacement bytes')
    require(binding_for(authorized(), source) == binding, 'grant changed before refusal')
    replacement = versions(copy)
    require(digest(versions(path)) == pin['revision'], 'receipt changed before substitution')
    copy.replace(path)
    substituted = versions(path)
    require(substituted[1][0][:2] == replacement[1][0][:2] and
            digest(substituted) != pin['revision'] and
            read_file(path,4096) == original,
            'unconfirmed substitute')
    worker(root, binding, pin=pin, replaced=True)
    require(binding_for(authorized(), source) == binding, 'grant changed after refusal')
    require(versions(path) == substituted, 'substitute changed during refusal')
    return dict(publisher_exit=INTERRUPTED, recovered_boots=result['boots'],
                matched_pairs=result['matched_pairs'], replacement_rejected=True,
                independent_custody=False, resume_authorized=False)


if __name__ == '__main__':
    try:
        raw = sys.stdin.buffer.read(8193)
        require(len(raw) <= 8192, 'oversize review request')
        args = json.loads(raw, object_pairs_hook=unique_keys)
        root, binding = Path(args['root']), args['binding']
        packet, pin = args['packet'], args['pin']
        require((packet is None) != (pin is None), 'ambiguous operation')
        if packet is not None:
            reconcile(root, binding, packet)
            path = receipt(root)
            save(path, packet)
            original = versions(path)
            require(read_file(path,4096) == canonical(packet).encode() and versions(path) == original,
                    'publication changed')
            sys.stdout.buffer.write(digest(original).encode())
            sys.stdout.buffer.flush()
            os._exit(INTERRUPTED)
        sys.stdout.write(canonical(recover(root, binding, pin)))
    except ChangedReceipt:
        raise SystemExit(5) from None
    except (InvalidSignature, KeyError, OSError, RuntimeError, TypeError, ValueError, RecursionError):
        raise SystemExit(1) from None
