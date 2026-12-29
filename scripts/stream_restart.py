"""One-shot replacement for planned API stops in the synthetic inventory lab."""
import json
import os
from pathlib import Path
import re
import secrets
import select
import subprocess
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cyberengine.private_files import read_file
from cyberengine.store import canonical, digest
from legacy.defense import unique_keys

PURPOSE = 'cyber-engine/inventory-handoff/v1'
TENANTS = ('harbor', 'summit')


def require(ok):
    if not ok:
        raise ValueError('invalid inventory restart handoff')


def hex_string(value, size=64):
    return type(value) is str and len(value) == size and re.fullmatch('[a-f0-9]+', value)


def document(path, limit=4096):
    return json.loads(read_file(path, limit), object_pairs_hook=unique_keys)


def boundary_refs(boundaries, count):
    require(type(count) is int and count in (66, 133) and set(boundaries) == set(TENANTS))
    refs = {}
    for tenant, boundary in boundaries.items():
        name, manifest, tip, position, floor, directories, files = boundary
        require(name == tenant and type(position[0]) is int and position[0] == count
                and type(floor) is int and count <= floor <= 200
                and hex_string(manifest) and hex_string(tip) and directories and files)
        refs[tenant] = digest(boundary)
    return refs


def publish(folder, body, signer):
    from scripts.anchor import save
    packet = dict(body=body, signature=signer.sign(canonical(body).encode()).hex())
    return save(folder/'handoff.json', packet)


def verify(folder, pin, public, challenge, config):
    """Both the digest and signer pin arrive via the private parent pipe."""
    require(hex_string(challenge) and hex_string(pin) and hex_string(public)
            and hex_string(folder.name, 32) and not folder.is_symlink())
    raw = read_file(folder/'handoff.json', 4096)
    packet = json.loads(raw, object_pairs_hook=unique_keys)
    require(type(packet) is dict and set(packet) == {'body', 'signature'}
            and raw == canonical(packet).encode() and digest(packet) == pin
            and hex_string(packet['signature'], 128))
    body = packet['body']
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(
        bytes.fromhex(packet['signature']), canonical(body).encode())
    require(type(body) is dict and set(body) == {
        'purpose', 'challenge', 'config', 'folder', 'port', 'batches', 'checkpoints', 'senders'})
    require(body['purpose'] == PURPOSE and body['challenge'] == challenge
            and body['folder'] == folder.name and body['config'] == digest(config)
            and config.get('require_restart_checkpoints') is True
            and set(config['tenants']) == set(TENANTS)
            and type(body['port']) is int and 1024 <= body['port'] <= 65535
            and type(body['batches']) is int and body['batches'] in (66, 133))
    for group in (body['checkpoints'], body['senders']):
        require(type(group) is dict and set(group) == set(TENANTS)
                and all(hex_string(v) for v in group.values()) and len(set(group.values())) == 2)
    return body


def proof_files(folder, body, config):
    """Recheck the pinned receipt and custodian on both sides of the live ledger reads."""
    proofs = []
    for tenant in TENANTS:
        key, receipt = folder/(tenant+'.pub'), folder/(tenant+'.receipt')
        pin = body['checkpoints'][tenant]
        require(read_file(key, 32).hex() == config['checkpoint_reviewers'][tenant]['custodian']
                and digest(document(receipt)) == pin)
        proofs.append((tenant, key, receipt, pin))
    return proofs


def prepare(lab):
    from scripts.lab import BASE
    require('engine' in lab.jobs and 'standby' not in lab.jobs)
    start = time.monotonic_ns()
    with (lab.root/'standby.log').open('wb') as log:
        lab.jobs['standby'] = subprocess.Popen(
            [sys.executable, '-m', 'scripts.stream_restart'], cwd=lab.root,
            env=lab.env | dict(PYTHONPATH=str(BASE)), stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=log, start_new_session=True)
    return start


def prepared(lab, started, origin):
    """Refuse a late import before stopping the current process."""
    proc = lab.jobs['standby']
    require(proc.poll() is None and select.select([proc.stdout], [], [], 0)[0])
    with proc.stdout:
        ready, challenge = proc.stdout.readline(128).decode().split()
    ready = int(ready)
    require(origin <= started < ready <= time.monotonic_ns() and hex_string(challenge))
    return challenge, [(n-origin)//1000 for n in (started, ready)]


def activate(lab, proofs, signer, challenge, count, boundaries):
    """Release one prepared interpreter only after the previous API has drained."""
    from scripts.lab import address
    require('engine' not in lab.jobs and len(proofs) == 2 and {p[0] for p in proofs} == set(TENANTS))
    folder = proofs[0][2].parent
    require(folder.parent == lab.root and not folder.is_symlink() and hex_string(folder.name, 32))
    require(all(pub == folder/(t+'.pub') and path == folder/(t+'.receipt')
                for t, pub, path, _ in proofs))
    require(lab.cfg.get('require_restart_checkpoints') is True)
    config = lab.cfg | dict(checkpoint_reviewers=lab.review_policy)
    lab.path.write_text(canonical(config))
    endpoint = address()
    body = dict(purpose=PURPOSE, challenge=challenge, port=int(endpoint.split(':')[1]),
                folder=folder.name, config=digest(config), batches=count,
                senders=boundary_refs(boundaries, count),
                checkpoints={t: pin for t, _, _, pin in proofs})
    pin = publish(folder, body, signer)
    public = signer.public_key().public_bytes_raw().hex()

    def confirm(current):
        cfg = document(lab.path, 1_048_576)
        saved = verify(folder, pin, public, challenge, cfg)
        require(saved == body and saved['senders'] == boundary_refs(current, count))
        proof_files(folder, saved, cfg)

    confirm(boundaries)
    proc = lab.jobs['standby']
    os.replace(lab.root/'standby.log', lab.root/'engine.log')
    lab.jobs['engine'] = lab.jobs.pop('standby')
    lab.api = 'https://' + endpoint
    with proc.stdin:
        proc.stdin.write(canonical([folder.name, pin, public]).encode())
    lab.ready('engine', lambda: lab.client.get(lab.api+'/healthz').is_success)
    checked = lab.client.get(lab.api+'/healthz').raise_for_status().json()['checkpoint_tenants']
    require(type(checked) is int and checked == len(TENANTS))
    return checked, confirm


def child():
    os.umask(0o077)
    # Import code only. Do not load state, start workers or bind any listener.
    from cyberengine import api, stage
    import uvicorn
    challenge = secrets.token_hex(32)
    print(time.monotonic_ns(), challenge, flush=True)
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
    if not select.select([sys.stdin], [], [], 90)[0]:
        raise SystemExit(3)
    try:
        raw = sys.stdin.buffer.read(256)
        values = json.loads(raw)
        require(type(values) is list and len(values) == 3 and raw == canonical(values).encode())
        name, pin, public = values
        require(hex_string(name, 32))
        folder = Path.cwd()/name
        path = Path.cwd()/'engine/config.json'
        config = document(path, 1_048_576)
        body = verify(folder, pin, public, challenge, config)
        proofs = proof_files(folder, body, config)
    except Exception:
        raise SystemExit(3) from None
    stage.serve(path, body['port'], checkpoints=proofs)


if __name__ == '__main__':
    child()
