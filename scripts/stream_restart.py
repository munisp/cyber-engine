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
from cyberengine.private_files import read_file, versions
from cyberengine.store import canonical, digest
from legacy.defense import unique_keys

PURPOSE = 'cyber-engine/inventory-handoff/v1'
TENANTS = ('harbor', 'summit')
REFUSALS = ('stale', 'reviewer')


def purpose(role):
    require(role in ('standby', *REFUSALS))
    return PURPOSE if role == 'standby' else PURPOSE + '/' + role


def handoff_path(folder, role):
    require(role in ('standby', *REFUSALS))
    return folder/('handoff.json' if role == 'standby' else role + '.json')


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


def publish(folder, body, signer, role='standby'):
    from scripts.anchor import save
    packet = dict(body=body, signature=signer.sign(canonical(body).encode()).hex())
    return save(handoff_path(folder, role), packet)


def verify(folder, pin, public, challenge, config, role='standby'):
    """Both the digest and signer pin arrive via the private parent pipe."""
    require(hex_string(challenge) and hex_string(pin) and hex_string(public)
            and hex_string(folder.name, 32) and not folder.is_symlink())
    raw = read_file(handoff_path(folder, role), 4096)
    packet = json.loads(raw, object_pairs_hook=unique_keys)
    require(type(packet) is dict and set(packet) == {'body', 'signature'}
            and raw == canonical(packet).encode() and digest(packet) == pin
            and hex_string(packet['signature'], 128))
    body = packet['body']
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(
        bytes.fromhex(packet['signature']), canonical(body).encode())
    require(type(body) is dict and set(body) == {
        'purpose', 'challenge', 'config', 'folder', 'port', 'batches', 'checkpoints', 'senders'})
    require(body['purpose'] == purpose(role) and body['challenge'] == challenge
            and body['folder'] == folder.name and body['config'] == digest(config)
            and config.get('require_restart_checkpoints') is True
            and set(config['tenants']) == set(TENANTS)
            and type(body['port']) is int and 1024 <= body['port'] <= 65535
            and type(body['batches']) is int and body['batches'] in (66, 133))
    if role != 'standby':
        require(body['batches'] == 133)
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


def handoff_revision(path, folder, role):
    files = [folder/(tenant+ext) for tenant in TENANTS for ext in ('.pub', '.receipt')]
    return digest(versions(path, handoff_path(folder, role), *files))


def check_publication(proofs, published):
    ordered = tuple(sorted(proofs, key=lambda item:item[0]))
    require((ordered, versions(*(p for _, key, receipt, _ in ordered
                                 for p in (key, receipt)))) == published)


def prepare(lab, role='standby'):
    from scripts.lab import BASE
    require(role in ('standby', *REFUSALS) and 'engine' in lab.jobs and role not in lab.jobs)
    start = time.monotonic_ns()
    with (lab.root/(role+'.log')).open('wb') as log:
        lab.jobs[role] = subprocess.Popen(
            [sys.executable, '-m', 'scripts.stream_restart', role], cwd=lab.root,
            env=lab.env | dict(PYTHONPATH=str(BASE)), stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=log, start_new_session=True)
    return start


def prepared(lab, started, origin, role='standby'):
    """Refuse a late import before stopping the current process."""
    proc = lab.jobs[role]
    require(proc.poll() is None and select.select([proc.stdout], [], [], 0)[0])
    # One short atomic write. Do not block on an unterminated line or let
    # buffered reads consume bytes belonging to the listener notification.
    frame = os.read(proc.stdout.fileno(), 128)
    if role != 'standby':
        proc.stdout.close()
    require(re.fullmatch(rb'[0-9]{1,20} [0-9a-f]{64}\n', frame))
    ready, challenge = frame.decode().split()
    ready = int(ready)
    require(origin <= started < ready <= time.monotonic_ns() and hex_string(challenge))
    return challenge, [(n-origin)//1000 for n in (started, ready)]


def dispatch(lab, proofs, signer, challenge, count, boundaries, role):
    """Release one prepared interpreter only after the previous API has drained."""
    from scripts.lab import address
    require('engine' not in lab.jobs and len(proofs) == 2 and {p[0] for p in proofs} == set(TENANTS))
    folder = proofs[0][2].parent
    require(folder.parent == lab.root and not folder.is_symlink() and hex_string(folder.name, 32))
    require(all(pub == folder/(t+'.pub') and path == folder/(t+'.receipt')
                for t, pub, path, _ in proofs))
    require(lab.cfg.get('require_restart_checkpoints') is True)
    config = lab.cfg | dict(checkpoint_reviewers=lab.review_policy)
    if role == 'standby':
        lab.path.write_text(canonical(config))
    else:
        # The reviewer trial changes only Harbor's reviewer key. Never
        # overwrite that temporary policy with the trusted policy.
        actual = document(lab.path, 1_048_576)
        if role == 'reviewer':
            trusted = config['checkpoint_reviewers']
            changed = actual['checkpoint_reviewers']['harbor']['reviewer']
            require(hex_string(changed) and changed != trusted['harbor']['reviewer'])
            config = config | dict(checkpoint_reviewers=trusted | dict(
                harbor=trusted['harbor'] | dict(reviewer=changed)))
        require(canonical(actual) == canonical(config))
    endpoint = address()
    body = dict(purpose=purpose(role), challenge=challenge, port=int(endpoint.split(':')[1]),
                folder=folder.name, config=digest(config), batches=count,
                senders=boundary_refs(boundaries, count),
                checkpoints={t: pin for t, _, _, pin in proofs})
    pin = publish(folder, body, signer, role)
    public = signer.public_key().public_bytes_raw().hex()

    revision = handoff_revision(lab.path, folder, role)

    def confirm(current):
        require(handoff_revision(lab.path, folder, role) == revision)
        check_publication(proofs, lab.last_proofs)
        cfg = document(lab.path, 1_048_576)
        saved = verify(folder, pin, public, challenge, cfg, role)
        require(saved == body and saved['senders'] == boundary_refs(current, count))
        proof_files(folder, saved, cfg)
        require(handoff_revision(lab.path, folder, role) == revision)

    confirm(boundaries)
    proc = lab.jobs[role]
    require(proc.poll() is None)
    if role == 'standby':
        require(not select.select([proc.stdout], [], [], 0)[0])
    with proc.stdin:
        proc.stdin.write(canonical([folder.name, pin, public, revision]).encode())
    return endpoint, confirm, pin


def reject(lab, proofs, signer, challenge, boundaries, role):
    require(role in REFUSALS)
    _, confirm, _ = dispatch(lab, proofs, signer, challenge, 133, boundaries, role)
    code = lab.jobs[role].wait(timeout=45)
    del lab.jobs[role]
    # Protocol errors and unrelated audit failures are not evidence.
    reason = {'stale': 'audit_tail', 'reviewer': 'signature'}[role]
    marker = (reason + ' confirmed\nRestart blocked by audit checkpoint.\n').encode()
    require(code == 3 and (lab.root/(role+'.log')).read_bytes().endswith(marker))
    confirm(boundaries)
    return code, reason


def listener_frame(pin, pid):
    # The signed packet already binds the challenge, endpoint, sender
    # boundaries and both checkpoint pins. Keep its digest private.
    require(hex_string(pin) and type(pid) is int and pid > 0)
    return digest([PURPOSE, 'listening', pin, pid]).encode('ascii')


def await_listener(pipe, pin, pid, timeout=90):
    """Accept exactly one matching notification and EOF within one budget."""
    expected = listener_frame(pin, pid)
    end = time.monotonic() + timeout
    frame = bytearray()
    with pipe:
        while True:
            remaining = end - time.monotonic()
            require(remaining > 0 and select.select([pipe], [], [], remaining)[0])
            chunk = os.read(pipe.fileno(), len(expected) + 1 - len(frame))
            if not chunk:
                require(frame == expected)
                return time.monotonic_ns()
            frame.extend(chunk)
            require(expected.startswith(frame))


def health_count(raw):
    data = json.loads(raw, object_pairs_hook=unique_keys)
    require(canonical(data) == canonical(dict(mode='isolated', status='running',
                                             checkpoint_tenants=len(TENANTS))))
    return data['checkpoint_tenants']


def activate(lab, proofs, signer, challenge, count, boundaries):
    endpoint, confirm, pin = dispatch(lab, proofs, signer, challenge, count, boundaries, 'standby')
    dispatched = time.monotonic_ns()
    os.replace(lab.root/'standby.log', lab.root/'engine.log')
    lab.jobs['engine'] = lab.jobs.pop('standby')
    lab.api = 'https://' + endpoint
    proc = lab.jobs['engine']
    notified = await_listener(proc.stdout, pin, proc.pid)
    require(proc.poll() is None)
    confirm(boundaries)
    rechecked = time.monotonic_ns()
    response = lab.client.get(lab.api+'/healthz')
    require(response.status_code == 200 and proc.poll() is None)
    return health_count(response.content), confirm, (dispatched, notified, rechecked)


def confirm_refusal(role, path, proofs):
    from cryptography.exceptions import InvalidSignature
    from cyberengine.checkpoints import RestartDenied, screen_restart
    from cyberengine.store import load
    try:
        screen_restart(load(path), proofs)
    except RestartDenied as exc:
        cause = exc.__cause__
        if role == 'stale':
            require(isinstance(cause, RestartDenied) and str(cause) == 'audit tail differs from checkpoint')
            return 'audit_tail'
        require(role == 'reviewer' and isinstance(cause, InvalidSignature))
        return 'signature'
    raise ValueError('unexpected restart clearance')


def child(role='standby'):
    os.umask(0o077)
    # Import code only. Do not load state, start workers or bind any listener.
    require(role in ('standby', *REFUSALS))
    from cyberengine import stage, checkpoints
    if role == 'standby':
        from cyberengine import api
        import uvicorn
    challenge = secrets.token_hex(32)
    notification = os.dup(sys.stdout.fileno()) if role == 'standby' else None
    frame = f'{time.monotonic_ns()} {challenge}\n'.encode('ascii')
    require(os.write(sys.stdout.fileno(), frame) == len(frame))
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
    if not select.select([sys.stdin], [], [], 90)[0]:
        raise SystemExit(3)
    try:
        raw = sys.stdin.buffer.read(256)
        values = json.loads(raw)
        require(type(values) is list and len(values) == 4 and raw == canonical(values).encode())
        name, pin, public, revision = values
        require(hex_string(name, 32))
        folder = Path.cwd()/name
        path = Path.cwd()/'engine/config.json'
        require(hex_string(revision) and handoff_revision(path, folder, role) == revision)
        config = document(path, 1_048_576)
        body = verify(folder, pin, public, challenge, config, role)
        proofs = proof_files(folder, body, config)
        require(handoff_revision(path, folder, role) == revision)
        if role in REFUSALS:
            reason = confirm_refusal(role, path, proofs)
            require(handoff_revision(path, folder, role) == revision)
            print(reason + ' confirmed', file=sys.stderr, flush=True)
    except Exception:
        raise SystemExit(3) from None
    def listening():
        require(handoff_revision(path, folder, role) == revision)
        with os.fdopen(notification, 'wb') as pipe:
            pipe.write(listener_frame(pin, os.getpid()))

    stage.serve(path, body['port'], checkpoints=proofs,
                on_listening=listening if role == 'standby' else None)


if __name__ == '__main__':
    child(*sys.argv[1:])
