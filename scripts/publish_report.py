"""Publish one already signed synthetic report to the next local relay slot."""
import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import ssl

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import httpx

from cyberengine.relay import grant, read_file
from cyberengine.store import digest, now
from scripts.signed_queue import (GENESIS, POLICIES, SUPPORTED, check, connect,
                                  cursor, private, verified_packet)

LIMIT = 4194304


def existing(path, limit):
    try:
        return read_file(path, limit)
    except FileNotFoundError:
        return None


def install(directory, name, content, authorize):
    """Linux no-replace publication. A crash leaves no named partial file."""
    with os.fdopen(os.open('.', os.O_WRONLY | os.O_TMPFILE, 0o600,
                           dir_fd=directory), 'wb') as staged:
        staged.write(content)
        staged.flush()
        os.fsync(staged.fileno())
        authorize()
        os.link('/proc/self/fd/'+str(staged.fileno()), name, dst_dir_fd=directory,
                follow_symlinks=True)
        os.fsync(directory)


def publish(client, binding, token, pin, inbox, state, packet, signature, expected):
    tenant, _, control, _ = binding
    check(tenant in ('harbor', 'summit'))
    grant(client, binding, token)
    public = read_file(pin, 32)
    key = Ed25519PublicKey.from_public_bytes(public)
    scope = digest([binding, public.hex(), POLICIES[control]])
    private(inbox)
    check(inbox.resolve() != state.resolve())
    for source in (packet, signature):
        check(source.parent.resolve() not in (inbox.resolve(), state.resolve()))

    # Serialize against the relay's reservation as well as other publishers.
    with closing(connect(state)) as db, db:
        db.execute('BEGIN IMMEDIATE')
        last = cursor(db)
        check(not last or last[1] == scope)
        pending = last is not None and last[6] is None
        if pending:
            seq, previous = last[0], last[2]
        else:
            seq, previous = (last[0]+1, last[3]) if last else (1, GENESIS)
        check(1 <= seq <= 99999999)
        directory = os.open(inbox, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            def authorize():
                grant(client, binding, token)
                check(read_file(pin, 32) == public)
                private(inbox)
                check(os.path.samestat(os.fstat(directory), inbox.lstat()))

            authorize()
            marker = existing(inbox/'.scope', 64)
            check(marker is None or marker == scope.encode())
            raw = read_file(packet, LIMIT)
            check(sha256(raw).hexdigest() == expected)
            signed = read_file(signature, 64)
            observation, fingerprint = verified_packet(binding, key, seq, previous, raw, signed)
            stamp = observation['observed_at']
            check(now()-604800 <= stamp <= now())
            if pending:
                check(last[:6] == (seq, scope, previous, fingerprint, digest(observation), stamp))
            else:
                check(not last or stamp > last[5])
            sig_name, name = f'{seq:08d}.sig', f'{seq:08d}.json'
            old_sig = existing(inbox/sig_name, 64)
            old = existing(inbox/name, LIMIT)
            check(old_sig is None or old_sig == signed)
            check(old is None or (old == raw and old_sig == signed))
            if marker is None:
                check(old_sig is None and old is None)
                install(directory, '.scope', scope.encode(), authorize)
            if old_sig is None:
                install(directory, sig_name, signed, authorize)
            if old is None:
                # Persist even a recovered signature before making JSON visible.
                os.fsync(directory)
                check(read_file(inbox/sig_name, 64) == signed)
                install(directory, name, raw, authorize)
            else:
                authorize()
                os.fsync(directory)
            check(read_file(inbox/name, LIMIT) == raw and read_file(inbox/sig_name, 64) == signed)
            return dict(sequence=seq, state='staged' if old is None else 'unchanged')
        finally:
            os.close(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tenant', choices=('harbor', 'summit'))
    parser.add_argument('enrollment')
    parser.add_argument('control', choices=sorted(SUPPORTED))
    parser.add_argument('asset')
    for name in ('token', 'pin', 'inbox', 'state', 'packet', 'signature'):
        parser.add_argument(name, type=Path)
    parser.add_argument('--ca', type=Path, required=True)
    parser.add_argument('--port', type=int, default=8443)
    parser.add_argument('--expected', required=True)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or os.geteuid() == 0:
        parser.error('Use an unprivileged account and a valid loopback port')
    binding = args.tenant, args.enrollment, args.control, args.asset
    try:
        with httpx.Client(base_url=f'https://127.0.0.1:{args.port}',
                          verify=ssl.create_default_context(cafile=str(args.ca)),
                          trust_env=False, follow_redirects=False, timeout=5) as client:
            result = publish(client, binding, args.token, args.pin, args.inbox, args.state,
                             args.packet, args.signature, args.expected)
    except (InvalidSignature, httpx.HTTPError, sqlite3.Error, OSError, ValueError,
            KeyError, TypeError, RecursionError, AttributeError, OverflowError):
        parser.exit(2, 'Publication stopped. Preserve the signed inputs, inbox and journal.\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    os.umask(0o077)
    main()
