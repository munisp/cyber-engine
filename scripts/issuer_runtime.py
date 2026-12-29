"""Prepare a realm-free local Keycloak image and check each disposable copy."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import time

RELEASE = '26.4.7'
VERSION = 'keycloak-' + RELEASE
ARCHIVE = 'keycloak-quarkus-dist-' + RELEASE + '.zip'
RECEIPT = 'issuer-build.json'
JVM = '-XX:TieredStopAtLevel=1'
HEAP = '-Xms128m -Xmx512m -XX:ActiveProcessorCount=3'


def distribution():
    lock = Path(__file__).resolve().parents[1] / 'ops/services.lock.json'
    row, = [r for r in json.loads(lock.read_bytes()) if r['url'].endswith('/' + ARCHIVE)]
    return row['sha256']


def _check_root(root):
    info = root.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or not os.geteuid()):
        raise ValueError('private staging root required')


def fingerprint(folder):
    """Include names, modes and bytes. No links, runtime database or imported identities."""
    if folder.is_symlink() or not folder.is_dir() or os.path.lexists(folder/'data'):
        raise ValueError('expected an unused issuer image')
    rows = []
    for path in sorted(folder.rglob('*')):
        info = path.lstat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError('unexpected issuer file permissions')
        if stat.S_ISDIR(info.st_mode):
            value = None
        elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            with path.open('rb') as stream:
                value = hashlib.file_digest(stream, 'sha256').hexdigest()
        else:
            raise ValueError('invalid issuer file')
        rows.append((path.relative_to(folder).as_posix(), info.st_mode, value))
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest()


def prepare(root, source):
    """Called only after the locked distribution has passed the download checksum."""
    _check_root(root)
    folder = root / VERSION
    if source != distribution() or os.path.lexists(root/RECEIPT):
        raise ValueError('invalid issuer build source')
    fingerprint(folder)
    env = {k: os.environ[k] for k in ('PATH', 'JAVA_HOME') if k in os.environ}
    with tempfile.TemporaryDirectory(dir=root) as scratch:
        env.update(HOME=scratch, TMPDIR=scratch, LANG='C.UTF-8', JAVA_OPTS_APPEND=JVM,
                   JAVA_OPTS_KC_HEAP=HEAP)
        start = time.monotonic_ns()
        subprocess.run([folder/'bin/kc.sh', 'build', '--db=dev-file'], check=True,
                       cwd=folder, env=env, timeout=240, stdin=subprocess.DEVNULL)
        elapsed = (time.monotonic_ns() - start) // 1_000_000
    receipt = dict(source=source, image=fingerprint(folder), build_ms=elapsed)
    with (root/RECEIPT).open('x') as stream:
        json.dump(receipt, stream, sort_keys=True)


def clone(root, target):
    from cyberengine.private_files import read_file
    from legacy.defense import unique_keys

    _check_root(root)
    raw = read_file(root/RECEIPT, 1024)
    receipt = json.loads(raw, object_pairs_hook=unique_keys)
    if (type(receipt) is not dict or set(receipt) != {'source','image','build_ms'}
            or receipt['source'] != distribution() or type(receipt['build_ms']) is not int
            or not 0 < receipt['build_ms'] <= 240_000):
        raise ValueError('issuer build receipt mismatch')
    # Copy symlinks as links so the independent check rejects them without following them.
    folder = root / VERSION
    if folder.is_symlink() or receipt['image'] != fingerprint(folder):
        raise ValueError('issuer build changed')
    shutil.copytree(folder, target, symlinks=True)
    if fingerprint(target) != receipt['image'] or read_file(root/RECEIPT, 1024) != raw:
        raise ValueError('issuer copy changed')
    return receipt['build_ms']
