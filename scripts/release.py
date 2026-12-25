"""Sign and verify staging releases. Signing keys remain with the caller."""
import os, subprocess, hashlib, json, zipfile, sys, tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

def contents(root):
    tracked = subprocess.check_output(['git', 'ls-files', '-z'], cwd=root).decode().split('\x00')
    if not tracked[0]:
        raise ValueError('no tracked source')
    files = {}
    for k in sorted(filter(bool,tracked)):
        p = root / k
        if p.is_symlink() or p.suffix in {'.pem', '.key', '.token', '.db', '.backup', '.jwt'} or (not p.is_file()):
            raise ValueError('invalid source entry')
        data = p.read_bytes()
        if b'-----BEGIN ' + b'PRIVATE KEY-----' in data:
            raise ValueError('private material')
        files[k] = data
    return files

def build(files, out, key):
    if not files:
        raise ValueError('empty release')
    with zipfile.ZipFile(out,'x',zipfile.ZIP_DEFLATED) as z:
        for name,data in sorted(files.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.external_attr = 33188 << 16
            z.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
    return key.sign(out.read_bytes())

def verify(path, signature, public_key):
    data = path.read_bytes()
    public_key.verify(signature, data)
    with zipfile.ZipFile(path) as archive:
        if archive.testzip() is not None:
            raise ValueError('CRC mismatch')
    return hashlib.sha256(data).hexdigest()

def activate(directory, path, signature, public_key):
    # Local immutable archive installed by digest. No package execution.
    sha = verify(path, signature, public_key)
    artifact = directory / (sha + '.zip')
    if not artifact.exists():
        with artifact.open('xb') as f:
            f.write(path.read_bytes())
    if verify(artifact, signature, public_key) != sha:
        raise ValueError('artifact changed')
    with tempfile.NamedTemporaryFile(dir=directory,delete=False) as f:
        f.write(sha.encode())
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, directory / 'active')
    return sha

if __name__=='__main__':
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument('command', choices=['stage', 'verify'])
    p.add_argument('archive', type=Path)
    args = p.parse_args()
    archive = args.archive
    sig = archive.with_suffix('.sig')
    pub = archive.with_suffix('.pub')
    if args.command=='stage':
        if any((f.exists() for f in [sig, pub, archive])):
            p.error('choose fresh paths')
        k = Ed25519PrivateKey.generate()
        from scripts.preflight import inspect
        files = contents(Path.cwd())
        inspect(files)
        signature = build(files,archive,k)
        sig.write_bytes(signature)
        pub.write_bytes(k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    print(verify(archive, sig.read_bytes(), Ed25519PublicKey.from_public_bytes(pub.read_bytes())))
