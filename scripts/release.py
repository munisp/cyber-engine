"""Sign and verify staging releases. Signing keys remain with the caller."""
import io, os, subprocess, hashlib, json, zipfile, sys, tempfile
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

def verify(path, signature, public_key, expected=None):
    data = path.read_bytes()
    public_key.verify(signature, data)
    # Inspect the same bytes that were signed. A replacement path cannot alter the check.
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        if expected is not None:
            if archive.namelist()!=sorted(expected):
                raise ValueError('archive paths differ from reviewed tree')
            for entry in archive.infolist():
                blob=expected[entry.filename]
                if (entry.external_attr >> 16 != 0o100644 or entry.file_size!=len(blob)
                        or archive.read(entry)!=blob):
                    raise ValueError('archive differs from reviewed tree')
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
    p.add_argument('--signing-key',type=Path)
    p.add_argument('--trusted-public-key',type=Path)
    p.add_argument('--expected-sha256')
    args = p.parse_args()
    archive = args.archive
    sig = archive.with_suffix('.sig')
    pub = archive.with_suffix('.pub')
    from cyberengine.relay import read_file
    from scripts.regression_inventory import verify_results
    if args.signing_key and args.signing_key.resolve().is_relative_to(Path.cwd().resolve()):
        p.error('keep the disposable signing key outside the repository')
    if (args.command=='verify' and args.signing_key or
            args.command=='stage' and (args.trusted_public_key or args.expected_sha256)):
        p.error('separate staging and independent verification')
    if args.command=='stage':
        if len({sig,pub,archive})!=3 or any(f.exists() or f.is_symlink() for f in (sig,pub,archive)):
            p.error('choose fresh paths')
        k = (Ed25519PrivateKey.from_private_bytes(read_file(args.signing_key,32))
             if args.signing_key else Ed25519PrivateKey.generate())
        from scripts.preflight import inspect
        files = contents(Path.cwd())
        inspect(files)
        verify_results(files)
        signature = build(files,archive,k)
        with sig.open('xb') as f:
            f.write(signature)
        with pub.open('xb') as f:
            f.write(k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    if bool(args.trusted_public_key)!=bool(args.expected_sha256):
        p.error('use both an independent key and an approved digest')
    if args.trusted_public_key:
        if pub.exists() and args.trusted_public_key.samefile(pub):
            p.error('use an independently provisioned public key')
        from scripts.preflight import inspect
        local=contents(Path.cwd())
        inspect(local)
        verify_results(local)
        trusted=Ed25519PublicKey.from_public_bytes(read_file(args.trusted_public_key,32))
        result=verify(archive,sig.read_bytes(),trusted,local)
        if result!=args.expected_sha256:
            raise ValueError('unexpected artifact digest')
    else:
        result=verify(archive,sig.read_bytes(),Ed25519PublicKey.from_public_bytes(pub.read_bytes()))
    print(result)
