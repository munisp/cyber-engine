"""One-shot synthetic SCA signer. Only the pre-publication digest returns over stdout."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from cyberengine.private_files import read_file, versions
from cyberengine.store import canonical, digest
from legacy.defense import unique_keys
from scripts import sca_pins
from scripts.anchor import save
from scripts.lab import BASE, require

PURPOSE='cyber-engine/sca-checkpoint/v1'
EXITS={'before_receipt':73,'after_receipt':74}


class CheckpointChanged(RuntimeError):
    pass


def checkpoint(path):
    directory=path.parent/'witness'
    require(path.name in ('sca.receipt','unfinished.receipt') and directory.is_dir()
            and not directory.is_symlink() and directory.stat().st_uid==os.geteuid()
            and not directory.stat().st_mode & 0o077,'private SCA witness directory required')
    return directory/path.name


def _roles(path):
    return tuple(path.parent/(name+'.pem') for name in sca_pins.IDENTITIES)


def _publication(path):
    witness=checkpoint(path)
    if path.name=='unfinished.receipt':
        require(not os.path.lexists(path),'unexpected SCA publication')
        return versions(witness,*_roles(path))
    return versions(witness,*_roles(path),path)


def _intent(path,mark):
    # Machine-local continuity through the signer exit. Keep inode and
    # certificate metadata private even on the child output pipe.
    return digest(['sca-intent-v1',path.name,mark,versions(checkpoint(path),*_roles(path))])


def _pin(intent,position):
    return digest(['sca-publication-v1',intent,position])


def reference(path,trusted):
    """Trust only the exact checkpoint identified by the supervisor."""
    position=_publication(path)
    raw=read_file(checkpoint(path),2048)
    record=json.loads(raw,object_pairs_hook=unique_keys)
    require(type(record) is dict and set(record)=={'purpose','receipt','verification_key'}
            and record['purpose']==PURPOSE and raw==canonical(record).encode()
            and all(type(v) is str and re.fullmatch('[0-9a-f]{64}',v)
                for v in (record['receipt'],record['verification_key'])),'SCA checkpoint changed')
    if _pin(_intent(path,digest(record)),position)!=trusted or _publication(path)!=position:
        raise CheckpointChanged('untrusted SCA checkpoint')
    return record['receipt'],Ed25519PublicKey.from_public_bytes(bytes.fromhex(record['verification_key']))


class Recovery:
    """One supervisor's local continuity check, from publication through close."""

    def __init__(self,path,trusted):
        self.path=path
        self.trusted=trusted
        require(path.name=='sca.receipt','unfinished SCA publication')
        self.original=_publication(path)
        reference(path,trusted)
        self._check()

    def _check(self):
        if _publication(self.path)!=self.original:
            raise CheckpointChanged('SCA recovery inputs replaced')

    def restart(self,authorized,projection):
        self._check()
        expected,public=reference(self.path,self.trusted)
        position=sca_pins.restart(self.path,expected,public,authorized,projection)
        self._check()
        return position

    def confirm(self,authorized,projection):
        self._check()
        expected,public=reference(self.path,self.trusted)
        sca_pins.reopen(self.path,expected,public,authorized(),
                        sca_pins.identities(self.path.parent),projection)
        self._check()


def _write_and_exit(path,grant,projection,generation,revision,phase):
    require(phase in EXITS,'invalid interruption')
    roles=versions(*_roles(path))
    signer=Ed25519PrivateKey.generate()
    doc=sca_pins.signed(signer,grant,sca_pins.identities(path.parent),projection,generation,revision)
    public=signer.public_key().public_bytes_raw().hex()
    # No replacement on retry. An interrupted attempt stays separate from
    # later attempts even if the provider still returns an identical row.
    mark=save(checkpoint(path),dict(purpose=PURPOSE,receipt=digest(doc),verification_key=public))
    # Send intent before either exit. No completion signal follows the write.
    intent=_intent(path,mark)
    require(versions(*_roles(path))==roles,'SCA signing inputs changed')
    sys.stdout.write(intent)
    sys.stdout.flush()
    if phase=='after_receipt':
        save(path,doc)
    os._exit(EXITS[phase])


def interrupt(path,authorized,projection,generation,revision,phase):
    require(phase in EXITS,'invalid interruption')
    require((phase=='after_receipt')==(path.name=='sca.receipt'),'wrong SCA publication phase')
    checkpoint(path)
    roles=versions(*_roles(path))
    grant=authorized()
    scope=sca_pins.binding(grant,sca_pins.identities(path.parent),projection)
    original=sca_pins.body(scope,generation,list(revision))
    require(versions(*_roles(path))==roles,'SCA writer scope changed')
    params=dict(path=str(path),grant=grant,projection=projection,generation=generation,
                revision=list(revision),phase=phase)
    child=subprocess.run([sys.executable,'-m','scripts.sca_writer'],cwd=BASE,
                         input=canonical(params).encode(),capture_output=True,timeout=15)
    require(child.returncode==EXITS[phase] and re.fullmatch(b'[a-f0-9]{64}',child.stdout),
            'unexpected SCA writer exit')
    # Pin the receipt on first observation after loss, before any further
    # grant callbacks. Never derive a new baseline when reopening the pair.
    trusted=_pin(child.stdout.decode('ascii'),_publication(path))
    expected,public=reference(path,trusted)
    current=authorized()
    certs=sca_pins.identities(path.parent)
    require(sca_pins.binding(current,certificates=certs,projection=projection)==scope,
            'SCA writer scope changed')
    try:
        doc=sca_pins.reopen(path,expected,public,current,certs,projection)
    except FileNotFoundError:
        if phase!='before_receipt':
            raise
    else:
        require(phase=='after_receipt' and doc['body']==original,'unexpected SCA publication')
    require(versions(*_roles(path))==roles,'SCA writer scope changed')
    reference(path,trusted)
    return trusted,child.returncode


if __name__=='__main__':
    os.umask(0o077)
    try:
        params=json.loads(sys.stdin.buffer.read(8192),object_pairs_hook=unique_keys)
        params['path']=Path(params['path'])
        _write_and_exit(**params)
    except (KeyError,TypeError,OSError,RuntimeError,ValueError):
        raise SystemExit(1) from None
