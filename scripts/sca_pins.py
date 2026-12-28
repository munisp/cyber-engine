"""Private revision receipt for the isolated Wazuh SCA reader."""
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cyberengine.relay import read_file
from cyberengine.store import canonical, digest, now
from legacy.defense import unique_keys
from scripts import indexer_access as access
from scripts.anchor import save
from scripts.lab import BASE, require

PURPOSE='cyber-engine/sca-revision/v1'
IDENTITIES=('indexer/issuer','indexer/node','harbor','generation_harbor',*access.ROTATED)


class BindingChanged(RuntimeError):
    pass


def identities(root):
    """Bind the ordered reader and observer roles without retaining key material."""
    return [sha256(read_file(root/(name+'.pem'),16384)).hexdigest() for name in IDENTITIES]


def binding(grant,certificates,projection):
    require(type(grant) is dict and set(grant)=={'tenant','bindings','expires','enrollment'}
            and grant['tenant']=='harbor' and grant['bindings']==[['host-configuration','app']]
            and type(grant['expires']) is int and now()<grant['expires'],'inactive SCA grant')
    require(type(certificates) is list and len(certificates)==len(IDENTITIES)
            and all(type(v) is str and re.fullmatch('[0-9a-f]{64}',v)
                    for v in [grant['enrollment'],projection,*certificates])
            and len(set(certificates))==len(IDENTITIES),'invalid SCA identities')
    return digest([PURPOSE,grant,access.index('harbor'),access.SCA_FIELDS,certificates,projection])


def body(scope,generation,revision):
    require(type(generation) is str and re.fullmatch('[A-Za-z0-9_-]{22}',generation)
            and type(revision) is list and len(revision)==5 and revision[:2]==['harbor',access.SCA_ID]
            and all(type(v) is int and v>=limit for v,limit in zip(revision[2:],(1,0,1))),
            'invalid SCA position')
    return dict(purpose=PURPOSE,binding=scope,generation=generation,revision=revision)


def signed(signer,grant,certificates,projection,generation,revision):
    data=body(binding(grant,certificates,projection),generation,list(revision))
    return dict(body=data,signature=signer.sign(canonical(data).encode()).hex())


def seal(path,signer,grant,certificates,projection,generation,revision):
    return save(path,signed(signer,grant,certificates,projection,generation,revision))


def reopen(path,expected,public,grant,certificates,projection):
    scope=binding(grant,certificates,projection)
    raw=read_file(path,4096)
    doc=json.loads(raw,object_pairs_hook=unique_keys)
    require(type(doc) is dict and set(doc)=={'body','signature'} and raw==canonical(doc).encode()
            and digest(doc)==expected,'SCA receipt changed')
    data=doc['body']
    require(type(data) is dict and type(doc['signature']) is str and
            re.fullmatch('[0-9a-f]{128}',doc['signature']),'invalid SCA signature encoding')
    public.verify(bytes.fromhex(doc['signature']),canonical(data).encode())
    if data!=body(scope,data.get('generation'),data.get('revision')):
        raise BindingChanged('SCA receipt binding changed')
    return doc


def restart(path,expected,public,authorized,projection):
    """The verifier gets neither the signing key nor an in-memory revision."""
    grant=authorized()
    certificates=identities(path.parent)
    scope=binding(grant,certificates,projection)
    request=dict(path=str(path),expected=expected,public=public.public_bytes_raw().hex(),
                 grant=grant,certificates=certificates,projection=projection)
    result=subprocess.run([sys.executable,'-m','scripts.sca_pins'],cwd=BASE,
                          input=canonical(request).encode(),capture_output=True,timeout=15)
    require(result.returncode==0,'SCA receipt unavailable')
    doc=json.loads(result.stdout,object_pairs_hook=unique_keys)
    require(digest(doc)==expected,'unexpected SCA verifier response')
    require(binding(authorized(),identities(path.parent),projection)==scope,'SCA scope changed on restart')
    return doc['body']['generation'],tuple(doc['body']['revision'])


if __name__=='__main__':
    try:
        request=json.loads(sys.stdin.buffer.read(8192),object_pairs_hook=unique_keys)
        request['path']=Path(request['path'])
        request['public']=Ed25519PublicKey.from_public_bytes(bytes.fromhex(request['public']))
        receipt=reopen(**request)
    except (InvalidSignature,KeyError,TypeError,OSError,RuntimeError,ValueError):
        raise SystemExit(1) from None
    sys.stdout.write(canonical(receipt))
