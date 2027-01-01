"""Private, signed Velero object identities for the isolated reader restart drill."""
import json
from pathlib import Path
import re
import subprocess
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cyberengine.exports import identifier
from cyberengine.private_files import read_file, versions
from cyberengine.store import canonical, digest, now
from legacy.defense import unique_keys
from scripts.anchor import save
from scripts.lab import BASE, require


BACKUP = 'synthetic-backup'
FIELDS = ('name','namespace','uid','resourceVersion','creationTimestamp')
PURPOSE = 'velero-named-pair-v1'


def validate_pin(pin,namespace,kind):
    require(kind in ('backup','restore'),'unexpected resource')
    name=BACKUP if kind=='backup' else 'review'
    require(namespace in ('default','control') and type(pin) is dict and
            pin.get('namespace')==namespace and pin.get('name')==name and
            pin.get('deletionTimestamp') is None,kind+' scope')
    identifier(pin.get('uid'))
    require(all(type(pin.get(k)) is str and pin[k] for k in ('resourceVersion','creationTimestamp')),
            'missing pinned revision')


def scope(grant,namespace,source):
    require(type(grant) is dict and set(grant)=={'tenant','bindings','expires','enrollment'}
            and grant['tenant']=='harbor' and grant['bindings']==[['restore-report','backup']]
            and type(grant['expires']) is int and now()<grant['expires']
            and namespace in ('default','control')
            and all(type(x) is str and re.fullmatch('[0-9a-f]{64}',x)
                    for x in (grant['enrollment'],source)), 'inactive restore scope')
    return digest([PURPOSE,grant,namespace,source])


def pair(restore,backup,namespace):
    result={}
    for kind,item in (('restore',restore),('backup',backup)):
        validate_pin(item,namespace,kind)
        result[kind]={field:item[field] for field in FIELDS}
    require(restore['uid']!=backup['uid'],'shared resource identity')
    return result


def seal(path,signer,grant,namespace,source,restore,backup):
    body=dict(purpose=PURPOSE,binding=scope(grant,namespace,source),
              pair=pair(restore,backup,namespace))
    signature=signer.sign(canonical(body).encode()).hex()
    packet=dict(body=body,signature=signature)
    expected=save(path,packet)
    pin=dict(receipt=expected,revision=digest(versions(path)))
    require(reopen(path,pin,signer.public_key(),grant,namespace,source)==packet,
            'restore receipt publication')
    return pin


def reopen(path,expected,public,grant,namespace,source):
    binding=scope(grant,namespace,source)
    before=versions(path)
    require(type(expected) is dict and set(expected)=={'receipt','revision'} and
            digest(before)==expected['revision'],'restore receipt replaced')
    raw=read_file(path,4096)
    doc=json.loads(raw,object_pairs_hook=unique_keys)
    require(type(doc) is dict and set(doc)=={'body','signature'} and
            raw==canonical(doc).encode() and digest(doc)==expected['receipt'],'restore receipt changed')
    body=doc['body']
    require(type(doc['signature']) is str and re.fullmatch('[0-9a-f]{128}',doc['signature']),
            'restore signature format')
    public.verify(bytes.fromhex(doc['signature']),canonical(body).encode())
    require(type(body) is dict and set(body)=={'purpose','binding','pair'} and
            body['purpose']==PURPOSE and body['binding']==binding,'restore receipt binding')
    items=body['pair']
    require(type(items) is dict and set(items)=={'backup','restore'} and
            items==pair(items['restore'],items['backup'],namespace),'restore receipt fields')
    require(versions(path)==before,'restore receipt replaced')
    return doc


def restart(path,expected,public,namespace,source,authorized):
    """Pass only independent verification inputs to a fresh, offline interpreter."""
    grant=authorized()
    identity=source()
    binding=scope(grant,namespace,identity)
    request=dict(path=str(path),expected=expected,public=public.public_bytes_raw().hex(),
                 grant=grant,namespace=namespace,source=identity)
    result=subprocess.run([sys.executable,'-m','scripts.restore_pins'],cwd=BASE,
                          input=canonical(request).encode(),capture_output=True,timeout=15)
    require(result.returncode==0,'restore receipt unavailable')
    current=authorized()
    reader=source()
    require(scope(current,namespace,reader)==binding,'scope changed during recovery')
    doc=reopen(path,expected,public,current,namespace,reader)
    require(canonical(doc).encode()==result.stdout,'incorrect child receipt')
    return doc['body']['pair']


if __name__=='__main__':
    try:
        raw=sys.stdin.buffer.read(8193)
        require(len(raw)<=8192,'oversized restore receipt request')
        params=json.loads(raw,object_pairs_hook=unique_keys)
        params['path']=Path(params['path'])
        params['public']=Ed25519PublicKey.from_public_bytes(bytes.fromhex(params['public']))
        receipt=reopen(**params)
    except (InvalidSignature,KeyError,TypeError,OSError,RuntimeError,ValueError):
        raise SystemExit(1) from None
    sys.stdout.write(canonical(receipt))
