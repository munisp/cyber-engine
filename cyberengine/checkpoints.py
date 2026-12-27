"""Shared signed audit evidence for offline review and exact-head restarts."""
import json
from pathlib import Path
import re

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from legacy.defense import unique_keys
from .relay import read_file
from .store import canonical, digest, now, txn, verify


def binding(cfg,tenant):
    if cfg.get('mode')!='isolated' or tenant not in cfg['tenants']:
        raise ValueError('invalid enrollment')
    return digest([tenant,cfg['issuer'],cfg['tenants'][tenant]])


def seal(cfg,tenant,key):
    scope=binding(cfg,tenant)
    with txn(cfg,tenant,False) as db:
        head=verify(db,cfg,tenant)
        seq=db.execute('SELECT max(seq) FROM audit').fetchone()[0]
        if not seq or head=='genesis':
            raise ValueError('empty audit trail')
        body=dict(version=1,purpose='staging-audit',tenant=tenant,scope=scope,seq=seq,head=head,at=now())
    return dict(body=body,signature=key.sign(canonical(body).encode()).hex())


def confirm(cfg,tenant,receipt,key,expected):
    if set(receipt)!= {'body','signature'} or digest(receipt)!=expected:
        raise ValueError('unexpected receipt')
    body=receipt['body']
    key.verify(bytes.fromhex(receipt['signature']),canonical(body).encode())
    if (set(body)!={'version','purpose','tenant','scope','seq','head','at'}
            or body['purpose']!='staging-audit' or type(body['version']) is not int or body['version']!=1
            or body['tenant']!=tenant or body['scope']!=binding(cfg,tenant)
            or type(body['head']) is not str or not re.fullmatch('[a-f0-9]{64}',body['head'])
            or type(body['seq']) is not int or body['seq']<1
            or type(body['at']) is not int or not 0<body['at']<=now()):
        raise ValueError('wrong scope')
    with txn(cfg,tenant,False) as db:
        verify(db,cfg,tenant)
        saved=db.execute('SELECT tag FROM audit WHERE seq=?',(body['seq'],)).fetchone()
        if not saved or saved[0]!=body['head']:
            raise ValueError('rollback or divergence')
        latest=db.execute('SELECT max(seq) FROM audit').fetchone()[0]
    return dict(verified_through=body['seq'],unanchored=latest-body['seq'],customer_acceptance='pending')


class RestartDenied(ValueError):
    """Do not initialize, serve or start workers on an unconfirmed store."""


def authorize_restart(cfg, checkpoints):
    """Install transaction guards only after every tenant matches an exact head."""
    required = cfg.get('require_restart_checkpoints', False)
    if type(required) is not bool or '_restart_heads' in cfg:
        raise RestartDenied('invalid restart configuration')
    if not required and checkpoints is None:
        return
    heads = {}
    try:
        if not checkpoints or len(checkpoints) != len(cfg['tenants']):
            raise ValueError('incomplete tenant coverage')
        for tenant, public, path, expected in checkpoints:
            if (tenant in heads or tenant not in cfg['tenants'] or
                    not re.fullmatch('[a-z][a-z0-9-]{1,39}', tenant)):
                raise ValueError('unexpected tenant')
            folder = cfg['_root'] / tenant
            if folder.is_symlink() or folder.stat().st_mode & 0o077:
                raise ValueError('invalid tenant directory')
            key = Ed25519PublicKey.from_public_bytes(read_file(Path(public), 32))
            receipt = json.loads(read_file(Path(path), 4096), object_pairs_hook=unique_keys)
            result = confirm(cfg, tenant, receipt, key, expected)
            if result['unanchored']:
                raise ValueError('unconfirmed suffix')
            heads[tenant] = result['verified_through'], receipt['body']['head']
    except Exception as exc:
        raise RestartDenied('restart evidence rejected') from exc
    cfg['_restart_heads'] = heads
