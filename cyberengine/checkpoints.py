"""Shared signed audit evidence for offline review and exact-head restarts."""
import json
from pathlib import Path
import re

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from legacy.defense import unique_keys
from .private_files import read_file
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


def _policy(cfg,tenant):
    if 'checkpoint_reviewers' not in cfg:
        return None
    policies=cfg['checkpoint_reviewers']
    if type(policies) is not dict or policies.keys()!=cfg['tenants'].keys() or tenant not in policies:
        raise ValueError('incomplete reviewer policy')
    seen=set()
    for pins in policies.values():
        if (type(pins) is not dict or set(pins)!={'custodian','reviewer','baseline'} or
                any(type(v) is not str or not re.fullmatch('[a-f0-9]{64}',v) for v in pins.values())):
            raise ValueError('invalid reviewer policy')
        for role in ('reviewer','custodian'):
            if pins[role] in seen:
                raise ValueError('checkpoint keys must be distinct')
            seen.add(pins[role])
    return policies[tenant]


def _require_trust(pins,key,version,expected):
    if pins is None:
        if version==3:
            raise ValueError('missing reviewer policy')
        return
    if (key.public_bytes_raw().hex()!=pins['custodian'] or
            (version!=3 and expected!=pins['baseline'])):
        raise ValueError('untrusted checkpoint')


def _statement(pins,tenant,reviewed,issued):
    return dict(purpose='staging-audit-review-v1',tenant=tenant,baseline=pins['baseline'],
                custodian=pins['custodian'],reviewed=reviewed,issued=issued,expires=issued+300)


def _check_approval(pins,tenant,approval,reviewed,stamp):
    if (type(approval) is not dict or set(approval)!={'body','signature'} or
            type(approval['body']) is not dict or type(approval['signature']) is not str or
            not re.fullmatch('[a-f0-9]{128}',approval['signature'])):
        raise ValueError('invalid review approval')
    body=approval['body']
    issued=body.get('issued')
    if (type(issued) is not int or issued<=0 or not issued<=stamp<issued+300 or
            canonical(body)!=canonical(_statement(pins,tenant,reviewed,issued))):
        raise ValueError('review approval outside scope or time window')
    public=Ed25519PublicKey.from_public_bytes(bytes.fromhex(pins['reviewer']))
    public.verify(bytes.fromhex(approval['signature']),canonical(body).encode())


def approve(cfg,tenant,receipt,key,expected,reviewed):
    """Sign the reviewed continuation with a separate, tenant-pinned key."""
    pins=_policy(cfg,tenant)
    if pins is None or key.public_key().public_bytes_raw().hex()!=pins['reviewer']:
        raise ValueError('untrusted checkpoint reviewer')
    public=Ed25519PublicKey.from_public_bytes(bytes.fromhex(pins['custodian']))
    current=review(cfg,tenant,receipt,public,expected)
    if not current['additional_rows'] or current['review_digest']!=reviewed:
        raise ValueError('no matching continuation')
    issued=now()
    if issued<receipt['body']['at']:
        raise ValueError('checkpoint clock regression')
    body=_statement(pins,tenant,reviewed,issued)
    return dict(body=body,signature=key.sign(canonical(body).encode()).hex())


def _validate(cfg,tenant,receipt,key,expected):
    if type(receipt) is not dict or set(receipt)!= {'body','signature'} or digest(receipt)!=expected:
        raise ValueError('unexpected receipt')
    body=receipt['body']
    if type(body) is not dict or type(receipt['signature']) is not str:
        raise ValueError('invalid receipt')
    key.verify(bytes.fromhex(receipt['signature']),canonical(body).encode())
    fields={'version','purpose','tenant','scope','seq','head','at'}
    version=body.get('version')
    if type(version) is not int or version not in (1,2,3):
        raise ValueError('invalid checkpoint version')
    if version==3:
        fields.add('approval')
    if version>=2:
        fields.update(('previous','previous_seq'))
    if (set(body)!=fields or body['purpose']!='staging-audit'
            or body['tenant']!=tenant or body['scope']!=binding(cfg,tenant)
            or type(body['head']) is not str or not re.fullmatch('[a-f0-9]{64}',body['head'])
            or type(body['seq']) is not int or body['seq']<1
            or type(body['at']) is not int or not 0<body['at']<=now()):
        raise ValueError('wrong scope')
    if version>=2 and (type(body['previous']) is not str or
            not re.fullmatch('[a-f0-9]{64}',body['previous']) or
            type(body['previous_seq']) is not int or not 0<body['previous_seq']<body['seq']):
        raise ValueError('invalid checkpoint predecessor')
    if version==3:
        pins=_policy(cfg,tenant)
        _require_trust(pins,key,version,expected)
        candidate={k:v for k,v in body.items() if k not in ('approval','at')}
        candidate['version']=2
        _check_approval(pins,tenant,body['approval'],digest(candidate),body['at'])
    return body


def _position(db,cfg,tenant,body):
    head=verify(db,cfg,tenant)
    saved=db.execute('SELECT tag FROM audit WHERE seq=?',(body['seq'],)).fetchone()
    if not saved or saved[0]!=body['head']:
        raise ValueError('rollback or divergence')
    return db.execute('SELECT max(seq) FROM audit').fetchone()[0],head


def confirm(cfg,tenant,receipt,key,expected):
    body=_validate(cfg,tenant,receipt,key,expected)
    with txn(cfg,tenant,False) as db:
        latest,_=_position(db,cfg,tenant,body)
    return dict(verified_through=body['seq'],unanchored=latest-body['seq'],customer_acceptance='pending')


def _candidate(db,cfg,tenant,body,expected):
    seq,head=_position(db,cfg,tenant,body)
    return dict(version=2,purpose='staging-audit',tenant=tenant,scope=body['scope'],
                previous=expected,previous_seq=body['seq'],seq=seq,head=head)


def review(cfg,tenant,receipt,key,expected):
    """Identify the precise continuation for comparison with independent records."""
    body=_validate(cfg,tenant,receipt,key,expected)
    _require_trust(_policy(cfg,tenant),key,body['version'],expected)
    with txn(cfg,tenant,False) as db:
        candidate=_candidate(db,cfg,tenant,body,expected)
    return dict(candidate=candidate,review_digest=digest(candidate),
                additional_rows=candidate['seq']-body['seq'],customer_acceptance='pending')


def advance(cfg,tenant,receipt,key,expected,reviewed,*,approval=None):
    """Revalidate the prior anchor and sign only the reviewed continuation."""
    body=_validate(cfg,tenant,receipt,key.public_key(),expected)
    pins=_policy(cfg,tenant)
    _require_trust(pins,key.public_key(),body['version'],expected)
    # Reserve the writer slot until signing completes. No ledger rows are added.
    with txn(cfg,tenant) as db:
        candidate=_candidate(db,cfg,tenant,body,expected)
        if digest(candidate)!=reviewed:
            raise ValueError('checkpoint review changed')
        stamp=now()
        if stamp<body['at']:
            raise ValueError('checkpoint clock regression')
        if approval is not None and (pins is None or candidate['seq']==body['seq']):
            raise ValueError('unexpected review approval')
        if candidate['seq']==body['seq']:
            return receipt
        if pins is not None:
            _check_approval(pins,tenant,approval,reviewed,stamp)
            if approval['body']['issued']<body['at']:
                raise ValueError('review predates previous checkpoint')
            candidate.update(version=3,approval=approval)
        candidate['at']=stamp
        return dict(body=candidate,signature=key.sign(canonical(candidate).encode()).hex())


class RestartDenied(ValueError):
    """Do not initialize, serve or start workers on an unconfirmed store."""


def _signed_heads(cfg, checkpoints):
    """Authenticate every supplied receipt and reviewer before opening any store."""
    required = cfg.get('require_restart_checkpoints', False)
    if type(required) is not bool or '_restart_heads' in cfg:
        raise RestartDenied('invalid restart configuration')
    if not required and checkpoints is None and 'checkpoint_reviewers' not in cfg:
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
            body = _validate(cfg, tenant, receipt, key, expected)
            _require_trust(_policy(cfg,tenant),key,body['version'],expected)
            heads[tenant] = body['seq'], body['head']
        if heads.keys() != cfg['tenants'].keys():
            raise ValueError('incomplete tenant coverage')
    except Exception as exc:
        raise RestartDenied('restart evidence rejected') from exc
    return heads


def _check_tail(db, expected):
    row = db.execute('SELECT seq,tag FROM audit ORDER BY seq DESC LIMIT 1').fetchone()
    if not row or tuple(row) != expected:
        raise RestartDenied('audit tail differs from checkpoint')


def screen_restart(cfg, checkpoints):
    """Reject stale CLI inputs before loading the web stack. Never install guards."""
    if cfg.get('mode') != 'isolated' or any(
            scope.get('acceptance') != 'pending' for scope in cfg['tenants'].values()):
        raise RestartDenied('invalid staging scope')
    heads = _signed_heads(cfg, checkpoints)
    if heads is None:
        return
    try:
        for tenant, expected in heads.items():
            with txn(cfg, tenant, False) as db:
                db.execute('PRAGMA query_only=ON')
                _check_tail(db, expected)
    except Exception as exc:
        raise RestartDenied('restart screening failed') from exc


def authorize_restart(cfg, checkpoints):
    """Read the proofs afresh and replay every ledger before installing guards."""
    heads = _signed_heads(cfg, checkpoints)
    if heads is None:
        return
    prefixes = {}
    try:
        for tenant, expected in heads.items():
            with txn(cfg, tenant, False) as db:
                db.execute('PRAGMA query_only=ON')
                _check_tail(db, expected)
                if verify(db, cfg, tenant, restart_prefixes=prefixes) != expected[1]:
                    raise ValueError('replayed head differs from checkpoint')
    except Exception as exc:
        raise RestartDenied('restart evidence rejected') from exc
    if {tenant: prefix[:2] for tenant, prefix in prefixes.items()} != heads:
        raise RestartDenied('restart prefix differs from checkpoint')
    cfg.update(_restart_heads=heads, _source_prefixes=prefixes)


def confirm_restart(cfg, checkpoints, tenant, receipt, witness, expected):
    """Match a separate offline witness to a reviewed restart without installing guards."""
    try:
        pins = _policy(cfg, tenant)
        if pins is None:
            raise RestartDenied('reviewed restart required')
        proofs = tuple(tuple(proof) for proof in checkpoints)
        identity = witness.public_bytes_raw().hex()
        if any(identity in (roles['custodian'], roles['reviewer'])
               for roles in cfg['checkpoint_reviewers'].values()):
            raise RestartDenied('witness must be independent of restart signers')
        body = _validate(cfg, tenant, receipt, witness, expected)
        local = cfg.copy()
        authorize_restart(local, proofs)
        # Under pinned policy only a signed continuation may differ from the baseline.
        if any(t == tenant and pin == pins['baseline'] for t, _, _, pin in proofs):
            raise RestartDenied('reviewed continuation required')
        if local['_restart_heads'][tenant] != (body['seq'], body['head']):
            raise RestartDenied('restart position differs from witness')
        return dict(verified_through=body['seq'], checkpoint_tenants=len(local['_restart_heads']),
                    customer_acceptance='pending')
    except RestartDenied:
        raise
    except Exception as exc:
        raise RestartDenied('restart witness rejected') from exc
