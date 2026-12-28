"""Read-only local collectors. Only scoped normalized attributes cross the boundary."""
import hashlib, json, os, platform, sys, importlib.metadata, ssl
from datetime import datetime
from uuid import UUID
from pathlib import Path
from urllib.parse import urlsplit
import httpx
from legacy.defense import unique_keys
from .store import digest, now, canonical
import re
import secrets
from . import response_binding as rb
from .relay import response_data, confirm
from .types import Event, Batch
from .catalog import RULES

def stamp(raw):
    if type(raw) is int:
        return raw
    d = datetime.fromisoformat(raw)
    if d.tzinfo is None:
        raise ValueError('timezone required')
    return int(d.timestamp())

def decode_record(raw):
    """Reject ambiguous keys and non-standard numeric constants before projection."""
    def invalid_number(_):
        raise ValueError('invalid numeric constant')
    return json.loads(raw.decode('utf8'),object_pairs_hook=unique_keys,parse_constant=invalid_number)


def kubernetes_outcome(raw):
    """Only completed metadata receipts can support a Kubernetes verdict."""
    if (type(raw) is not dict or raw.get('apiVersion')!='audit.k8s.io/v1'
            or raw.get('kind')!='Event' or raw.get('level')!='Metadata'
            or raw.get('stage')!='ResponseComplete'
            or any(k in raw for k in ('requestObject','responseObject','impersonatedUser'))):
        raise ValueError('expected completed Kubernetes metadata')
    identifier=raw.get('auditID')
    if type(identifier) is not str or len(identifier)!=36:
        raise ValueError('invalid audit identifier')
    parsed=UUID(identifier)
    if not parsed.int or str(parsed)!=identifier:
        raise ValueError('invalid audit identifier')
    start,end=raw.get('requestReceivedTimestamp'),raw.get('stageTimestamp')
    if not isinstance(start,str) or not isinstance(end,str):
        raise ValueError('missing audit times')
    received,completed=map(datetime.fromisoformat,(start,end))
    if received.tzinfo is None or completed.tzinfo is None or completed<received:
        raise ValueError('invalid audit interval')
    status=raw.get('responseStatus')
    if type(status) is not dict or type(status.get('code')) is not int:
        raise ValueError('invalid audit status')
    code=status['code']
    if code in (401,403):
        return 'container_alert'
    if code in (200,201,204) and status.get('status','Success')=='Success':
        return 'container_ok'
    raise ValueError('inconclusive Kubernetes response')


def normalize(provider, raw, asset, *, principal=None, peer=None):
    """Profile per connector and approved asset, never infer scope from an untrusted payload."""
    extra = {}
    if provider=='wazuh':
        if 'syscheck' not in raw:
            raise ValueError('expected FIM')
        k = 'share_change'
        at = raw['timestamp']
        identifier = raw['id']
    elif provider=='falco':
        if raw.get('source','syscall')!='syscall':
            raise ValueError('unexpected Falco source for process profile')
        k = 'process_alert'
        at = raw['time']
        identifier = [at, raw['rule'], raw.get('output_fields', {}).get('evt.num')]
    elif provider=='suricata':
        if raw['event_type'] != 'alert':
            raise ValueError('expected EVE alert')
        k = 'trust_alert'
        at = raw['timestamp']
        identifier = [at, raw['flow_id'], raw['alert']['signature_id']]
        extra['peer'] = peer
    elif provider=='keycloak':
        k = {'LOGIN_ERROR': 'identity_anomaly', 'LOGIN': 'identity_ok', 'GRANT_CONSENT': 'grant_change'}[raw['type']]
        at = raw['time'] // 1000
        identifier = raw['id']
        extra['principal'] = principal
    elif provider=='gitleaks':
        k = 'secret_flag'
        at = raw['Date']
        identifier = raw['Fingerprint']
        extra['principal'] = principal
    elif provider=='coraza':
        tx = raw['transaction']
        if not tx.get('messages'):
            raise ValueError('expected WAF message')
        k = 'edge_alert'
        at = tx['time_stamp']
        identifier = tx['unique_id']
    elif provider=='ingress-review':
        k = 'unexpected_public' if raw['public'] is True and raw['approved'] is False else 'route_ok'
        if type(raw['public']) is not bool or type(raw['approved']) is not bool:
            raise ValueError('route status')
        at = raw['at']
        identifier = raw['id']
    elif provider=='netbox':
        k = 'inventory'
        at = raw['last_updated']
        identifier = [raw['id'], at]
    elif provider=='kubernetes':
        k = kubernetes_outcome(raw)
        at = raw['requestReceivedTimestamp']
        identifier = raw['auditID']
    elif provider=='restic':
        k = 'restore_ok' if raw['success'] is True else 'restore_failed'
        at = raw['completed_at']
        identifier = raw['run_id']
    elif provider=='pgaudit':
        k = 'export_ok'
        at = raw['at']
        identifier = raw['statement_id']
        extra = dict(principal=principal, count=raw['row_count'], change=raw.get('approved_batch'))
    elif provider=='stix-match':
        if raw['indicator']['type'] != 'indicator' or raw['indicator'].get('revoked', False) or stamp(raw['indicator']['valid_until']) <= now():
            raise ValueError('inactive indicator')
        k = 'intel_match'
        at = raw['observed_at']
        identifier = [raw['indicator']['id'], raw['observation_id']]
    elif provider=='zeek':
        k = 'flow_ok'
        at = int(raw['ts'])
        identifier = raw['uid']
        extra['peer'] = peer
    else:
        raise ValueError('unknown profile')
    return Event(schema_version='1.0', uid=digest([provider, asset, identifier]),
        at=stamp(at), asset=asset, kind=k, **extra).model_dump(exclude_none=True)

def local_files(root, asset='backup'):
    # Run against an explicitly mounted synthetic directory, never follow symlinks.
    p = Path(root)
    if p.is_symlink() or not p.is_dir():
        raise ValueError('invalid root')
    out = {}
    for f in p.iterdir():
        if f.is_symlink() or not f.is_file():
            continue
        with os.fdopen(os.open(f,os.O_RDONLY|os.O_NOFOLLOW),'rb') as stream:
            out[digest([asset, f.name])] = hashlib.file_digest(stream, 'sha256').hexdigest()
    return out

def changes(before, after, asset='backup', at=None):
    at = at or now()
    return [dict(schema_version='1.0',uid=digest([k,before.get(k),after.get(k),at]),at=at,asset=asset,kind='share_change')
        for k in sorted(set(before)|set(after)) if before.get(k)!=after.get(k)]

def local_inventory(asset='app'):
    # Aggregate package metadata digest only. No host or package names leave this function.
    packages = sorted(((x.metadata['Name'], x.version) for x in importlib.metadata.distributions() if x.metadata['Name']))
    t = now()
    return dict(schema_version='1.0', uid=digest([asset, t, platform.system(), packages]),
        at=t, asset=asset, kind='inventory')

def url_check(url):
    u = urlsplit(url)
    if u.scheme != 'https' or u.hostname not in ('127.0.0.1', 'localhost') or u.username or u.password or u.fragment or u.query:
        raise ValueError('loopback HTTPS required')

def poll(url, ca, token, profile, asset, **bindings):
    url_check(url)
    with httpx.Client(verify=ssl.create_default_context(cafile=str(ca)),trust_env=False,follow_redirects=False,timeout=4) as c:
        with c.stream('GET',url,headers={'Authorization':'Bearer '+token}) as r:
            if r.status_code != 200:
                raise ValueError('source unavailable')
            body = bytearray()
            for chunk in r.iter_bytes():
                if len(body) + len(chunk) > 1048576:
                    raise ValueError('source page too large')
                body.extend(chunk)
    data = decode_record(body)
    if isinstance(data, dict):
        data = data.get('results', [data])
    if type(data) != list or len(data) > 200:
        raise ValueError('invalid page')
    return [normalize(profile, r, asset, **bindings) for r in data]

def submit_batch(client, url, token, events, dropped=0):
    """Send once. An unconfirmed response may follow a successful commit."""
    url_check(url)
    match = re.fullmatch(r'https://(?:127\.0\.0\.1|localhost)(?::[0-9]+)?/v1/([a-z][a-z0-9-]{1,39})/events', url)
    if not match:
        raise ValueError('Expected scoped event endpoint')
    tenant = match[1]
    batch = Batch.model_validate(dict(events=events, dropped=dropped))
    nonce = secrets.token_hex(32)
    headers = {'Authorization': 'Bearer ' + token, rb.REQUEST: nonce}
    response = client.post(url, headers=headers, json=batch.model_dump(exclude_none=True),
                           follow_redirects=False)
    if response.status_code != 200:
        raise RuntimeError('batch rejected ' + str(response.status_code))
    data, tag = response_data(response, tenant)
    if (set(data) != {'accepted', 'dropped'} or any(type(v) is not int for v in data.values())
            or data != dict(accepted=len(batch.events), dropped=batch.dropped)):
        raise ValueError('Unconfirmed batch counts')
    confirm(response, tenant, 'events', nonce, batch.model_dump(), data, tag)
    return data, tag


def deliver(url, ca, token, events, dropped=0):
    url_check(url)
    with httpx.Client(verify=ssl.create_default_context(cafile=str(ca)),trust_env=False,timeout=5,follow_redirects=False) as c:
        return submit_batch(c, url, token, events, dropped)[0]

if __name__=='__main__':
    import argparse
    p = argparse.ArgumentParser(description='One-shot local ingestion from an approved source page or local NDJSON on stdin')
    for field in ('target','ca','token','asset','profile'):
        p.add_argument('--' + field, required=True)
    for field in ('source','source-ca','source-token','principal','peer'):
        p.add_argument('--' + field)
    a = p.parse_args()

    def secret(path):
        f = Path(path)
        if f.stat().st_mode & 0o077:
            raise ValueError()
        return f.read_text().strip()
    try:
        bindings = {'principal': a.principal, 'peer': a.peer}
        if a.source:
            events = poll(a.source, a.source_ca, secret(a.source_token), a.profile, a.asset, **bindings)
        else:
            events = []
            for line in sys.stdin.buffer:
                if len(line) > 1048576 or len(events) >= 200:
                    raise ValueError()
                events.append(normalize(a.profile, decode_record(line), a.asset, **bindings))
        print(canonical(deliver(a.target, a.ca, secret(a.token), events)))
    except Exception:
        sys.exit('Collector failed. Check source format, permissions and batch receipt locally.')
