"""Minimal, immutable event receipts for isolated staging. No payloads or customer aliases."""
import hashlib
import hmac
import json
import re

from .store import canonical, digest

TENANTS = ('harbor', 'summit')


def receipt(tenant, incident):
    if tenant not in TENANTS or not re.fullmatch('[0-9a-f]{64}', incident['id']):
        raise ValueError('invalid binding')
    priority, created = incident['p'], incident['created']
    if type(priority) is not int or priority not in (1, 2) or type(created) is not int or created <= 0:
        raise ValueError('invalid case')
    return dict(tenant=tenant, ref=digest([tenant, incident['id'], created]),
                priority=priority, created=created)


def seal(record, key):
    body = canonical(record).encode()
    return hmac.digest(key, body, hashlib.sha256) + body


def unpack(message, key, tenant):
    if tenant not in TENANTS or not isinstance(message, bytes) or not 32 < len(message) <= 1024:
        raise ValueError('invalid message')
    body = message[32:]
    if not hmac.compare_digest(message[:32], hmac.digest(key, body, hashlib.sha256)):
        raise ValueError('untrusted receipt')
    item = json.loads(body)
    if (not isinstance(item, dict) or set(item) != {'tenant','ref','priority','created'} or
            item['tenant'] != tenant or canonical(item).encode() != body or
            type(item['ref']) is not str or not re.fullmatch('[a-f0-9]{64}',item['ref']) or
            type(item['priority']) is not int or item['priority'] not in (1,2) or
            type(item['created']) is not int or not 0 < item['created'] < 2**63):
        raise ValueError('invalid receipt')
    return item


def persist(connection, item):
    """Acknowledge duplicate delivery only when the original receipt agrees."""
    with connection.transaction():
        connection.execute('''INSERT INTO receipts(tenant,ref,priority,created)
            VALUES (%(tenant)s,%(ref)s,%(priority)s,%(created)s)
            ON CONFLICT (tenant,ref) DO NOTHING''',item)
        saved = connection.execute('''SELECT priority,created FROM receipts
            WHERE tenant=%(tenant)s AND ref=%(ref)s''',item).fetchone()
        if saved != (item['priority'],item['created']):
            raise ValueError('receipt conflict')


def index(client, base, item):
    from urllib.parse import urlsplit
    u = urlsplit(base)
    if (u.scheme != 'http' or u.hostname != '127.0.0.1' or not u.port or u.username is not None
            or u.path or u.query or u.fragment or item['tenant'] not in TENANTS
            or not re.fullmatch('[a-f0-9]{64}',item['ref'])):
        raise ValueError('invalid lab destination')
    path = base+'/receipts-'+item['tenant']
    result = client.put(path+'/_create/'+item['ref'],params={'refresh':'true'},json=item)
    if result.status_code not in (201,409):
        raise RuntimeError('index write failed')
    saved = client.get(path+'/_doc/'+item['ref']).raise_for_status().json()
    if saved.get('_source') != item:
        raise ValueError('index conflict')


def load_receipt(connection, tenant, ref):
    """Rehydrate only the validated, tenant-bound projection after a worker restart."""
    if tenant not in TENANTS or type(ref) is not str or not re.fullmatch('[0-9a-f]{64}',ref):
        raise ValueError('invalid receipt key')
    row = connection.execute('SELECT priority,created FROM receipts WHERE tenant=%s AND ref=%s',
                             (tenant,ref)).fetchone()
    if not row or row[0] not in (1,2) or row[1]<=0:
        raise ValueError('missing or invalid receipt')
    return dict(tenant=tenant,ref=ref,priority=row[0],created=row[1])
