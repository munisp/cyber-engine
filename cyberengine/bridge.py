"""Minimal, immutable event receipts for isolated staging. No payloads or customer aliases."""
import hashlib
import hmac
import json
import re

from legacy.defense import unique_keys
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
    validate(item)
    if item['tenant'] != tenant or canonical(item).encode() != body:
        raise ValueError('invalid receipt')
    return item


def validate(item):
    if (type(item) is not dict or set(item) != {'tenant','ref','priority','created'} or
            item['tenant'] not in TENANTS or type(item['ref']) is not str or
            not re.fullmatch('[a-f0-9]{64}',item['ref']) or
            type(item['priority']) is not int or item['priority'] not in (1,2) or
            type(item['created']) is not int or not 0 < item['created'] < 2**63):
        raise ValueError('invalid receipt')


def persist(connection, item):
    """Acknowledge duplicate delivery only when the original receipt agrees."""
    validate(item)
    with connection.transaction():
        connection.execute('''INSERT INTO receipts(tenant,ref,priority,created)
            VALUES (%(tenant)s,%(ref)s,%(priority)s,%(created)s)
            ON CONFLICT (tenant,ref) DO NOTHING''',item)
        saved = connection.execute('''SELECT priority,created FROM receipts
            WHERE tenant=%(tenant)s AND ref=%(ref)s''',item).fetchone()
        if not saved or tuple(saved) != (item['priority'],item['created']) or not all(type(v) is int for v in saved):
            raise ValueError('receipt conflict')


def index_path(base, item):
    validate(item)
    if type(base) is not str or not re.fullmatch(r'http://127[.]0[.]0[.]1:[1-9][0-9]{0,4}', base):
        raise ValueError('invalid lab destination')
    if int(base.rsplit(':', 1)[1]) > 65535:
        raise ValueError('invalid port')
    return base+'/receipts-'+item['tenant']


class ProjectionMismatch(ValueError):
    """A valid receipt for the same key contains different fields."""


def revision(doc, item):
    """Only the original immutable projection may satisfy a duplicate create."""
    validate(item)
    if (type(doc) is not dict or doc.get('_index') != 'receipts-'+item['tenant']
            or doc.get('_id') != item['ref'] or doc.get('found') is not True):
        raise ValueError('index conflict')
    stamp = tuple(doc.get(k) for k in ('_version','_seq_no','_primary_term'))
    if not all(type(v) is int for v in stamp) or stamp[0] != 1 or stamp[1] < 0 or stamp[2] < 1:
        raise ValueError('unexpected receipt revision')
    source = doc.get('_source')
    validate(source)
    if source['tenant'] != item['tenant'] or source['ref'] != item['ref']:
        raise ValueError('misrouted receipt')
    if source != item:
        raise ProjectionMismatch('different receipt contents')
    return stamp


def read_index(client, base, item):
    path = index_path(base, item)
    response = client.get(path+'/_doc/'+item['ref'], follow_redirects=False)
    response.raise_for_status()
    return revision(json.loads(response.content, object_pairs_hook=unique_keys), item)


def index(client, base, item):
    path = index_path(base, item)
    result = client.put(path+'/_create/'+item['ref'], params={'refresh':'true'}, json=item,
                        follow_redirects=False)
    if result.status_code not in (201,409):
        raise RuntimeError('index write failed')
    try:
        read_index(client, base, item)
    except ProjectionMismatch as exc:
        if result.status_code != 409:
            raise RuntimeError('inconsistent create result') from exc
        raise
    return result.status_code


def load_receipt(connection, tenant, ref):
    """Rehydrate only the validated, tenant-bound projection after a worker restart."""
    if tenant not in TENANTS or type(ref) is not str or not re.fullmatch('[0-9a-f]{64}',ref):
        raise ValueError('invalid receipt key')
    row = connection.execute('SELECT priority,created FROM receipts WHERE tenant=%s AND ref=%s',
                             (tenant,ref)).fetchone()
    if not row:
        raise ValueError('missing or invalid receipt')
    item = dict(tenant=tenant,ref=ref,priority=row[0],created=row[1])
    validate(item)
    return item
