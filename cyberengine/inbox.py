"""Bounded staging inbox. PostgreSQL owns the resume position for each single-partition stream."""
from base64 import urlsafe_b64encode
from dataclasses import dataclass
from struct import pack
import re

from .bridge import TENANTS, persist, unpack
from .store import digest


def topic_generation(most, least):
    """Normalize signed Java UUID halves without relying on the client display alphabet."""
    if any(type(n) is not int or not -(2**63)<=n<2**63 for n in (most,least)) or (most,least)==(0,0):
        raise ValueError('missing topic identity')
    return urlsafe_b64encode(pack('>qq',most,least)).rstrip(b'=').decode('ascii')


@dataclass(frozen=True)
class Stream:
    tenant: str
    cluster: str
    generation: str

    def __post_init__(self):
        if self.tenant not in TENANTS or any(
                type(v) is not str or not re.fullmatch('[A-Za-z0-9_-]{21}[AQgw]',v) or v=='A'*22
                for v in (self.cluster,self.generation)):
            raise ValueError('invalid stream identity')

    @property
    def topic(self):
        return 'receipts.'+self.tenant

    @property
    def pin(self):
        return digest(['receipt-stream-v1',self.tenant,self.cluster,self.topic,self.generation,0])


def validate_prefix(stream, rows, manifest):
    """Compare every saved position with the independent ordered sender commitments."""
    if type(manifest) is not tuple or len(manifest)>4096 or len(rows)>len(manifest):
        raise ValueError('invalid sender range')
    for n,(tenant,pin,position,ref,priority,created) in enumerate(rows):
        item=dict(tenant=tenant,ref=ref,priority=priority,created=created)
        if (tenant!=stream.tenant or pin!=stream.pin or type(position) is not int
                or position!=n or digest(item)!=manifest[n]):
            raise ValueError('unreconciled receipt history')
    return len(rows)


def decode(stream, manifest, key, message):
    """Bind the broker key and signed body to the sender's intended position."""
    if message is None or message.error():
        raise ValueError('missing delivery')
    offset=message.offset()
    if (type(manifest) is not tuple or len(manifest)>4096 or type(offset) is not int
            or not 0<=offset<len(manifest) or message.topic()!=stream.topic
            or type(message.partition()) is not int or message.partition()!=0
            or type(key) is not bytes or len(key)!=32):
        raise ValueError('unexpected delivery position')
    item=unpack(message.value(),key,stream.tenant)
    if message.key()!=item['ref'].encode() or digest(item)!=manifest[offset]:
        raise ValueError('unexpected receipt at position')
    return offset,item


def position(db, stream, manifest):
    if db.execute('SELECT current_user').fetchone()!=(stream.tenant,):
        raise PermissionError('wrong database role')
    rows=db.execute('''SELECT p.tenant,p.pin,p.pos,p.ref,r.priority,r.created
        FROM receipt_positions p LEFT JOIN receipts r USING (tenant,ref)
        ORDER BY p.pos LIMIT 4097''').fetchall()
    return validate_prefix(stream,rows,manifest)


def apply(db, stream, manifest, key, message):
    """Return only after the receipt and its position commit together."""
    offset,item=decode(stream,manifest,key,message)
    if not db.autocommit or db.info.transaction_status!=0:
        raise ValueError('an idle autocommit connection is required')
    with db.transaction():
        db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
        db.execute("SET LOCAL synchronous_commit='remote_apply'")
        # Serialize competing consumers per tenant. Re-read after taking the lock.
        db.execute('SELECT pg_advisory_xact_lock(6721,%s)',(TENANTS.index(stream.tenant),))
        cursor=position(db,stream,manifest)
        if offset>cursor:
            raise ValueError('delivery gap')
        if offset==cursor:
            persist(db,item)
            db.execute('INSERT INTO receipt_positions (tenant,pin,pos,ref) VALUES (%s,%s,%s,%s)',
                       (stream.tenant,stream.pin,offset,item['ref']))
    return 'committed' if offset==cursor else 'replayed'
