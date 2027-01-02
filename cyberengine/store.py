"""One database per configured organization. No caller-supplied filesystem names."""
import ctypes
import tempfile
import base64, hashlib, hmac, sqlite3, json, time, os, secrets
from contextlib import contextmanager
from json.encoder import encode_basestring_ascii as _quote
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .private_files import read_file

# Reuse the encoder configuration during ledger replay. Each encode call
# creates its own recursion markers and output, including on concurrent reads.
_encode = json.JSONEncoder(sort_keys=True, separators=(',', ':'), allow_nan=False).encode


def canonical(x):
    return _encode(x)

def digest_canonical(text):
    """Hash JSON already produced or byte-checked by canonical()."""
    return hashlib.sha256(text.encode()).hexdigest()

def digest(x):
    return digest_canonical(canonical(x))

def now():
    return int(time.time())

DDL="""
CREATE TABLE IF NOT EXISTS meta(t TEXT PRIMARY KEY,version INTEGER);
CREATE TABLE IF NOT EXISTS event(uid TEXT PRIMARY KEY,at INTEGER,asset TEXT,principal TEXT,kind TEXT,source TEXT,received INTEGER,body TEXT,hash TEXT);
CREATE INDEX IF NOT EXISTS assetkind ON event(asset,kind,at);
CREATE INDEX IF NOT EXISTS subjectkind ON event(principal,kind,at);
CREATE TABLE IF NOT EXISTS health(source TEXT PRIMARY KEY,beat INTEGER,delay INTEGER,dropped INTEGER,until INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS incident(id TEXT PRIMARY KEY,title TEXT,asset TEXT,owner TEXT,p INTEGER,state TEXT,ids TEXT,created INTEGER,due INTEGER,updated INTEGER,verifier TEXT,ack INTEGER);
CREATE TABLE IF NOT EXISTS operation(id TEXT PRIMARY KEY,incident TEXT,requester TEXT,approver TEXT,action TEXT,scope TEXT,expires INTEGER,state TEXT,created INTEGER,revision TEXT);
CREATE TABLE IF NOT EXISTS receipt(id TEXT PRIMARY KEY,scope TEXT,created INTEGER,until INTEGER,kind TEXT,asset TEXT);
CREATE TABLE IF NOT EXISTS notice(id TEXT PRIMARY KEY,recipient TEXT,incident TEXT,created INTEGER,mode TEXT);
CREATE TABLE IF NOT EXISTS review(seq INTEGER PRIMARY KEY,incident TEXT,actor TEXT,body TEXT,at INTEGER);
CREATE TABLE IF NOT EXISTS assurance_history(seq INTEGER PRIMARY KEY,body TEXT NOT NULL,tag TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS gap(task TEXT PRIMARY KEY,body TEXT);
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY,at INTEGER,actor TEXT,verb TEXT,ref TEXT,prev TEXT,tag TEXT);
CREATE TABLE IF NOT EXISTS maintenance_history(tag TEXT PRIMARY KEY NOT NULL,source TEXT NOT NULL,until INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS maintenance_receipts ON audit(seq) WHERE verb IN ('maintenance','desk.maintenance');
CREATE TABLE IF NOT EXISTS revoked(jti TEXT PRIMARY KEY,expires INTEGER);
CREATE TABLE IF NOT EXISTS release_review(seq INTEGER PRIMARY KEY,body TEXT NOT NULL,tag TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS flags(k TEXT PRIMARY KEY,v INTEGER);
"""

def load(path):
    path = Path(path).resolve()
    from legacy.defense import unique_keys
    cfg = json.loads(path.read_text(), object_pairs_hook=unique_keys)
    cfg['_root'] = path.parent
    return cfg

class AuditKeyChanged(ValueError):
    """The ledger must stay bound to one local signing file through commit."""


def _key_version(cfg, t, purpose):
    if t not in cfg['tenants'] or purpose not in ('audit', 'backup'):
        raise PermissionError()
    folder = cfg['_root'] / t
    if folder.is_symlink():
        raise PermissionError('invalid key directory')
    path = folder / (purpose + '.key')

    def version():
        meta = path.lstat()
        return meta.st_dev, meta.st_ino, meta.st_ctime_ns, meta.st_mtime_ns

    before = version()
    data = read_file(path, 32)
    if len(data) != 32 or before != version():
        raise ValueError('invalid or changed signing material')
    return before, data


def key(cfg, t, purpose):
    return _key_version(cfg, t, purpose)[1]


class _TenantConnection(sqlite3.Connection):
    """A single transaction. Never retain signing material on the shared config."""
    audit_version = None


def _audit_key(db, cfg, tenant):
    if not isinstance(db, _TenantConnection):
        # Detached SQLite backups have no live transaction context.
        return key(cfg, tenant, 'audit')
    if db.scope != (cfg['_root'], tenant) or not db.in_transaction:
        raise ValueError('wrong audit transaction')
    if db.audit_version is None:
        db.audit_version = _key_version(cfg, tenant, 'audit')
    return db.audit_version[1]


def _check_audit_key(db, cfg, tenant):
    if db.audit_version is None:
        return
    identity, secret = db.audit_version
    current, data = _key_version(cfg, tenant, 'audit')
    if current != identity or not hmac.compare_digest(data, secret):
        raise AuditKeyChanged('audit key changed during transaction')


def init(cfg):
    for t,scope in cfg['tenants'].items():
        import re
        if not re.fullmatch('[a-z][a-z0-9-]{1,39}', t):
            raise ValueError('tenant')
        base = cfg['_root'] / t
        base.mkdir(mode=0o700, exist_ok=True)
        if base.is_symlink() or base.stat().st_mode & 0o077:
            raise PermissionError('private tenant directory')
        for purpose in ('audit','backup'):
            k = base / (purpose + '.key')
            if not k.exists():
                if (base / 'state.db').exists():
                    raise ValueError('missing key')
                with k.open('xb') as f:
                    os.chmod(k, 0o600)
                    f.write(secrets.token_bytes(32))
            key(cfg, t, purpose)
        db = sqlite3.connect(base / 'state.db')
        try:
            db.executescript('PRAGMA journal_mode=WAL;' + DDL)
            if not db.execute('SELECT 1 FROM meta').fetchone():
                db.execute('INSERT INTO meta VALUES(?,1)', (t,))
            if db.execute('SELECT * FROM meta').fetchall() != [(t, 1)]:
                raise ValueError('database binding mismatch')
            db.commit()
        finally:db.close()

@contextmanager
def txn(cfg, t, write=True):
    if t not in cfg['tenants']:
        raise PermissionError()
    p = cfg['_root'] / t / 'state.db'
    db = sqlite3.connect(p.as_uri() + '?mode=rw', uri=True, timeout=5, factory=_TenantConnection)
    db.scope = (cfg['_root'], t)
    db.row_factory = sqlite3.Row
    try:
        db.execute('PRAGMA synchronous=FULL')
        db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
        if [tuple(r) for r in db.execute('SELECT * FROM meta')] != [(t, 1)]:
            raise PermissionError()
        # A guarded API must never resume on a store missing its signed position.
        if '_restart_heads' in cfg:
            seq, expected = cfg['_restart_heads'][t]
            row = db.execute('SELECT tag FROM audit WHERE seq=?', (seq,)).fetchone()
            if not row or row[0] != expected:
                raise ValueError('restart checkpoint mismatch')
        yield db
        _check_audit_key(db, cfg, t)
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.audit_version = None
        db.close()

def rows(db, sql, *params):
    return [dict(x) for x in db.execute(sql, params)]

def _append_audit(db, cfg, t, actor, verb, refs):
    """Append one ordered group under the tenant write lock. Never reuse a head."""
    if type(actor) is not str or type(verb) is not str or any(type(x) is not str for x in refs):
        raise ValueError('audit integrity')
    secret = _audit_key(db, cfg, t)
    head = db.execute('SELECT seq,tag FROM audit ORDER BY seq DESC LIMIT 1').fetchone()
    seq, prev = (head[0] + 1, head[1]) if head else (1, 'genesis')
    if type(prev) is not str:
        raise ValueError('audit integrity')
    records = []
    for number, ref in enumerate(refs, seq):
        stamp = now()
        if type(stamp) is not int:
            raise ValueError('audit integrity')
        data = [number, stamp, actor, verb, ref, prev]
        prev = hmac.digest(secret, canonical([t, data]).encode(), 'sha256').hex()
        records.append(data + [prev])
    inserted = db.executemany('INSERT INTO audit VALUES(?,?,?,?,?,?,?)', records)
    if inserted.rowcount != len(records):
        raise ValueError('incomplete audit append')
    return prev


def audit(db, cfg, t, actor, verb, ref):
    return _append_audit(db, cfg, t, actor, verb, (ref,))


def audit_ingest(db, cfg, t, actor, witnesses):
    """One receipt per event, before the batch's source-state receipt."""
    refs = tuple(witnesses)
    if refs:
        _append_audit(db, cfg, t, actor, 'ingest', refs)


def plan_digest(db):
    """Include retired plans and insertion order, which determines the latest status."""
    plans = [tuple(row) for row in db.execute(
        'SELECT id,actor,scope_hash,started,expires,cadence,due,state,targets,generation FROM plan ORDER BY rowid')]
    return digest(['assessment-plans-v1',plans]) if plans else None


def record_plans(db,cfg,t,actor):
    ref=plan_digest(db)
    if ref is None:
        raise ValueError('empty assessment plan register')
    audit(db,cfg,t,actor,'plan_state',ref)


def assessment_case_digest(db):
    """Include closed and superseded cases, even after the binding points elsewhere."""
    cases = [tuple(r) for r in db.execute("""
        SELECT id,title,asset,owner,p,state,ids,created,due,updated,verifier,ack
        FROM incident WHERE title GLOB 'Assessment / *' ORDER BY id""")]
    bindings = [tuple(r) for r in db.execute("""
        SELECT control,asset,incident,verdict,last_evidence
        FROM control_case ORDER BY control,asset""")]
    if not cases and not bindings:
        return None
    reviews = [tuple(r) for r in db.execute("""
        SELECT r.seq,r.incident,r.actor,r.body,r.at FROM review r
        JOIN incident i ON i.id=r.incident WHERE i.title GLOB 'Assessment / *'
        ORDER BY r.seq""")]
    return digest(['assessment-cases-v1',bindings,cases,reviews])


def record_case_state(db,cfg,t,actor):
    # Call only after verify and an authorized change in the same write transaction.
    ref = assessment_case_digest(db)
    if ref is None:
        raise ValueError('missing assessment cases')
    audit(db,cfg,t,actor,'assessment_cases',ref)


def workflow_digest(db):
    """Bind complete operation state and local effects, including reconciled receipts."""
    operations = [tuple(row) for row in db.execute("""
        SELECT id,incident,requester,approver,action,scope,expires,state,created,revision
        FROM operation ORDER BY id""")]
    receipts = [tuple(row) for row in db.execute("""
        SELECT id,scope,created,until,kind,asset FROM receipt ORDER BY id""")]
    if not operations and not receipts:
        return None
    return digest(['workflows-v1',operations,receipts])


def record_workflow(db,cfg,t,actor):
    ref = workflow_digest(db)
    if ref is None:
        raise ValueError('empty workflow register')
    audit(db,cfg,t,actor,'workflow_state',ref)


def source_digest(db):
    """One canonical projection of all collection and maintenance state."""
    records = [tuple(row) for row in db.execute(
        'SELECT source,beat,delay,dropped,until FROM health ORDER BY source')]
    return digest(['source-health-v1',records]) if records else None


def record_sources(db, cfg, t, actor):
    # The caller verifies the prior state in the same tenant transaction.
    ref = source_digest(db)
    if ref is None:
        raise ValueError('missing source state')
    audit(db,cfg,t,actor,'source_state',ref)


class _AuditReplay:
    """One verifier per tenant and transaction. Never cache a row or its result.

    The writer uses canonical([tenant, fields]). Start each row from the
    same tenant prefix, then append all six fields, including the parent.
    Only the most recent actor and verb share their quoted representation.
    """
    def __init__(self, secret, tenant):
        if type(tenant) is not str:
            raise ValueError('audit integrity')
        self.base = hmac.new(secret, f'[{_quote(tenant)},['.encode('ascii'), 'sha256')
        self.pair = None

    def check(self, values, seq, prev):
        number, stamp, actor, verb, ref, parent, saved = values
        if (number != seq or parent != prev or type(saved) is not str
                or len(saved) != 64 or not saved.isascii()
                or type(number) is not int or type(stamp) is not int
                or type(actor) is not str or type(verb) is not str
                or type(ref) is not str or type(parent) is not str):
            raise ValueError('audit integrity')
        if self.pair != (actor, verb):
            self.names = f'{_quote(actor)},{_quote(verb)}'
            self.pair = actor, verb
        mac = self.base.copy()
        mac.update(f'{number},{stamp},{self.names},{_quote(ref)},{_quote(parent)}]]'.encode('ascii'))
        tag = mac.hexdigest()
        if not hmac.compare_digest(tag, saved):
            raise ValueError('audit integrity')
        return tag


def insert_event(db, source, kind, event, received):
    """Persist a normalized event and return the witness for this exact body."""
    if type(received) is not int or type(source) is not str or type(kind) is not str:
        raise ValueError('event integrity')
    body = canonical(event)
    db.execute('INSERT INTO event VALUES(?,?,?,?,?,?,?,?,?)',
               (event['uid'], event['at'], event['asset'], event['principal'],
                kind, source, received, body, digest_canonical(body)))
    return digest_canonical(f'[{_quote(source)},{_quote(kind)},{body},{received}]')


def check_sources(db, ref, seen):
    if source_digest(db)!=ref or (seen and ref is None):
        raise ValueError('source health integrity')
    # The current projection cannot explain superseded windows. Authenticate
    # each retained input against its original request and response, including
    # when the chain prefix was verified on an earlier request.
    latest = {}
    matched = 0
    for verb, receipt, source, until in db.execute('''
            SELECT a.verb,a.ref,m.source,m.until FROM audit a
            LEFT JOIN maintenance_history m ON m.tag=a.tag
            WHERE a.verb IN ('maintenance','desk.maintenance') ORDER BY a.seq'''):
        if (verb != 'maintenance' or type(source) is not str or type(until) is not int
                or receipt != digest([{},dict(source=source,expires=until),dict(until=until)])):
            raise ValueError('maintenance receipt integrity')
        latest[source] = until
        matched += 1
    if (matched != db.execute('SELECT count(*) FROM maintenance_history').fetchone()[0]
            or latest != dict(db.execute('SELECT source,until FROM health WHERE until!=0'))):
        raise ValueError('maintenance history integrity')


def _audit_blocks(db, upto):
    """Stream the same ordered row bytes regardless of where the prefix ends."""
    # SQLite encodes each row once. Only the unverified suffix needs Python
    # objects. Reject non-integer timestamps before JSON numeric conversion.
    # Stream bounded, ordered pages by primary key. Include zero and negative
    # keys in the first page. A gap must never shift the prefix boundary.
    # CAST text AS BLOB uses the database encoding. Preserve the UTF-8
    # transcript even for a restored database with a different encoding.
    encoding = db.execute("PRAGMA main.encoding").fetchone()[0]
    start = -(1 << 63)
    seen = 0
    while True:
        limit = min(256, upto-seen) if seen < upto else 256
        count, last, valid, block = db.execute("""
            SELECT count(*), max(seq), min(valid),
                   CAST(group_concat(line,char(10)) AS BLOB)
              FROM (SELECT seq, typeof(at)='integer' AS valid,
                           json_array(seq,at,actor,verb,ref,prev,tag) AS line
                    FROM audit WHERE seq>=? ORDER BY seq LIMIT ?)""", (start, limit)).fetchone()
        if not count:
            return
        seen += count
        if not valid or last != seen:
            raise ValueError('audit integrity')
        # JSON strings escape newlines. Terminate even a partial page so
        # that the authenticated bytes are independent of page boundaries.
        if encoding != 'UTF-8':
            block = block.decode(encoding).encode()
        yield count, block + b'\n'
        start = last + 1


def _source_mac(secret, tenant):
    return hmac.new(secret, canonical(['source-prefix-v2', tenant]).encode(), 'sha256')


def _source_checkpoint(mac, seq, prev, ref, seen):
    # Authenticate the continuation state along with the complete prefix.
    proof = mac.copy()
    proof.update(canonical([seq, prev, ref, seen]).encode())
    return seq, prev, ref, seen, proof.digest()


def _decode_audit_page(count, encoded):
    """Decode a bounded suffix page without changing the authenticated bytes."""
    # SQLite json_array escapes all embedded line breaks. Only the row
    # delimiters inserted by _audit_blocks can be literal newlines.
    if not 1 <= count <= 256 or not encoded.endswith(b'\n') or encoded.count(b'\n') != count:
        raise ValueError('audit framing')
    page = json.loads(b'[' + encoded[:-1].replace(b'\n', b',') + b']')
    if len(page) != count or any(type(row) is not list or len(row) != 7 for row in page):
        raise ValueError('audit framing')
    return page


def verify_sources(db, cfg, tenant):
    """Authenticate the entire observed prefix and each new audit link.

    Remember only the pre-write snapshot. A failed request cannot advance
    this checkpoint over uncommitted writes. Full verification is independent.
    """
    secret = _audit_key(db, cfg, tenant)
    replay = _AuditReplay(secret, tenant)
    checkpoints = cfg.get('_source_prefixes', {})
    checkpoint = checkpoints.get(tenant)
    upto = checkpoint[0] if checkpoint else 0
    mac = _source_mac(secret, tenant)
    prev, seq, ref, seen = 'genesis', 0, None, False
    for count, encoded in _audit_blocks(db, upto):
        mac.update(encoded)
        if seq < upto:
            seq += count
            if seq == upto:
                _, prev, ref, seen, expected = checkpoint
                proof = _source_checkpoint(mac, seq, prev, ref, seen)[-1]
                if not hmac.compare_digest(proof, expected):
                    raise ValueError('audit integrity')
            continue
        for values in _decode_audit_page(count, encoded):
            seq += 1
            prev = replay.check(values, seq, prev)
            if values[3]=='source_state':
                ref = values[4]
            if values[3] in ('events','maintenance','desk.maintenance'):
                seen = True
    if seq < upto:
        raise ValueError('audit integrity')
    check_sources(db, ref, seen)
    if seq:
        checkpoints[tenant] = _source_checkpoint(mac, seq, prev, ref, seen)
    return prev


def _event_shape(body, uid, at, asset, principal):
    """Validate a new shape and locate one unambiguous top-level identifier."""
    event = json.loads(body)
    if (type(event) is not dict or type(event.get('at')) is not int
            or not {'uid', 'asset', 'principal'} <= event.keys()
            or (uid, at, asset, principal) != (event['uid'], event['at'], event['asset'], event['principal'])
            or canonical(event) != body):
        raise ValueError('event integrity')
    # A second uid (for example in a nested object) makes substitution ambiguous.
    if type(uid) is str and uid.isascii() and uid.isalnum() and body.count('"uid":') == 1:
        left, marker, right = body.partition('"uid":"' + uid + '"')
        if marker:
            return (at, asset, principal), left + '"uid":"', '"' + right


class _InventoryCut:
    """Bind a stopped sender to complete retained batches in one read snapshot."""

    def __init__(self, tenant, seq, entries, tags):
        self.actor = tenant + '-inventory'
        self.seq = seq
        self.entries = tuple((size, ref) for size, ref in entries)
        self.tags = tuple(tags)
        if (type(seq) is not int or seq <= 0 or not 0 < len(self.entries) <= 1000
                or len(self.tags) != len(self.entries)
                or any(type(size) is not int or not 1 <= size <= 200 or type(ref) is not str
                       for size, ref in self.entries)
                or len({ref for _, ref in self.entries}) != len(self.entries)):
            raise ValueError('invalid inventory prefix')
        self.positions = {}
        self.bodies = []
        self.batch = self.pending = 0

    def observe(self, number, actor, verb, ref, tag):
        if actor != self.actor or verb not in ('ingest', 'events'):
            return
        if self.batch >= len(self.entries):
            raise ValueError('extra inventory history')
        size, expected = self.entries[self.batch]
        if verb == 'ingest':
            if self.pending >= size or ref in self.positions:
                raise ValueError('unexpected inventory witness')
            self.positions[ref] = len(self.bodies)
            self.bodies.append(None)
            self.pending += 1
            return
        if (self.pending != size or ref != expected or tag != self.tags[self.batch]
                or (self.batch == len(self.entries)-1 and number != self.seq)):
            raise ValueError('inventory receipt mismatch')
        self.batch += 1
        self.pending = 0

    def retain(self, witness, source, body):
        # Only canonical bytes already checked against the authenticated
        # witness reach this point. SQLite storage order has no significance.
        if witness in self.positions:
            if source != 'inventory':
                raise ValueError('unexpected inventory source')
            self.bodies[self.positions.pop(witness)] = body

    def finish(self, check_request=None):
        if self.positions or self.pending or self.batch != len(self.entries):
            raise ValueError('incomplete retained inventory')
        offset = 0
        for index, (size, expected) in enumerate(self.entries):
            # Canonical [{}, Batch, result] with sorted keys and zero drops.
            group = ','.join(self.bodies[offset:offset+size])
            encoded = ('[{},{"dropped":0,"events":[' + group + ']},{"accepted":'
                       + str(size) + ',"dropped":0}]')
            if digest_canonical(encoded) != expected:
                raise ValueError('inventory payload mismatch')
            if check_request is not None:
                check_request(index, json.loads(encoded)[1])
            offset += size
        return dict(batches=self.batch, events=offset)


def verify_archived_inventory(db, cfg, tenant, head, entries, tags, *, check_request=None):
    """Check all sender acknowledgements even when later reads advanced the ledger."""
    if not db.in_transaction or not db.execute('PRAGMA query_only').fetchone()[0]:
        raise ValueError('read-only inventory replay required')
    last, = db.execute("SELECT max(seq) FROM audit WHERE actor=? AND verb='events'",
                       (tenant+'-inventory',)).fetchone()
    cut = _InventoryCut(tenant, last, entries, tags)
    if _replay(db, cfg, tenant, inventory=cut) != head:
        raise ValueError('archive ledger head mismatch')
    return dict(cut.finish(check_request), receipts=len(cut.tags))


def verify_inventory_cut(db, cfg, tenant, seq, entries, tags):
    """Stricter replay for a paused collector. Retired payloads require offline review."""
    if not db.in_transaction or not db.execute('PRAGMA query_only').fetchone()[0]:
        raise ValueError('read-only inventory replay required')
    cut = _InventoryCut(tenant, seq, entries, tags)
    head = _replay(db, cfg, tenant, inventory=cut)
    if head != cut.tags[-1]:
        raise ValueError('inventory sender is not at ledger head')
    return head, cut.finish()


def verify(db, cfg, t, *, workflow_only=False, restart_prefixes=None):
    """Only a complete replay in a pinned read transaction may prepare a restart."""
    return _replay(db, cfg, t, workflow_only=workflow_only, restart_prefixes=restart_prefixes)


def _replay(db, cfg, t, *, workflow_only=False, restart_prefixes=None, inventory=None):
    if restart_prefixes is not None and (
            workflow_only or not db.in_transaction or not db.execute('PRAGMA query_only').fetchone()[0]):
        raise ValueError('read-only restart replay required')
    source_ref = None
    source_seen = False
    prev = 'genesis'
    replay = _AuditReplay(_audit_key(db, cfg, t), t)
    signed_events = set()
    holds = {digest([{},dict(enabled=value),dict(hold=value)]):int(value) for value in (False,True)}
    held = None
    retired = 0
    retiring_actor = None
    plan_ref = None
    case_ref = None
    case_seen = False
    workflow_ref = None
    workflow_seen = False
    enrolled = False
    signed_runs = set()
    observation_tags = []
    run_sequence = {}
    release_records = []
    assurance_records = []
    registers = []
    ledger = db.execute('SELECT * FROM audit ORDER BY seq')
    ledger.row_factory = None
    i = 0
    for i, values in enumerate(ledger, 1):
        tag = replay.check(values, i, prev)
        actor,verb,ref = values[2:5]
        if inventory is not None:
            inventory.observe(i, actor, verb, ref, tag)
        if retired and (verb not in ('retire_event','expire') or actor!=retiring_actor):
            raise ValueError('unfinished retention batch')
        if verb == 'ingest':
            if ref in signed_events:
                raise ValueError('duplicate ingestion record')
            signed_events.add(ref)
            # Only ingestion witnesses have this verb. Advance the chain
            # before skipping unrelated register and workflow branches.
            prev = tag
            continue
        elif verb == 'hold':
            if ref not in holds:
                raise ValueError('invalid hold receipt')
            held = holds[ref]
        elif verb == 'retire_event':
            if held or ref not in signed_events:
                raise ValueError('invalid event retirement')
            signed_events.remove(ref)
            retired += 1
            retiring_actor = actor
        elif verb == 'expire':
            result = dict(pruned=retired,retained_case_evidence=True)
            if held or ref!=digest([{},dict(enabled=True),result]):
                raise ValueError('retention count or hold mismatch')
            retired = 0
            retiring_actor = None
        if verb=='source_state':
            source_ref = ref
        if verb in ('events','maintenance','desk.maintenance'):
            source_seen = True
        if verb=='workflow_state':
            workflow_ref = ref
        if verb in ('propose','vote','dispatch'):
            workflow_seen = True
        if verb=='assessment_cases':
            case_ref = ref
        if verb=='plan_state':
            plan_ref = ref
        if verb in ('assessment-plan','desk.assessment-plan'):
            enrolled = True
        if values[3]=='task_register':
            registers.append(values[4])
        if values[3]=='assurance_record':
            assurance_records.append((tag,values[4]))
        if values[3]=='release_record':
            release_records.append((tag,values[4]))
        if values[3] == 'assess':
            signed_runs.add(values[4])
            run_sequence[values[4]]=i
        if values[3]=='observation':
            observation_tags.append((tag,values[4],i))
        prev = tag
    if retired:
        raise ValueError('unfinished retention batch')
    if not workflow_only:
        check_sources(db, source_ref, source_seen)
    if workflow_digest(db)!=workflow_ref or (workflow_seen and workflow_ref is None):
        raise ValueError('workflow integrity')
    # The existing local rollback and gate check remain available during a case
    # integrity stop. Both still require the authenticated chain and workflow.
    if workflow_only:
        return prev
    flag = db.execute("SELECT v FROM flags WHERE k='hold'").fetchone()
    if (None if flag is None else tuple(flag)) != (None if held is None else (held,)):
        raise ValueError('hold history mismatch')
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='release_review'").fetchone():
        actual = [(tag,digest(json.loads(body))) for tag,body in
                  db.execute('SELECT tag,body FROM release_review ORDER BY seq')]
        if actual!=release_records:
            raise ValueError('release history integrity')
    elif release_records:
        raise ValueError('missing release history')
    if registers and registers!=[digest([tuple(r) for r in db.execute('SELECT task,body FROM gap ORDER BY task')])]:
        raise ValueError('task register integrity')
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='assurance_history'").fetchone():
        actual = [(tag,digest(json.loads(body))) for tag,body in
                  db.execute('SELECT tag,body FROM assurance_history ORDER BY seq')]
        if actual!=assurance_records:
            raise ValueError('assurance history integrity')
    elif assurance_records:
        raise ValueError('missing assurance history')
    has_plans = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='plan'").fetchone()
    actual_plans = plan_digest(db) if has_plans else None
    if actual_plans!=plan_ref or (plan_ref is None and (enrolled or signed_runs or observation_tags)):
        raise ValueError('assessment plan integrity')
    consumed = {}
    referenced = {}
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='assessment'").fetchone():
        for identifier,plan,stamp,generation,results in db.execute('SELECT * FROM assessment'):
            items = json.loads(results)
            receipt = digest([identifier,stamp,items])
            if digest([t,plan,generation])!=identifier or receipt not in signed_runs:
                raise ValueError('assessment history integrity')
            signed_runs.remove(receipt)
            for item in items:
                if item.get('incident') is not None:
                    case_seen = True
                if 'report_ref' in item:
                    binding = (plan,item['control'],item['asset'])
                    observed = item['observed_at']
                    consumed[binding]=max(consumed.get(binding,-1),observed)
                    link = (*binding,observed,item['report_ref'])
                    seq = run_sequence[receipt]
                    referenced[link] = min(referenced.get(link,seq),seq)
    if signed_runs:
        raise ValueError('missing assessment history')
    if has_plans:
        if assessment_case_digest(db)!=case_ref or case_seen!=(case_ref is not None):
            raise ValueError('assessment case integrity')
    elif case_ref is not None:
        raise ValueError('missing assessment cases')
    # Reconstruct the latest accepted report and any failure still awaiting a worker.
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='report_history'").fetchone():
        history = db.execute('SELECT * FROM report_history ORDER BY rowid')
        latest = {}
        for row,(tag,ref,seq) in zip(history,observation_tags,strict=True):
            body = json.loads(row[4])
            binding = (body['enrollment'],body['control'],body['asset'])
            if (canonical(body)!=row[4] or binding!=tuple(row[:3]) or row[3]!=body['observed_at'] or
                    tag!=row[5] or ref!=digest(body)):
                raise ValueError('report history integrity')
            pending = latest[binding][-1] if binding in latest else None
            first_run=referenced.pop((*binding,row[3],ref),None)
            if first_run is not None and first_run<=seq:
                raise ValueError('assessment predates report')
            if body['result']=='fail' and row[3]>consumed.get(binding,-1):
                pending = row[3]
            latest[binding]=(row[3],body['result'],ref,pending)
        if referenced:
            raise ValueError('unbound assessment report')
        if db.execute('SELECT count(*) FROM report').fetchone()[0]!=len(latest):
            raise ValueError('report projection integrity')
        for binding,expected in latest.items():
            saved = db.execute('SELECT at,verdict,witness,pending_failure FROM report WHERE plan=? AND control=? AND asset=?',
                               binding).fetchone()
            if saved is None or tuple(saved)!=expected:
                raise ValueError('report projection integrity')
    elif observation_tags or plan_ref is not None:
        raise ValueError('missing report history')
    events = db.execute('SELECT uid,at,asset,principal,kind,source,received,body,hash FROM event')
    events.row_factory = None
    pair = shape = None
    for row in events:
        uid, at, asset, principal, kind, source, received, body, tag = row
        if type(received) is not int or type(at) is not int or type(body) is not str:
            raise ValueError('event integrity')
        # Adjacent events often differ only in uid. Reconstruct the complete
        # canonical text with an escape-free identifier and compare every
        # byte. No parsed record or trust decision survives this replay.
        if not (shape and (at, asset, principal) == shape[0]
                and type(uid) is str and uid.isascii() and uid.isalnum()
                and body == shape[1] + uid + shape[2]):
            shape = _event_shape(body, uid, at, asset, principal)
        if digest_canonical(body) != tag:
            raise ValueError('event integrity')
        # Reuse only the byte-checked canonical object. Preserve the exact
        # [source,kind,event,received] encoding used by ingest and retirement.
        if type(source) is not str or type(kind) is not str:
            raise ValueError('event integrity')
        if pair != (source, kind):
            pair = (source, kind)
            prefix = canonical(pair)[:-1]
        witness = digest_canonical(f'{prefix},{body},{received}]')
        if witness not in signed_events:
            raise ValueError('event integrity')
        signed_events.remove(witness)
        if inventory is not None:
            inventory.retain(witness, source, body)
    if signed_events:
        raise ValueError('missing unretired event')
    if db.execute('SELECT 1 FROM incident i, json_each(i.ids) j WHERE NOT EXISTS (SELECT 1 FROM event e WHERE e.uid=j.value)').fetchone():
        raise ValueError('missing evidence')
    if restart_prefixes is not None:
        # The independent replay above authenticated each link and projection.
        # Read the exact same snapshot in the normal source verifier's format.
        # The caller keeps these provisional until all tenant transactions close.
        mac = _source_mac(_audit_key(db, cfg, t), t)
        total = 0
        for count, encoded in _audit_blocks(db, i):
            mac.update(encoded)
            total += count
        if not total or total != i:
            raise ValueError('incomplete restart prefix')
        restart_prefixes[t] = _source_checkpoint(mac, total, prev, source_ref, source_seen)
    return prev

# Same ceiling as the offline delivery reviewer. Includes nonce and AEAD tag.
MAX_ARCHIVE = 64 * 1024 * 1024


def _write_staged(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
        if stream.write(data) != len(data):
            raise OSError('short backup write')
        stream.flush()
        os.fsync(stream.fileno())
    if read_file(path, len(data)) != data:
        raise ValueError('staged backup mismatch')


def _sync_folder(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _publish_backup(cfg, tenant, versions, staged, destination):
    """Both files and directories need atomic no-replace, even for an empty target."""
    # Linux staging only. Never emulate this with exists() followed by replace().
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    old, new = os.fsencode(staged), os.fsencode(destination)
    if b'\0' in new or not destination.name:
        raise ValueError('invalid backup destination')
    _sync_folder(staged.parent)
    for purpose, (identity, material) in versions.items():
        observed, data = _key_version(cfg, tenant, purpose)
        if observed != identity or not hmac.compare_digest(data, material):
            raise ValueError('key changed during backup or recovery')
    at_fdcwd, no_replace = -100, 1
    if rename(at_fdcwd, old, at_fdcwd, new, no_replace):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    # An error here leaves a complete but durability-uncertain destination.
    _sync_folder(destination.parent)
    _sync_folder(staged.parent)


def _backup_keys(cfg, tenant):
    return {purpose: _key_version(cfg, tenant, purpose) for purpose in ('audit', 'backup')}


def snapshot(cfg, t, path):
    versions = _backup_keys(cfg, t)
    out = Path(path)
    # Database backup API captures a consistent committed view including WAL.
    with txn(cfg, t, False) as src:
        pages = src.execute('PRAGMA page_count').fetchone()[0]
        page_size = src.execute('PRAGMA page_size').fetchone()[0]
        if pages * page_size > MAX_ARCHIVE:
            raise ValueError('oversized backup')
        mem = sqlite3.connect(':memory:')
        try:
            src.backup(mem)
            head = verify(mem, cfg, t)
            payload = canonical(dict(db=base64.b64encode(mem.serialize()).decode(),
                                     scope=cfg['tenants'][t], issuer=cfg['issuer'], source=t, head=head)).encode()
        finally:
            mem.close()
    nonce = os.urandom(12)
    if len(payload) + len(nonce) + 16 > MAX_ARCHIVE:
        raise ValueError('oversized backup')
    bound = canonical([t, head, 1]).encode()
    archive = nonce + AESGCM(versions['backup'][1]).encrypt(nonce, payload, bound)
    with tempfile.TemporaryDirectory(dir=out.parent) as work:
        staged = Path(work) / 'snapshot'
        _write_staged(staged, archive)
        _publish_backup(cfg, t, versions, staged, out)
    return head


def _inspect_backup(path, cfg, tenant, head):
    db = sqlite3.connect(path.resolve().as_uri() + '?mode=ro&immutable=1', uri=True)
    try:
        if (db.execute('PRAGMA integrity_check').fetchall() != [('ok',)]
                or db.execute('SELECT * FROM meta').fetchall() != [(tenant, 1)]
                or verify(db, cfg, tenant) != head):
            raise ValueError('invalid backup')
        tables = ('incident', 'operation', 'event', 'audit', 'receipt', 'revoked')
        result = {k: db.execute('SELECT count(*) FROM ' + k).fetchone()[0] for k in tables}
        result['pending_reconciliation'] = db.execute(
            "SELECT count(*) FROM operation WHERE state IN ('approved','uncertain')").fetchone()[0]
        return result
    finally:
        db.close()


def recover(cfg, t, path, head, target):
    versions = _backup_keys(cfg, t)
    raw = read_file(Path(path), MAX_ARCHIVE)
    bound = canonical([t, head, 1]).encode()
    payload = AESGCM(versions['backup'][1]).decrypt(raw[:12], raw[12:], bound)
    bundle = json.loads(payload)
    if bundle['head'] != head or bundle['source'] != t:
        raise ValueError('backup scope')
    policy = canonical(bundle['scope'])
    out = Path(target)
    # Quarantine only. Do not expose an unverified database under the requested name.
    with tempfile.TemporaryDirectory(dir=out.parent) as work:
        staged = Path(work) / 'quarantine'
        staged.mkdir(mode=0o700)
        database = staged / 'recovered.db'
        _write_staged(database, base64.b64decode(bundle['db'], validate=True))
        result = _inspect_backup(database, cfg, t, head)
        result['policy_matches'] = (policy == canonical(cfg['tenants'][t])
                                    and canonical(bundle['issuer']) == canonical(cfg['issuer']))
        _write_staged(staged / 'quarantined-policy.json', policy.encode())
        _sync_folder(staged)
        _publish_backup(cfg, t, versions, staged, out)
    return result
