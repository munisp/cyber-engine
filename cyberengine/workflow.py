"""Approval and reconciliation for the embedded staging target only."""
import httpx, secrets, json
from .store import now, canonical, digest, rows
from .engine import check, get_case

def scope_hash(t, scope, op):
    return digest([t, digest(scope), op['id'], op['requester'], op['incident'], op['action'], op['expires']])

def propose(db, t, scope, who, x):
    c = get_case(db, x.case)
    check(c['state'] in ('open', 'acknowledged'), 409)
    op = dict(id=secrets.token_hex(12), incident=x.case, requester=who,
        approver=None, action=x.action, scope='', expires=now() + x.ttl, state='pending',
        created=now(), revision=digest(scope))
    op['scope'] = scope_hash(t, scope, op)
    db.execute('INSERT INTO operation VALUES(:id,:incident,:requester,:approver,:action,:scope,:expires,:state,:created,:revision)',
        op)
    return op

def fetch_op(db, t, scope, x, rollback=False):
    r = db.execute('SELECT * FROM operation WHERE id=?', (x.action_id,)).fetchone()
    check(r, 404)
    op = dict(r)
    check(x.scope == op['scope'], 409)
    if not rollback:
        check(scope_hash(t, scope, op) == x.scope and op['expires'] > now(), 409)
        check(get_case(db, op['incident'])['state'] in ('open', 'acknowledged'), 409)
    return op

def vote(db, t, scope, who, x):
    op = fetch_op(db, t, scope, x, x.decision == 'rollback')
    check(op['requester'] != who, 403)
    if x.decision=='rollback':
        check(op['state'] in ('applied', 'approved', 'uncertain', 'pending'), 409)
        db.execute('UPDATE receipt SET until=0 WHERE id=?', (op['id'],))
        state = 'rolled_back'
    else:
        check(op['state'] == 'pending', 409)
        state = 'approved' if x.decision == 'approve' else 'rejected'
    db.execute('UPDATE operation SET state=?,approver=? WHERE id=?', (state, who, op['id']))
    return {'state': state}

def permit(cfg, t, op):
    if cfg.get('mode') != 'isolated':
        return False
    if cfg.get('policy')=='embedded':
        return op['action'] in ('temporary_gate', 'ticket') and bool(op['approver']) and (op['approver'] != op['requester'])
    url = cfg.get('opa_url', '')
    if not url.startswith('https://'):
        return False
    try:
        from .collect import url_check
        import ssl
        url_check(url)
        with httpx.Client(verify=ssl.create_default_context(cafile=str(cfg['_root']/'tls.pem')),trust_env=False,timeout=2,follow_redirects=False) as c:
            r = c.post(url, json={'input': dict(op, tenant=t, environment='isolated')})
            return r.status_code == 200 and r.json().get('result') is True
    except (httpx.HTTPError,ValueError,AttributeError):
        return False

def dispatch(db, cfg, t, scope, who, x, simulate_lost_ack=False):
    op = fetch_op(db, t, scope, x)
    check(op['approver'] and len({op['approver'], op['requester'], who}) == 3, 403)
    check(op['state'] in ('approved', 'uncertain', 'applied'), 409)
    prior = db.execute('SELECT scope FROM receipt WHERE id=?', (op['id'],)).fetchone()
    if prior:
        check(prior[0] == op['scope'], 409)
        db.execute("UPDATE operation SET state='applied' WHERE id=?", (op['id'],))
        return {'state': 'applied', 'reconciled': True}
    check(op['state'] == 'approved', 409)
    check(permit(cfg, t, op), 503)
    check(now() < op['expires'], 409)
    asset = get_case(db, op['incident'])['asset']
    db.execute('INSERT INTO receipt VALUES(?,?,?,?,?,?)', (op['id'], x.scope, now(), op['expires'], op['action'], asset))
    state = 'uncertain' if simulate_lost_ack else 'applied'
    db.execute('UPDATE operation SET state=? WHERE id=?', (state, op['id']))
    return {'state': state, 'reconciled': False}

def gate(db, asset, category):
    active = bool(db.execute("SELECT 1 FROM receipt WHERE kind='temporary_gate' AND asset=? AND until>?", (asset, now())).fetchone())
    return dict(allow=not (active and category == 'restricted'), active=active, mode='local-policy-exercise')
