"""Time-limited, opt-in assessment of local records. No network clients or command execution."""
import asyncio
import hashlib
import json
import logging
import secrets
from collections import Counter

from .engine import check, open_case
from . import posture
from .reports import POLICIES
from .store import audit, canonical, digest, insert_event, now, rows, txn, verify, record_plans, record_case_state
from .types import Event

LOG = logging.getLogger(__name__)
DDL = """
CREATE TABLE IF NOT EXISTS plan(
  id TEXT PRIMARY KEY, actor TEXT, scope_hash TEXT, started INTEGER, expires INTEGER,
  cadence INTEGER, due INTEGER, state TEXT, targets TEXT, generation INTEGER DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS one_plan ON plan((1)) WHERE state IN ('active','paused');
CREATE TABLE IF NOT EXISTS report(
  plan TEXT, control TEXT, asset TEXT, at INTEGER, verdict TEXT, witness TEXT, pending_failure INTEGER,
  PRIMARY KEY(plan,control,asset));
CREATE TABLE IF NOT EXISTS report_history(
  plan TEXT, control TEXT, asset TEXT, observed INTEGER, body TEXT NOT NULL, tag TEXT UNIQUE NOT NULL,
  PRIMARY KEY(plan,control,asset,observed));
CREATE TABLE IF NOT EXISTS assessment(
  id TEXT PRIMARY KEY, plan TEXT, started INTEGER, generation INTEGER, results TEXT,
  UNIQUE(plan,generation));
CREATE TABLE IF NOT EXISTS control_case(
  control TEXT, asset TEXT, incident TEXT, verdict TEXT, last_evidence TEXT,
  PRIMARY KEY(control,asset));
CREATE INDEX IF NOT EXISTS adverse_reports ON report_history(plan,control,asset,observed)
  WHERE json_extract(body,'$.result') IN ('fail','unknown');
CREATE INDEX IF NOT EXISTS scan_timeline ON assessment(plan, generation DESC);
CREATE INDEX IF NOT EXISTS feed_timeline ON event(source, asset, at);
"""

def current(db):
    result = rows(db, "SELECT * FROM plan WHERE state IN ('active','paused')")
    return result[0] if result else None

def targets(plan):
    return json.loads(plan['targets'])

def policy_key(scope):
    return digest([scope, POLICIES])

def invalid(plan, scope, at):
    if plan['expires'] <= at:
        return 'expired'
    account = scope['access'].get(plan['actor'], {})
    if account.get('role') != 'owner' or account.get('until', 0) <= at:
        return 'authorization_lost'
    if plan['scope_hash'] != digest([policy_key(scope),plan['actor'],plan['id'],plan['targets'],plan['started'],plan['expires'],plan['cadence']]):
        return 'scope_changed'
    return None

def enroll(db, scope, actor, x, at):
    check(not current(db), 409)
    check(at + x.interval_seconds < x.expires <= min(at + 86400 * 30, scope['access'][actor]['until']))
    pairs = sorted((item.control, item.asset) for item in x.bindings)
    check(len(set(pairs)) == len(pairs))
    for control, asset in pairs:
        policy = POLICIES.get(control)
        check(policy and asset in policy['assets'] and asset in scope['assets'], 403)
        check(policy['source'] in scope['sources'], 403)
        check(x.interval_seconds <= policy['max_age'])
    identifier = secrets.token_hex(32)
    binding_hash = digest([policy_key(scope),actor,identifier,canonical(pairs),at,x.expires,x.interval_seconds])
    db.execute("""INSERT INTO plan(id,actor,scope_hash,started,expires,cadence,due,state,targets)
                  VALUES(?,?,?,?,?,?,?,'active',?)""",
               (identifier, actor, binding_hash, at, x.expires, x.interval_seconds,
                at + x.interval_seconds, canonical(pairs)))
    return {'enrollment': identifier, 'next': at+x.interval_seconds, 'pairs': len(pairs)}

def command(db, scope, x, at):
    plan = current(db)
    check(plan and plan['id'] == x.enrollment, 404)
    if x.command == 'revoke':
        db.execute("UPDATE plan SET state='revoked' WHERE id=?", (plan['id'],))
        return {'state': 'revoked'}
    check(not invalid(plan, scope, at), 409)
    if x.command == 'pause':
        check(plan['state'] == 'active', 409)
        db.execute("UPDATE plan SET state='paused' WHERE id=?", (plan['id'],))
        return {'state': 'paused'}
    check((x.command == 'resume') == (plan['state'] == 'paused'), 409)
    db.execute("UPDATE plan SET state='active',due=? WHERE id=?", (at, plan['id']))
    return {'state': 'active', 'next': at}

def observe(db, cfg, t, who, source, x, at):
    scope = cfg["tenants"][t]
    plan = current(db)
    check(plan and plan['id'] == x.enrollment, 404)
    check(plan['state'] == 'active' and not invalid(plan, scope, at), 409)
    check([x.control, x.asset] in targets(plan), 403)
    rule = POLICIES[x.control]
    check(rule['source'] == source and rule['profile'] != 'heartbeat', 403)
    check(at-604800 <= x.observed_at <= at)
    binding = (plan['id'], x.control, x.asset)
    check((rule['profile'] in posture.PRODUCERS)==(x.summary is not None))
    if x.summary:
        check(x.summary.urgent<=x.summary.findings and
              x.result==posture.verdict(x.summary.model_dump()))
    body = x.model_dump(exclude_none=True)
    witness = digest(body)
    old = db.execute('SELECT at,verdict,witness FROM report WHERE plan=? AND control=? AND asset=?',
                     binding).fetchone()
    if old and old[0] == x.observed_at and old[1] == x.result:
        check(old[2]==witness,409)
        return {'accepted': False, 'duplicate': True}
    check(not old or old[0] < x.observed_at, 409)
    tag = audit(db,cfg,t,who,'observation',witness)
    db.execute('INSERT INTO report_history VALUES(?,?,?,?,?,?)',(*binding,x.observed_at,canonical(body),tag))
    # Preserve transient failures until a worker consumes them, even if a pass arrives first.
    failed = x.observed_at if x.result == 'fail' else None
    db.execute("""INSERT INTO report VALUES(?,?,?,?,?,?,?)
        ON CONFLICT(plan,control,asset) DO UPDATE SET
        at=excluded.at, verdict=excluded.verdict, witness=excluded.witness,
        pending_failure=COALESCE(excluded.pending_failure,report.pending_failure)""",
        (*binding, x.observed_at, x.result, witness, failed))
    db.execute('UPDATE plan SET due=min(due,?) WHERE id=?', (at+2,plan['id']))
    return {'accepted': True, 'duplicate': False}

def report_cursor(db, binding):
    """Maintenance generations never advance a binding's signed report cursor."""
    prior=db.execute("""SELECT json_extract(item.value,'$.observed_at')
        FROM assessment a, json_each(a.results) item WHERE a.plan=?
        AND json_extract(item.value,'$.control')=? AND json_extract(item.value,'$.asset')=?
        AND json_extract(item.value,'$.report_ref') IS NOT NULL
        ORDER BY a.generation DESC LIMIT 1""",binding).fetchone()
    return prior[0] if prior else -1


def pending_adverse(db, binding):
    """Return the oldest unevaluated failure or gap after the last signed report result."""
    cursor = report_cursor(db, binding)
    return db.execute("""SELECT observed,json_extract(body,'$.result') FROM report_history
        WHERE plan=? AND control=? AND asset=? AND observed>?
        AND json_extract(body,'$.result') IN ('fail','unknown')
        ORDER BY observed LIMIT 1""",(*binding,cursor)).fetchone()


def read_signal(db, plan, control, asset, at, consume=True):
    rule = POLICIES[control]
    source = rule['source']
    state = db.execute('SELECT until FROM health WHERE source=?', (source,)).fetchone()
    if state and state[0] > at:
        return 'deferred', None, 'maintenance'
    if rule['profile'] == 'heartbeat':
        row = db.execute('SELECT max(at) FROM event WHERE source=? AND asset=? AND at<=?',
                         (source, asset, at)).fetchone()
        seen = row[0]
        result = 'pass'
    else:
        binding = (plan['id'],control,asset)
        row = db.execute('SELECT at,verdict,pending_failure FROM report WHERE plan=? AND control=? AND asset=?',
                         binding).fetchone()
        if not row:
            return 'unknown', None, 'missing'
        seen, result, failed_at = row
        pending = pending_adverse(db,binding)
        if pending:
            seen, result = pending
            # The projection marks the newest outstanding failure. Earlier
            # results advance only the signed cursor, never this high-water mark.
            if consume and seen == failed_at:
                db.execute('UPDATE report SET pending_failure=NULL WHERE plan=? AND control=? AND asset=?',
                           binding)
    if seen is None:
        return 'unknown', None, 'missing'
    if seen > at or at-seen > rule['max_age']:
        return 'unknown', seen, 'stale'
    return result, seen, 'recent_event' if rule['profile']=='heartbeat' else 'reported'

def signal_reference(db, plan, control, asset, observed):
    """Bind all events tied at the latest eligible second in the verified transaction."""
    source = POLICIES[control]['source']
    header = ['passive-signal-v1', plan['id'], control, source, asset, observed]
    ref = hashlib.sha256((canonical(header)+'\n').encode())
    found = False
    for row in db.execute("""SELECT uid,hash,kind,received FROM event
            WHERE source=? AND asset=? AND at=? ORDER BY uid""", (source,asset,observed)):
        ref.update((canonical(tuple(row))+'\n').encode())
        found = True
    check(found,503)
    return ref.hexdigest()


def record(db, cfg, t, plan, run_id, asset, control, at):
    rule = POLICIES[control]
    verdict, observed, reason = read_signal(db, plan, control, asset, at)
    item = dict(asset=asset, control=control, result=verdict, observed_at=observed,
                reason=reason, incident=None, evidence=None)
    if verdict=='pass' and rule['profile']=='heartbeat':
        item['signal_ref'] = signal_reference(db,plan,control,asset,observed)
    if observed is not None and rule['profile']!='heartbeat':
        entry = db.execute('SELECT body FROM report_history WHERE plan=? AND control=? AND asset=? AND observed=?',
                           (plan['id'],control,asset,observed)).fetchone()
        check(entry,503)
        report = json.loads(entry[0])
        item['report_ref'] = digest(report)
        if 'summary' in report:
            item['summary'] = report['summary']
    priority = rule['priority'] if verdict=='fail' else 2
    if verdict=='fail' and 'summary' in item and (item['summary']['urgent'] or
            cfg['tenants'][t]['assets'][asset]['criticality']=='high'):
        priority = 1
    previous = db.execute("""SELECT c.verdict,c.incident,i.state,c.last_evidence,i.p FROM control_case c
        JOIN incident i ON i.id=c.incident WHERE c.asset=? AND c.control=?""",
        (asset,control)).fetchone()
    live = previous and previous[2] != 'closed'
    if live:
        item.update(incident=previous[1],evidence=previous[3])
    if verdict == 'deferred' or (not live and verdict=='pass'):
        return item
    same_level = live and previous[0]==verdict and previous[4]<=priority
    if same_level:
        prior=db.execute('''SELECT e.body FROM assessment a JOIN event e ON a.id=json_extract(e.body,?)
                            WHERE a.plan=? AND e.uid=?''',('$.run',plan['id'],previous[3])).fetchone()
        # A repeated verdict can represent a new report, a gap becoming
        # observed, or a new enrollment. Reuse only unchanged evidence.
        if prior:
            proof=json.loads(prior[0])
            fields = ('asset','control','reason','observed_at','report_ref','signal_ref')
            if canonical({k:proof[k] for k in fields if k in proof}) == canonical(
                    {k:item[k] for k in fields if k in item}):
                return item
    kind = {'unknown':'assessment_gap','fail':'assessment_failed','pass':'assessment_passed'}[verdict]
    uid = digest([t,run_id,control,asset,verdict,observed])
    event = Event(schema_version='1.0', uid=uid, at=at, asset=asset, kind=kind).model_dump()
    event.update(control=control, observed_at=observed, reason=reason, run=run_id)
    for field in ('report_ref','signal_ref'):
        if field in item:
            event[field]=item[field]
    witness = insert_event(db, 'assessment', kind, event, at)
    audit(db,cfg,t,'scheduler','ingest',witness)
    if not live:
        case = open_case(db,cfg['tenants'][t],event,[uid],priority,'Assessment / '+control)
    else:
        case = previous[1]
        db.execute("INSERT INTO review(incident,actor,body,at) VALUES(?,'scheduler',?,?)",
                   (case,canonical({'action':'assessment','result':verdict,'evidence':uid}),at))
        if verdict=='pass':
            # A fresh proof after re-enrollment needs its own independent decision.
            db.execute("UPDATE incident SET state='acknowledged',verifier=NULL WHERE id=? AND state='verified'",
                       (case,))
        else:
            # New adverse evidence invalidates previous verification, even during owner review.
            db.execute("""UPDATE incident SET p=min(p,?), due=min(due,?), updated=?,
                state=CASE WHEN state='verified' THEN 'acknowledged' ELSE state END, verifier=NULL
                WHERE id=?""", (priority,at+(900 if priority==1 else 86400),at,case))
            if priority==1 and not same_level:
                from .engine import notice
                notice(db,cfg['tenants'][t],case,['duty'])
    db.execute('INSERT OR REPLACE INTO control_case VALUES(?,?,?,?,?)',
               (control,asset,case,verdict,uid))
    item.update(incident=case,evidence=uid)
    return item

def signal_deadline(db, item, at):
    """First second the selected evidence can change under the tenant writer lock."""
    rule = POLICIES[item['control']]
    source = rule['source']
    if item['reason'] == 'maintenance':
        return db.execute('SELECT until FROM health WHERE source=?', (source,)).fetchone()[0]
    seen = item['observed_at']
    deadline = None
    if seen is not None:
        if seen > at:
            deadline = seen
        elif item['reason'] != 'stale':
            deadline = seen + rule['max_age'] + 1
    if rule['profile'] == 'heartbeat':
        # Ingestion permits small positive clock skew. Even a missing or
        # stale heartbeat can become eligible without a concurrent write.
        next_at = db.execute("""SELECT min(at) FROM event
            WHERE source=? AND asset=? AND at>?""", (source, item['asset'], at)).fetchone()[0]
        if next_at is not None and (deadline is None or next_at < deadline):
            deadline = next_at
    return deadline


def cycle(cfg, t, clock=now):
    """Exactly one transaction per due generation. A crash rolls back the claim and all effects."""
    if cfg.get('mode') != 'isolated':
        raise PermissionError('isolated only')
    scope = cfg['tenants'][t]
    with txn(cfg,t,False) as db:
        p = current(db)
        if not p or (not invalid(p,scope,clock()) and
                     (p['state']!='active' or p['due']>clock())):
            return
    with txn(cfg,t) as db:
        plan = current(db)
        if not plan:
            return
        verify(db,cfg,t)
        at = clock()
        reason = invalid(plan,scope,at)
        if reason:
            db.execute('UPDATE plan SET state=? WHERE id=?',(reason,plan['id']))
            audit(db,cfg,t,'scheduler',reason,plan['id'])
            record_plans(db,cfg,t,'scheduler')
            return
        if plan['state']!='active' or plan['due']>at:
            return
        generation = plan['generation']+1
        run_id = digest([t,plan['id'],generation])
        results = [record(db,cfg,t,plan,run_id,asset,control,at)
                   for control,asset in targets(plan)]
        # Bind the deadline to the actual selection. Re-reading the queue
        # after INSERT would skip a provisionally consumed adverse report.
        deadlines = [signal_deadline(db, item, at) for item in results]
        boundary = min([plan['expires']] + [d for d in deadlines if d is not None])
        check(clock() < boundary,409)
        db.execute('INSERT INTO assessment VALUES(?,?,?,?,?)',
                   (run_id,plan['id'],at,generation,canonical(results)))
        due=at+plan['cadence']
        for item in results:
            if 'report_ref' in item and db.execute(
                    'SELECT 1 FROM report WHERE plan=? AND control=? AND asset=? AND at>?',
                    (plan['id'],item['control'],item['asset'],item['observed_at'])).fetchone():
                # A newer report was held behind a failure or gap. Evaluate
                # it promptly in a separate committed generation.
                due=min(due,at+2)
        db.execute('UPDATE plan SET generation=?,due=? WHERE id=?',(generation,due,plan['id']))
        audit(db,cfg,t,'scheduler','assess',digest([run_id,at,results]))
        if any(item['incident'] is not None for item in results):
            record_case_state(db,cfg,t,'scheduler')
        record_plans(db,cfg,t,'scheduler')
        # Generation, case, evidence and receipt writes are still provisional.
        # Re-read the active policy after that work, even if the scope object
        # was replaced. Never publish a generation across a clock rollback.
        finished = clock()
        active_scope = cfg.get('tenants', {}).get(t)
        check(cfg.get('mode') == 'isolated' and active_scope is not None
              and at <= finished < boundary and not invalid(plan, active_scope, finished), 409)
        return results

async def _poll_tenant(cfg, tenant, status, stop):
    """One outstanding cycle at most, including while waiting for a writer."""
    delay = 1
    while not stop.is_set():
        try:
            await asyncio.to_thread(cycle, cfg, tenant)
        except Exception:
            delay = min(60, 2 * delay)
            stamp = now()
            status[tenant] = {'checked':stamp, 'retry_after':stamp + delay}
            LOG.warning('Local assessment deferred. Check the scoped scheduler health.')
        else:
            delay = 1
            status[tenant] = {'checked':now(), 'retry_after':None}
        # The retry timer uses the event loop's monotonic clock. The
        # published wall-clock deadline is informational only.
        try:
            await asyncio.wait_for(stop.wait(), timeout=delay)
        except TimeoutError:
            pass


async def scheduler(cfg, status, stop):
    """Poll configured tenants independently and drain all cycles on normal stop."""
    async with asyncio.TaskGroup() as workers:
        for tenant in tuple(cfg['tenants']):
            workers.create_task(_poll_tenant(cfg, tenant, status, stop))


def report_backlog(db, plan, results):
    """Read only the active enrollment. A sequence of passes needs one evaluation."""
    latest = {(r['control'], r['asset']): r for r in results}
    waiting = set()
    adverse = 0
    for control, asset, stamp in db.execute('SELECT control,asset,at FROM report WHERE plan=?',
                                             (plan['id'],)):
        key = (control, asset)
        binding = (plan['id'], *key)
        row = latest.get(key, {})
        if row.get('report_ref') and row['observed_at'] == stamp:
            continue
        # A deferred result can follow a committed observation. Count only
        # actual undrained reports, even when maintenance spans many runs.
        cursor = report_cursor(db, binding)
        if cursor < stamp:
            waiting.add(key)
            adverse += db.execute("""SELECT count(*) FROM report_history
                WHERE plan=? AND control=? AND asset=? AND observed>?
                AND json_extract(body,'$.result') IN ('fail','unknown')""",
                (*binding, cursor)).fetchone()[0]
    return waiting, adverse


def pass_blocker(db, plan, item, at, waiting, last_run):
    """Never present a historical pass as current while its replacement is queued."""
    key = item['control'], item['asset']
    rule = POLICIES[item['control']]
    seen = item['observed_at']
    if key in waiting:
        return 'awaiting_evaluation'
    if seen is None or not 0 <= at-seen <= rule['max_age']:
        return 'stale'
    # A request to run or resume changes due without committing a generation.
    if not last_run <= at <= min(plan['due'], last_run + plan['cadence']):
        return 'overdue_evaluation'
    if rule['profile'] == 'heartbeat':
        _, observed, _ = read_signal(db, plan, *key, at, consume=False)
        if observed != seen or item.get('signal_ref') != signal_reference(db,plan,*key,seen):
            return 'awaiting_evaluation'
    return None


def view(db, scope, at, worker):
    plans=rows(db,'SELECT * FROM plan ORDER BY rowid DESC LIMIT 1')
    if not plans:
        return {'state':'disabled','worker':worker,'results':[],
                'pending_bindings':0,'pending_adverse':0}
    p=plans[0]
    state=p['state']
    if state in ('active','paused'):
        state=invalid(p,scope,at) or state
    latest=rows(db,'SELECT * FROM assessment WHERE plan=? ORDER BY generation DESC LIMIT 1',p['id'])
    results = json.loads(latest[0]['results']) if latest else []
    waiting, adverse = report_backlog(db, p, results) if state == 'active' else (set(), 0)
    maintenance = {row[0] for row in db.execute('SELECT source FROM health WHERE until>?', (at,))}
    for item in results:
        if item['result'] != 'pass':
            continue
        if state != 'active':
            reason = state
        elif POLICIES[item['control']]['source'] in maintenance:
            reason = 'maintenance'
        else:
            reason = pass_blocker(db, p, item, at, waiting, latest[0]['started'])
        if reason:
            item.update(result='deferred' if reason == 'maintenance' else 'unknown',
                        reason=reason, evidence=None)
            item.pop('report_ref', None)
            item.pop('signal_ref', None)
            item.pop('summary', None)
    return {'enrollment':p['id'],'state':state,'worker':worker,'generation':p['generation'],
            'expires':p['expires'],'due':p['due'] if state=='active' else None,
            'last_run':latest[0]['started'] if latest else None,'bindings':targets(p),
            'results':results,'pending_bindings':len(waiting),'pending_adverse':adverse}

def confirm_publication(db, scope, op, request, stamp):
    """Recheck provisional assessment receipts under the same writer lock."""
    if op in ('assessment-grant', 'assessment-report', 'assessment-plan') or (
            op == 'assessment-command' and request.command != 'revoke'):
        plan = current(db)
        check(plan and plan['started'] <= stamp and not invalid(plan, scope, stamp),
              403 if op == 'assessment-grant' else 409)
    elif op == 'decision' and request.action in ('verify', 'close'):
        case = db.execute('SELECT title FROM incident WHERE id=?', (request.case,)).fetchone()
        if case and case[0].startswith('Assessment / '):
            # The first decision check binds the exact proof and reviewer.
            # Cadence, freshness and eligible heartbeat can change during audit.
            status = view(db, scope, stamp, None)
            check(status['state'] == 'active' and any(
                row['incident'] == request.case and row['evidence'] == request.evidence
                and row['result'] == 'pass' for row in status['results']), 409)


def exposition(status):
    # No tenant names, raw event labels, endpoint identifiers or evidence references.
    counts = Counter(r['result'] for r in status['results'])
    worker = status.get('worker') or {}
    pending = status.get('pending_bindings', 0)
    unsettled = any(item['reason'] in ('awaiting_evaluation','overdue_evaluation')
                    for item in status['results'])
    stamp = now()
    fresh = (not pending and not counts['deferred'] and not unsettled
             and status['state']=='active' and status['last_run'] and status['due']>=stamp
             and not worker.get('retry_after') and stamp-10 <= worker.get('checked',0) <= stamp)
    lines = ['# TYPE cyberengine_assessment_current gauge',
             'cyberengine_assessment_current '+str(int(bool(fresh))),
             '# TYPE cyberengine_assessment_pending_bindings gauge',
             'cyberengine_assessment_pending_bindings '+str(pending),
             '# TYPE cyberengine_assessment_pending_adverse gauge',
             'cyberengine_assessment_pending_adverse '+str(status.get('pending_adverse', 0)),
             '# TYPE cyberengine_assessment_checks gauge']
    for result in ('pass','fail','unknown','deferred'):
        lines.append('cyberengine_assessment_checks{result="'+result+'"} '+str(counts[result]))
    return '\n'.join(lines)+'\n'


def overview(db,scope,at,worker):
    """Show only active, opted-in bindings. Previously accepted assessments remain historical."""
    status = view(db,scope,at,worker)
    counts = dict.fromkeys(('pass','fail','unknown','deferred'),0)
    output = dict(state=status['state'],as_of=at,counts=counts,checks=[],trend=[],
                  coverage_percent=None,failed_weight_percent=None,awaiting_review=0,overdue=0)
    if status['state']!='active':
        return output
    plan = current(db)
    output.update(expires=plan['expires'],generation=plan['generation'],next_due=plan['due'])
    measured = {(r['control'],r['asset']):r for r in status['results']}
    failed = weight = 0
    for control,asset in targets(plan):
        policy = POLICIES[control]
        details = scope['assets'][asset]
        row = measured.get((control,asset),{})
        verdict,observed,reason = read_signal(db,plan,control,asset,at,consume=False)
        if row.get('reason') == 'overdue_evaluation' and verdict == 'pass':
            verdict,reason = 'unknown','overdue_evaluation'
        elif reason!='maintenance' and (not row or row['observed_at']!=observed or row['result']!=verdict):
            # No credit for pending corrections or a new enrollment without a worker result.
            verdict,reason = 'unknown','awaiting_evaluation'
        counts[verdict]+=1
        case = db.execute('''SELECT i.id,i.state,i.due,i.p FROM control_case c
            JOIN incident i ON c.incident=i.id WHERE c.control=? AND c.asset=? AND i.state!='closed' ''',
            (control,asset)).fetchone()
        factor = 2 if details['criticality']=='high' else 1
        if verdict in ('pass','fail'):
            weight+=factor
            failed+=factor*int(verdict=='fail')
        entry = dict(control=control,asset=asset,owner=details['owner'],label=policy['label'],
                     provider=policy['profile'],result=verdict,reason=reason,observed_at=observed,
                     priority=None,case=None,state=None,due=None,overdue=False,
                     action=policy['review'] if verdict!='pass' else 'Continue scheduled review.')
        if reason=='reported' and 'summary' in row:
            entry.update(findings=row['summary']['findings'],urgent=row['summary']['urgent'],
                         incomplete=row['summary']['incomplete'])
        if case:
            entry.update(case=case[0],state=case[1],due=case[2],priority=case[3],overdue=case[2]<at)
            output['overdue']+=int(entry['overdue'])
            if verdict=='pass':
                output['awaiting_review']+=1
                entry['action']='Owner closure required.' if case[1]=='verified' else 'Independent verification required.'
        output['checks'].append(entry)
    output['checks'].sort(key=lambda x:(x['priority'] or 3,x['due'] or 0,x['control'],x['asset']))
    output['coverage_percent']=round(100*(counts['pass']+counts['fail'])/len(output['checks']),1)
    if weight:
        output['failed_weight_percent']=round(100*failed/weight,1)
    recent=rows(db,'SELECT started,generation,results FROM assessment WHERE plan=? ORDER BY generation DESC LIMIT 12',plan['id'])
    for run in reversed(recent):
        tally = Counter(item['result'] for item in json.loads(run['results']))
        output['trend'].append(dict(at=run['started'],generation=run['generation'],
                                    counts={key:tally[key] for key in counts}))
    return output
