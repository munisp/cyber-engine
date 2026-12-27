import json, math, statistics
from collections import Counter
from fastapi import HTTPException
from .catalog import RULES, PAIRS, ATTESTATIONS, CLEARANCES
from .assurance import supplier_active
from .store import now, digest, digest_canonical, canonical, rows, audit, record_sources

def check(condition, code=422):
    if not condition:
        raise HTTPException(code, 'rejected')

def recheck_authority(scope, who, role, source, token, stamp):
    """A bearer may have waited for a write lock or a long ledger verification."""
    check(token['_deadline'] > stamp,401)
    member = scope['access'].get(who,{})
    check(member.get('role') == role and member.get('source') == source
          and member.get('until',0) > stamp,403)

def notice(db, scope, case, recipients):
    for role in recipients:
        dest = scope['contacts'][role]
        db.execute('INSERT OR IGNORE INTO notice VALUES(?,?,?,?,?)', (digest([case, role]), dest, case, now(), 'local-inbox'))

def open_case(db, scope, e, ids, priority, title):
    key = digest([title, ids])
    owner = scope['assets'][e['asset']]['owner']
    stamp = now()
    added=db.execute('INSERT OR IGNORE INTO incident VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
        (key,title,e['asset'],owner,priority,'open',canonical(ids),stamp,stamp+(900 if priority==1 else 86400),stamp,None,None)).rowcount
    if added and priority == 1:
        notice(db, scope, key, ['duty'])
    return key

def validate(e, source, scope, stamp):
    k = e['kind']
    check(k in RULES and RULES[k][0] == source, 403)
    check(e['asset'] in scope['assets'])
    check((e.get('remediates') is not None)==(k in CLEARANCES))
    kind = CLEARANCES.get(k,k)
    if kind in ATTESTATIONS:
        check(scope['assets'][e['asset']]['type']==ATTESTATIONS[kind][2],403)
    check(stamp - 86400 * 7 <= e['at'] <= stamp + 15)
    check(e['principal'] is None or e['principal'] in scope['principals'])
    if k in ('identity_anomaly', 'secret_flag', 'grant_change', 'identity_ok'):
        check(e['principal'] is not None)
    if k in ('affected','replacement'):
        check(e['component'] in scope['components'] and e['version'] in scope['components'][e['component']])
        check(e['advisory'] in scope['advisories'])
    else:
        check(all((e[x] is None for x in ['version', 'advisory', 'component'])))
    if k in ('flow_ok', 'trust_alert'):
        check(e['peer'] in scope['assets'])
    else:
        check(e['peer'] is None)
    if k in ('bulk_export','export_ok'):
        check(e['count'] is not None)
        check(e['change'] is None or e['change'] in scope['exports'])
    else:
        check(e['change'] is None and e['count'] is None)

def classify(e, scope, kev):
    k = e['kind']
    if k=='identity_ok' and e['principal']==scope['supplier']['principal'] and not supplier_active(scope,e['principal'],e['at']):
        k = 'identity_anomaly'
    if k in ('flow_ok','trust_alert'):
        k = 'flow_ok' if [e['asset'], e['peer']] in scope['allowed_paths'] else 'trust_alert'
    if k in ('bulk_export','export_ok'):
        a = scope['exports'].get(e['change'], {})
        approved = a.get('asset') == e['asset'] and a.get('principal') == e['principal'] and (a['start'] <= e['at'] <= a['end']) and (e['count'] <= a['limit'])
        k = 'export_ok' if approved or e['count'] <= scope['export_limit'] else 'bulk_export'
    p = RULES[k][2]
    if k == 'affected' and e['advisory'] in kev:
        p = 1
    return (k, p)

def correlate(db, scope, e, k):
    # Both directions allow late delivery. Distinct evidence pairs stay distinct.
    for first,second,key,mins,title,owner,steps in PAIRS:
        if k not in (first, second):
            continue
        lo, hi = (e['at'] + 1, e['at'] + mins * 60) if k == first else (e['at'] - mins * 60, e['at'] - 1)
        other = second if k == first else first
        partners = rows(db, f'SELECT uid,asset FROM event WHERE {key}=? AND kind=? AND at BETWEEN ? AND ? ORDER BY at,uid LIMIT 101',
            e[key], other, lo, hi)
        if len(partners)>100:
            open_case(db, scope, e, [e['uid']], 1, 'Correlation volume requires manual review')
        for partner in partners[:100]:
            ids = [e['uid'], partner['uid']] if k == first else [partner['uid'], e['uid']]
            open_case(db, scope, partner if k == first else e, ids, 1, title)

def replacement(db, e, scope):
    # Explicit approved version evidence, same instance and component only.
    if e['version'] != scope['fixes'].get(e['component'], {}).get(e['advisory']):
        return
    for r in rows(db,"SELECT body FROM event WHERE asset=? AND kind='affected' AND at<?",e['asset'],e['at']):
        orig = json.loads(r['body'])
        if all(orig[i]==e[i] for i in ('component','advisory')) and orig['version']!=e['version']:
            key = digest(['affected', [orig['uid']]])
            if db.execute("UPDATE incident SET state='replacement_seen',updated=? WHERE id=? AND state IN ('open','acknowledged')",(now(),key)).rowcount:
                db.execute('INSERT INTO review(incident,actor,body,at) VALUES(?,?,?,?)',
                    (key, 'engine', canonical({'evidence': e['uid'], 'action': 'replacement_seen'}), now()))

def ingest(db, cfg, t, who, source, batch, kev):
    stamp = now()
    scope = cfg['tenants'][t]
    delay = 0
    for item in batch.events:
        e = item.model_dump()
        validate(e, source, scope, stamp)
        if e['kind'] in CLEARANCES:
            check(e['at']<=stamp and db.execute(
                'SELECT 1 FROM event WHERE uid=? AND kind=? AND asset=? AND source=? AND at<?',
                (e['remediates'],CLEARANCES[e['kind']],e['asset'],source,e['at'])).fetchone())
        check(not db.execute('SELECT 1 FROM event WHERE uid=?', (e['uid'],)).fetchone(), 409)
        k, p = classify(e, scope, kev)
        delay = max(delay, stamp - e['at'])
        body = canonical(e)
        db.execute('INSERT INTO event VALUES(?,?,?,?,?,?,?,?,?)', (e['uid'], e['at'], e['asset'], e['principal'], k, source, stamp, body, digest_canonical(body)))
        if p:
            open_case(db, scope, e, [e['uid']], p, k)
        correlate(db, scope, e, k)
        if k == 'replacement':
            replacement(db, e, scope)
        if k=='affected':
            for r in rows(db,"SELECT body FROM event WHERE asset=? AND kind='replacement' AND at>?",e['asset'],e['at']):
                replacement(db, json.loads(r['body']), scope)
        audit(db, cfg, t, who, 'ingest', digest([source, k, e, stamp]))
    db.execute("""INSERT INTO health(source,beat,delay,dropped) VALUES(?,?,?,?)
        ON CONFLICT(source) DO UPDATE SET beat=excluded.beat,delay=CASE WHEN ? THEN excluded.delay ELSE health.delay END,dropped=health.dropped+excluded.dropped""",
        (source,stamp,delay,batch.dropped,len(batch.events)))
    record_sources(db,cfg,t,who)
    return {'accepted': len(batch.events), 'dropped': batch.dropped}

def health(db, scope):
    stamp = now()
    live = {r['source']: r for r in rows(db, 'SELECT * FROM health')}
    result = []
    for source in scope['sources']:
        r = live.get(source, {'source': source, 'beat': 0, 'delay': 0, 'dropped': 0, 'until': 0})
        r['silent'] = stamp - r['beat'] > scope['heartbeat_seconds']
        r['late'] = r['delay'] > 120
        r['maintenance'] = stamp < r['until']
        r['attention'] = not r['maintenance'] and bool(r['silent'] or r['late'] or r['dropped'])
        result.append(r)
    return result

def get_case(db, cid):
    r = db.execute('SELECT * FROM incident WHERE id=?', (cid,)).fetchone()
    check(r, 404)
    return dict(r)

def require_assessment_review(db, enrollment, verifier, decision):
    """Check the review against the tenant audit chain verified in this transaction."""
    review=db.execute("""SELECT actor,body FROM review WHERE incident=?
        AND json_extract(body,'$.action') IN ('verify','reopen','close')
        ORDER BY seq DESC LIMIT 1""",(decision.case,)).fetchone()
    check(review and review['actor']==verifier,409)
    proof=json.loads(review['body'])
    check(proof['action']=='verify' and proof['case']==decision.case
          and proof['evidence']==decision.evidence,409)
    result=dict(state='verified')
    def recorded(verb,ref):
        return db.execute('SELECT 1 FROM audit WHERE actor=? AND verb=? AND ref=?',
                          (verifier,verb,ref)).fetchone()
    if recorded('decision',digest([{},proof,result])):
        return
    # The browser verifies a telemetry decision for the current enrollment.
    work=dict(case=decision.case,action='verify',evidence=decision.evidence)
    check(proof==dict(work,basis='telemetry') and
          recorded('desk.work',digest([dict(work,enrollment=enrollment),result])),409)


def decide(db, scope, who, role, x):
    c = get_case(db, x.case)
    check(x.evidence in json.loads(c['ids']) or db.execute('SELECT 1 FROM event WHERE asset=? AND uid=? AND at>=?', (c['asset'], x.evidence, c['created'])).fetchone() or db.execute("SELECT 1 FROM review WHERE incident=? AND json_extract(body,'$.evidence')=?", (x.case, x.evidence)).fetchone())
    if c['title'].startswith('Assessment / ') and x.action in ('ack','reopen'):
        # A same-asset event is insufficient. A superseded case has no active binding.
        check(db.execute('''SELECT 1 FROM control_case
            WHERE incident=? AND asset=? AND last_evidence=?''',
            (x.case,c['asset'],x.evidence)).fetchone(),409)
    if c['title'].startswith('Assessment / ') and x.action in ('verify','close'):
        from .assessment import current, invalid, read_signal, targets, view, signal_reference, POLICIES
        record = db.execute('SELECT * FROM control_case WHERE incident=?',(x.case,)).fetchone()
        plan = current(db)
        check(plan and plan['state']=='active' and not invalid(plan,scope,now()),409)
        check(record and record['verdict']=='pass' and record['last_evidence']==x.evidence,409)
        # A fresh source alone cannot substitute for an on-time, committed
        # evaluation. In particular, a maintenance run may have deferred it.
        status = view(db, scope, now(), None)
        check(any(item['control']==record['control'] and item['asset']==c['asset']
                  and item['result']=='pass' and item['evidence']==x.evidence
                  for item in status['results']),409)
        check([record['control'],c['asset']] in targets(plan),409)
        event = db.execute('SELECT body FROM event WHERE uid=?',(x.evidence,)).fetchone()
        details = json.loads(event[0])
        check(db.execute('SELECT 1 FROM assessment WHERE id=? AND plan=?',
                         (details['run'],plan['id'])).fetchone(),409)
        verdict,seen,_ = read_signal(db,plan,record['control'],c['asset'],now(),consume=False)
        check(verdict=='pass' and seen==details['observed_at'],409)
        check(details['control']==record['control'] and details['asset']==c['asset']
              and details['kind']=='assessment_passed',409)
        if POLICIES[record['control']]['profile']=='heartbeat':
            check(details.get('signal_ref')==signal_reference(
                db,plan,record['control'],c['asset'],seen),409)
        else:
            # A newer pass is not the report the reviewer saw. Block the
            # previous proof immediately, including before the next cycle.
            latest=db.execute('''SELECT at,witness FROM report
                WHERE plan=? AND control=? AND asset=?''',
                (plan['id'],record['control'],c['asset'])).fetchone()
            check(latest and latest['at']==seen==details['observed_at']
                  and latest['witness']==details.get('report_ref'),409)
    action = x.action
    state = c['state']
    verifier = c['verifier']
    check(state != 'closed' or action == 'reopen', 409)
    if action=='ack':
        check(state == 'open', 409)
        state = 'acknowledged'
        db.execute('UPDATE incident SET ack=? WHERE id=?', (now(), x.case))
    elif action=='escalate':
        notice(db, scope, x.case, ['duty', 'alternate', 'owner', 'counsel'])
    elif action in ('verify','false_positive'):
        check(role == 'reviewer' and state in ('acknowledged', 'replacement_seen'), 403)
        if action=='verify':
            proof = db.execute('SELECT kind FROM event WHERE uid=?', (x.evidence,)).fetchone()[0]
            check((proof in CLEARANCES or proof in ('restore_ok', 'replacement', 'process_ok', 'device_ok', 'identity_ok', 'flow_ok', 'container_ok', 'export_ok', 'route_ok', 'assessment_passed')) and x.evidence not in json.loads(c['ids']))
            allowed = {'restore_failed': ['restore_ok'], 'affected': ['replacement'],
                'unsupported': ['device_ok'], 'patch_gap': ['device_ok'], 'trust_alert': ['flow_ok'],
                'bulk_export': ['export_ok'], 'container_alert': ['container_ok']}
            allowed.update({kind:[key] for key,kind in CLEARANCES.items()})
            if proof in CLEARANCES:
                check(db.execute("SELECT json_extract(body,'$.remediates') FROM event WHERE uid=?",
                                 (x.evidence,)).fetchone()[0] in json.loads(c['ids']))
            allowed.update({'artex_signal':['process_ok','restore_ok'],'edge_alert':['process_ok','restore_ok'],'unexpected_public':['route_ok'],
                'share_change':['restore_ok'],'decoy_touch':['restore_ok'],'process_alert':['process_ok','restore_ok'],
                'identity_anomaly':['identity_ok'],'grant_change':['identity_ok'],'secret_flag':['identity_ok'],
                'message_report':['identity_ok'],'intel_match':['restore_ok'],
                PAIRS[0][4]:['identity_ok'],PAIRS[1][4]:['process_ok','restore_ok'],
                PAIRS[2][4]:['flow_ok'],PAIRS[3][4]:['restore_ok']})
            if c['title'].startswith('Assessment / '):
                allowed[c['title']]=['assessment_passed']
            check(proof in allowed.get(c['title'], []))
            if proof=='identity_ok':
                current = db.execute('SELECT principal FROM event WHERE uid=?', (x.evidence,)).fetchone()[0]
                previous = {r[0] for r in db.execute('SELECT principal FROM event WHERE uid IN (SELECT value FROM json_each(?)) AND principal IS NOT NULL', (c['ids'],))}
                check(not previous or previous == {current})
            if c['title']=='affected':
                check(db.execute("SELECT 1 FROM review WHERE incident=? AND json_extract(body,'$.action')='replacement_seen' AND json_extract(body,'$.evidence')=?", (x.case, x.evidence)).fetchone())
        else:
            check(not c['title'].startswith('Assessment / ') and x.basis == 'approved_change')
        state = 'verified'
        verifier = who
    elif action=='close':
        check(role == 'owner' and state == 'verified' and verifier and (verifier != who), 403)
        if c['title'].startswith('Assessment / '):
            require_assessment_review(db,plan['id'],verifier,x)
        check(not db.execute("SELECT 1 FROM operation WHERE incident=? AND (state='uncertain' OR (state IN ('pending','approved') AND expires>?))", (x.case, now())).fetchone(),
            409)
        state = 'closed'
    elif action=='reopen':
        check(state == 'closed', 409)
        state = 'open'
        verifier = None
    db.execute('UPDATE incident SET state=?,updated=?,verifier=? WHERE id=?', (state, now(), verifier, x.case))
    db.execute('INSERT INTO review(incident,actor,body,at) VALUES(?,?,?,?)',
        (x.case, who, canonical(x.model_dump()), now()))
    return {'state': state}

def metrics(db):
    # Both statements use the caller's verified transaction. Keep the sort
    # in SQLite and return just the nearest-rank value, even on large ledgers.
    count, size = db.execute('SELECT count(*),coalesce(sum(length(body)),0) FROM event').fetchone()
    lag = None
    if count:
        # ceil(0.95 * count) - 1, using only integer arithmetic.
        offset = count - count // 20 - 1
        lag = db.execute('SELECT max(0,received-at) FROM event ORDER BY received-at LIMIT 1 OFFSET ?',
                         (offset,)).fetchone()[0]
    return {'events':count,'event_bytes':size,'p95_seconds':lag,
        'by_state':dict(db.execute('SELECT state,count(*) FROM incident GROUP BY state')),
        'p1_ack_missed':db.execute('SELECT count(*) FROM incident WHERE p=1 AND COALESCE(ack,?)>due',(now(),)).fetchone()[0],
        'pending':db.execute("SELECT count(*) FROM operation WHERE (state='uncertain' OR (state IN ('pending','approved') AND expires>?))",(now(),)).fetchone()[0]}

def quote(db, x, scope):
    m = metrics(db)
    usage = math.ceil(x.monthly_multiplier * (m['event_bytes'] * scope['retention_days'] / 30 * x.storage_cents_gb / 1000000000.0 + m['events'] * x.ingest_cents_million / 1000000.0))
    cost = usage + x.staff_cents + x.standby_cents + x.support_cents
    return dict(m, estimated_monthly_cost_cents=cost, price_floor_cents=math.ceil(cost * 100 / (100 - x.margin_percent)),
        assumptions=x.model_dump(), exclusions=scope['exclusions'])
