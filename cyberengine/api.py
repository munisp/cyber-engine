"""Private API. Paths, signed claims and trusted subject registry must agree."""
import json, threading, asyncio
from contextlib import asynccontextmanager
from . import financial as fs, financial_service, agents, assessment as scans, mitre, release_review, stakeholders
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool
from pydantic import ValidationError
import jwt
from . import types as m, response_binding as rb
from .store import txn, init, canonical, now, digest, verify, audit, rows, load, record_plans, record_case_state, record_workflow, record_sources, verify_sources
from .engine import recheck_authority, check, get_case, ingest, decide, metrics, quote, health
from .workflow import propose, vote, dispatch, gate
from .assist import suggest
from .metric_reads import MetricReads
from .assurance import readiness, seed_gaps
from .catalog import RULES, NAMES, SOURCES
from legacy.defense import unique_keys

READ = {'analyst', 'owner', 'reviewer', 'custodian'}
ACCESS={
 'fs-plan':({'owner'},fs.FinancialPlan),
 'fs-revoke':({'owner'},fs.FinancialBinding),
 'fs-status':(READ,None),
 'fs-batch':({'collector'},fs.FinancialBatch),
 'fs-verify':({'reviewer'},fs.FinancialReview),
 'fs-close':({'owner'},fs.FinancialReview),
 'agent-ack':({'reviewer'},agents.AgentAcknowledgment),
 'agent-plan':({'owner'},agents.AgentPlan),
 'agent-revoke':({'owner'},agents.AgentBinding),
 'agent-report':({'collector'},agents.AgentReport),
 'agent-grant':({'collector'},None),
 'agent-status':(READ,None),
 'agent-review':({'reviewer'},agents.AgentReview),
 'agent-read':({'analyst'},agents.AgentRead),
 'stakeholder-invite':({'admin'},m.Invitation),
 'stakeholder-decision':({'admin','owner','stakeholder'},m.Membership),
 'stakeholder-status':({'admin','owner','reviewer','stakeholder'},None),
 'capability-board':(READ|{'admin','stakeholder'},None),
 'release-status':(READ|{'admin'},None),
 'release-review':({'owner','reviewer'},m.ReleaseReview),
 'gateway-review':({'reviewer'},m.GatewayReview),
 'program-review':({'reviewer'},m.ProgramReview),
 'mitre-coverage':(READ,None),
 'exercise-comparison':({'reviewer'},m.ExerciseReview),
 'assessment-policies':(READ,None),
 'assessment-grant':({'collector'},None),
 'assessment-plan':({'owner'},m.Enrollment),
 'assessment-command':({'owner'},m.ScanCommand),
 'assessment-report':({'collector'},m.Observation),
 'assessment-status':(READ|{'admin'},None),
 'assessment-history':(READ,None),
 'assessment-overview':(READ,None),
 'assessment-metrics':(READ|{'admin'},None),
 'readiness':(READ|{'admin'},None),
 'events':({'collector'},m.Batch),'cases':(READ,None),'timeline':(READ,None),'case':(READ,None),
 'assist':(READ,None),'decision':({'analyst','owner','reviewer'},m.Decision),
 'propose':({'analyst'},m.Proposal),'vote':({'owner'},m.Vote),'dispatch':({'worker'},m.Dispatch),
 'operations':(READ|{'worker'},None),'inbox':(READ,None),'metrics':(READ|{'admin'},None),
 'source-health':(READ|{'admin'},None),'maintenance':({'admin'},m.Maintenance),
 'policy-test':({'worker','reviewer'},None),'evidence':({'custodian'},None),
 'hold':({'custodian'},m.Hold),'expire':({'custodian'},m.Hold),
 'gaps':(READ,None),'gap':({'owner','reviewer'},m.Gap),'scope':(READ|{'admin'},None),
 'quote':({'owner'},m.Cost),'logout':(READ|{'collector','worker','admin','stakeholder'},m.Strict),
 'controls':(READ,None),'access':({'admin'},None),'audit':({'custodian'},None)
}

def authenticate(cfg, t, header):
    check(t in cfg['tenants'] and header.startswith('Bearer ') and (len(header) < 8192), 401)
    try:
        raw = header[7:]
        binding = cfg.get('collector_issuer')
        # Local test tokens have no key id. Never fall back to that issuer for
        # an unrecognized, expired or ambiguous external key.
        header_fields=jwt.get_unverified_header(raw)
        external='kid' in header_fields
        verification_key=cfg['_pub']
        if external:
            kid=header_fields['kid']
            check(binding and type(kid) is str and 0<len(kid)<=128,401)
            signing=binding['key']
            previous=binding.get('previous')
            if previous is not None:
                check(previous['key']['kid']!=signing['kid'] and previous['key']['n']!=signing['n'],401)
            if kid!=signing['kid']:
                check(previous and previous['key']['kid']==kid and
                      type(previous['start']) is int and type(previous['until']) is int and
                      previous['start']<=now()<previous['until']<=previous['start']+300,401)
                signing=previous['key']
            check(signing['kty']=='RSA' and signing['use']=='sig' and signing['alg']=='RS256',401)
            verification_key=jwt.PyJWK.from_dict(signing).key
            check(verification_key.key_size>=2048,401)
        required = ['exp', 'iat', 'iss', 'aud', 'sub', 'jti', 'tenant']
        token = jwt.decode(raw, verification_key,
            algorithms=['RS256'], issuer=binding['issuer'] if external else cfg['issuer'],
            audience='cyber-engine', options={'require': required + (['azp'] if external else ['nbf']),
                                              'strict_aud': True})
        check(all(type(token.get(k, 0)) is int for k in ('exp','iat','nbf')) and
              0 < token['exp'] - token['iat'] <= (300 if external else 900), 401)
        # Derive the effective deadline locally. Never take it from a claim.
        token['_deadline'] = token['exp']
        if external:
            if kid!=binding['key']['kid']:
                check(token['iat']<=previous['start'],401)
                token['_deadline'] = min(token['exp'],previous['until'])
            check(token['sub'] == binding['subject'] and token['azp'] == binding['client']
                  and t == binding['tenant'] and token.get('typ') == 'Bearer', 403)
        check(token['tenant'] == t, 403)
        check(type(token['jti']) is str and 1 <= len(token['jti']) <= 128, 401)
        who = binding['identity'] if external else token['sub']
        profile = cfg['tenants'][t]['access'].get(who)
        check(profile and profile['until'] > now(), 403)
        role = profile['role']
        if external:
            check(role == 'collector' and profile.get('source') == binding['client'], 403)
        if role not in ('worker','collector'):
            check(type(token.get('amr')) is list and 'mfa' in token['amr'], 403)
        return (who, role, profile.get('source'), token)
    except (jwt.PyJWTError,KeyError,TypeError,ValueError):
        raise HTTPException(401, 'invalid credentials') from None

def retention_cutoff(scope):
    days = scope['retention_days']
    check(type(days) is int and days>0,409)
    return now() - days * 86400


def retention(db, cfg, t, who, x):
    check(x.enabled and not db.execute("SELECT 1 FROM flags WHERE k='hold' AND v=1").fetchone(),409)
    cutoff = retention_cutoff(cfg['tenants'][t])
    # Only retirement witnesses leave the event table. Never copy payloads to the audit log.
    count = 0
    while True:
        batch = db.execute("""SELECT uid,source,kind,body,received FROM event
            WHERE received<? AND uid NOT IN
            (SELECT j.value FROM incident i,json_each(i.ids) j
             UNION SELECT json_extract(body,'$.evidence') FROM review
             WHERE json_extract(body,'$.evidence') IS NOT NULL)
            ORDER BY rowid LIMIT 256""",(cutoff,)).fetchall()
        if not batch:
            break
        for uid,source,kind,body,received in batch:
            ref = digest([source,kind,json.loads(body),received])
            audit(db,cfg,t,who,'retire_event',ref)
            check(db.execute('DELETE FROM event WHERE uid=?',(uid,)).rowcount==1,409)
            count += 1
    return {'pruned':count,'retained_case_evidence':True}


SOURCE_OPERATIONS = frozenset(('source-health', 'events', 'maintenance'))


def handle(db, cfg, t, who, role, source, token, op, x, q):
    scope = cfg['tenants'][t]
    check(not db.execute('SELECT 1 FROM revoked WHERE jti=?', (token['jti'],)).fetchone(), 401)
    cid = q.get('id', '')
    if op.startswith('fs-'):
        return financial_service.handle(db,cfg,t,who,source,op,x)
    if op.startswith('agent-'):
        return agents.handle(db,cfg,t,who,source,op,x)
    if op == 'logout':
        db.execute('DELETE FROM revoked WHERE expires<=?', (now(),))
        db.execute('INSERT INTO revoked VALUES(?,?)', (token['jti'], token['exp']))
        return {'revoked': True}
    if op == 'release-status':
        return release_review.status(db,cfg,t)
    if op == 'release-review':
        return release_review.record(db,cfg,t,who,role,x)
    if op == 'gateway-review':
        return mitre.gateway_review(db,cfg,t,x.evidence)
    if op == 'program-review':
        return mitre.frameworks.program(db,cfg,t,x,mitre.CATALOG)
    if op == 'mitre-coverage':
        return mitre.coverage(db)
    if op == 'exercise-comparison':
        return mitre.compare(db,cfg,t,x)
    if op == 'assessment-policies':
        return [dict(c, assets=sorted(set(c['assets']) & set(scope['assets'])))
                for c in scans.POLICIES.values() if c['source'] in scope['sources']]
    # Both the browser and bearer API enter here under the tenant transaction.
    # Never sign over altered scope, queue state or historical observations.
    if op.startswith('assessment-') or op in (
            'cases','case','assist','decision','propose','operations','metrics','quote') or (
            op=='vote' and x.decision!='rollback'):
        verify(db,cfg,t)
    elif op in ('vote','policy-test'):
        verify(db,cfg,t,workflow_only=True)
    elif op in SOURCE_OPERATIONS:
        verify_sources(db,cfg,t)
    if op in SOURCE_OPERATIONS or op in ('assessment-grant', 'assessment-report'):
        # A long replay can outlast a grant or the previous issuer key's grace period.
        stamp = now()
        check(cfg['tenants'].get(t) is scope, 403)
        recheck_authority(scope, who, role, source, token, stamp)
    if op == 'assessment-grant':
        plan=scans.current(db)
        check(plan and plan['state']=='active' and not scans.invalid(plan,scope,now()),403)
        pairs=[pair for pair in scans.targets(plan)
               if scans.POLICIES[pair[0]]['source']==source and
               scans.POLICIES[pair[0]]['profile']!='heartbeat']
        check(pairs,403)
        deadline = min(plan['expires'],scope['access'][who]['until'],token['_deadline'])
        return dict(enrollment=plan['id'],bindings=pairs,expires=deadline)
    if op in ('assessment-plan','assessment-command','assessment-report'):
        if op=='assessment-plan':
            result=scans.enroll(db,scope,who,x,now())
        elif op=='assessment-command':
            result=scans.command(db,scope,x,now())
        else:
            result=scans.observe(db,cfg,t,who,source,x,now())
            if result['duplicate']:
                return result
        record_plans(db,cfg,t,who)
        return result
    if op=='assessment-overview':
        return scans.overview(db,scope,now(),cfg['_scheduler'].get(t))
    if op in ('assessment-status','assessment-metrics'):
        status=scans.view(db,scope,now(),cfg['_scheduler'].get(t))
        return status if op=='assessment-status' else scans.exposition(status)
    if op == 'assessment-history':
        items=rows(db,'SELECT * FROM assessment ORDER BY rowid DESC LIMIT 50')
        for item in items:
            item['results']=json.loads(item['results'])
        return items
    if op == 'readiness':
        return readiness(scope)
    if op == 'access':
        return scope['access']
    if op == 'events':
        check(source in scope['sources'], 403)
        return ingest(db, cfg, t, who, source, x, cfg['_kev'])
    if op == 'scope':
        return {k: v for k, v in scope.items() if k not in ('access', 'exports', 'principals')}
    if op == 'controls':
        return {'capabilities': NAMES, 'event_types': RULES, 'catalog_version': cfg['_version'], 'mode': cfg['mode']}
    if op in ('cases','timeline','audit'):
        off = q.get('offset', '0')
        check(off.isascii() and off.isdigit() and (len(off) <= 8))
        offset = int(off)
        if op == 'cases':
            return rows(db, 'SELECT * FROM incident WHERE (?="" OR asset=?) ORDER BY p,created,id LIMIT 200 OFFSET ?',
                q.get('asset', ''), q.get('asset', ''), offset)
        if op == 'timeline':
            return rows(db, 'SELECT uid,kind,at,asset,source,received FROM event WHERE (?="" OR asset=?) ORDER BY at,uid LIMIT 200 OFFSET ?',
                q.get('asset', ''), q.get('asset', ''), offset)
        return dict(head=verify(db, cfg, t), audit=rows(db, 'SELECT * FROM audit ORDER BY seq LIMIT 200 OFFSET ?', offset))
    if op == 'case':
        return dict(case=get_case(db, cid), reviews=rows(db, 'SELECT * FROM review WHERE incident=? ORDER BY seq', cid))
    if op == 'assist':
        return suggest(db, cid)
    if op == 'decision':
        # Verification receipts are reconstructed from the exact decision.
        if x.action=='verify':
            check(not q,422)
        if x.action == 'correct':
            check(x.basis in ('identity', 'runtime', 'network', 'storage'))
        result = decide(db, scope, who, role, x)
        if get_case(db,x.case)['title'].startswith('Assessment / '):
            record_case_state(db,cfg,t,who)
        return result
    if op == 'source-health':
        return health(db, scope)
    if op == 'maintenance':
        check(not q and x.source in scope['sources'] and stamp <= x.expires <=
              min(stamp + 3600, scope['access'][who]['until']))
        db.execute('INSERT INTO health VALUES(?,0,0,0,?) ON CONFLICT(source) DO UPDATE SET until=excluded.until',
            (x.source, x.expires))
        record_sources(db,cfg,t,who)
        return {'until': x.expires}
    if op == 'metrics':
        return metrics(db)
    if op == 'quote':
        return quote(db, x, scope)
    if op in ('propose','vote'):
        action = propose if op=='propose' else vote
        result = action(db, t, scope, who, x)
        record_workflow(db,cfg,t,who)
        return result
    if op == 'dispatch':
        return dispatch(db, cfg, t, scope, who, x)
    if op == 'operations':
        return rows(db, 'SELECT *,expires<=? AS expired FROM operation ORDER BY rowid DESC LIMIT 200', now())
    if op == 'policy-test':
        check(q.get('asset') in scope['assets'] and q.get('category') in ('normal', 'restricted'))
        return gate(db, q['asset'], q['category'])
    if op in ('hold','expire'):
        check(not q)
        verify(db,cfg,t)
    if op == 'hold':
        db.execute("INSERT OR REPLACE INTO flags VALUES('hold',?)", (int(x.enabled),))
        return {'hold': x.enabled}
    if op == 'expire':
        return retention(db, cfg, t, who, x)
    if op == 'evidence':
        c = get_case(db, cid)
        events = rows(db, "SELECT * FROM event WHERE uid IN (SELECT value FROM json_each(?) UNION SELECT json_extract(body,'$.evidence') FROM review WHERE incident=?)",
            c['ids'], cid)
        return dict(tenant=t, case=c, events=events, head=verify(db, cfg, t),
            records=rows(db, 'SELECT * FROM review WHERE incident=?', cid))
    if op == 'inbox':
        return rows(db, 'SELECT * FROM notice ORDER BY created DESC LIMIT 200')
    if op in ('gap','gaps','capability-board','stakeholder-invite','stakeholder-decision','stakeholder-status'):
        return stakeholders.handle(db,cfg,t,who,role,token,op,x)
    raise HTTPException(404, 'unknown operation')

def create(path, *, checkpoints=None):
    cfg = load(path)
    check(cfg['mode'] == 'isolated' and all(s.get('acceptance')=='pending' for s in cfg['tenants'].values()))
    cfg['_pub'] = (cfg['_root'] / 'issuer.pub').read_bytes()
    kev = json.loads((Path(__file__).parents[1] / 'config/kev.json').read_text())
    cfg['_kev'] = set(kev['ids'])
    cfg['_version'] = kev['catalogVersion']
    check(len(cfg['_kev']) == kev['count'])
    from .checkpoints import authorize_restart
    cfg['_source_prefixes'] = {}
    authorize_restart(cfg, checkpoints)
    if '_restart_heads' not in cfg:
        init(cfg)
        for t in cfg['tenants']:
            with txn(cfg,t) as db:
                if not db.execute('SELECT 1 FROM gap LIMIT 1').fetchone():
                    seed_gaps(db)
                    audit(db,cfg,t,'system','task_register',digest([tuple(r) for r in db.execute('SELECT task,body FROM gap ORDER BY task')]))
            with txn(cfg,t) as db:
                db.executescript(scans.DDL)
    cfg['_scheduler'] = {}

    @asynccontextmanager
    async def lifespan(app):
        stop=asyncio.Event()
        task=asyncio.create_task(scans.scheduler(cfg,cfg['_scheduler'],stop))
        try:
            yield
        finally:
            stop.set()
            await task

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.cfg = cfg
    metric_reads = {t:MetricReads(cfg,t) for t in cfg["tenants"]}
    rates = {}
    lock = threading.Lock()

    def run(t, op, auth, raw, params, nonce):
        who, role, source, token = authenticate(cfg, t, auth)
        check(op in ACCESS, 404)
        roles, model = ACCESS[op]
        check(role in roles, 403)
        with lock:
            minute = now() // 60
            n, window = rates.get((t, who), (0, minute))
            n = n + 1 if minute == window else 1
            rates[t, who] = (n, minute)
            check(n <= cfg.get('requests_per_minute', 600), 429)
        if op == 'metrics':
            return metric_reads[t].read(who,role,token,params,source=source)
        x = None
        if model:
            try:
                x = model.model_validate(json.loads(raw, object_pairs_hook=unique_keys))
            except (ValidationError,ValueError,RecursionError,OverflowError):
                raise HTTPException(422, 'invalid record') from None
        with txn(cfg,t) as db:
            scope = cfg['tenants'][t]
            started = now()
            recheck_authority(scope,who,role,source,token,started)
            # Bind source transactions to the complete tenant configuration.
            # The actor may remain authorized while a source or asset is withdrawn.
            source_scope = digest(scope) if op in SOURCE_OPERATIONS else None
            data = handle(db, cfg, t, who, role, source, token, op, x, params)
            ref = digest([params, x.model_dump() if x else None, data])
            tag = audit(db, cfg, t, who, op, ref)
            if op == 'maintenance':
                db.execute('INSERT INTO maintenance_history(tag,source,until) VALUES(?,?,?)',
                           (tag,x.source,x.expires))
                saved = db.execute('SELECT source,until FROM maintenance_history WHERE tag=?', (tag,)).fetchone()
                check(saved and tuple(saved)==(x.source,x.expires),503)
            if op in ('hold','expire'):
                verify(db,cfg,t)
            # Refuse the entire transaction, including the provisional receipt,
            # when authority lapses during verification, projection or recording.
            stamp = now()
            scope = cfg.get('tenants', {}).get(t)
            check(scope is not None and cfg.get('mode') == 'isolated',403)
            recheck_authority(scope,who,role,source,token,stamp)
            check(stamp >= started,409)
            if source_scope is not None:
                check(digest(scope) == source_scope, 403)
            if op=='assessment-grant':
                check(data['expires'] > stamp,403)
            scans.confirm_publication(db, scope, op, x, stamp)
        envelope = {'tenant': t, 'data': data, 'audit_tag': tag}
        if nonce is not None:
            return JSONResponse(envelope,headers={rb.RESPONSE:rb.binding(t,op,nonce,ref,tag)})
        return envelope
    @app.middleware('http')
    async def headers(request, next_handler):
        try:
            r = await next_handler(request)
        except Exception:
            r = JSONResponse({'detail': 'operation unavailable'}, 503)
        r.headers['Cache-Control'] = 'no-store, private'
        r.headers['X-Content-Type-Options'] = 'nosniff'
        r.headers['Content-Security-Policy'] = "default-src 'none'; frame-ancestors 'none'"
        return r
    @app.get('/healthz')
    def ready():
        status = {'mode': 'isolated', 'status': 'running'}
        if '_restart_heads' in cfg:
            status['checkpoint_tenants'] = len(cfg['_restart_heads'])
        return status
    @app.api_route('/v1/{tenant}/{op}',methods=['GET','POST'])
    async def route(request: Request, tenant: str, op: str):
        check(op in ACCESS, 404)
        check(request.method == ('POST' if ACCESS[op][1] else 'GET'), 405)
        check(len(request.headers.getlist('authorization')) == 1, 401)
        check(not request.headers.get('origin'), 403)
        check(set(request.query_params) <= {'id', 'offset', 'asset', 'category'})
        check(len(request.url.query) < 256)
        nonces = request.headers.getlist(rb.REQUEST)
        if nonces:
            check(op in rb.OPERATIONS and not request.query_params and len(nonces)==1
                  and rb.valid_nonce(nonces[0]))
        raw = bytearray()
        if request.method=='POST':
            check(request.headers.get('content-type', '').split(';')[0] == 'application/json', 415)
            async for chunk in request.stream():
                check(len(raw) + len(chunk) <= 131072, 413)
                raw.extend(chunk)
        envelope = await run_in_threadpool(run, tenant, op, request.headers['authorization'],
            bytes(raw), dict(request.query_params), nonces[0] if nonces else None)
        if op == 'assessment-metrics' and 'text/plain' in request.headers.get('accept', ''):
            return Response(envelope['data'], media_type='text/plain; version=0.0.4',
                            headers={'X-Audit-Tag':envelope['audit_tag']})
        return envelope
    return app
