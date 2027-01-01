"""Run two local TLS services with short-lived synthetic identities and no outbound calls."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import json, ssl, threading, socket, time, tempfile, subprocess, sys, secrets, statistics, os
import httpx
import sqlite3
from contextlib import closing
from cyberengine.store import verify
from cyberengine.stage import bootstrap, issue
from cyberengine.store import canonical, now, load, snapshot, recover, txn, digest
from cyberengine.continuity import reconcile
from cyberengine.collect import local_files, changes, poll, local_inventory, deliver
from cyberengine.catalog import RULES, NAMES, PAIRS
from tests.test_providers import samples
from tests.test_assessment import fixtures
from tests.test_exports import exports
from tests.test_posture import extracts
from scripts.dashboard import render
from scripts import metric_evidence
from scripts import anchor,review_packet
from scripts.onboarding_exercise import exercise as onboarding
from scripts.signed_intake import deliver as signed_delivery
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature, InvalidTag
from cyberengine.reports import POLICIES, project
from cyberengine.relay import ReceiptUnconfirmed
from cyberengine.types import Observation
from tests.test_service import ev

def require(condition, label):
    if not condition:
        raise RuntimeError(label)

def check_workflow_copy(cfg,root,prop,state):
    """Inspect one isolated restore. Never attach the copy to a serving process."""
    backup = root / (state + '.backup')
    target = root / state
    head = snapshot(cfg,'harbor',backup)
    restored = recover(cfg,'harbor',backup,head,target)
    pending = state == 'approved'
    require(restored['policy_matches'] and restored['operation']==1 and
            restored['pending_reconciliation']==int(pending) and
            restored['receipt']==int(not pending),'restore validation')
    with closing(sqlite3.connect(target/'recovered.db')) as db:
        row = db.execute('SELECT id,scope,state,approver FROM operation').fetchall()
        require(row==[(prop['id'],prop['scope'],state,'harbor-owner')],'restored decision')
        rows = db.execute('SELECT id,scope,kind,asset,until FROM receipt').fetchall()
        until = prop['expires'] if state=='applied' else 0
        expected = [] if pending else [(prop['id'],prop['scope'],'temporary_gate','app',until)]
        require(rows==expected,'restored effect')
        actors = db.execute("SELECT actor FROM audit WHERE verb='workflow_state' ORDER BY seq").fetchall()
        expected_actors = ['harbor-analyst','harbor-owner']
        if not pending:
            expected_actors.extend(['harbor-worker','harbor-worker'])
        if state=='rolled_back':
            expected_actors.append('harbor-owner')
        require(actors==[(actor,) for actor in expected_actors],'restored actor sequence')
        mutation = {'approved':"UPDATE operation SET approver='changed'",
                    'applied':'DELETE FROM receipt',
                    'rolled_back':"UPDATE receipt SET until=1"}[state]
        require(db.execute(mutation).rowcount==1,'restore mutation')
        try:
            verify(db,cfg,'harbor')
        except ValueError as exc:
            require(str(exc)=='workflow integrity','unexpected restore fault')
        else:
            raise RuntimeError('altered workflow accepted')
        finally:
            db.rollback()
        require(verify(db,cfg,'harbor')==head,'restored head changed')
    return restored, head, dict(state=state,receipts=len(rows),witnesses=len(actors),
                                edit_rejected=True,head_verified=True)


def run(root):
    cfg_path = bootstrap(root / 'stage')
    cfg = load(cfg_path)
    scope = cfg['tenants']['harbor']
    ca = cfg_path.parent / 'tls.pem'
    context = ssl.create_default_context(cafile=str(ca))
    payloads = samples()
    stamp = now()
    # Intentionally deliver runtime signals before their precursors.
    payloads['falco'][0]['time'] = stamp - 12
    payloads['coraza'][0]['transaction']['time_stamp'] = stamp - 20
    payloads['gitleaks'][0]['Date'] = stamp - 30
    payloads['wazuh'][0]['timestamp'] = stamp - 17
    payloads['keycloak'][0]['time'] = (stamp - 15) * 1000
    source_token = secrets.token_urlsafe(32)

    class Provider(BaseHTTPRequestHandler):

        def log_message(self, *args):
            pass

        def do_GET(self):
            key = self.path.lstrip('/')
            if self.headers.get('Authorization')!='Bearer '+source_token or key not in payloads:
                self.send_error(403)
                return
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(canonical([payloads[key][0]]).encode())

        def do_POST(self):
            if self.path!='/v1/data/cyberengine/allow':
                self.send_error(404)
                return
            data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))['input']
            self.send_response(200)
            self.end_headers()
            self.wfile.write(canonical({'result': data['tenant'] == 'harbor' and data['environment'] == 'isolated' and (data['state'] == 'approved')}).encode())
    provider = ThreadingHTTPServer(('127.0.0.1', 0), Provider)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(ca, cfg_path.parent / 'tls.key')
    provider.socket = tls.wrap_socket(provider.socket, server_side=True)
    th = threading.Thread(target=provider.serve_forever, daemon=True)
    th.start()
    source = 'https://127.0.0.1:' + str(provider.server_port)
    conf = json.loads(cfg_path.read_text())
    conf.update(policy='external', opa_url=source + '/v1/data/cyberengine/allow')
    cfg_path.write_text(canonical(conf))
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    base = f'https://127.0.0.1:{port}'
    proc=subprocess.Popen([sys.executable,'-m','cyberengine.stage','serve',str(cfg_path.parent),'--port',str(port)],
        env=dict(os.environ,SSL_CERT_FILE=str(ca)),stdout=subprocess.DEVNULL)
    client = httpx.Client(verify=context, trust_env=False, timeout=10)
    tokens = {}

    def token(role, t='harbor'):
        if (role, t) not in tokens:
            tokens[role, t] = issue(cfg_path, t, role)
        return tokens[role, t]

    def api(role, op, body=None, t='harbor', expect=200, as_t=None):
        r = client.request('GET' if body is None else 'POST', f'{base}/v1/{t}/{op}',
            headers={'Authorization': 'Bearer ' + token(role, as_t or t)}, json=body)
        require(r.status_code == expect, f'{op} received {r.status_code} expected {expect}')
        if expect == 200:
            return r.json()['data']
    try:
        for _ in range(150):
            try:
                if client.get(base + '/healthz').status_code == 200:
                    break
            except httpx.TransportError:
                time.sleep(0.08)
        else:
            raise RuntimeError('failed to start TLS server')
        for name in payloads:
            events = poll(source + '/' + name, ca, source_token, name, 'app', principal='svc1', peer='web')
            e = events[0]
            role = RULES[e['kind']][0]
            deliver(base + '/v1/harbor/events', ca, token(role), events)
        # Real local events from the filesystem and installed distribution metadata.
        f = root / 'files'
        f.mkdir()
        doc = f / 'mark'
        doc.write_text('A')
        before = local_files(f)
        doc.write_text('B')
        delta = changes(before, local_files(f))
        require(len(delta) == 1, 'file watcher')
        api('storage', 'events', dict(events=delta))
        api('inventory', 'events', dict(events=[local_inventory()]))
        for kind,fields in [('unsupported',dict(asset='phone')),('message_report',{}),('affected',dict(version='1.0',advisory='DEMO-1',component='demo'))]:
            api(RULES[kind][0], 'events', {'events': [ev(kind, kind, **fields)]})
        api('inventory', 'events', dict(events=[ev('inventory', 'demo-2')]), 'summit')
        api('analyst', 'timeline', t='summit', expect=403, as_t='harbor')
        require(len(api('analyst', 'timeline', t='summit')) == 1, 'tenant isolation')
        cases = api('analyst', 'cases')
        require({p[4] for p in PAIRS} <= {r['title'] for r in cases}, 'all pairs')
        target = next((c for c in cases if c['title'] == 'edge_alert'))
        cid = target['id']
        first = json.loads(target['ids'])[0]
        api('analyst', 'decision', dict(case=cid, action='ack', basis='telemetry', evidence=first))
        require(api('analyst', 'assist?id=' + cid)['advisory_only'], 'model')
        api('analyst', 'decision', dict(case=cid, action='escalate', basis='telemetry', evidence=first))
        prop = api('analyst', 'propose', dict(case=cid, action='temporary_gate', ttl=300))
        ref = dict(action_id=prop['id'], scope=prop['scope'])
        api('owner', 'vote', dict(ref, decision='approve'))
        recovered,first_head,approved = check_workflow_copy(cfg,root,prop,'approved')
        require(api('worker', 'dispatch', ref)==dict(state='applied',reconciled=False),'initial effect')
        require(api('worker', 'dispatch', ref)['reconciled'], 'idempotency')
        _,second_head,applied = check_workflow_copy(cfg,root,prop,'applied')
        check = 'policy-test?asset=app&category='
        require(api('reviewer', check + 'normal')['allow'] and (not api('reviewer', check + 'restricted')['allow']),
            'policy decision')
        api('owner', 'vote', dict(ref, decision='rollback'))
        require(api('reviewer', check + 'restricted')['allow'], 'rollback')
        _,last_head,rolled_back = check_workflow_copy(cfg,root,prop,'rolled_back')
        require(len({first_head,second_head,last_head})==3,'repeated snapshot head')
        wrong_target = root/'superseded'
        try:
            recover(cfg,'harbor',root/'applied.backup',last_head,wrong_target)
        except InvalidTag:
            require(not wrong_target.exists(),'stale recovery wrote files')
        else:
            raise RuntimeError('superseded workflow restored against later head')
        workflow = dict(copies=[approved,applied,rolled_back],older_copy_rejected=True,
                        independent_anchor=False,external_effects=0)
        good = ev('process_ok', 'normal-after')
        api('runtime', 'events', dict(events=[good]))
        for role,action in [('reviewer','verify'),('owner','close')]:
            api(role, 'decision', dict(case=cid, action=action, basis='telemetry', evidence=good['uid']))
        require(api('custodian', 'evidence?id=' + cid)['case']['state'] == 'closed', 'case closure')
        require(len(api('reviewer', 'gaps')) == 32, 'tracking')
        # Use the background timer. The exercise never calls the run-now command.
        added = extracts(now()-10)
        observations = fixtures(now()-10) | exports(now()-10) | added
        pairs = [(name, sample[0]) for name, sample in observations.items()]
        pairs += [('network-reporting','app'),('database-reporting','db'),
                  ('gateway-reporting','web'),('storage-reporting','backup')]
        binding = api('owner','assessment-plan',dict(
            bindings=[dict(control=c,asset=a) for c,a in pairs],
            interval_seconds=60,expires=now()+900))['enrollment']

        signers = {key:Ed25519PrivateKey.generate() for key in observations}
        for key,signer in signers.items():
            pinned=root/(key+'.pub')
            pinned.write_bytes(signer.public_key().public_bytes_raw())
            pinned.chmod(0o600)

        def publish_input(check_id,data,observed,damage=False,hooks=None):
            asset=observations[check_id][0]
            source_id=POLICIES[check_id]['source']
            path=root/(check_id+'.json')
            envelope=dict(tenant='harbor',control=check_id,asset=asset,observed_at=observed,report=data)
            envelope['enrollment']=binding
            path.write_text(canonical(envelope))
            path.chmod(0o600)
            credential=root/(source_id+'.token')
            credential.write_text(token(source_id))
            credential.chmod(0o600)
            with httpx.Client(base_url=base,verify=context,trust_env=False,timeout=5,event_hooks=hooks) as local:
                sig=root/(check_id+'.sig')
                sig.write_bytes(signers[check_id].sign(path.read_bytes()))
                sig.chmod(0o600)
                if damage:
                    path.write_bytes(path.read_bytes()+b' ')
                return signed_delivery(local,'harbor',binding,check_id,asset,credential,path,sig,
                                       root/(check_id+'.pub'))


        def await_result(predicate):
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                state=api('analyst','assessment-status')
                results={r['control']:r for r in state['results']}
                if results and predicate(results):
                    return state, results
                time.sleep(.25)
            raise RuntimeError('Autonomous assessment timed out')

        collected=now()-8
        try:
            publish_input('package-review',added['package-review'][1],collected,damage=True)
        except InvalidSignature:
            pass
        else:
            raise RuntimeError('modified export accepted')
        # Do not assume every signed upload finishes before the worker wakes.
        # Make one complete partial generation observable on every machine.
        first = 'access-policy'
        replies=[]
        def rotate_after_accept(response):
            if response.request.method=='POST':
                response.read()
                require(response.status_code==200 and
                        response.json()['data']==dict(accepted=True,duplicate=False),'first report')
                replies.append(response.json()['audit_tag'])
                signature=root/(first+'.sig')
                replacement=root/'replacement.sig'
                replacement.write_bytes(signature.read_bytes())
                replacement.chmod(0o600)
                replacement.replace(signature)

        asset,fixture=observations[first]
        try:
            publish_input(first,fixture,collected,hooks={'response':[rotate_after_accept]})
        except ReceiptUnconfirmed:
            require(len(replies)==1,'unconfirmed first commit')
        else:
            raise RuntimeError('changed signature confirmed locally')
        require(publish_input(first,fixture,collected)==dict(accepted=False,duplicate=True),
                'first report retry')
        with txn(cfg,'harbor',False) as db:
            verify(db,cfg,'harbor')
            rows=db.execute('SELECT body FROM report_history WHERE plan=?',(binding,)).fetchall()
            require(len(rows)==1 and json.loads(rows[0][0])==project(first,asset,fixture,collected,binding),
                    'report changed during reconciliation')
            model=Observation.model_validate(json.loads(rows[0][0])).model_dump()
            expected_refs=[digest([{},model,dict(accepted=not duplicate,duplicate=duplicate)])
                           for duplicate in (False,True)]
            receipts=db.execute("SELECT ref,tag FROM audit WHERE verb='assessment-report' ORDER BY seq").fetchall()
            require([row[0] for row in receipts]==expected_refs and receipts[0][1]==replies[0]
                    and receipts[1][1]!=replies[0],'first receipt mismatch')
            first_receipt=dict(server='accepted',local='unconfirmed',retry='duplicate',history_rows=len(rows))
        early, partial = await_result(lambda x: x[first]['result']=='fail')
        pending = sorted(set(observations)-{first})
        require(early['generation']==1 and len(pending)==18 and all(
            partial[k]['reason']=='missing' and partial[k]['result']=='unknown'
            and partial[k]['observed_at'] is None and partial[k]['incident'] and partial[k]['evidence']
            for k in pending), 'missing report did not open a review')
        require(len({partial[k]['incident'] for k in pending})==18, 'shared gap case')
        for name in pending:
            require(publish_input(name,observations[name][1],collected)['accepted'],'report delivery')
        first_status, initial = await_result(lambda x: all(x[k].get('report_ref') for k in observations))
        require(first_status['generation']>early['generation'] and all(
            initial[k]['incident']==partial[k]['incident'] and initial[k]['report_ref']
            and initial[k]['reason']==('stale' if k=='backup-current' else 'reported')
            and type(initial[k]['observed_at']) is int and initial[k]['observed_at']<=collected
            and initial[k]['evidence'] and initial[k]['evidence']!=partial[k]['evidence']
            for k in pending), 'missing gap or wrong transition')
        arrivals = {k:initial[k]['result'] for k in pending}
        for key,outcome in [('restore-report','fail'),('indicator-lifetime','pass'),
                            ('misp-attribute','unknown'),('host-configuration','pass')]:
            require(initial[key]['result']==outcome,'provider projection')
        require(initial['access-policy']['result']=='fail','fail result')
        expected={'image-inventory':'fail','package-review':'fail','exposure-review':'fail',
                  'cloud-findings':'fail','dependency-review':'pass','infrastructure-review':'pass',
                  'cloud-controls':'pass','findings-review':'unknown'}
        require({name:initial[name]['result'] for name in added}==expected,'report extracts')
        require(publish_input('image-inventory',added['image-inventory'][1],collected)['duplicate'],
                'duplicate report')
        require(api('reviewer','assessment-overview',t='summit')['checks']==[],'tenant overview')
        require(initial['backup-current']['reason']=='stale','backup freshness')
        require(initial['database-reporting']['reason']=='missing','missing telemetry')
        require(initial['network-reporting']['result']=='pass','network continuity')
        require(api('analyst','assessment-status',t='summit')['state']=='disabled','wrong tenant activated')
        # An undefined decision followed immediately by a correction must
        # survive as a separately reviewed observation in the run history.
        stamp=now()-3
        require(publish_input('access-policy',{},stamp)['accepted'],'undefined policy')
        require(publish_input('access-policy',{'result':True},stamp+1)['accepted'],'policy recheck')
        corrected, results=await_result(lambda x:x['access-policy']['result']=='pass')
        proof=results['access-policy']
        history=api('reviewer','assessment-history')
        gaps=[item for run in history if run['plan']==binding and run['generation']<corrected['generation']
              for item in run['results'] if item['control']=='access-policy'
              and item['observed_at']==stamp and item['result']=='unknown' and item['reason']=='reported']
        require(len(gaps)==1 and gaps[0]['incident']==proof['incident'] and
                gaps[0]['report_ref']!=proof['report_ref'],'missing intermediate gap')
        def decide(actor,action,item,code=200):
            return api(actor,'decision',dict(action=action,case=item['incident'],
                       evidence=item['evidence'],basis='policy'),expect=code)
        decide('analyst','ack',proof)
        decide('reviewer','verify',proof)
        require(publish_input('access-policy',{'result':True},stamp+2)['accepted'],'replacement report')
        decide('owner','close',proof,409)
        after,latest=await_result(lambda x:x['access-policy']['observed_at']==stamp+2)
        updated=latest['access-policy']
        require(updated['evidence']!=proof['evidence'] and updated['report_ref']!=proof['report_ref']
                and updated['incident']==proof['incident'],'proof not replaced')
        decide('owner','close',updated,403)
        decide('reviewer','verify',proof,409)
        record=api('analyst','case?id='+latest['access-policy']['incident'])
        require(record['case']['state']=='acknowledged' and record['case']['verifier'] is None,'verification not reset')
        overview=api('reviewer','assessment-overview')
        waiting = {r['control'] for r in overview['checks'] if r['result']=='pass' and r['case']}
        require(len(overview['checks'])==len(initial) and overview['awaiting_review']==len(waiting)==9
                and waiting=={k for k in arrivals if arrivals[k]=='pass'}|{first},'review queue')
        image=next(r for r in overview['checks'] if r['control']=='image-inventory')
        require(image['findings']==image['urgent']==image['priority']==1,'image deduplication')
        html=render('harbor',overview)
        require('REDACT' not in html and html.count('<details ')==len(initial),'offline dashboard')
        if os.environ.get('POSTURE_HTML'):
            with Path(os.environ['POSTURE_HTML']).open('x') as out:
                out.write(html)
        api('custodian','audit')
        scrape=client.get(base+'/v1/harbor/assessment-metrics',
                          headers={'Authorization':'Bearer '+token('reviewer'),'Accept':'text/plain'})
        require(scrape.status_code==200 and 'cyberengine_assessment_current 1' in scrape.text
                and 'harbor' not in scrape.text,'Prometheus text endpoint')
        api('owner','assessment-command',dict(enrollment=binding,command='revoke'))
        api('identity','assessment-grant',expect=403)
        require(not api('owner','assessment-overview')['checks'],'withdrawn plan')
        summary=dict(late_reports=arrivals,first_receipt=first_receipt,overview={k:overview[k] for k in ('coverage_percent','failed_weight_percent',
                     'counts','awaiting_review','overdue')},additional_extracts=expected,
                     signed_extracts=len(added),signed_reports=len(signers),modified_export_rejected=True,duplicate_recognized=True,profiles=sorted(observations),checks=len(initial),
                     first={k:v['result'] for k,v in initial.items()},
                     runs=after['generation'],retest=latest['access-policy']['result'],
                     review=dict(intermediate_gaps=len(gaps),stale_closure=409,stale_verification=409,
                                 unverified_closure=403,verification_reset=True),
                     human_review_required=True,revoked=True,other_tenant='disabled')
        # These are local evidence reviews only. Even a complete set cannot lift a gate.
        release = api('owner','release-status')
        for gate in release['gates']:
            request = dict(gate=gate,version=release['version'],action='submit')
            receipt = api('owner','release-review',request)
            review = dict(request,previous=receipt['tag'],action='examine')
            api('owner','release-review',review,expect=403)
            api('reviewer','release-review',review)
        api('reviewer','release-review',review,expect=409)
        reviewed = api('reviewer','release-status')
        separate = api('reviewer','release-status',t='summit')
        require(all(row['local_review']=='unreviewed' for row in separate['gates'].values()),'shared review')
        require(len(reviewed['gates'])==8 and all(row['local_review']=='examined'
                and row['acceptance']=='pending' for row in reviewed['gates'].values()),'review states')
        require(not reviewed['production_ready'] and reviewed['release']=='held','release hold')
        api('custodian','audit')
        review_summary = dict(examined_locally=len(reviewed['gates']),production_accepted=0,
                              stale_replay=409,other_tenant='unreviewed',release=reviewed['release'])
        # Local test keys only. No customer identity, acceptance or private evidence is exported.
        owner_key,review_key=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
        def signed_review(gate):
            payload=canonical(review_packet.packet(cfg,'harbor',gate)).encode()
            def signed(key):
                return key.public_key().public_bytes_raw(),key.sign(payload)
            pair=(signed(owner_key),signed(review_key))
            verified=review_packet.verify_packet(cfg,'harbor',gate,payload,*pair)
            require(not verified['production_ready'] and verified['review_signatures']==2,'staging packet')
            return payload,*pair

        def rejected(tenant,gate,packet,reason):
            try:
                review_packet.verify_packet(cfg,tenant,gate,*packet)
            except ValueError as exc:
                require(str(exc)==reason,'unexpected review failure')
                return 1
            raise RuntimeError('superseded or misbound packet accepted')

        names=list(reviewed['gates'])
        packets={gate:signed_review(gate) for gate in names}
        denials=dict(tenant=0,gate=0,withdrawn=0,superseded=0)
        for index,gate in enumerate(names):
            old=packets[gate]
            rejected('harbor',gate,(old[0],old[1],old[1]),'independent pinned signing keys required')
            denials['tenant']+=rejected('summit',gate,old,'no current two-person local review')
            denials['gate']+=rejected('harbor',names[(index+1)%len(names)],old,'different or expired review')
            gate_ref=dict(gate=gate,version=reviewed['version'])
            prior=reviewed['gates'][gate]['last']['tag']
            withdrawal=api('owner','release-review',dict(gate_ref,previous=prior,action='withdraw'))
            denials['withdrawn']+=rejected('harbor',gate,old,'no current two-person local review')
            fresh=api('owner','release-review',dict(gate_ref,previous=withdrawal['tag'],action='submit'))
            api('reviewer','release-review',dict(gate_ref,previous=fresh['tag'],action='examine'))
            # A new decision for the same gate and scope must not revive the old signatures.
            denials['superseded']+=rejected('harbor',gate,old,'different or expired review')
            packets[gate]=signed_review(gate)
        for gate,packet in packets.items():
            result=review_packet.verify_packet(cfg,'harbor',gate,*packet)
            require(result['release']=='held' and result['customer_acceptance']=='pending','review hold')
        custody_key=Ed25519PrivateKey.generate()
        marker=anchor.seal(cfg,'harbor',custody_key)
        expected=digest(marker)
        membership=onboarding(api,require)
        api('custodian','audit')
        proof=anchor.confirm(cfg,'harbor',marker,custody_key.public_key(),expected)
        require(proof['unanchored']>0,'signed prefix after new events')
        custody=dict(local_packets=len(packets),rejected_packets=denials,distinct_keys_required=True,
                     audit_prefix_checked=True,independent_custody=False,production_approved=False)
        positions={t:metric_evidence.position(cfg,t) for t in metric_evidence.TENANTS}
        analyst={t:token('analyst',t) for t in positions}

        # Each late report adds its own event, including the four unknowns.
        expected_events = 19 + 18 + 1 + 2 + len(pending) + 3
        def call(i):
            t = 'summit' if i % 2 else 'harbor'
            answer,sample=metric_evidence.measure(client,base,t,analyst[t])
            require(answer['events']==(1 if t=='summit' else expected_events),f"unexpected {t} event count {answer['events']}")
            return sample
        with ThreadPoolExecutor(8) as pool:
            read_samples=list(pool.map(call,range(80)))
        checked=metric_evidence.reconcile(cfg,positions,read_samples,40)
        readiness=api('owner','readiness')
        require(readiness['scope_version']==digest(scope),'scope differs from local tenant policy')
        return dict(custody=custody,stakeholders=membership,release_review=review_summary,assessments=summary,environment='isolated TLS loopback',tenants=2,local_integrations=['filesystem changes','package inventory','API','SQLite backup','TLS policy contract fixture'],
           synthetic_profiles=sorted(payloads),live_vendor_services=[],paired_rules=4,metrics=api('analyst','metrics'),capabilities=len(NAMES),
           policy='test decision, approved local effect, replay, rollback, verified close',
           workflow=workflow,recovery=recovered,business_recovery=reconcile(root/'business',scope),readiness=readiness,
           sampled_reads=metric_evidence.summarize(read_samples,checked))
    finally:
        client.close()
        proc.terminate()
        proc.wait(timeout=12)
        provider.shutdown()
        provider.server_close()
        th.join()
if __name__=='__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as d:
        results = run(Path(d))
    from scripts.source_recovery import run as exercise_sources
    results['source_recovery'] = exercise_sources()
    print(json.dumps(results, indent=2))
