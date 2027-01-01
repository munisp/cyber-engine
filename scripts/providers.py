"""Exercise four fixed, disposable integrations. No customer endpoints or external inputs."""
import json
import os
from pathlib import Path
import ssl
import secrets
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing,contextmanager
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from scripts.signed_queue import step,GENESIS,JournalChanged,EvidenceChanged,ScopeChanged,review_journal
from scripts.receipt_review import reconcile
from scripts.review_delivery import compare,review_chain
from scripts import anchor,grant_history,provider_cadence,review_cadence,review_provider,provider_image
from scripts.signed_intake import deliver
from scripts.publish_report import publish
from scripts import queue_custody as custody
from hashlib import sha256
from cyberengine.private_files import versions
from cyberengine.store import canonical,digest,load,txn
import tempfile

import httpx

from cyberengine import response_binding as rb
from cyberengine.relay import relay,confirm,response_data,SnapshotChanged,ReceiptUnconfirmed
from cyberengine.reports import POLICIES,project
from cyberengine.private_files import read_file
from cyberengine.stage import issue,write_private
from cyberengine.store import MAX_ARCHIVE,now,recover,snapshot,verify
from cyberengine.types import Observation
from cyberengine.assessment import cycle
from scripts import misp_service,opencti_service,restore_service,wazuh_service
from scripts.native_inputs import Inputs
from scripts.lab import BASE,Lab,require,wait

CHECKS = {
    'wazuh': (wazuh_service,'host-configuration','app','fail'),
    'velero': (restore_service,'restore-report','backup','unknown'),
    'misp': (misp_service,'misp-attribute','web','fail'),
    'opencti': (opencti_service,'indicator-lifetime','web','pass'),
}


def check_gap(gap,current):
    """The report can correct the observation. Only review can close its original case."""
    require(gap['result']=='unknown' and gap['reason']=='missing' and gap['observed_at'] is None
            and 'report_ref' not in gap and gap['incident'] and gap['evidence']
            and current['result']=='pass' and current['reason']=='reported' and current.get('report_ref')
            and current['evidence'] and current['evidence']!=gap['evidence']
            and all(gap[k]==current[k] for k in ('incident','control','asset')),
            'initial gap or corrective evidence changed')


def check_retired_copy(db,cfg,head,plans,report,tag):
    """Compare the quarantined single-report lab with its external delivery witnesses."""
    require(verify(db,cfg,'harbor')==head,'restored ledger mismatch')
    require(len(plans)==2 and len(set(plans))==2 and report['enrollment']==plans[0],
            'restored enrollment binding')
    require(dict(db.execute('SELECT id,state FROM plan'))==dict.fromkeys(plans,'revoked'),
            'restored plan state')
    for plan in plans:
        grant_history.owner_withdrawal(db, 'harbor', plan)
    stored=db.execute('SELECT body FROM report_history').fetchall()
    require(len(stored)==1 and json.loads(stored[0][0])==report,'restored provider observation')
    latest=db.execute("""SELECT results FROM assessment WHERE plan=?
                         ORDER BY generation DESC LIMIT 1""",(plans[0],)).fetchone()
    require(latest is not None,'missing restored evaluation')
    item,=json.loads(latest[0])
    require(item.get('report_ref')==digest(report) and item['reason']=='reported' and
            all(item[k]==report[k] for k in ('control','asset','observed_at','result')),
            'restored evaluation mismatch')
    cases=[tuple(row) for row in db.execute(
        'SELECT control,asset,incident,verdict,last_evidence FROM control_case')]
    if report['result']=='pass':
        first=db.execute('SELECT results FROM assessment WHERE plan=? AND generation=1',(plans[0],)).fetchone()
        require(first is not None,'missing initial evaluation')
        gap,=json.loads(first[0])
        check_gap(gap,item)
        require(db.execute("SELECT state FROM incident WHERE id=?",(item['incident'],)).fetchone()[0]=='open',
                'restored gap case closed')
    expected=[(item['control'],item['asset'],item['incident'],item['result'],item['evidence'])]
    require(cases==expected,'restored case projection')
    ref=digest([{},Observation.model_validate(report).model_dump(),dict(accepted=False,duplicate=True)])
    require(db.execute("SELECT count(*) FROM audit WHERE verb='assessment-report' AND tag=? AND ref=?",
                       (tag,ref)).fetchone()[0]==1,'restored delivery receipt')


def replay_image(lab, binding, bundle, bundle_pin, cadence, grants, verdict):
    """Pair a new encrypted copy with the original bundle before an offline handoff."""
    cfg = load(lab.path)
    with tempfile.TemporaryDirectory(dir=lab.root) as tmp:
        root = Path(tmp)
        folder = root/'harbor'
        folder.mkdir(mode=0o700)
        settings = dict(mode='isolated', issuer=cfg['issuer'], tenants={'harbor':cfg['tenants']['harbor']})
        write_private(root/'settings', canonical(settings).encode())
        for name in ('audit.key','backup.key'):
            write_private(folder/name, read_file(cfg['_root']/'harbor'/name, 32))
        original = root/'bundle'
        write_private(original, read_file(bundle, review_provider.LIMIT))
        image = root/'snapshot'
        head = snapshot(cfg, 'harbor', image)
        image_pin = sha256(read_file(image, MAX_ARCHIVE)).hexdigest()
        signer = Ed25519PrivateKey.generate()
        receipt = root/'pair'
        pin = provider_image.retain(receipt, cfg, binding, original, bundle_pin, image, image_pin, signer)
        write_private(root/'public', signer.public_key().public_bytes_raw())
        del signer
        # A different valid encryption of this exact ledger must not be interchangeable.
        other = root/'other'
        require(snapshot(cfg, 'harbor', other) == head and
                sha256(read_file(other, MAX_ARCHIVE)).hexdigest() != image_pin, 'distinct backup required')

        # Keep the original pair and image intact. Change only the recovery policy.
        for name in ('removed_asset', 'changed_acceptance'):
            altered = json.loads(canonical(settings))
            policy = altered['tenants']['harbor']
            if name == 'removed_asset':
                del policy['assets'][binding[3]]
            else:
                policy['acceptance'] = 'unverified'
            write_private(root/name, canonical(altered).encode())

        def run(source=image, expected=pin, scope=binding, config='settings'):
            return subprocess.run([sys.executable, '-m', 'scripts.provider_image', root/config,
                *scope, original, source, receipt, root/'public', '--bundle-pin', bundle_pin,
                '--expected', expected], capture_output=True, env=lab.env, timeout=40)

        rejected = []
        for label, options in [('different_image',dict(source=other)), ('different_pin',dict(expected='0'*64)),
                               ('peer_tenant',dict(scope=['summit',*binding[1:]])),
                               ('removed_asset',dict(config='removed_asset')),
                               ('changed_acceptance',dict(config='changed_acceptance'))]:
            blocked = run(**options)
            require(blocked.returncode == 2 and not blocked.stdout and
                    blocked.stderr.startswith(b'Review blocked.'), 'unexpected image refusal')
            rejected.append(label)
        result = run()
        require(result.returncode == 0 and not (folder/'state.db').exists(), 'image review failed')
        reply = json.loads(result.stdout)
        expected = dict(cadence=cadence, customer_acceptance='pending', release='held',
            provenance=dict(matched_grants=grants,deliveries=1,distinct_keys=5,same_terminal_head=True,
                            journal_required=False,independent_custody=False),
            snapshot=dict(rechecked_files=7,revoked_plans=2,result=verdict,pending_operations=0,distinct_keys=6,
                          promoted=False,resume_authorized=False))
        require(canonical(reply) == canonical(expected), 'offline image replay differs')
        from scripts import review_journal
        inputs = (root/'settings', binding, original, bundle_pin, image, receipt, pin, root/'public')
        handoff = review_journal.drill(root, 'provider', inputs, reply)
        return dict(**reply['snapshot'], rejected=rejected, handoff=handoff)


def replay_bundle(lab, root, binding, timing, bundle, pin, expected_count, changes):
    """Exercise the offline reviewer against a recovered ledger and no queue inputs."""
    def run(path, expected):
        return subprocess.run([sys.executable,'-m','scripts.review_provider',root/'settings',
                               *binding,path,'--expected',expected],
                              capture_output=True,env=lab.env,timeout=40)

    original = root/'provider.json'
    write_private(original,read_file(bundle,review_provider.LIMIT))
    doc = json.loads(original.read_bytes())
    rejected = []
    for label,change in changes:
        edited = root/label
        new_pin = custody.save(edited,doc | change)
        result = run(edited,new_pin)
        require(result.returncode==2 and not result.stdout and
                result.stderr.startswith(b'Review blocked.'),'unexpected provenance refusal')
        rejected.append(label)
    sidecar = root/'harbor'/'state.db-journal'
    write_private(sidecar, b'')
    result = run(original,pin)
    require(result.returncode==2 and not result.stdout and result.stderr.startswith(b'Review blocked.')
            and read_file(sidecar, 0)==b'', 'unconfirmed standalone ledger')
    rejected.append('journal_present')
    sidecar.unlink()
    result = run(original,pin)
    require(result.returncode==0,'provider provenance unavailable')
    matched = json.loads(result.stdout)
    rechecked = matched.pop("rechecked_files")
    require(type(rechecked) is int and rechecked == 4, "provider input continuity")
    expected = dict(matched_grants=expected_count,deliveries=1,distinct_keys=5,
                    same_terminal_head=True,journal_required=False,independent_custody=False)
    require(canonical(matched)==canonical(dict(cadence=timing,provenance=expected,
            release='held',customer_acceptance='pending')),'recovered provider provenance differs')
    return dict(**matched['provenance'],rejected=rejected,rechecked_files=rechecked)


def replay_recovered_cadence(lab, binding, fresh, auditor, witness, archive, pin, timing, transposed,
                              bundle, bundle_pin, grant_checks, changes):
    """A new process gets a standalone quarantined ledger and public verification inputs."""
    cfg = load(lab.path)
    with tempfile.TemporaryDirectory(dir=lab.root) as tmp:
        root = Path(tmp)
        tenant = root/'harbor'
        tenant.mkdir(mode=0o700)
        policy = dict(mode='isolated', issuer=cfg['issuer'], tenants={'harbor':cfg['tenants']['harbor']})
        write_private(root/'settings', canonical(policy).encode())
        write_private(tenant/'audit.key', read_file(cfg['_root']/'harbor'/'audit.key',32))
        with closing(sqlite3.connect((lab.root/'quarantine'/'recovered.db').as_uri()+'?mode=ro',uri=True)) as src, \
                closing(sqlite3.connect(tenant/'state.db')) as dst:
            src.backup(dst)
        sources = (root/'settings', tenant/'audit.key', tenant/'state.db')
        original = versions(*sources)
        write_private(root/'audit.pub', auditor)
        write_private(root/'clock.pub', witness)
        write_private(root/'archive', read_file(archive,8192))

        write_private(root/'transposed', canonical(transposed).encode())

        def run(scope=binding, expected=pin, keys=('audit.pub','clock.pub'), source='archive'):
            return subprocess.run([sys.executable,'-m','scripts.review_cadence',root/'settings',*scope,
                                   root/keys[0],root/keys[1],root/source,'--expected',expected],
                                  capture_output=True,env=lab.env,timeout=40)

        rejected = []
        for label, options in [('different_enrollment',dict(scope=['harbor',fresh,*binding[2:]])),
                               ('swapped_keys',dict(keys=('clock.pub','audit.pub'))),
                               ('wrong_digest',dict(expected='0'*64)),
                               ('swapped_status',dict(source='transposed',expected=digest(transposed)))]:
            result = run(**options)
            require(result.returncode == 2 and not result.stdout and
                    result.stderr.startswith(b'Review blocked.'),'unexpected cadence refusal')
            rejected.append(label)
        sidecar = tenant/'state.db-wal'
        write_private(sidecar, b'')
        result = run()
        require(result.returncode == 2 and not result.stdout and result.stderr.startswith(b'Review blocked.')
                and read_file(sidecar, 0) == b'', 'unconfirmed schedule source')
        rejected.append('wal_present')
        sidecar.unlink()
        result = run()
        require(result.returncode == 0, 'offline schedule unavailable')
        confirmed = json.loads(result.stdout)
        require(canonical(confirmed) == canonical(
                dict(cadence=timing,release='held',customer_acceptance='pending',rechecked_files=6)),
                'recovered provider schedule differs')
        provenance = replay_bundle(lab,root,binding,timing,bundle,bundle_pin,grant_checks,changes)
        require(original == versions(*sources), 'source changed across offline reviews')
        return dict(rejected=rejected, rechecked_files=confirmed['rechecked_files'],
                    matched_generations=3, promoted=False, provenance=provenance,
                    independent_custody=False, release='held', customer_acceptance='pending')


def recovery_drill(lab,plans,report,tag):
    cfg=load(lab.path)
    archive=lab.root/'tenant.backup'
    head=snapshot(cfg,'harbor',archive)
    wrong=lab.root/'wrong'
    try:
        recover(cfg,'summit',archive,head,wrong)
    except InvalidTag:
        require(not wrong.exists(),'cross-tenant restore wrote data')
    else:
        raise RuntimeError('cross-tenant restore')
    folder=lab.root/'quarantine'
    result=recover(cfg,'harbor',archive,head,folder)
    require(result['policy_matches'],'restored scope changed')
    with closing(sqlite3.connect(folder/'recovered.db')) as db:
        def check(receipt):
            check_retired_copy(db,cfg,head,plans,report,receipt)
        check(tag)
        rejected=[]
        errors={'receipt':'restored delivery receipt','reactivation':'assessment plan integrity',
                'case':'assessment case integrity'}
        for change,expected in errors.items():
            if change=='case':
                if report['result']=='pass':
                    db.execute('INSERT INTO control_case VALUES(?,?,?,?,?)',
                               (report['control'],'unbound',digest('extra'),'pass',digest('extra')))
                else:
                    require(db.execute('UPDATE control_case SET last_evidence=?',
                                       (digest('substitution'),)).rowcount==1,'test case missing')
            if change=='reactivation':
                require(db.execute("UPDATE plan SET state='active' WHERE id=?",(plans[0],)).rowcount==1,
                        'test plan missing')
            try:
                check(head if change=='receipt' else tag)
            except (ValueError,RuntimeError) as exc:
                require(str(exc)==expected,'unrelated quarantine error')
                rejected.append(change)
            else:
                raise RuntimeError('altered recovery accepted')
            finally:
                db.rollback()
        check(tag)
    return dict(history_rows=1,withdrawals=len(plans),duplicate_linked=True,
                evaluated=report['result'],case_checked=True,wrong_tenant='denied',rejected=rejected)


@contextmanager
def fault_copy(lab):
    """Keep deliberate damage and unguarded 503 checks off the recovery path."""
    require('engine' not in lab.jobs, 'stop before copying')
    original = lab.path
    peer = issue(original, 'summit', 'analyst')
    with tempfile.TemporaryDirectory(dir=lab.root) as tmp:
        clone = shutil.copytree(original.parent, Path(tmp)/'engine',
                                ignore=shutil.ignore_patterns('issuer'))
        lab.path = clone/original.name
        try:
            yield peer
            require('engine' not in lab.jobs, 'fault API still running')
        finally:
            lab.path = original
            if 'engine' in lab.jobs:
                lab.stop('engine')


def check_peer(lab,peer):
    response=lab.client.get(lab.api+'/v1/summit/assessment-status',
                            headers={'Authorization':'Bearer '+peer})
    require(response.status_code==200 and response.json()['tenant']=='summit'
            and response.json()['data']['state']=='disabled','unaffected peer')


def interrupted_case(lab,previous,api,actor,report,cases):
    """Damage only a stopped synthetic tenant while its source is still authorized."""
    before_fault = lab.stop('engine')
    proofs, continuity = provider_cadence.continuation(lab, previous)
    with fault_copy(lab) as peer:
        cfg=load(lab.path)
        plan=report['enrollment']
        change='extra_binding' if report['result']=='pass' else 'false_closure'
        with txn(cfg,'harbor') as db:
            head=verify(db,cfg,'harbor')
            state,due,expiry=db.execute('SELECT state,due,expires FROM plan WHERE id=?',(plan,)).fetchone()
            require(state=='active' and now()<due<expiry,'expected a scheduled active plan')
            if change=='false_closure':
                case,=cases
                require(case['state']=='open' and db.execute(
                    "UPDATE incident SET state='closed' WHERE id=? AND state='open'",
                    (case['id'],)).rowcount==1,'missing open case')
            else:
                extra=(report['control'],'unbound',digest('extra'),'fail',digest('wrong evidence'))
                db.execute('INSERT INTO control_case VALUES(?,?,?,?,?)',extra)
        try:
            cycle(cfg,'harbor',lambda:due)
        except ValueError as exc:
            require(str(exc)=='assessment case integrity','unrelated scheduler failure')
        else:
            raise RuntimeError('worker accepted a changed case')
        refused = lab.reject_restart(proofs)
        # Only this disposable copy runs the separate per-request integrity checks.
        lab.engine()
        api(actor,'assessment-grant',status=503)
        api(actor,'assessment-report',report,status=503)
        api('analyst','cases',status=503)
        api('analyst','metrics',status=503)
        api('analyst','assessment-overview',status=503)
        api('owner','assessment-command',dict(command='run',enrollment=plan),status=503)
        check_peer(lab,peer)
        before_restore = lab.stop('engine')
        with txn(cfg,'harbor') as db:
            if change=='false_closure':
                restored=db.execute("UPDATE incident SET state='open' WHERE id=? AND state='closed'",
                                    (case['id'],))
            else:
                restored=db.execute('DELETE FROM control_case WHERE control=? AND asset=? AND incident=?',
                                    extra[:3])
            require(restored.rowcount==1 and verify(db,cfg,'harbor')==head,'case fault modified ledger')
            require(db.execute('SELECT count(*) FROM report_history').fetchone()[0]==1,'report count changed')
    checked = lab.engine(proofs)
    require(api(actor,'assessment-grant')['enrollment']==plan,'grant not restored')
    require(api('analyst','cases')==cases,'case list not restored')
    require(api('analyst','metrics')['by_state']==({'open':1} if cases else {}),'case metrics not restored')
    require(api(actor,'assessment-report',report)==dict(accepted=False,duplicate=True),'unexpected replay')
    return proofs, dict(corrupt_exit=refused, checkpoint_tenants=checked, continuity=continuity,
                fault_copy=True, before_fault=before_fault,before_restore=before_restore,
                change=change,scheduler='blocked',grant=503,report=503,cases=503,overview=503,
                command=503,peer='disabled',ledger_unchanged=True,restored_grant=200,
                cases_restored=True,metrics=503,metrics_restored=True,replay='duplicate')


def interrupted_scope(lab,previous,api,actor,report):
    """Disposable fault drill after both revocations. The restored copy stays offline."""
    before_fault = lab.stop('engine')
    proofs, continuity = provider_cadence.continuation(lab, previous)
    with fault_copy(lab) as peer:
        cfg=load(lab.path)
        plan=report['enrollment']
        with txn(cfg,'harbor') as db:
            head=verify(db,cfg,'harbor')
            state,due,expiry=db.execute('SELECT state,due,expires FROM plan WHERE id=?',(plan,)).fetchone()
            require(state=='revoked' and expiry>now(),'expected unexpired revoked plan')
            db.execute("UPDATE plan SET state='active',due=? WHERE id=?",(now(),plan))
        try:
            cycle(cfg,'harbor')
        except ValueError as exc:
            require(str(exc)=='assessment plan integrity','unrelated scheduler failure')
        else:
            raise RuntimeError('scheduler did not reject altered enrollment')
        refused = lab.reject_restart(proofs)
        # Only this disposable copy runs the separate per-request integrity checks.
        lab.engine()
        api(actor,'assessment-grant',status=503)
        api(actor,'assessment-report',report,status=503)
        api('owner','assessment-command',dict(command='run',enrollment=plan),status=503)
        api('analyst','assessment-overview',status=503)
        check_peer(lab,peer)
        before_restore = lab.stop('engine')
        with txn(cfg,'harbor') as db:
            # Undo only the two test edits. No replacement receipt can be issued.
            db.execute('UPDATE plan SET state=?,due=? WHERE id=?',(state,due,plan))
            require(verify(db,cfg,'harbor')==head,'unexpected ledger change')
            require(db.execute('SELECT count(*) FROM report_history').fetchone()[0]==1,
                    'new observation during fault')
    checked = lab.engine(proofs)
    api(actor,'assessment-grant',status=403)
    api(actor,'assessment-report',report,status=404)
    return proofs, dict(corrupt_exit=refused, checkpoint_tenants=checked, continuity=continuity,
                fault_copy=True, before_fault=before_fault,before_restore=before_restore,
                scheduler='blocked',grant=503,report=503,command=503,overview=503,
                peer='disabled',ledger_unchanged=True,restored_grant=403,restored_report=404)


@contextmanager
def grant_channel(lab):
    """Only scoped grant reads, with no provider pool, redirects or transport retries."""
    origin = httpx.URL(lab.api)
    require(origin.scheme == 'https' and origin.host == '127.0.0.1' and origin.port
            and str(origin) == f'https://127.0.0.1:{origin.port}', 'expected disposable API')
    target = origin.join('/v1/harbor/assessment-grant')
    streams = set()

    def restrict(request):
        require(request.method == 'GET' and request.url == target, 'unexpected grant request')

    def observed(response):
        stream = response.extensions.get('network_stream')
        require(stream is not None and stream not in streams
                and stream.get_extra_info('ssl_object') is not None
                and stream.get_extra_info('server_addr') == ('127.0.0.1', origin.port),
                'missing or reused grant connection')
        streams.add(stream)

    limits = httpx.Limits(max_connections=1, max_keepalive_connections=0)
    transport = httpx.HTTPTransport(verify=ssl.create_default_context(cafile=str(lab.ca)),
                                    limits=limits, retries=0, trust_env=False)
    with httpx.Client(transport=transport, trust_env=False, timeout=10, follow_redirects=False,
                      event_hooks={'request':[restrict], 'response':[observed]}) as client:
        yield client, lambda: len(streams)


def observe_bound(lab,home,service,token,enrollment,control,asset,collector_end,*,grants,trail=None):
    """Require a new scoped HTTPS grant before and after provider work and at each read fence."""
    expected = dict(enrollment=enrollment,bindings=[[control,asset]],expires=collector_end)
    tags = []

    def authorized():
        nonce = secrets.token_hex(32)
        response = grants.get(lab.api+'/v1/harbor/assessment-grant',
                                  headers={'Authorization':'Bearer '+token,rb.REQUEST:nonce})
        data,tag = response_data(response,'harbor')
        confirm(response,'harbor','assessment-grant',nonce,None,data,tag)
        require(data==expected and type(data['expires']) is int and now()<collector_end,'collector grant')
        tags.append(tag)
        return dict(tenant='harbor',**data)

    authorized()
    result = service.observe(lab,home,authorized)
    require(len(tags)>1,'provider did not recheck scope')
    authorized()
    if trail is not None:
        trail.extend(tags)
    return result,len(tags)


def sign_export(path,expected,signer):
    """Bind direct delivery and the queue to the same prechecked private snapshot."""
    snapshot=read_file(path,4194304)
    require(snapshot==expected,'provider export changed before signing')
    packet=canonical(json.loads(snapshot)|dict(sequence=1,previous=GENESIS)).encode()
    return signer.sign(snapshot),packet,signer.sign(packet)


def stage_export(lab,binding,token,pin,inbox,state,packet,signature):
    """Interrupt the last publisher grant, before handing a native export to the relay."""
    raw,proof=lab.root/'producer.json',lab.root/'producer.sig'
    raw.write_bytes(packet)
    proof.write_bytes(signature)
    detached,target=inbox/'00000001.sig',inbox/'00000001.json'
    changes=[]

    def replace_during_grant(response):
        if response.status_code==200 and detached.exists():
            require(response.request.method=='GET' and not target.exists(),'late publication fault')
            replacement=lab.root/'publisher-replacement'
            replacement.write_bytes(signature)
            replacement.replace(detached)
            changes.append('signature')

    args=(binding,token,pin,inbox,state,raw,proof,sha256(packet).hexdigest())
    with httpx.Client(base_url=lab.api,verify=ssl.create_default_context(cafile=str(lab.ca)),
                      trust_env=False,timeout=10,event_hooks={'response':[replace_during_grant]}) as client:
        try:
            publish(client,*args)
        except EvidenceChanged:
            require(changes==['signature'] and not target.exists(),'unexpected publication fault')
        else:
            raise RuntimeError('publication ignored changed detached signature')

    def no_delivery():
        with closing(sqlite3.connect(state/'delivery.sqlite')) as db:
            require(db.execute('SELECT count(*) FROM delivery').fetchone()==(0,),'publisher reserved slot')
        with txn(load(lab.path),binding[0],False) as db:
            require(db.execute('SELECT count(*) FROM report_history').fetchone()[0]==0,'early observation')
    no_delivery()
    saved=detached.stat().st_ino
    with httpx.Client(base_url=lab.api,verify=ssl.create_default_context(cafile=str(lab.ca)),
                      trust_env=False,timeout=10) as client:
        first=publish(client,*args)
        staged=target.stat().st_ino
        again=publish(client,*args)
    require(first==dict(sequence=1,state='staged') and again==dict(sequence=1,state='unchanged'),
            'publication retry')
    require(saved==detached.stat().st_ino and staged==target.stat().st_ino and
            target.read_bytes()==packet and detached.read_bytes()==signature,'published pair changed')
    no_delivery()
    raw.unlink()
    proof.unlink()
    return dict(blocked_before_visibility=changes,retry=first['state'],repeat=again['state'],
                preserved_pair=True,reservations=0,observations=0)


def exercise(lab,home,service,control,asset,expected):
    lab.engine()
    tokens = {}
    collector = POLICIES[control]['source']
    collector_end = now()+600
    def api(actor,op,body=None,tenant='harbor',status=200):
        if actor not in tokens:
            deadlines = {'exp':collector_end} if actor==collector else {}
            tokens[actor] = issue(lab.path,'harbor',actor,**deadlines)
        r = lab.client.request('GET' if body is None else 'POST',lab.api+'/v1/'+tenant+'/'+op,
            json=body,headers={'Authorization':'Bearer '+tokens[actor]})
        require(r.status_code==status,f'{actor} {op} returned {r.status_code}, expected {status}')
        if status==200:
            return r.json()['data']

    actor = collector
    api(actor,'assessment-grant',status=403)
    expiry = now()+900
    plan = api('owner','assessment-plan',dict(bindings=[dict(control=control,asset=asset)],
                                             interval_seconds=provider_cadence.CADENCE,expires=expiry))
    enrollment = plan['enrollment']
    require(collector_end<expiry,'collector deadline')
    # Slow first launches can cross a scheduled evaluation. Exercise this
    # ordering consistently without stretching the cadence or the grant.
    if expected=='pass':
        api('owner','assessment-command',dict(enrollment=enrollment,command='run'))
        wait(lambda:api('analyst','assessment-status')['generation']==1,'first gap',20)
        gap,=api('analyst','assessment-status')['results']
        require(gap['reason']=='missing' and gap['result']=='unknown','missing initial gap')
    trail=[]
    with grant_channel(lab) as (grants, count):
        (raw,facts),grant_checks = observe_bound(lab,home,service,tokens[actor],enrollment,
                                                 control,asset,collector_end,grants=grants,trail=trail)
        connections = count()
        require(connections == grant_checks, 'grant connection count')
    stamp = now()
    report = project(control,asset,raw,stamp,enrollment)
    token = lab.root/'source.token'
    export = lab.root/'report.json'
    token.write_text(tokens[actor])
    if control=='restore-report':
        require(set(raw)=={'kind','apiVersion','metadata'} and set(raw['metadata'])=={'creationTimestamp'}
                and report['result']=='unknown','unexpected restore export')
    completed=canonical(dict(tenant='harbor',enrollment=enrollment,asset=asset,control=control,
                             observed_at=stamp,report=raw)).encode()
    write_private(export,completed)

    def forward(plan_id=enrollment,*,signed=False,hooks=None):
        with httpx.Client(base_url=lab.api,verify=ssl.create_default_context(cafile=str(lab.ca)),
                          trust_env=False,timeout=10,event_hooks=hooks) as client:
            args=(client,'harbor',plan_id,control,asset,token,export)
            if signed:
                return deliver(*args,export_signature,pin)
            return relay(*args)

    require(report['result']==expected,control+' observation '+report['result'])
    api(actor,'assessment-report',report,'summit',403)
    # Sign the exact completed upstream export and lose the local receipt on purpose.
    binding=['harbor',enrollment,control,asset]
    inbox,state=lab.root/'inbox',lab.root/'journal'
    inbox.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    signer=Ed25519PrivateKey.generate()
    pin=lab.root/'pin'
    pin.write_bytes(signer.public_key().public_bytes_raw())
    export_signature=lab.root/'export.sig'
    direct,packet,signature=sign_export(export,completed,signer)
    write_private(export_signature,direct)
    producer=custody.attest(binding,signer,[(packet,signature)])
    observer=Ed25519PrivateKey.generate()
    observer_public=observer.public_key().public_bytes_raw()
    proof=grant_history.attest(load(lab.path),binding,signer.public_key().public_bytes_raw(),
        observer,1,GENESIS,packet,signature,collector_end,trail)
    grant_path=lab.root/'grant-history.json'
    grant_digest=custody.save(grant_path,[proof])
    # A direct relay must not issue a POST if a producer file was
    # replaced while the second grant was in flight, even with identical bytes.
    stopped=[]
    for label,target in [('plain',export),('signed',export),('signature',export_signature),('pin',pin)]:
        grants_seen=[]
        def only_grants(request):
            require(request.method=='GET' and request.url.path=='/v1/harbor/assessment-grant',
                    'changed snapshot reached submission')
        def replace_input(response):
            require(response.status_code==200,'unexpected grant response')
            grants_seen.append(response.status_code)
            if len(grants_seen)==2:
                replacement=lab.root/'next-input'
                write_private(replacement,read_file(target,4194304))
                replacement.replace(target)
        try:
            forward(signed=label!='plain',hooks={'request':[only_grants],'response':[replace_input]})
        except SnapshotChanged:
            require(len(grants_seen)==2,'unexpected snapshot boundary')
            stopped.append(label)
        else:
            raise RuntimeError('changed producer file accepted')
    publication=stage_export(lab,binding,token,pin,inbox,state,packet,signature)
    publication['direct_replacements_blocked']=stopped
    def pending():
        with closing(sqlite3.connect(state/'delivery.sqlite')) as db:
            rows=db.execute('SELECT seq,observation,receipt,duplicate FROM delivery').fetchall()
        require(len(rows)==1 and rows[0][:2]==(1,digest(report)),'local observation digest')
        return rows[0][2:]
    def resume(journal=None,*,hooks=None):
        with httpx.Client(base_url=lab.api,verify=ssl.create_default_context(cafile=str(lab.ca)),
                          trust_env=False,timeout=10,event_hooks=hooks) as client:
            return step(client,binding,token,pin,inbox,journal or state,require_scope=True)

    marker=inbox/'.scope'
    saved=lab.root/'retained-scope'
    marker.rename(saved)
    scope_denials=[]
    for condition in ('missing','different'):
        if condition=='different':
            marker.write_bytes(b'0'*64)
            marker.chmod(0o600)
        try:
            resume()
        except ScopeChanged:
            with closing(sqlite3.connect(state/'delivery.sqlite')) as db:
                require(db.execute('SELECT count(*) FROM delivery').fetchone()==(0,),'early reservation')
            scope_denials.append(condition)
        else:
            raise RuntimeError('accepted unbound inbox')
    saved.replace(marker)

    rejected=[]
    seal_denials=[]
    review_denials=[]
    def check_damage(label,statement,*,interrupted=False):
        # Work on an isolated copy of the recovered journal. The grant
        # remains live, so an authorization error cannot satisfy this test.
        damaged=lab.root/('damaged-'+label)
        damaged.mkdir(mode=0o700)
        (damaged/'journal.id').write_bytes((state/'journal.id').read_bytes())
        with closing(sqlite3.connect(state/'delivery.sqlite')) as source, \
                closing(sqlite3.connect(damaged/'delivery.sqlite')) as target:
            source.backup(target)
            if statement:
                with target:
                    require(target.execute(statement).rowcount==1,'unexercised journal change')
        if statement is None:
            (damaged/'delivery.sqlite').unlink()
        try:
            resume(damaged)
        except JournalChanged:
            rejected.append(label)
        else:
            raise RuntimeError('relay advanced a damaged journal')
        try:
            custody.seal(cfg,binding,public,producer,damaged,custodian,pending=interrupted)
        except JournalChanged:
            seal_denials.append(label)
        else:
            raise RuntimeError('custody signed a damaged journal')
        if not interrupted:
            try:
                reconcile(cfg,binding,public,damaged,1,sha256(packet).hexdigest())
            except JournalChanged:
                review_denials.append(label)
            else:
                raise RuntimeError('review accepted damaged state')

    custodian=Ed25519PrivateKey.generate()
    public=signer.public_key().public_bytes_raw()
    interruptions=[]
    previous=None
    for code,status in ((73,'reserved'),(74,'committed')):
        crash=subprocess.run([sys.executable,'-m','scripts.queue_interruption'],
            input=json.dumps(dict(root=str(lab.root),binding=binding,port=lab.api.split(':')[-1],
                                  before_submit=code==73)).encode(),timeout=40,capture_output=True)
        require(crash.returncode==code,'no confirmed interruption')
        shutdown = lab.stop('engine')
        require(pending()==(None,None),'pending receipt must survive child exit')
        cfg=load(lab.path)
        grants=(observer_public,json.loads(grant_path.read_bytes()),grant_digest)
        frozen=custody.seal(cfg,binding,public,producer,state,custodian,pending=True,grants=grants)
        path=lab.root/(status+'.json')
        trusted=custody.save(path,frozen)
        mark=frozen['body']['interruption']
        require(mark['status']==status,'wrong server state')
        with txn(cfg,'harbor',False) as db:
            count=db.execute('SELECT count(*) FROM report_history').fetchone()[0]
        require(count==int(code==74),'unexpected durable history')
        state.rename(lab.root/('preserved-'+status))
        inputs=(cfg,binding,public,custodian.public_key().public_bytes_raw(),
                json.loads(path.read_bytes()),trusted)
        rejected_inputs=[]
        before=set(lab.root.iterdir())
        for label,wrong in [('omitted',None),('wrong_pin',(observer_public,grants[1],'0'*64))]:
            try:
                custody.recover(*inputs,lab.root,pending=True,grants=wrong)
            except ValueError:
                require(set(lab.root.iterdir())==before,'rejected restore left a journal')
                rejected_inputs.append(label)
            else:
                raise RuntimeError('missing or changed grant history accepted')
        restored=custody.recover(*inputs,lab.root,pending=True,grants=grants)
        verified=compare(*inputs,restored,pending=True,grants=grants)
        require(verified['server_state']==status and verified['pending_sequence']==1 and
                verified['acknowledged_rows']==0 and
                verified['grant_history']['matched_grants']==grant_checks,'pending grant reconciliation')
        restored.rename(state)
        require(pending()==(None,None),'receipt invented during recovery')
        stale_exit = lab.reject_restart(previous) if previous else None
        previous,continuity = lab.checkpoints(previous)
        reviewer_exit = lab.reject_changed_reviewer(previous) if stale_exit else None
        checked = lab.engine(previous)
        interruptions.append(dict(shutdown=shutdown,child_exit=crash.returncode,server=mark['status'],history_rows=count,
                                  pending_preserved=True,checkpoint_tenants=checked,stale_exit=stale_exit,
                                  reviewer_exit=reviewer_exit,continuity=continuity,
                                  grant_history=verified['grant_history'],rejected_inputs=rejected_inputs))
        if status=='reserved':
            check_damage('lost_reservation','DELETE FROM delivery WHERE seq=1',interrupted=True)
        else:
            check_damage('invented_receipt',
                         "UPDATE delivery SET receipt=lower(hex(zeroblob(32))),duplicate=0 WHERE seq=1",interrupted=True)
    # Each retry receives a real duplicate. A changed file must prevent
    # reconciliation even when the bytes are identical.
    replacements=[]
    def replace_on_duplicate(response):
        if response.request.method!='POST':
            return
        response.read()
        require(response.status_code==200 and response.json()['data']==dict(accepted=False,duplicate=True),
                'expected duplicate before replacement')
        staged=lab.root/'replacement'
        staged.write_bytes(retained)
        staged.chmod(0o600)
        staged.replace(target)
        replacements.append(kind)
    for kind,target,expected_error in [
            ('signature', inbox/'00000001.sig', EvidenceChanged),
            ('scope', marker, EvidenceChanged),
            ('packet', inbox/'00000001.json', EvidenceChanged),
            ('pin', pin, EvidenceChanged),
            ('journal_marker', state/'journal.id', JournalChanged)]:
        retained=read_file(target,4194304)
        start=len(replacements)
        try:
            resume(hooks={'response':[replace_on_duplicate]})
        except expected_error as exc:
            require(type(exc) is expected_error and replacements[start:]==[kind]
                    and pending()==(None,None), 'lost pending delivery')
            # A process opening the journal afresh must see a consistent,
            # still-pending reservation, even after marker replacement.
            with review_journal(state) as db:
                require(db.execute('SELECT seq,receipt,duplicate FROM delivery').fetchall()
                        ==[(1,None,None)], 'reopened journal lost reservation')
        else:
            raise RuntimeError('receipt recorded despite replacement')
    require(resume()==dict(state='duplicate',sequence=1),'duplicate not reconciled')
    tag,duplicate=pending()
    require(duplicate==1 and tag,'no durable receipt')
    checked=reconcile(load(lab.path),binding,signer.public_key().public_bytes_raw(),
                      state,1,sha256(packet).hexdigest())
    # Quarantine the original journal. Rebuild solely from signed metadata
    # and the tenant ledger, with no retained producer packet available.
    backup=custody.seal(load(lab.path),binding,public,producer,state,custodian,grants=grants)
    archive=lab.root/'receipts.json'
    expected_digest=custody.save(archive,backup)
    state.rename(lab.root/'prior')
    (inbox/'00000001.json').unlink()
    (inbox/'00000001.sig').unlink()
    state=custody.recover(load(lab.path),binding,public,custodian.public_key().public_bytes_raw(),
        json.loads(archive.read_bytes()),expected_digest,lab.root,grants=grants)
    require(pending()==(tag,1),'restored receipt mismatch')
    check_damage('changed_duplicate','UPDATE delivery SET duplicate=0 WHERE seq=1')
    check_damage('lost_database',None)
    # These edits preserve all observation and receipt values.
    check_damage('invalidated_cursor','UPDATE delivery SET stamp=stamp WHERE seq=1')
    check_damage('changed_identity',"UPDATE instance SET id=lower(hex(zeroblob(32)))")
    next_item=resume()
    require(next_item==dict(state='waiting',sequence=2),'journal did not advance')
    # Exercise the response boundary separately from the pre-POST checks.
    # The local relay must withhold confirmation even for a genuine duplicate.
    receipt_tags=[]
    withheld=[]
    duplicate_ack=dict(accepted=False,duplicate=True)
    def record_reply(response):
        if response.request.method=='POST':
            response.read()
            data,receipt_tag=response_data(response,'harbor')
            require(response.request.url.path=='/v1/harbor/assessment-report'
                    and data==duplicate_ack,'unexpected direct receipt')
            receipt_tags.append(receipt_tag)
            if target is not None:
                replacement=lab.root/'next-input'
                write_private(replacement,retained)
                replacement.replace(target)

    for label,target in [('plain',export),('signed',export),('signature',export_signature),('pin',pin)]:
        retained=read_file(target,4194304)
        start=len(receipt_tags)
        try:
            forward(signed=label!='plain',hooks={'response':[record_reply]})
        except ReceiptUnconfirmed:
            require(len(receipt_tags)==start+1,'no duplicate to withhold')
            withheld.append(label)
        else:
            raise RuntimeError('confirmed a superseded direct input')
    target=None
    for signed in (False,True):
        require(forward(signed=signed,hooks={'response':[record_reply]})==duplicate_ack,
                'stable direct replay')
    with txn(load(lab.path),'harbor',False) as db:
        verify(db,load(lab.path),'harbor')
        ref=digest([{},Observation.model_validate(report).model_dump(),duplicate_ack])
        require(len(receipt_tags)==len(set(receipt_tags))==6 and tag not in receipt_tags,
                'reused direct receipt')
        for receipt_tag in receipt_tags:
            require(db.execute("SELECT count(*) FROM audit WHERE verb='assessment-report' AND ref=? AND tag=?",
                               (ref,receipt_tag)).fetchone()[0]==1,'unmatched direct receipt')
        direct_receipts=dict(withheld=withheld,matched_duplicates=len(receipt_tags),
                             stable_replays=len(receipt_tags)-len(withheld))
        stored=db.execute('SELECT body FROM report_history').fetchall()
        require(len(stored)==1 and json.loads(stored[0][0])==report,'exact stored observation')
        require(db.execute("SELECT count(*) FROM audit WHERE verb='assessment-report' AND tag=?",
                           (tag,)).fetchone()[0]==1,'missing audit receipt')
    def measured():
        rows = api('analyst','assessment-status')['results']
        return len(rows)==1 and rows[0].get('report_ref')==digest(report) and rows[0]['reason']=='reported' and all(
            rows[0][k]==report[k] for k in ('control','asset','result','observed_at'))
    wait(measured,'bound assessment',20)
    cases = api('analyst','cases')
    require(len(cases)==1 and cases[0]['title']=='Assessment / '+control and
            cases[0]['state']=='open','review case')
    if expected=='pass':
        current,=api('analyst','assessment-status')['results']
        check_gap(gap,current)
        require(current['incident']==cases[0]['id'],'wrong review case')
        facts['initial_gap']=dict(result=gap['result'],reason=gap['reason'],
                                  same_case=True,new_evidence=True,state=cases[0]['state'])
    previous,case_fault=interrupted_case(lab,previous,api,actor,report,cases)
    clock_witness=Ed25519PrivateKey.generate()
    def read_status():
        return provider_cadence.read_status(lab.client, lab.api, tokens['analyst'])

    trial,previous,guard=provider_cadence.restart(lab,api,report,cases[0],clock_witness,previous,read_status)
    api(actor,'assessment-grant',status=403)
    api(actor,'assessment-report',report,status=404)
    # Reauthorize the same pair with a different plan. Neither an old envelope
    # nor a valid signature over that envelope transfers to the new grant.
    fresh=api('owner','assessment-plan',dict(bindings=[dict(control=control,asset=asset)],
                                             interval_seconds=300,expires=now()+900))['enrollment']
    require(fresh!=enrollment and api(actor,'assessment-grant')['enrollment']==fresh,'fresh grant')
    denied=[]
    for mode in ('plain','signed'):
        try:
            forward(fresh,signed=mode=='signed')
        except ValueError as exc:
            require(str(exc)=='Report binding mismatch','unrelated rejection')
            denied.append(mode)
        else:
            raise RuntimeError('old export entered new plan')
    with txn(load(lab.path),'harbor',False) as db:
        new_rows=db.execute('SELECT count(*) FROM report_history WHERE plan=?',(fresh,)).fetchone()[0]
        require(new_rows==0 and db.execute('SELECT count(*) FROM report_history').fetchone()[0]==1,
                'unexpected history after enrollment change')
    api('owner','assessment-command',dict(enrollment=fresh,command='revoke'))
    export.unlink()
    export_signature.unlink()
    pin.unlink()
    try:
        resume()
    except PermissionError:
        pass
    else:
        raise RuntimeError('queue ignored revocation')
    for signed in (False,True):
        try:
            forward(fresh,signed=signed)
        except PermissionError:
            pass
        else:
            raise RuntimeError('relay ignored revocation')
    require(api('custodian','audit')['head'],'audit integrity')
    cfg=load(lab.path)
    auditor=Ed25519PrivateKey.generate()
    receipt=anchor.seal(cfg,'harbor',auditor)
    # Complete the last authenticated checks within the original grant window.
    # Neither offline replay nor backup verification needs a running API.
    _,scope_fault=interrupted_scope(lab,previous,api,actor,report)
    require(lab.stop('engine') == 'lifespan_complete', 'incomplete provider shutdown')
    with txn(cfg,'harbor',False) as db:
        require(verify(db,cfg,'harbor') == receipt['body']['head'], 'withdrawn ledger changed')
    # All provider packets have been removed. Verify the private trail against
    # the signed backup and original observation at the same post-withdrawal head.
    documents=json.loads(grant_path.read_bytes())
    inputs=(cfg,binding,public,custodian.public_key().public_bytes_raw(),
                       json.loads(archive.read_bytes()),expected_digest,state,
                       auditor.public_key().public_bytes_raw(),receipt,digest(receipt))
    # Rebuild again after withdrawal without packet access or a relay token.
    grants=(observer_public,documents,grant_digest)
    alternate=Ed25519PrivateKey.generate()
    replacement=[custody.sign(alternate,documents[0]['body'])]
    rejected_proofs=[]
    before=set(lab.root.iterdir())
    for label,wrong in [('omitted',None),('wrong_pin',(observer_public,documents,'0'*64)),
                        ('new_observer',(alternate.public_key().public_bytes_raw(),
                                         replacement,digest(replacement)))]:
        try:
            custody.recover(*inputs[:6],lab.root,grants=wrong)
        except ValueError:
            require(set(lab.root.iterdir())==before,'failed drained restore left a journal')
            rejected_proofs.append(label)
        else:
            raise RuntimeError('accepted missing or substituted grant history')
    restored=custody.recover(*inputs[:6],lab.root,grants=grants)
    cadence=provider_cadence.confirm(cfg,receipt['body']['head'],trial,clock_witness.public_key(),
                                     terminal_at=receipt['body']['at'])
    schedule=lab.root/'cadence.json'
    witness=clock_witness.public_key().public_bytes_raw()
    schedule_pin=review_cadence.retain(schedule,binding,trial,receipt,auditor,witness)
    # A matching signature and pin cannot move a withdrawal receipt into the active window.
    packet_copy = json.loads(read_file(schedule,8192))
    bundle = lab.root/'provider-recovery.json'
    keys = dict(producer=public,custodian=inputs[3],observer=observer_public,auditor=inputs[7],clock=witness)
    bundle_pin = review_provider.retain(bundle,cfg,binding,keys,(packet_copy,schedule_pin),
                                        (inputs[4],expected_digest),(documents,grant_digest))
    original = packet_copy['body']
    reads = original['status_reads']
    transposed = custody.sign(auditor, original | dict(status_reads=reads[:2]+reads[2:][::-1]))
    del trial,clock_witness,auditor
    # Recompute the outer pin even for mismatched, correctly signed inner records.
    entry, = backup['body']['entries']
    wrong = entry.copy()
    wrong[3] = trail[-1]  # a genuine grant receipt cannot stand in for a delivery
    substituted = custody.sign(custodian,backup['body'] | dict(entries=[wrong]))
    changes = [('missing_grants',dict(grants=[])),
               ('swapped_status',dict(schedule=transposed)),
               ('grant_as_delivery',dict(delivery=substituted))]
    chain=review_chain(*inputs,grants=grants,quality=True)
    require(chain['grant_bound'] and chain==review_chain(*inputs[:6],restored,*inputs[7:],grants=grants,quality=True),
            'post-withdrawal restore differs')
    require(chain['grant_history']['matched_grants']==grant_checks,'incomplete grant reconciliation')
    blocked=[]
    body=documents[0]['body']
    for label,change in [('missing',dict(tags=trail[:1]+trail[2:])),
                         ('reordered',dict(tags=trail[::-1])),
                         ('deadline',dict(deadline=collector_end-1))]:
        # Even a newly signed copy with a matching archive pin must agree
        # with the actual tenant ledger.
        altered=[custody.sign(observer,body|change)]
        try:
            altered_grants=(observer_public,altered,digest(altered))
            pin_value=digest([custody.DRAINED,observer_public.hex(),digest(altered)])
            forged=custody.sign(custodian,backup['body']|dict(grant_pin=pin_value))
            review_chain(*inputs[:4],forged,digest(forged),*inputs[6:],grants=altered_grants)
        except grant_history.GrantMismatch:
            blocked.append(label)
            if label=='reordered':
                changes.append(('resigned_order',dict(grants=altered,delivery=forged)))
        else:
            raise RuntimeError('accepted a changed provider grant history')
    quality=chain['history']['quality']
    require(quality['distinct_references']==1 and quality['repeat_references']>=2
            and sum(quality['outcomes'].values())==cadence['generation'],
            'recurring assessment was not reconciled')
    require(chain['matched_rows']==1 and chain['history']==dict(quality=quality,reports=1,
            failures=int(expected=='fail'),unknowns=int(expected=='unknown'),
            outstanding_adverse=0,latest_referenced=True),'provider history after withdrawal')
    recovery=recovery_drill(lab,[enrollment,fresh],report,tag)
    replay = replay_recovered_cadence(lab,binding,fresh,inputs[7],witness,
                                      schedule,schedule_pin,cadence,transposed,
                                      bundle,bundle_pin,grant_checks,changes)
    replay['snapshot'] = replay_image(lab, binding, bundle, bundle_pin, cadence, grant_checks, expected)
    cadence['offline_replay'] = replay
    return dict(provider=facts,cadence=cadence | dict(guard=guard),drained_recovery=dict(after_withdrawal=True,rejected=rejected_proofs),
                bound_grants=grant_checks,grant_tls_connections=connections,grant_rejections=blocked,chain=chain,quarantine=recovery,scope_fault=scope_fault,case_fault=case_fault,scheduled=True,
                control=control,result=report['result'],review_cases=len(cases),
                enrollment_check=dict(signed_replay='duplicate',prior_rejected=denied,
                                      new_rows=new_rows,revoked_before_read=True),
                relay_blocked_before_read=True,before_opt_in=403,cross_tenant=403,replay_after_restart='duplicate',
                revoked_grant=403,revoked_report=404,audit_verified=True,
                signed_queue=dict(publication=publication,direct_receipts=direct_receipts,scope_denials=scope_denials,
                    journal_rejections=rejected,seal_denials=seal_denials,
                    review_denials=review_denials,interruptions=interruptions,child_exit=crash.returncode,committed_before_exit=True,
                    reconciled='duplicate',replaced_while_pending=replacements,history_rows=len(stored),receipt_linked=checked==1,
                    revoked_before_read=True,restored_sequence=next_item['sequence'],
                    restored_receipt=pending()==(tag,1)))


def main():
    os.umask(0o077)
    require(os.geteuid()!=0,'unprivileged account required')
    home = Path(os.environ['PROVIDERS']).resolve(strict=True)
    require(home!=BASE and BASE not in home.parents and home.stat().st_uid==os.geteuid()
            and not home.stat().st_mode & 0o077 and (home/'complete').is_file(),
            'private provisioned provider directory required')
    results = {}
    for name,args in CHECKS.items():
        with tempfile.TemporaryDirectory() as tmp:
            lab = Lab(Path(tmp))
            try:
                lab.inputs = Inputs(name)
                results[name] = exercise(lab,home,*args)
            finally:
                lab.close()
            results[name]['inputs'] = lab.inputs.finish()
    print(json.dumps(dict(scope='isolated synthetic staging',checks=results,production='held',
                          customer_acceptance='pending'),sort_keys=True,indent=2))


if __name__=='__main__':
    main()
