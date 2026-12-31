"""Synthetic passive evidence review across a disposable API restart."""
from bisect import bisect_right, insort
from hashlib import sha256
import json
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.assessment import invalid
from cyberengine.collect import submit_batch
from cyberengine.reports import POLICIES
from cyberengine.relay import read_file
from legacy.defense import unique_keys
from scripts import anchor, event_review

from cyberengine.stage import issue
from cyberengine.store import canonical, digest, load, now, txn, verify
from scripts.lab import require


def replay(cfg,binding,anchor):
    """Rebuild historical heartbeat references in ledger order, without granting access."""
    tenant,plan_id,control,asset=binding
    require(cfg.get('mode')=='isolated' and tenant in cfg['tenants'],'invalid passive scope')
    scope=cfg['tenants'][tenant]
    with txn(cfg,tenant,False) as db:
        db.execute('PRAGMA query_only=ON')
        require(verify(db,cfg,tenant)==anchor,'unconfirmed passive history')
        plan=db.execute('SELECT * FROM plan WHERE id=?',(plan_id,)).fetchone()
        require(plan and [control,asset] in json.loads(plan['targets'])
                and not invalid(plan,scope,plan['started']),'unexpected passive binding')
        rule=POLICIES[control]
        require(rule['profile']=='heartbeat','passive control required')
        source=rule['source']
        actors={who for who,user in scope['access'].items()
                if user.get('role')=='collector' and user.get('source')==source}
        # Include every asset for this source so retired records cannot be
        # misclassified as irrelevant. Never infer their content from a hash.
        records={}
        for uid,stamp,name,kind,received,raw,tag in db.execute(
                'SELECT uid,at,asset,kind,received,body,hash FROM event WHERE source=?',(source,)):
            records[digest([source,kind,json.loads(raw),received])]=(stamp,name,[uid,tag,kind,received])
        runs={}
        for uid,at,generation,raw in db.execute(
                'SELECT id,started,generation,results FROM assessment WHERE plan=?',(plan_id,)):
            results=json.loads(raw)
            matches=[r for r in results if (r['control'],r['asset'])==(control,asset)]
            require(len(matches)==1 and plan['started']<=at<plan['expires'],'unexpected passive run')
            runs[digest([uid,at,results])]=(generation,at,matches[0])
        timeline=db.execute("""SELECT a.actor,a.verb,a.ref,m.until FROM audit a
            LEFT JOIN maintenance_history m ON m.tag=a.tag
            WHERE a.verb IN ('ingest','assess') OR (a.verb='maintenance' AND m.source=?)
            ORDER BY a.seq""",(source,))
        seconds=[]
        groups={}
        count=confirmed=unknown=deferred=ties=0
        until=0
        for actor,verb,ref,end in timeline:
            if verb=='maintenance':
                until=end
                continue
            if verb=='ingest':
                if actor not in actors:
                    continue
                require(ref in records,'incomplete passive source retention')
                stamp,name,row=records.pop(ref)
                if name==asset:
                    if stamp not in groups:
                        insort(seconds,stamp)
                        groups[stamp]=[]
                    groups[stamp].append(row)
                continue
            if ref not in runs:
                continue
            number,at,item=runs.pop(ref)
            count+=1
            require(number==count and actor=='scheduler','passive run sequence')
            require('report_ref' not in item and 'summary' not in item
                    and (item['result']=='deferred')==(at<until),'unexpected passive evidence or window')
            if item['result']=='deferred':
                require(item['reason']=='maintenance' and item['observed_at'] is None
                        and 'signal_ref' not in item,'unexpected deferred evidence')
                deferred+=1
                continue
            pos=bisect_right(seconds,at)
            observed=seconds[pos-1] if pos else None
            require(type(item['observed_at']) is type(observed)
                    and item['observed_at']==observed,'wrong passive event second')
            if observed is None or at-observed>rule['max_age']:
                require(item['result']=='unknown' and 'signal_ref' not in item and
                        item['reason']==('missing' if observed is None else 'stale'),'unexpected passive credit')
                unknown+=1
                continue
            rows=groups[observed]
            header=['passive-signal-v1',plan_id,control,source,asset,observed]
            expected=sha256((canonical(header)+'\n').encode())
            for row in sorted(rows):
                expected.update((canonical(row)+'\n').encode())
            require(item['result']=='pass' and item['reason']=='recent_event'
                    and item.get('signal_ref')==expected.hexdigest(),'passive reference mismatch')
            confirmed+=1
            ties+=int(len(rows)>1)
        require(not records and not runs and count==plan['generation'],'incomplete passive history')
        return dict(evaluations=count,confirmed=confirmed,unknown=unknown,deferred=deferred,
                    tied_evaluations=ties)


def begin(lab, tenant):
    """Return the second half of the check for use after restarting the same lab."""
    tokens = {role: issue(lab.path,tenant,role)
              for role in ('owner','analyst','reviewer','network')}

    def call(role, op, data=None, expected=200):
        reply = lab.client.request('GET' if data is None else 'POST',
            f'{lab.api}/v1/{tenant}/{op}', json=data,
            headers={'Authorization':'Bearer '+tokens[role]})
        require(reply.status_code==expected, op+' unexpected status '+str(reply.status_code))
        payload = reply.json()
        if expected!=200:
            require('data' not in payload and 'audit_tag' not in payload,'unexpected receipt')
            return reply.status_code
        require(payload['tenant']==tenant and payload['audit_tag'],'wrong tenant receipt')
        return payload['data']

    plan = call('owner','assessment-plan',dict(
        bindings=[dict(control='network-reporting',asset='app')],
        interval_seconds=300,expires=now()+1200))['enrollment']

    def status():
        view = call('analyst','assessment-status')
        require(view['enrollment']==plan and view['state']=='active','changed enrollment')
        return view

    def evaluate():
        generation = status()['generation']
        call('owner','assessment-command',dict(enrollment=plan,command='run'))
        deadline = time.monotonic()+20
        while time.monotonic()<deadline:
            view = status()
            if view['generation']==generation+1:
                item, = view['results']
                return item
            time.sleep(.2)
        raise RuntimeError('passive assessment did not commit')

    def decide(role, action, item, expected=200):
        return call(role,'decision',dict(case=item['incident'],action=action,
                    evidence=item['evidence'],basis='telemetry'),expected)

    gap = evaluate()
    require(gap['result']=='unknown' and gap['reason']=='missing','missing input credited')
    decide('analyst','ack',gap)
    stamp = now()-2

    cfg=load(lab.path)
    batches=[dict(events=[dict(schema_version='1.0',uid=digest(label),asset='app',at=stamp,
                               kind='flow_ok',peer='db')])
             for label in ('passive-first','passive-same-second')]
    signer=Ed25519PrivateKey.generate()
    producer=signer.public_key()
    path=lab.root/'passive.manifest'
    pin=anchor.save(path,event_review.manifest(cfg,tenant,'network',batches,signer))
    del signer
    tags=[]

    def deliver(n):
        result,tag=submit_batch(lab.client,f'{lab.api}/v1/{tenant}/events',tokens['network'],batches[n]['events'])
        require(result==dict(accepted=1,dropped=0),'event refused')
        target=lab.root/f'passive-{n}.tag'
        event_review.record_tag(target,tag)
        tags.append(target)

    def reconcile():
        auditor=Ed25519PrivateKey.generate()
        receipt=anchor.seal(cfg,tenant,auditor)
        packet=json.loads(read_file(path,4096),object_pairs_hook=unique_keys)
        result=event_review.reconcile(cfg,tenant,'network',packet,producer,pin,receipt,
            auditor.public_key(),digest(receipt),tags=event_review.read_tags(tags),retention=True)
        require(result['matched_receipts']==result['retention']['reverified_batches']==2,
                'missing passive acknowledgement or record')
        history=replay(cfg,(tenant,plan,'network-reporting','app'),receipt['body']['head'])
        require(history==dict(evaluations=4,confirmed=3,unknown=1,deferred=0,tied_evaluations=2),
                'passive history changed')
        return dict(**history,matched_receipts=result['matched_receipts'],
                    retained_batches=result['retention']['reverified_batches'])

    deliver(0)
    prior = evaluate()
    require(prior['result']=='pass' and prior['incident']==gap['incident'],'initial proof')
    decide('reviewer','verify',prior)

    def finish():
        require(status()['results']==[prior],'pass changed across restart')
        deliver(1)
        pending, = status()['results']
        require(pending['result']=='unknown' and pending['reason']=='awaiting_evaluation'
                and 'signal_ref' not in pending and pending['evidence'] is None,'stale proof')
        blocked = decide('owner','close',prior,409)
        latest = evaluate()
        require(latest['result']=='pass' and latest['observed_at']==prior['observed_at']==stamp
                and latest['signal_ref']!=prior['signal_ref'] and latest['incident']==prior['incident']
                and latest['evidence']!=prior['evidence'],'same-second replacement')
        stale = decide('reviewer','verify',prior,409)
        unreviewed = decide('owner','close',latest,403)
        decide('reviewer','verify',latest)
        require(evaluate()==latest,'unchanged evidence rotated')
        closed = decide('owner','close',latest)['state']
        require(closed=='closed','reviewed closure')
        call('owner','assessment-command',dict(enrollment=plan,command='revoke'))
        require(call('analyst','assessment-status')['state']=='revoked','withdrawal failed')
        return dict(same_second=True,after_restart=True,pending=pending['result'],
                    prior_closure=blocked,prior_verification=stale,unreviewed_closure=unreviewed,
                    unchanged_reused=True,reviewed_case=closed,revoked=True)

    return finish,reconcile
