"""Read-only replay of one synthetic report binding against a pinned tenant audit head."""
from collections import Counter, deque
import json

from cyberengine.assessment import invalid
from cyberengine.reports import POLICIES
from cyberengine.store import canonical, digest, now, txn, verify


def require(condition):
    if not condition:
        raise ValueError('inconsistent assessment history or scope')


def review(cfg,binding,anchor,*,quality=False,paused=False):
    """Count consumed and outstanding evidence, even after withdrawal. Never issue a grant."""
    tenant,enrollment,control,asset=binding
    require(cfg.get('mode')=='isolated' and type(anchor) is str and len(anchor)==64)
    with txn(cfg,tenant,False) as db:
        db.execute('PRAGMA query_only=ON')
        require(verify(db,cfg,tenant)==anchor)
        plan=db.execute('SELECT * FROM plan WHERE id=?',(enrollment,)).fetchone()
        require(plan and [control,asset] in json.loads(plan['targets']))
        # Replaying under a different policy could turn stale evidence into a pass.
        require(not invalid(plan,cfg['tenants'][tenant],plan['started']))
        policy=POLICIES[control]
        require(policy['profile']!='heartbeat')
        runs={}
        for uid,at,generation,raw in db.execute(
                'SELECT id,started,generation,results FROM assessment WHERE plan=?',
                (enrollment,)):
            results=json.loads(raw)
            items=[i for i in results if (i['control'],i['asset'])==(control,asset)]
            require(len(items)==1 and plan['started']<=at<plan['expires'])
            runs[digest([uid,at,results])]=(generation,at,items[0])
        # Merge by authenticated commit order. Provider timestamps can precede delivery.
        events=db.execute("""SELECT a.actor,a.verb,a.ref,h.body,m.until,a.at FROM audit a
            LEFT JOIN report_history h ON a.tag=h.tag
            LEFT JOIN maintenance_history m ON a.tag=m.tag
            WHERE a.verb='assess' OR (a.verb='maintenance' AND m.source=?)
               OR (a.verb='observation' AND h.plan=? AND h.control=? AND h.asset=?)
            ORDER BY a.seq""",(policy['source'],enrollment,control,asset))
        def timeline():
            generation=0
            until=0
            for actor,verb,ref,body,end,received in events:
                if verb=='maintenance':
                    until=end
                elif verb=='observation':
                    # Receipt order determines consumption. Check attribution
                    # at acceptance even for reports still waiting at withdrawal.
                    account=cfg['tenants'][tenant]['access'].get(actor,{})
                    report=json.loads(body)
                    require(account.get('role')=='collector' and account.get('source')==policy['source']
                            and plan['started']<=received<min(plan['expires'],account['until'])
                            and type(report['observed_at']) is int and report['observed_at']<=received)
                    yield 'report',report
                elif ref in runs:
                    number,at,item=runs.pop(ref)
                    generation+=1
                    require(generation==number and actor=='scheduler')
                    require((item['reason']=='maintenance')==(at<until))
                    yield 'evaluation',(at,item)
            require(not runs and generation==plan['generation'])
        summary=replay(timeline(),policy['max_age'],quality=quality,paused=paused)
        if paused:
            require(plan['state']=='paused' and not invalid(plan,cfg['tenants'][tenant],now()))
        return summary


def replay(events,max_age,*,quality=False,paused=False):
    """Independent FIFO comparison. Intermediate passes may be superseded."""
    waiting=deque()
    consumed=Counter()
    total=distinct=repeated=superseded=0
    outcomes=dict.fromkeys(('pass','fail','unknown','deferred'),0)
    reasons=dict.fromkeys(('reported','stale','maintenance','missing'),0)
    final=None
    latest=last=None
    for kind,value in events:
        if kind=='report':
            require(value['result'] in ('pass','fail','unknown'))
            require(latest is None or value['observed_at']>latest['observed_at'])
            if latest is not None and latest is not last and latest['result']=='pass':
                superseded+=1
            latest=value
            total+=1
            if latest['result']!='pass':
                waiting.append(latest)
            continue
        require(kind=='evaluation')
        at,item=value
        result,reason=item['result'],item['reason']
        require(result in outcomes and reason in reasons and 'signal_ref' not in item)
        outcomes[result]+=1
        reasons[reason]+=1
        final=dict(result=result,reason=reason)
        if reason in ('maintenance','missing'):
            require('report_ref' not in item and 'summary' not in item and item['observed_at'] is None)
            if item['reason']=='maintenance':
                require(item['result']=='deferred')
            else:
                require(latest is None and item['result']=='unknown')
            continue
        expected=waiting[0] if waiting else latest
        require(expected is not None and item.get('report_ref')==digest(expected)
                and type(item['observed_at']) is int and item['observed_at']==expected['observed_at'])
        # Stale reports retain the original summary too. Compare JSON types
        # exactly, since Python treats booleans and integer counts as equal.
        require(('summary' in item)==('summary' in expected)
                and canonical(item.get('summary'))==canonical(expected.get('summary')))
        fresh=0<=at-expected['observed_at']<=max_age
        require(item['result']==(expected['result'] if fresh else 'unknown')
                and item['reason']==('reported' if fresh else 'stale'))
        if waiting:
            consumed[waiting.popleft()['result']]+=1
        # FIFO and strictly increasing report times mean only the previous
        # reference can repeat. Deferred evaluations leave it in place.
        if last is expected:
            repeated+=1
        else:
            distinct+=1
        last=expected
    summary=dict(reports=total,failures=consumed['fail'],unknowns=consumed['unknown'],
                outstanding_adverse=len(waiting),latest_referenced=latest is not None and last is latest)
    pending=latest is not None and latest is not last and latest['result']=='pass'
    if paused:
        # Source verdicts only. Resuming later can yield a different freshness decision.
        counts=Counter(item['result'] for item in waiting)
        summary['paused_queue']=dict(failures=counts['fail'],unknowns=counts['unknown'],
            latest_pass_pending=pending,
            next_report=waiting[0]['result'] if waiting else ('pass' if pending else None))
    if quality:
        require(total==distinct+len(waiting)+superseded+int(pending))
        require(distinct+repeated==reasons['reported']+reasons['stale'])
        summary['quality']=dict(distinct_references=distinct,repeat_references=repeated,
                                superseded_passes=superseded,pending_latest_pass=pending,
                                outcomes=outcomes,reasons=reasons,last_evaluation=final)
    return summary
