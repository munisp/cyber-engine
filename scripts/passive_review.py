"""Synthetic passive evidence review across a disposable API restart."""
import time

from cyberengine.stage import issue
from cyberengine.store import digest, now
from scripts.lab import require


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

    def deliver(label):
        event = dict(schema_version='1.0',uid=digest(label),asset='app',at=stamp,
                     kind='flow_ok',peer='db')
        require(call('network','events',dict(events=[event]))['accepted']==1,'event refused')

    deliver('passive-first')
    prior = evaluate()
    require(prior['result']=='pass' and prior['incident']==gap['incident'],'initial proof')
    decide('reviewer','verify',prior)

    def finish():
        require(status()['results']==[prior],'pass changed across restart')
        deliver('passive-same-second')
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

    return finish
