"""Run the local source monitor through two restarts of a disposable API."""
import json
import os
from pathlib import Path
import tempfile
import subprocess
import sys
import time

from cyberengine.stage import issue
from cyberengine.store import load, now, txn, verify
from scripts import collector_recovery, passive_review, watchdog
from scripts.lab import Lab, require


def restart_monitor(lab, tenant, source, token):
    """Stop polling a healthy source, then resume in a new process with its pin."""
    folder = lab.root/'peer-monitor'
    folder.mkdir(mode=0o700)
    view = folder/'analyst'
    with view.open('xb') as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(token.encode())

    def run(module, args, code):
        result = subprocess.run([sys.executable,'-m','scripts.'+module,folder,tenant,source,*args],
                                capture_output=True,timeout=15)
        require(result.returncode==code, 'unexpected local monitor exit')
        return json.loads(result.stdout)

    poll = [view,'--ca',lab.ca,'--port',lab.api.rsplit(':',1)[1]]
    first = run('watchdog',poll,0)
    require(first['changed'] and first['state']=='healthy','initial peer poll')
    time.sleep(2.1)
    stale = run('monitor_journal',['--pin',first['pin'],'--max-age','1'],3)
    require(stale['monitor']=='stale' and stale['last_observation']=='unknown'
            and stale['age_seconds']>1, 'stopped monitor trusted')
    second = run('watchdog',poll+['--resume',first['pin']],0)
    require(not second['changed'] and second['pin']!=first['pin'], 'unchanged poll lost')
    old = run('watchdog',poll+['--resume',first['pin']],3)
    require(old==dict(journal='unverified',state='unavailable'), 'stale writer accepted')
    current = run('monitor_journal',['--pin',second['pin'],'--max-age','60'],0)
    require(current['monitor']=='current' and current['last_observation']=='healthy'
            and current['max_gap_seconds']>1 and current['transitions']==1
            and current['polls']==2, 'missing monitor gap')
    return dict(stopped=stale['monitor'],coverage=stale['last_observation'],
                resumed=current['monitor'],gap_over_one_second=current['max_gap_seconds']>1,
                polls=current['polls'],transitions=current['transitions'],old_pin=old['journal'])


def exercise(lab):
    lab.engine()
    cfg = load(lab.path)
    tenant, peer, source = 'harbor', 'summit', 'inventory'
    journal = lab.root/'monitor'
    journal.mkdir(mode=0o700)
    tokens = {(t,role):issue(lab.path,t,role) for t in (tenant,peer)
              for role in ('analyst','admin',source)}

    def send(t, role, operation, body, expected=200):
        reply = lab.client.post(lab.api+'/v1/'+t+'/'+operation, json=body,
                                headers={'Authorization':'Bearer '+tokens[t,role]})
        require(reply.status_code==expected, operation+' unexpected status')
        payload = reply.json()
        if expected==200:
            require(payload['tenant']==t and payload['audit_tag'], 'source receipt')
        else:
            require('audit_tag' not in payload and 'data' not in payload, 'failed write receipt')
        return reply.status_code

    def observe(t):
        return watchdog.observe(lab.client,lab.api,t,source,tokens[t,'analyst'])

    transitions = []
    pin = None
    def sample(expected, changed=True):
        nonlocal pin
        state = observe(tenant)
        receipt = watchdog.record(journal,tenant,source,state,expected=pin)
        pin = receipt['pin']
        if changed:
            transitions.append(state)
        require(state==expected and receipt['state']==expected and receipt['changed']==changed
                and receipt['sequence']==len(transitions), 'monitor transition')

    heartbeat = dict(events=[])
    send(peer,source,'events',heartbeat)
    send(tenant,source,'events',dict(events=[],dropped=2))
    sample('alarm')
    end = now()+600
    window = dict(source=source,expires=end)
    send(tenant,'admin','maintenance',window)
    sample('maintenance')
    finish_delivery = collector_recovery.reserve(lab,tenant)
    finish_review, reconcile_passive = passive_review.begin(lab,peer)
    lab.stop('engine')
    # Change only this fixture while the API is stopped. Preserve the signed
    # ledger and the exact pre-fault value for the controlled reversal below.
    with txn(cfg,tenant) as db:
        head = verify(db,cfg,tenant)
        require(db.execute('UPDATE health SET until=0 WHERE source=? AND until=?',
                           (source,end)).rowcount==1,'missing maintenance')
    lab.engine()
    sample('unavailable')
    sample('unavailable',False)
    review = finish_review()
    denied = [send(tenant,source,'events',heartbeat,503),
              send(tenant,'admin','maintenance',window,503)]
    send(peer,source,'events',heartbeat)
    peer_state = observe(peer)
    require(peer_state=='healthy','peer monitor interrupted')
    lab.stop('engine')
    review['history']=reconcile_passive()
    with txn(cfg,tenant) as db:
        require(db.execute('UPDATE health SET until=? WHERE source=? AND until=0',
                           (end,source)).rowcount==1,'unexpected maintenance state')
        require(verify(db,cfg,tenant)==head,'changed audit head')
    lab.engine()
    sample('maintenance')
    send(tenant,source,'events',heartbeat)
    sample('maintenance',False)
    with txn(cfg,tenant,False) as db:
        verify(db,cfg,tenant)
        dropped, until = db.execute('SELECT dropped,until FROM health WHERE source=?',(source,)).fetchone()
        require(dropped==2 and until==end,'lost source history')
    send(peer,source,'events',heartbeat)
    monitor = restart_monitor(lab,peer,source,tokens[peer,'analyst'])
    delivery = finish_delivery()
    return dict(collector_recovery=delivery,passive_review=review,monitor=monitor,transitions=transitions,denied_writes=denied,peer=peer_state,
                dropped=dropped,head_preserved=True,api_restarts=2)


def run():
    require(os.geteuid()!=0,'unprivileged account required')
    os.environ.setdefault('SVC',str(Path.cwd()))
    with tempfile.TemporaryDirectory() as root:
        lab = Lab(Path(root))
        try:
            return exercise(lab)
        finally:
            lab.close()


if __name__=='__main__':
    os.umask(0o077)
    print(json.dumps(run(),sort_keys=True))
