"""Run the local source monitor through two restarts of a disposable API."""
import json
import os
from pathlib import Path
import tempfile

from cyberengine.stage import issue
from cyberengine.store import load, now, txn, verify
from scripts import watchdog
from scripts.lab import Lab, require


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
    def sample(expected, changed=True):
        state = observe(tenant)
        receipt = watchdog.record(journal,tenant,source,state)
        if changed:
            transitions.append(state)
        require(state==expected and receipt==dict(state=expected,changed=changed,
                                                 sequence=len(transitions)), 'monitor transition')

    heartbeat = dict(events=[])
    send(peer,source,'events',heartbeat)
    send(tenant,source,'events',dict(events=[],dropped=2))
    sample('alarm')
    end = now()+600
    window = dict(source=source,expires=end)
    send(tenant,'admin','maintenance',window)
    sample('maintenance')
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
    denied = [send(tenant,source,'events',heartbeat,503),
              send(tenant,'admin','maintenance',window,503)]
    send(peer,source,'events',heartbeat)
    peer_state = observe(peer)
    require(peer_state=='healthy','peer monitor interrupted')
    lab.stop('engine')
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
    return dict(transitions=transitions,denied_writes=denied,peer=peer_state,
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
