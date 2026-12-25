"""Paced synthetic batches through two loopback TLS sessions and two clean API restarts."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import tempfile
import time

from cyberengine.stage import issue
from cyberengine.store import digest,now
from scripts.lab import Lab,require

TENANTS = ('harbor','summit')
SIZE = 50
ROUNDS = 200


def exercise(lab):
    lab.engine()
    tokens = {(tenant,role): issue(lab.path,tenant,role) for tenant in TENANTS
              for role in ('inventory','analyst','custodian')}
    def call(tenant,role,op,data=None,status=200,identity=None):
        token = tokens[identity or tenant,role]
        response = lab.client.request('GET' if data is None else 'POST',
            f'{lab.api}/v1/{tenant}/{op}',headers={'Authorization':'Bearer '+token},json=data)
        require(response.status_code==status,'status '+str(response.status_code))
        if status==200:
            answer = response.json()
            require(answer['tenant']==tenant and answer['audit_tag'],'receipt')
            return answer['data']

    def batch(t,n):
        at = now()
        return [dict(schema_version='1.0',uid=digest([t,n,j]),asset='app',at=at,kind='inventory')
                for j in range(SIZE)]

    def publish(t,n):
        events = batch(t,n)
        start = time.monotonic()
        result = call(t,'inventory','events',dict(events=events))
        elapsed = time.monotonic()-start
        require(result==dict(accepted=SIZE,dropped=0),'batch delivery')
        return elapsed

    timings = []
    restart_rows=[]
    rejected=0
    resumed_ledgers=0
    started = time.monotonic()
    with ThreadPoolExecutor(max_workers=2) as pool:
        for n in range(ROUNDS):
            if n in (ROUNDS//3,2*ROUNDS//3):
                lab.stop('engine')
                lab.engine()
                for t in TENANTS:
                    require(call(t,'analyst','metrics')['events']==n*SIZE,'lost committed event')
                    require(call(t,'custodian','audit')['head'],'audit after restart')
                    resumed_ledgers+=1
                    invalid = [batch(t,-1)[0],batch(t,0)[0]]
                    call(t,'inventory','events',dict(events=invalid),409)
                    require(call(t,'analyst','metrics')['events']==n*SIZE,'partial insert')
                    rejected+=1
                restart_rows.append(n*SIZE)
            futures = [pool.submit(publish,t,n) for t in TENANTS]
            timings.extend(f.result() for f in futures)
            time.sleep(max(0,started+(n+1)*.6-time.monotonic()))
    seconds = time.monotonic()-started
    for t in TENANTS:
        other = next(x for x in TENANTS if x!=t)
        call(t,'inventory','events',dict(events=batch(other,-1)),403,other)
        expected = {row['uid'] for n in range(ROUNDS) for row in batch(t,n)}
        observed = []
        for offset in range(0,len(expected),200):
            observed.extend(row['uid'] for row in call(t,'analyst','timeline?offset='+str(offset)))
        require(len(observed)==len(expected) and set(observed)==expected,'timeline mismatch')
        require(call(t,'analyst','metrics')['events']==len(expected),'unexpected event')
        require(call(t,'custodian','audit')['head'],'audit integrity')
    return dict(tenants=2,scope='isolated synthetic API',batch_size=SIZE,batches=len(timings),
        rows_per_tenant=SIZE*ROUNDS,duration_seconds=round(seconds,2),p95_batch_ms=round(
            sorted(timings)[len(timings)*95//100-1]*1000,2),clean_restarts=len(restart_rows),restart_rows_per_tenant=restart_rows,
        missing_or_extra_rows=0,
        restart_ledger_checks=resumed_ledgers,rejected_mixed_batches=rejected,tenant_denials=2,verified_ledgers=2)


if __name__=='__main__':
    os.umask(0o077)
    os.environ.setdefault('SVC',str(Path.cwd()))
    with tempfile.TemporaryDirectory() as d:
        lab = Lab(Path(d))
        try:
            result = exercise(lab)
        finally:
            lab.close()
    print(json.dumps(result,sort_keys=True,indent=2))
