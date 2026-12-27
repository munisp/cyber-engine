"""Match each synthetic HTTPS read to a fresh receipt in its own tenant ledger."""
import json
import math
import secrets
import time

from cyberengine.store import digest,txn,verify
from legacy.defense import unique_keys
from scripts.lab import require

TENANTS=('harbor','summit')


def position(cfg,tenant):
    with txn(cfg,tenant,False) as db:
        head=verify(db,cfg,tenant)
        count=db.execute('SELECT count(*) FROM audit').fetchone()[0]
        return count,head


def measure(client,url,tenant,token):
    require(tenant in TENANTS,'unexpected sample tenant')
    # An opaque per-request parameter enters the normal metrics audit digest.
    # Identical response bodies cannot make two receipts interchangeable.
    params={'id':secrets.token_hex(16)}
    start=time.perf_counter_ns()
    reply=client.get(url+'/v1/'+tenant+'/metrics',params=params,
                     headers={'Authorization':'Bearer '+token},timeout=30)
    require(reply.status_code==200,'metric read failed')
    result=json.loads(reply.content,object_pairs_hook=unique_keys)
    elapsed=round((time.perf_counter_ns()-start)/1e6,2)
    require(type(result) is dict and set(result)=={'tenant','audit_tag','data'} and
            result['tenant']==tenant and type(result['data']) is dict,'unexpected metrics response')
    data=result['data']
    return data,(tenant,result['audit_tag'],digest([params,None,data]),elapsed)


def reconcile(cfg,positions,samples,per_tenant):
    require(set(positions)==set(TENANTS) and type(per_tenant) is int and per_tenant>0 and
            len(samples)==2*per_tenant,'incomplete samples')
    require(len({r[1] for r in samples})==len({r[2] for r in samples})==len(samples),
            'repeated receipt or request')
    checked={}
    for tenant in TENANTS:
        count,head=positions[tenant]
        with txn(cfg,tenant,False) as db:
            verify(db,cfg,tenant)
            if count:
                row=db.execute('SELECT tag FROM audit WHERE seq=?',(count,)).fetchone()
                require(row and row[0]==head,'sample prefix changed')
            else:
                require(head=='genesis','invalid empty prefix')
            actual=sorted(tuple(r) for r in db.execute(
                "SELECT actor,tag,ref FROM audit WHERE seq>? AND verb='metrics'",(count,)))
        expected=sorted((tenant+'-analyst',tag,ref) for t,tag,ref,_ in samples if tenant==t)
        require(actual==expected and len(actual)==per_tenant,'metrics receipt mismatch')
        checked[tenant]=len(actual)
    return checked


def summarize(samples,checked):
    # For 80 reads the nearest-rank p95 is fifth from the top. The two
    # groups' five largest durations are sufficient to reconstruct it.
    require(checked==dict(harbor=40,summit=40) and len(samples)==80,'wrong sample size')
    groups={}
    for tenant in TENANTS:
        times=[ms for t,_,_,ms in samples if t==tenant]
        require(len(times)==40 and all(type(ms) is float and math.isfinite(ms) and ms>0
                                       for ms in times),'invalid timings')
        tail=sorted(times,reverse=True)[:5]
        groups[tenant]=dict(verified_receipts=checked[tenant],slowest_ms=tail,p95_ms=tail[2])
    return dict(concurrency=8,completed=len(samples),errors=0,tenants=groups,
                p95_ms=sorted(ms for _,_,_,ms in samples)[75])
