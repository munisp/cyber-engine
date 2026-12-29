"""Run actual binaries against a disposable synthetic enrollment."""
import asyncio
import json
import os
from pathlib import Path
import tempfile

from cyberengine.stage import issue
from cyberengine.collect import normalize
from cyberengine.store import now
from scripts.sensors import offline
from scripts.lab import Lab, require
from scripts.rotation import start_issuer
from scripts import search_recovery


def bootstrap_secrets(lab):
    """Allow a cold raft initialization to finish. Never replay an ambiguous write."""
    def allow_init(request):
        if request.method=='PUT' and request.url==lab.bao+'/v1/sys/init':
            limits=request.extensions['timeout']
            request.extensions['timeout']=limits | dict(read=45.0)

    hooks=lab.client.event_hooks['request']
    hooks.append(allow_init)
    try:
        return lab.secrets()
    finally:
        hooks.remove(allow_init)


def exercise(lab):
    from scripts.sources import assess, scrape
    from scripts.delivery import deliver
    from scripts.inventory_service import migrate, inventory
    lab.infrastructure()
    # Catch startup failures before expensive inventory migrations. The identity
    # handoff checks all three again after migration, before processing records.
    cluster = search_recovery.ready(lab)
    # No projections are needed during the long inventory migration.
    # Refuse an unexpected exit and require the same cluster on return.
    search_recovery.stop(lab)
    lab.ready('kafka',lambda:lab.connected(lab.broker))
    lab.ready('temporal',lambda:lab.connected(lab.temporal))
    migrate(lab)
    site = inventory(lab)
    lab.stop('netbox')
    lab.start_search()
    search_recovery.ready(lab, cluster)
    collector, _ = start_issuer(lab, bootstrap_secrets(lab))
    lab.engine()
    tokens = {('harbor','gateway'):collector}

    def api(actor,op,body=None,tenant='harbor',status=200,identity='harbor'):
        key = (identity,actor)
        if key not in tokens:
            tokens[key] = issue(lab.path,identity,actor)
        r = lab.client.request('GET' if body is None else 'POST',lab.api+'/v1/'+tenant+'/'+op,
            json=body,headers={'Authorization':'Bearer '+tokens[key]})
        require(r.status_code==status,f'{actor} {op} returned {r.status_code}, expected {status}')
        if status==200:
            return r.json()['data']

    edge = normalize('coraza',json.loads(lab.run(['engine-waf'])),'app')
    batch = dict(events=[edge])
    api('gateway','events',batch,'summit',403)
    api('gateway','cases',status=403)
    api('gateway','events',batch)
    api('gateway','logout',{})
    api('gateway','events',batch,status=401)
    lab.stop('keycloak')
    lab.stop('bao')
    case, = api('analyst','cases')
    operation = api('analyst','propose',dict(case=case['id'],action='temporary_gate',ttl=300))
    ref = dict(action_id=operation['id'],scope=operation['scope'])
    api('owner','vote',dict(ref,decision='approve'))
    api('worker','dispatch',ref)
    require(api('worker','dispatch',ref)['reconciled'],'decision replay')
    require(not api('reviewer','policy-test?asset=app&category=restricted')['allow'],'gate')
    api('owner','vote',dict(ref,decision='rollback'))
    require(api('reviewer','policy-test?asset=app&category=restricted')['allow'],'rollback')
    denial = lab.client.post(lab.cfg['opa_url'],json={'input':dict(operation,
        state='approved',approver=operation['requester'],environment='isolated')}).raise_for_status().json()
    require(denial['result'] is False,'self-approval')
    lab.stop('opa')
    blocked = api('analyst','propose',dict(case=case['id'],action='temporary_gate',ttl=300))
    pending = dict(action_id=blocked['id'],scope=blocked['scope'])
    api('owner','vote',dict(pending,decision='approve'))
    api('worker','dispatch',pending,status=503)
    require(api('reviewer','policy-test?asset=app&category=restricted')['allow'],'fail closed')
    api('owner','vote',dict(pending,decision='rollback'))
    # The second tenant uses the local staging issuer and its own case.
    api('gateway','events',batch,tenant='summit',identity='summit')
    second, = api('analyst','cases',tenant='summit',identity='summit')
    pipeline, recovery = asyncio.run(deliver(lab,{'harbor':case,'summit':second}, cluster))
    api('inventory','events',dict(events=[site]))
    api('network','events',dict(events=offline(lab)))
    timeline = api('analyst','timeline')
    require(sum(e['source']=='network' for e in timeline)==2 and
            sum(e['kind']=='inventory' for e in timeline)==1,'sensor ingestion')
    assessments = assess(lab,api,denial)
    metrics = scrape(lab)
    return dict(coraza='normal 204, marker 403, audit event ingested',netbox='1 of 2 sites visible, writes denied',
        offline_sensors=['Suricata EVE','Zeek JSON'],assessments=assessments, prometheus=metrics, recovery="verified dump, rows and RLS",scope='isolated synthetic staging',delivery=pipeline,
        search_recovery=recovery,
        issuer_start=lab.issuer_start, keycloak=['scoped collector','cross-tenant denial','read denial','revocation'],
        openbao=['version rotation','stale write denial','cross-tenant denial','revocation'],
        opa=['dispatch','reconciliation','rollback','self-approval denied','outage blocked dispatch'],
        customer_acceptance='pending',production='held')


def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        lab = Lab(Path(tmp))
        try:
            result = exercise(lab)
        finally:
            lab.close()
        result['kafka_origin'] = lab.broker_files.finish()
    print(json.dumps(result,indent=2,sort_keys=True))


if __name__ == '__main__':
    main()
