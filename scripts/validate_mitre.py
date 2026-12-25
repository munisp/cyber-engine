"""Real rule engines, isolated HTTPS, synthetic input. Emits only aggregate results."""
import json
import os
from pathlib import Path
import tempfile
from cyberengine.stage import issue
from cyberengine.store import now, digest
from scripts.gateway_indicators import detect
from scripts.lab import Lab, require
from scripts.layer import extract


def exercise(lab):
    lab.engine()
    stamp = now()
    def row(i,method,header):
        return {'cs-method':method,'cs-user-agent':header,'at':stamp,'uid':digest(i)}
    records = [row(1,'GET','artex-enrich/synthetic-marker'),row(2,'GET','ordinary'),
               row(3,'POST','artex-enrich/test'),row(4,'GET','artex-enrich/'),
               row(5,'GET','unrelated artex-enrich/test'),row(6,'GET',"x' OR 1=1")]
    batch = detect(json.dumps(records),'web')
    signal, = batch['events']
    require(signal['kind']=='artex_signal' and signal['uid']==digest(['gateway','web',digest(1)]),
            'gateway result')
    require('synthetic-marker' not in json.dumps(batch),'projection')
    for bad in [[],records*34,records[:1]*2,[records[0]|{'payload':'drop'}],
                [records[0]|{'at':stamp-604801}],[records[0]|{'cs-user-agent':'x'*513}]]:
        try:
            detect(json.dumps(bad),'web')
        except ValueError:
            continue
        raise RuntimeError('invalid export accepted')

    def call(actor,op,data=None,expected=200,tenant='harbor'):
        token = issue(lab.path,'harbor',actor)
        r = lab.client.request('GET' if data is None else 'POST',lab.api+'/v1/'+tenant+'/'+op,
            headers={'Authorization':'Bearer '+token},json=data)
        require(r.status_code==expected,f'{op} status {r.status_code}')
        if expected==200:
            return r.json()['data']

    call('gateway','events',batch)
    call('gateway','events',batch,409)
    call('gateway','events',batch,403,'summit')
    overview = call('analyst','mitre-coverage')
    require(overview['artex_signals_7d']==1,'observation count')
    layer = overview['navigator']
    layer['techniques'] = [t for t in layer['techniques'] if t['techniqueID'] in ('T1595','T1190')]
    layer['techniques'].append(dict(techniqueID='T1003'))
    selected = extract(json.dumps(layer))
    next(r for r in selected if r['technique']=='T1595')['evidence'] = signal['uid']
    envelope = dict(asset='web',release='20.2',start=stamp-10,end=stamp,expected=selected)
    for origin in ['navigator','caldera','atomic-red-team','artex','internal']:
        result = call('reviewer','exercise-comparison',dict(envelope,origin=origin))
        require(result['results']=={'T1595':'linked','T1190':'no_link','T1003':'unmapped'},
                'incorrect links')
        require(signal['uid'] not in json.dumps(result['navigator']),'layer privacy')
    require(len(call('analyst','cases'))==1,'case count')
    request = dict(evidence=signal['uid'])
    call('analyst','gateway-review',request,403)
    call('reviewer','gateway-review',request,403,'summit')
    before = call('reviewer','gateway-review',request)
    require(before['context']=='unknown','absence of evidence')
    call('runtime','events',dict(events=[
        dict(schema_version='1.0',uid=digest(['context',asset]),kind='process_alert',at=stamp,asset=asset)
        for asset in ['app','web']]))
    context = call('reviewer','gateway-review',request)
    require(context['additional_open_alerts']==dict(identity=0,runtime=1,network=0)
            and context['attribution']=='unknown' and not context['automated_action'],'passive correlation')
    require(signal['uid'] not in json.dumps(context),'unnecessary identifier')
    call('custodian','audit')
    require(not call('reviewer','readiness')['production_ready'],'unexpected promotion')
    for path in lab.path.parent.glob('*/state.db*'):
        require(b'synthetic-marker' not in path.read_bytes(),'raw marker retained')
    return dict(environment='isolated',gateway_review=context,synthetic=True,tool_execution=False,
                detection_engines=['pySigma SQLite','YARA-X'],gateway_observations=len(records),
                matching_signals=1,review_cases=1,invalid_batches_rejected=6,
                duplicate=409,cross_tenant=403,raw_header_retained=False,
                comparison=result['results'],effectiveness='unassessed',certification=False)


if __name__=='__main__':
    os.umask(0o077)
    # This lab only starts the Python API and does not need native service binaries.
    os.environ.setdefault('SVC',str(Path.cwd()))
    with tempfile.TemporaryDirectory() as d:
        lab = Lab(Path(d))
        try:
            result = exercise(lab)
        finally:
            lab.close()
    print(json.dumps(result,sort_keys=True,indent=2))
