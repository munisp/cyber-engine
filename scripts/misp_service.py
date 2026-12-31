"""A real MISP Modules service with just the offline JSON import module installed."""
import base64
import os
import signal
from scripts import misp_core, misp_export
from scripts.lab import HOST,address,require
from cyberengine.store import canonical

FIELDS=('value','category','type','to_ids','comment')


def import_body(attr):
    item=None if attr is None else {key:attr[key] for key in FIELDS}
    payload=dict(response=[dict(Event=dict(Attribute=[item] if item else []))])
    return dict(module='mispjson',data=base64.b64encode(canonical(payload).encode()).decode('ascii'))


def check_result(body,attr):
    results=body.get('results')
    require(set(body)=={'results'} and type(results) is list and len(results)==1 and
            type(results[0]) is dict and set(results[0])=={'values','categories','types','comment','to_ids'},
            'invalid MISP import')
    result=results[0]
    require(result['values']==attr['value'] and result['types']==attr['type'] and
            result['categories']==attr['category'] and result['comment']==attr['comment'] and
            result['to_ids'] is attr['to_ids'],'attribute import')


def observe(lab,home,authorized):
    attr,info,witness = misp_core.observe(lab,home,authorized)
    require(attr['type']=='text' and attr['value']=='synthetic record' and attr['deleted'] is False
            and attr['category']=='Other' and attr['comment']=='',
            'unexpected synthetic export')
    archive = misp_export.retain(lab.root/'core.export', witness, authorized, attr)
    del attr
    endpoint = address()
    base = 'http://'+endpoint

    def process(item):
        authorized()
        response=lab.client.post(base+'/query',json=import_body(item))
        authorized()
        return misp_core.decode(response.raise_for_status())

    imports=receipt_checks=empty_checks=restarts=0
    interrupted = None
    opens = 0
    for attempt in range(3):
        authorized()
        if attempt == 1:
            lab.stop('misp')
            restarts+=1
        lab.inputs.check('mispjson',home/'mods/lib/python3.12/site-packages/misp_modules/modules/import_mod/mispjson.py')
        lab.start('misp',[home/'mods/bin/misp-modules','--listen',HOST,'--port',endpoint.split(':')[-1]])
        lab.ready('misp',lambda:lab.client.get(base+'/modules').is_success)
        modules = lab.client.get(base+'/modules').raise_for_status().json()
        require([m['name'] for m in modules]==['mispjson'],'only offline JSON import allowed')
        require(process(None)=={'results':[]},'empty import')
        empty_checks+=1
        attr = misp_export.restore(archive, witness, authorized)
        opens += 1
        if attempt == 1:
            # Discard the reply after HTTP headers. This local JSON transformation
            # has no side effects. Never retry delivery to the assessment API here.
            authorized()
            with lab.client.stream('POST', base+'/query', json=import_body(attr)) as response:
                require(response.status_code == 200, 'MISP import headers unavailable')
                proc = lab.jobs['misp']
                require(proc.poll() is None and os.getpgid(proc.pid) == proc.pid,
                        'expected disposable module process')
                os.killpg(proc.pid, signal.SIGKILL)
                interrupted = proc.wait(15)
                require(interrupted == -signal.SIGKILL, 'module interruption unconfirmed')
                del lab.jobs['misp']
            authorized()
            restarts += 1
            del attr
            continue
        check_result(process(attr),attr)
        require(misp_export.restore(archive, witness, authorized) == attr,
                'MISP export changed during import')
        opens += 1
        receipt_checks+=1
        imports+=1
        if attempt == 0:
            del attr
    # Only the Core export supplies UUID, deletion and timestamp. Re-import never creates a new observation.
    projected={k:attr[k] for k in ('uuid','timestamp','to_ids','deleted')}
    return dict(Attribute=projected),info|dict(imported=1,empty_results=0,
              module='mispjson',metadata_source='MISP Core',module_restarts=restarts,
              recovery=dict(export_opens=opens,interruption_exit=interrupted,
                            discarded_responses=1,independent_custody=False),
              import_checks=imports,empty_checks=empty_checks,receipt_checks=receipt_checks)
