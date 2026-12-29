"""A real MISP Modules service with just the offline JSON import module installed."""
import base64
from scripts import misp_core,misp_receipt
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
    endpoint = address()
    base = 'http://'+endpoint

    def process(item):
        authorized()
        response=lab.client.post(base+'/query',json=import_body(item))
        authorized()
        return misp_core.decode(response.raise_for_status())

    imports=receipt_checks=empty_checks=restarts=0
    for attempt in range(2):
        authorized()
        if attempt:
            lab.stop('misp')
            restarts+=1
        lab.start('misp',[home/'mods/bin/misp-modules','--listen',HOST,'--port',endpoint.split(':')[-1]])
        lab.ready('misp',lambda:lab.client.get(base+'/modules').is_success)
        modules = lab.client.get(base+'/modules').raise_for_status().json()
        require([m['name'] for m in modules]==['mispjson'],'only offline JSON import allowed')
        require(process(None)=={'results':[]},'empty import')
        empty_checks+=1
        check_result(process(attr),attr)
        misp_receipt.recover(witness,authorized,attr)
        receipt_checks+=1
        imports+=1
    # Only the Core export supplies UUID, deletion and timestamp. Re-import never creates a new observation.
    projected={k:attr[k] for k in ('uuid','timestamp','to_ids','deleted')}
    return dict(Attribute=projected),info|dict(imported=1,empty_results=0,
              module='mispjson',metadata_source='MISP Core',module_restarts=restarts,
              import_checks=imports,empty_checks=empty_checks,receipt_checks=receipt_checks)
