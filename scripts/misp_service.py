"""A real MISP Modules service with just the offline JSON import module installed."""
import base64
from scripts import misp_core
from scripts.lab import HOST,address,require
from cyberengine.store import canonical


def observe(lab,home):
    attr,info = misp_core.observe(lab,home)
    require(attr['type']=='text' and attr['value']=='synthetic record' and attr['deleted'] is False,
            'unexpected synthetic export')
    endpoint = address()
    base = 'http://'+endpoint
    lab.start('misp',[home/'mods/bin/misp-modules','--listen',HOST,'--port',endpoint.split(':')[-1]])
    lab.ready('misp',lambda:lab.client.get(base+'/modules').is_success)
    modules = lab.client.get(base+'/modules').json()
    require([m['name'] for m in modules]==['mispjson'],'only offline JSON import allowed')
    def process(items):
        payload = dict(response=[dict(Event=dict(Attribute=items))])
        data = base64.b64encode(canonical(payload).encode()).decode('ascii')
        return lab.client.post(base+'/query',json=dict(module='mispjson',data=data)).raise_for_status().json()
    require(not process([]).get('results'),'empty import')
    result, = process([attr])['results']
    require(result['values']==attr['value'] and result['types']==attr['type'] and
            result['to_ids'] is attr['to_ids'],'attribute import')
    # The module returns a projection. UUID, deletion and timestamp remain export evidence.
    return dict(Attribute=attr|dict(to_ids=result['to_ids'])),info|dict(imported=1,empty_results=0,
              module='mispjson',metadata_source='MISP Core')
