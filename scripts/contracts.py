"""Publish a machine-readable index of the real API request models and role gates."""
from cyberengine.api import ACCESS
from cyberengine import response_binding as rb
import json
from pathlib import Path

def contract():
    models={}
    index={}
    for name,(roles,model) in sorted(ACCESS.items()):
        query={'case':['id'],'assist':['id'],'evidence':['id'],'policy-test':['asset','category'],
               'timeline':['offset','asset'],'audit':['offset'],'cases':['offset','asset']}.get(name,[])
        method='POST' if model else 'GET'
        if model:
            definition=model.model_json_schema(ref_template='#/components/schemas/{model}')
            models.update(definition.pop('$defs',{}))
            models[model.__name__]=definition
        parameters=[dict(name=k,required=k not in ('asset','offset') or name=='policy-test',
                         schema={'type':'string'},**{'in':'query'}) for k in query]
        parameters.append({'in':'path','name':'tenant','required':True,'schema':{'type':'string'}})
        action={'operationId':name,'parameters':parameters,'x-allowed-roles':sorted(roles),
                'responses':{'200':{'description':'Scoped envelope with tenant, data, audit_tag'},
                             'default':{'description':'Rejected request or unavailable service'}}}
        if name in rb.OPERATIONS:
            hex_digest={'type':'string','minLength':64,'maxLength':64,'pattern':'^[0-9a-f]{64}$'}
            parameters.append({'in':'header','name':rb.REQUEST,'required':False,'schema':hex_digest,
                               'description':'Use one fresh random nonce per collector request. '
                                             'Relays require it. Omit query parameters.'})
            action['responses']['200']['headers']={rb.RESPONSE:{
                'schema':hex_digest,
                'description':'Returned after commit when the request includes X-Collector-Nonce. '
                              'Check before accepting the grant or advancing a delivery. '
                              'Requires authenticated TLS. See ops/signed-queue.md.'}}
        if name=='assessment-metrics':
            action['responses']['200']['content']={'text/plain':{'schema':{'type':'string'}},
                                                   'application/json':{'schema':{'type':'object'}}}
        if model:
            action['requestBody']={'required':True,'content':{'application/json':{'schema':{'$ref':'#/components/schemas/'+model.__name__}}}}
        index['/v1/{tenant}/'+name]={method.lower():action}
    return {'openapi':'3.1.0','info':{'title':'Cyber Engine isolated staging','version':'0.3.0'},
            'servers':[{'url':'https://127.0.0.1:8443'}],
            'security':[{'bearer':[]}],'components':{'securitySchemes':{'bearer':{'type':'http','scheme':'bearer','bearerFormat':'JWT'}},
            'schemas':models},'paths':index}
if __name__=='__main__':
    Path('ops/openapi.json').write_text(json.dumps(contract(),indent=2)+'\n')
