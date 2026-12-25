"""Independent review of staging artifacts. No production approval or deployment action."""
from hashlib import sha256
import json

from .assurance import BASE,GATES
from .engine import check
from .store import audit,canonical,digest,now,verify

ARTIFACTS = {
    'client_scope':('acceptance.csv',),
    'real_sources':('services.json','cluster.json','providers.json','mitre.json'),
    'security_review':('regression.txt','frameworks.json'),
    'availability':('stream.json','services.json','resilience.json'),
    'operations':('acceptance.csv','loopback.json','resilience.json'),
    'continuity':('loopback.json','services.json','providers.json','resilience.json'),
    'identity':('services.json','regression.txt','resilience.json'),
    'distribution':('regression.txt',)
}


def artifact_set():
    root = BASE/'evidence'
    manifest = json.loads((root/'checkpoint.json').read_text())
    if manifest['scope']!='isolated staging' or manifest['version']!=1 or set(ARTIFACTS)!=set(GATES):
        raise ValueError('unrecognized checkpoint')
    for name in {n for names in ARTIFACTS.values() for n in names}:
        path = root/name
        if path.is_symlink() or sha256(path.read_bytes()).hexdigest()!=manifest['evidence_sha256']['evidence/'+name]:
            raise ValueError('changed evidence')
    return digest(manifest)


def active(scope,actor,role,stamp):
    profile = scope['access'].get(actor,{})
    return profile.get('role')==role and profile.get('until',0)>stamp


def status(db,cfg,tenant):
    verify(db,cfg,tenant)
    scope = cfg['tenants'][tenant]
    stamp = now()
    checkpoint = artifact_set()
    version = digest([tenant,scope,checkpoint])
    latest = {}
    for record,tag in db.execute('SELECT body,tag FROM release_review ORDER BY seq'):
        entry = json.loads(record)
        latest[entry['gate']] = entry|dict(tag=tag)
    gates = {}
    for gate,condition in GATES.items():
        row = latest.get(gate)
        state = 'unreviewed'
        if row:
            state = row['state']
            if row['version']!=version:
                state = 'superseded'
            elif row['expires']<=stamp:
                state = 'expired'
            elif (not active(scope,row['owner'],'owner',stamp) or
                  row['reviewer'] and not active(scope,row['reviewer'],'reviewer',stamp)):
                state = 'authorization_lost'
        gates[gate] = dict(local_review=state,condition=condition,acceptance='pending',
                           artifacts=list(ARTIFACTS[gate]),last=row)
    return dict(checkpoint=checkpoint,version=version,gates=gates,production_ready=False,
                release='held',customer_acceptance='pending')


def record(db,cfg,tenant,actor,role,request):
    view = status(db,cfg,tenant)
    check(request.gate in view['gates'])
    gate = view['gates'][request.gate]
    last = gate['last']
    check(request.version==view['version'] and request.previous==(last['tag'] if last else None),409)
    stamp = now()
    if request.action=='submit':
        check(role=='owner',403)
        check(gate['local_review']!='submitted',409)
        owner,reviewer,state = actor,None,'submitted'
        expires = min(stamp+86400,cfg['tenants'][tenant]['access'][actor]['until'])
    else:
        check(last and last['expires']>stamp,409)
        owner,expires = last['owner'],last['expires']
        if request.action=='withdraw':
            check(role=='owner' and actor==owner,403)
            check(gate['local_review'] in ('submitted','examined','changes_requested'),409)
            reviewer,state = None,'withdrawn'
        else:
            check(role=='reviewer' and actor!=owner,403)
            check(gate['local_review']=='submitted',409)
            reviewer = actor
            state = 'examined' if request.action=='examine' else 'changes_requested'
    entry = dict(gate=request.gate,version=request.version,previous=request.previous,
                 owner=owner,reviewer=reviewer,at=stamp,expires=expires,state=state)
    tag = audit(db,cfg,tenant,actor,'release_record',digest(entry))
    db.execute('INSERT INTO release_review(body,tag) VALUES(?,?)',(canonical(entry),tag))
    return dict(local_review=state,tag=tag,release='held',production_ready=False)
