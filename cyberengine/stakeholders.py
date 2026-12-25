"""Restricted read access and versioned local retests. No customer approval path."""
import csv
from hashlib import sha256
import io
import json
import re

from .assurance import BASE,GATES
from .catalog import NAMES
from .engine import check
from .release_review import active,artifact_set
from .store import audit,canonical,digest,now,verify

# Primary responsibility for each backlog entry. A task has one accountable capability.
LINKS = (
    ((4,8),('client_scope','real_sources')),
    ((3,),('distribution','real_sources')),
    ((9,10,20),('real_sources','availability')),
    ((21,),('real_sources','security_review')),
    ((18,),('real_sources','availability')),
    ((14,),('security_review','operations')),
    ((6,7,22),('identity','security_review')),
    ((15,),('identity','distribution')),
    ((13,),('distribution','real_sources')),
    ((12,),('distribution','security_review')),
    ((19,),('real_sources','security_review')),
    ((16,),('real_sources','operations')),
    ((25,),('security_review','operations')),
    ((23,24,27),('operations','security_review')),
    ((5,17,26,28,29),('continuity','availability')),
    ((1,2,11,30,31,32),('client_scope','operations','security_review')))


def definitions():
    cards=[line.split('|') for line in (BASE/'ops/capabilities.txt').read_text().splitlines()]
    check(len(cards)==len(NAMES)==len(LINKS)==16 and all(
        len(card)==3 and all(v.strip() for v in card) for card in cards),503)
    check(sorted(i for indices,_ in LINKS for i in indices)==list(range(1,33))
          and {gate for _,gates in LINKS for gate in gates}==set(GATES),503)
    return cards


def latest(db,kind):
    records={}
    for body,tag in db.execute('SELECT body,tag FROM assurance_history ORDER BY seq'):
        row=json.loads(body)
        if row['kind']==kind:
            records[row['id']]=row|dict(tag=tag)
    return records


def append(db,cfg,t,actor,kind,identifier,entry):
    body=entry|dict(kind=kind,id=identifier,actor=actor,at=now())
    tag=audit(db,cfg,t,actor,'assurance_record',digest(body))
    db.execute('INSERT INTO assurance_history(body,tag) VALUES(?,?)',(canonical(body),tag))
    return body|dict(tag=tag)


def evidence():
    # Read the exact bytes that will be assessed, including the workspace's test names.
    checkpoint=artifact_set()
    manifest=json.loads((BASE/'evidence/checkpoint.json').read_bytes())
    check(digest(manifest)==checkpoint,503)

    def read(name):
        path='evidence/'+name
        data=(BASE/path).read_bytes()
        check(sha256(data).hexdigest()==manifest['evidence_sha256'][path],503)
        return data.decode()

    table=list(csv.DictReader(io.StringIO(read('acceptance.csv'))))
    checks=read('regression.txt')
    passed=re.findall(r'^test_\w+ \([^)]+\) \.\.\. ok$',checks,re.M)
    check(len(table)==32 and len(passed)==len(re.findall(r'^test_',checks,re.M))
          and re.search(rf'Ran {len(passed)} tests in [0-9.]+s\s+OK\s*\Z',checks),503)
    proofs={}
    for i,row in enumerate(table,1):
        name=row['Passing scoped test']
        task=row['ID']
        check(task==f'NW-{i:03d}' and name.startswith(f'test_{i:02d}_')
              and passed.count(f'{name} (tests.test_service.Platform.{name}) ... ok')==1,503)
        proofs[task]=dict(test=name,description=row['Work item'],responsible=row['Responsible role'],
                          remaining=row['Remaining acceptance'],local=row['Local evidence'])
    return checkpoint,proofs


def state(row,scope,version,stamp):
    if not row:
        return 'unassigned'
    if row['state'] in ('revoked','declined'):
        return row['state']
    if row['expires']<=stamp:
        return 'expired'
    if row['version']!=version:
        return 'superseded'
    for field,role in [('subject','stakeholder'),('sponsor','admin'),('owner','owner')]:
        if row.get(field) and not active(scope,row[field],role,stamp):
            return 'authorization_lost'
    return row['state']


def membership(db,cfg,t,actor,role,token,op,x,scope,version,stamp):
    records=latest(db,'membership')
    if op=='stakeholder-status':
        visible=[actor] if role=='stakeholder' else sorted(
            user for user,p in scope['access'].items() if p['role']=='stakeholder')
        result=[]
        for user in visible:
            row=records.get(user,{})
            item=dict(subject=user,state=state(row,scope,version,stamp),tag=row.get('tag'),
                      expires=row.get('expires'),capabilities=row.get('capabilities',[]))
            if role!='stakeholder':
                item.update(sponsor=row.get('sponsor'),owner=row.get('owner'))
            result.append(item)
        return result
    if op=='capability-board':
        if role!='stakeholder':
            return list(range(1,17))
        row=records.get(actor)
        check(state(row,scope,version,stamp)=='active' and token.get('invitation')==row['approval'],403)
        return row['capabilities']
    subject=x.subject
    check(role!='stakeholder' or subject==actor,403)
    last=records.get(subject,{})
    check(x.previous==last.get('tag'),409)
    current=state(last,scope,version,stamp)
    if op=='stakeholder-invite':
        check(active(scope,subject,'stakeholder',stamp) and subject!=actor,403)
        check(current not in ('invited','approved','active'),409)
        check(len(set(x.capabilities))==len(x.capabilities))
        check(stamp<x.expires<=min(stamp+86400,scope['access'][actor]['until'],scope['access'][subject]['until']))
        entry=dict(**x.model_dump(),version=version,state='invited',sponsor=actor,owner=None)
    else:
        check(last,409)
        entry={k:last[k] for k in ('subject','sponsor','owner','capabilities','expires','version')}
        entry['previous']=x.previous
        if x.action=='approve':
            check(role=='owner' and actor not in (subject,last['sponsor']),403)
            check(current=='invited' and last['expires']<=scope['access'][actor]['until'],409)
            entry.update(state='approved',owner=actor)
        elif x.action=='revoke':
            check(role in ('admin','owner'),403)
            check(current in ('invited','approved','active'),409)
            entry.update(state='revoked')
        else:
            check(role=='stakeholder' and subject==actor and token.get('invitation')==x.previous,403)
            check(current=='approved',409)
            entry.update(state='active' if x.action=='accept' else 'declined',approval=x.previous)
    saved=append(db,cfg,t,actor,'membership',subject,entry)
    return dict(state=saved['state'],tag=saved['tag'])


def tasks(db,scope,version,proofs,stamp):
    # A legacy, unsealed register cannot support a local verification.
    check(db.execute("SELECT 1 FROM audit WHERE verb='task_register'").fetchone(),503)
    latest_reviews=latest(db,'task')
    result={}
    for task,body in db.execute('SELECT task,body FROM gap ORDER BY task'):
        # Legacy rows are planning inputs only. Never inherit a prior verification.
        initial=json.loads(body)
        check(task in proofs and task==initial['task'],503)
        item=initial|dict(state='open',evidence=None,tag=None)
        row=latest_reviews.get(task)
        if row:
            item=row['record']|dict(tag=row['tag'],review_expires=row['expires'])
            if row['version']!=version:
                item['state']='superseded'
            elif row['expires']<=stamp:
                item['state']='expired'
            elif not active(scope,row['owner'],'owner',stamp) or (
                    row['reviewer'] and not active(scope,row['reviewer'],'reviewer',stamp)):
                item['state']='authorization_lost'
        proof=proofs[task]
        item.update(proof,required_evidence=digest([version,task,proof]),acceptance='pending')
        result[task]=item
    check(set(result)==set(proofs),503)
    return result


def handle(db,cfg,t,actor,role,token,op,x):
    verify(db,cfg,t)
    scope=cfg['tenants'][t]
    stamp=now()
    # A grant is tied to this tenant's approved scope and the capability definitions.
    cardspec=definitions()
    if op not in ('gap','gaps'):
        binding=digest([t,scope,NAMES,LINKS,cardspec])
        allowed=membership(db,cfg,t,actor,role,token,op,x,scope,binding,stamp)
        if op!='capability-board':
            return allowed
    checkpoint,proofs=evidence()
    version=digest([t,scope,checkpoint,LINKS,cardspec])
    items=tasks(db,scope,version,proofs,stamp)
    if op=='gaps':
        return list(items.values())
    if op=='gap':
        previous=items[x.task]
        record=x.model_dump()
        if x.state=='verified_local':
            check(role=='reviewer',403)
            check(previous['state']=='retest' and x.previous==previous['tag'],409)
            row=latest(db,'task')[x.task]
            check(actor!=row['owner'],403)
            check(record==row['record']|dict(previous=x.previous,state='verified_local'),409)
            owner,reviewer,expires=row['owner'],actor,min(row['expires'],scope['access'][actor]['until'])
        else:
            check(role=='owner',403)
            check(x.previous==previous['tag'],409)
            check(x.owner in scope['owners'] and x.due>stamp and x.retest in ('approval',previous['test']))
            if x.state=='retest':
                check(x.retest==previous['test'] and x.evidence==previous['required_evidence'],409)
            else:
                check(x.evidence is None)
            owner,reviewer,expires=actor,None,min(stamp+86400,scope['access'][actor]['until'])
        saved=append(db,cfg,t,actor,'task',x.task,dict(record=record,owner=owner,reviewer=reviewer,
                     version=version,expires=expires))
        return dict(**record,tag=saved['tag'],acceptance='pending')
    cards=[]
    for number in allowed:
        indices,gates=LINKS[number-1]
        group=[items[f'NW-{i:03d}'] for i in indices]
        verified=sum(item['state']=='verified_local' for item in group)
        public=('task','description','responsible','remaining','state','test','severity','due','local')
        _,demonstrated,remaining=cardspec[number-1]
        cards.append(dict(id=number,name=NAMES[number-1],demonstrated=demonstrated,
                          remaining=remaining,gates={g:GATES[g] for g in gates},
                          tasks=[{k:item[k] for k in public} for item in group],
                          verified_local=verified,overdue=sum(item['due']<stamp and
                          item['state']!='verified_local' for item in group),acceptance='pending'))
    return dict(capabilities=cards,release='held',customer_acceptance='pending',production_ready=False)
