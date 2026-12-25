"""Exercise disposable role identities in the local TLS rehearsal only."""
import os
from cyberengine.store import now
from scripts.stakeholder_view import render,save


def exercise(api,require):
    user='member-1'
    subject='harbor-'+user
    request=dict(subject=subject,capabilities=[7,16],expires=now()+300)
    tag=api('admin','stakeholder-invite',request)['tag']
    approval=dict(subject=subject,action='approve',previous=tag)
    api('admin','stakeholder-decision',approval,expect=403)
    approved=api('owner','stakeholder-decision',approval)
    api('owner','stakeholder-decision',approval,expect=409)
    api(user,'capability-board',expect=403)
    pending,=api(user,'stakeholder-status')
    require(pending['state']=='approved' and pending['capabilities']==[7,16],'pending grant')
    acceptance=dict(subject=subject,action='accept',previous=approved['tag'])
    active=api(user,'stakeholder-decision',acceptance)
    selected=api(user,'capability-board')['capabilities']
    identifiers=[card['id'] for card in selected]
    require(identifiers==[7,16] and all(card['verified_local']==0 for card in selected),'stakeholder view')
    subset=render(api(user,'capability-board'))
    require(subset.count('<details>')==2 and 'NW-004' not in subset,'restricted snapshot')
    api(user,'cases',expect=403)
    api(user,'capability-board',t='summit',as_t='harbor',expect=403)
    api('owner','stakeholder-decision',dict(subject=subject,action='revoke',previous=active['tag']))
    api(user,'capability-board',expect=403)

    # Synthetic submissions walk the scoped test register. They only exercise the local review API.
    register=api('owner','gaps')
    require(len(register)==32 and all(row['state']=='open' for row in register),'clean register')
    for row in register:
        submission=dict(task=row['task'],owner='risk',severity=row['severity'],due=row['due'],
                        retest=row['test'],evidence=row['required_evidence'],state='retest')
        if row==register[0]:
            api('owner','gap',submission|dict(evidence='0'*64),expect=409)
        receipt=api('owner','gap',submission)
        review=submission|dict(previous=receipt['tag'],state='verified_local')
        if row==register[0]:
            api('owner','gap',review,expect=403)
        confirmed=api('reviewer','gap',review)
        require(confirmed['state']=='verified_local' and confirmed['acceptance']=='pending','scoped review')
    api('reviewer','gap',review,expect=409)
    board=api('reviewer','capability-board')
    cards=board['capabilities']
    separate=api('reviewer','capability-board',t='summit')['capabilities']
    require(len(cards)==len(separate)==16 and all(card['verified_local']==0 for card in separate),'tenant reviews')
    require(all(card['verified_local']==len(card['tasks']) and card['acceptance']=='pending'
                and card['remaining'] for card in cards),'capability evidence')
    require(board['release']=='held' and not board['production_ready'],'release boundary')
    coverage={str(card['id']):[item['task'] for item in card['tasks']] for card in cards}
    require(sorted(t for group in coverage.values() for t in group)==[f'NW-{i:03d}' for i in range(1,33)],'task links')
    if os.environ.get('STAKEHOLDER_HTML'):
        save(board,os.environ['STAKEHOLDER_HTML'])
    return dict(assigned=identifiers,before_acceptance=403,raw_cases=403,cross_tenant=403,
                revoked=403,stale_approval=409,wrong_evidence=409,owner_confirmation=403,
                stale_confirmation=409,local_retests=len(register),production_accepted=0,
                other_tenant_verified=sum(card['verified_local'] for card in separate),coverage=coverage)
