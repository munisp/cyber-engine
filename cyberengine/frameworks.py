"""Minimized analyst drafts and evidence inventories for completed observations only."""
from datetime import datetime, timezone
from uuid import uuid4
import json
from .engine import check
from .store import now, verify

EXTENSION = 'extension-definition--fb9c968a-745b-4ade-9b25-c324172197f4'


def timestamp(at):
    return datetime.fromtimestamp(at,timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')


def flow(observations):
    """Unordered starts. Temporal proximity cannot establish causal links."""
    if not observations:
        return None
    created = timestamp(now())

    def sdo(kind,name,**fields):
        return dict(type=kind,id=kind+'--'+str(uuid4()),spec_version='2.1',name=name,
                    extensions={EXTENSION:{'extension_type':'new-sdo'}},
                    created=created,modified=created,**fields)

    actions = [sdo('attack-action','Unconfirmed technique context '+tid,technique_id=tid,
                   description='Reviewer linked an alert. Execution is unverified.')
               for tid in sorted(observations)]
    root = sdo('attack-flow','Isolated evidence review',scope='other',
               start_refs=[a['id'] for a in actions],
               description='Independent observations only. No sequence or attribution asserted.')
    return dict(type='bundle',id='bundle--'+str(uuid4()),objects=[root]+actions)


def drafts(domain,states,observations,contexts,start,end):
    linked = sorted(observations)
    gaps = sorted(set(states)-set(linked))
    candidates = sorted({code for row in contexts if row['domain']==domain
                         and set(linked).intersection(row['attack']) for code in row['d3fend']})
    common = dict(date=timestamp(now())[:10],status='draft',criticality='unassessed',
                  summary=f'{len(linked)} of {len(states)} entries have a compatible reviewer-linked signal.',
                  domain=domain,window=[timestamp(start),timestamp(end)],
                  sources=['Tenant alert ledger','Reviewer-supplied exercise scope'],
                  intelligence_gaps=gaps,attribution='unknown')
    return {
        'executive':dict(common,audience='security leadership',
            decision='Obtain independent validation before relying on these controls.',
            outlook='Insufficient history to estimate trends or likelihood.'),
        'intrusion_analysis':dict(common,audience='incident response',
            observations=[dict(technique=k,signal=observations[k]) for k in linked],
            d3fend_candidates=candidates,control_effectiveness='unknown'),
        'campaign':dict(common,audience='threat intelligence',technique_context=linked,
            assessment='No common campaign established.',causal_relationships=[]),
        'threat_actor':dict(common,audience='threat intelligence',actor=None,
            assessment='No actor identity or intent inferred from the reviewed alerts.',
            infrastructure=[],victim_identities=[]),
    }


# Only passive, directly evidenced practices. Other references remain open.
ELIGIBLE = {
    'engage':{'EAC0001':{'edge_alert','artex_signal','model_policy'},
              'EAC0002':{'flow_ok','trust_alert','plant_message'},
              'EAC0003':{'process_alert','share_change','container_alert'},
              'SAC0004':{'intel_match'}},
    'inform':{'CTI.3':{'intel_match'},'CTI.5':{'intel_match'},
              'DM.1':{'inventory','flow_ok','identity_ok','process_ok'},
              'DM.3':{'unexpected_public','route_ok'},'DM.4':{'artex_signal','edge_alert'},
              'DM.8':{'restore_ok','restore_failed'},'DM.10':{'decoy_touch'},
              'TE.5':{'assessment_passed','assessment_failed'}},
}


def program(db,cfg,tenant,request,catalog):
    framework = request.framework
    all_ids = set(catalog[framework])
    component = lambda ref: ref.rsplit('.',1)[0] if framework=='inform' else ref
    components = {component(i) for i in all_ids}
    scope = cfg['tenants'][tenant]
    verify(db,cfg,tenant)
    seen,used = set(),set()
    current = now()
    for item in request.items:
        ref = item.reference
        group = component(ref)
        check(ref in all_ids and group not in seen and item.evidence not in used)
        r = db.execute('''SELECT source,asset,kind,at,body FROM event e WHERE uid=? AND NOT EXISTS
            (SELECT 1 FROM incident i WHERE i.title=e.kind AND json_extract(i.ids,'$[0]')=e.uid
             AND i.state IN ('verified','closed'))''',(item.evidence,)).fetchone()
        check(r and r['asset'] in scope['assets'] and current-604800<=r['at']<=current
              and r['kind'] in ELIGIBLE[framework].get(group,set())
              and (r['source'] in scope['sources'] or r['source']=='assessment'))
        if r['source']=='assessment':
            from .assessment import current as active_plan, invalid, read_signal, targets, view
            plan = active_plan(db)
            check(plan and plan['state']=='active' and not invalid(plan,scope,current),409)
            event = json.loads(r['body'])
            control = event['control']
            check([control,r['asset']] in targets(plan) and db.execute(
                'SELECT 1 FROM assessment WHERE id=? AND plan=?',(event['run'],plan['id'])).fetchone(),409)
            if r['kind']=='assessment_passed':
                status = view(db, scope, current, None)
                check(any(row['result']=='pass' and row['evidence']==item.evidence
                          for row in status['results']),409)
            result,seen_at,_ = read_signal(db,plan,control,r['asset'],current,consume=False)
            check(result in ('pass','fail') and r['kind']=={'pass':'assessment_passed','fail':'assessment_failed'}[result]
                  and seen_at==event['observed_at'] and db.execute(
                    '''SELECT 1 FROM control_case c JOIN incident i ON c.incident=i.id
                       WHERE c.last_evidence=? AND i.state IN ('open','acknowledged')''',
                    (item.evidence,)).fetchone(),409)
        seen.add(group)
        used.add(item.evidence)
    return dict(framework=framework,reference_count=len(all_ids),components=len(components),
                linked_context=sorted(seen),remaining=sorted(components-seen),
                maturity_score=None,decision='requires independent review')
