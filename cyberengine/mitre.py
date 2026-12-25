"""Read-only comparison of completed exercises with authenticated local evidence."""
import json
from pathlib import Path
from .engine import check
from . import frameworks
from .store import now, verify

CATALOG = json.loads((Path(__file__).resolve().parents[1]/'config/mitre.json').read_text())
ACTIVE = frozenset(CATALOG['enterprise_ids'])
MAPPED = frozenset(CATALOG['mapped'])
# A compatible event is context for a reviewer. It establishes neither attribution nor effectiveness.
SIGNALS = {
    'T1595': {'artex_signal'},
    'T1190': {'edge_alert'},
    'T1552': {'secret_flag'},
    'T1078': {'identity_anomaly'},
    'T1110.003': {'identity_anomaly'},
    'T1606': {'identity_anomaly'},
    'T1059': {'process_alert'},
    'T1021': {'trust_alert'},
    'T1505.003': {'share_change','process_alert'},
}
DOMAINS = {'enterprise':None,'ics':'industrial','mobile':'mobile','atlas':'ai'}
for row in CATALOG['contexts']:
    if 'signal' in row:
        for code in row['attack']:
            SIGNALS.setdefault(code,set()).add(row['signal'])
COLORS = {'unmapped':'#dadfe5','mapped':'#7ea2ce','no_link':'#f6c86d','linked':'#40b9af'}
LABELS = {'unmapped':'Outside crosswalk','mapped':'Context only',
          'no_link':'No evidence supplied','linked':'Reviewer-linked signal only'}


def coverage(db):
    public = {k:v for k,v in CATALOG.items() if (not k.endswith('_ids') and k!='sha256') or k=='d3fend_ids'}
    stamp = now()
    count = db.execute("SELECT count(*) FROM event WHERE kind='artex_signal' AND at BETWEEN ? AND ?",
                       (stamp-7*86400,stamp)).fetchone()[0]
    return dict(**public, artex_signals_7d=count, executive_brief=brief(count,stamp),
                effectiveness='unassessed',
                compliance='unassessed', scope='isolated',
                atlas_references=len(CATALOG['atlas_ids']),
                program_evidence_groups={k:sorted(v) for k,v in frameworks.ELIGIBLE.items()},
                navigator=layer({k:'mapped' for k in MAPPED}))


def layer(states,domain='enterprise'):
    if domain not in ('enterprise','mobile','ics'):
        raise ValueError('unsupported Navigator domain')
    return dict(name='Cyber Engine | Evidence review',domain=domain+'-attack',
        versions=dict(attack='20',navigator='4.9.0',layer='4.5'),
        description='ATT&CK 20.2. Historical context only. No assurance or attribution.',
        selectTechniquesAcrossTactics=True,selectSubtechniquesWithParent=False,
        techniques=[dict(techniqueID=key,color=COLORS[state],comment=LABELS[state],enabled=True)
                    for key,state in sorted(states.items())],
        legendItems=[dict(label=label,color=COLORS[k]) for k,label in LABELS.items() if k in states.values()])


def compare(db,cfg,tenant,request):
    scope = cfg['tenants'][tenant]
    stamp = now()
    check(request.asset in scope['assets'],403)
    check(stamp-7*86400 <= request.start <= request.end <= stamp)
    domain = request.domain
    check(request.release==CATALOG['atlas_version' if domain=='atlas' else 'attack_version'])
    typ = scope['assets'][request.asset]['type']
    check((typ not in ('mobile','industrial','ai') if domain=='enterprise' else typ==DOMAINS[domain]),403)
    techniques = [row.technique for row in request.expected]
    check(len(set(techniques))==len(techniques) and set(techniques)<=set(CATALOG[domain+'_ids']))
    linked = [row.evidence for row in request.expected if row.evidence]
    check(len(set(linked))==len(linked))
    if linked:
        verify(db,cfg,tenant)
    states,observations = {},{}
    mapped = CATALOG['mapped_by_domain'][domain]
    for row in request.expected:
        tid = row.technique
        state = 'no_link' if tid in mapped else 'unmapped'
        if row.evidence:
            event = db.execute('''SELECT e.kind,e.source FROM event e WHERE e.uid=? AND e.asset=?
                AND e.at BETWEEN ? AND ? AND EXISTS
                (SELECT 1 FROM incident i WHERE i.title=e.kind AND i.asset=e.asset
                 AND json_extract(i.ids,'$[0]')=e.uid AND i.state IN ('open','acknowledged'))''',
                (row.evidence,request.asset,request.start,request.end)).fetchone()
            check(event and event['source'] in scope['sources'] and
                  event['kind'] in SIGNALS.get(tid,set()) and tid in mapped,422)
            observations[tid] = event['kind']
            state = 'linked'
        states[tid] = state
    return dict(origin=request.origin,release=request.release,results=states,
                linked=len(linked),expected=len(states),effectiveness='unassessed',
                domain=domain,
                blueprints=frameworks.drafts(domain,states,observations,CATALOG['contexts'],request.start,request.end),
                attack_flow=frameworks.flow(observations) if domain!='atlas' else None,
                navigator=layer(states,domain) if domain!='atlas' else None)


def brief(count,stamp):
    from datetime import datetime, timezone
    return dict(title='Gateway telemetry review',report_date=datetime.fromtimestamp(
                stamp,timezone.utc).date().isoformat(),criticality='review' if count else 'unassessed',
        audience='security leadership',status='draft for human review',
        summary=f'{count} gateway marker observations were recorded in the past seven days.',
        key_points=['A matching header may come from an approved exercise or a spoofed request.',
                    'A quiet feed cannot establish protection.'],
        assessment='No actor attribution. No impact assessment or reliable historical baseline.',
        outlook='No probability estimate. Compare future observations with source availability.',
        gaps=['Independent endpoint and identity evidence','Coverage outside enrolled sources'],
        intelligence_requirement='Do the observed requests correspond to authorized activity?',
        decision='Review approvals and correlated events before changing controls.' if count else
                 'Verify gateway reporting and the approved asset list.',
        feedback='Record confirmed exceptions with the incident owner.',
        sources=['Tenant gateway events','https://attack.mitre.org/software/S9069/',
                 'https://ctid.mitre.org/projects/cti-blueprints/'])


def gateway_review(db,cfg,tenant,uid):
    """Review a recorded marker with independent source classes, never infer attribution."""
    verify(db,cfg,tenant)
    scope = cfg['tenants'][tenant]
    stamp = now()
    row = db.execute("""SELECT e.asset,e.at FROM event e JOIN incident i
        ON i.asset=e.asset AND i.title=e.kind AND json_extract(i.ids,'$[0]')=e.uid
        WHERE e.uid=? AND e.kind='artex_signal' AND e.source='gateway'
        AND i.state IN ('open','acknowledged') AND e.at BETWEEN ? AND ?""",
        (uid,stamp-604800,stamp)).fetchone()
    check(row and row['asset'] in scope['assets'] and 'gateway' in scope['sources'])
    start,end = max(stamp-604800,row['at']-900),min(stamp,row['at']+900)
    classes = {'identity':('identity_anomaly','grant_change'),
               'runtime':('process_alert',),'network':('trust_alert',)}
    counts = {}
    for source,kinds in classes.items():
        if source not in scope['sources']:
            counts[source] = None
            continue
        paused = db.execute('SELECT 1 FROM health WHERE source=? AND until>?',(source,stamp)).fetchone()
        if paused:
            counts[source] = None
            continue
        counts[source] = db.execute("""SELECT count(DISTINCT e.uid) FROM event e JOIN incident i
            ON i.asset=e.asset AND i.title=e.kind AND json_extract(i.ids,'$[0]')=e.uid
            WHERE e.asset=? AND e.source=? AND e.at BETWEEN ? AND ?
            AND e.kind IN (SELECT value FROM json_each(?)) AND i.state IN ('open','acknowledged')""",
            (row['asset'],source,start,end,json.dumps(kinds))).fetchone()[0]
    return dict(software_reference=CATALOG['artex_id'],additional_open_alerts=counts,
                context='related alerts for review' if any(counts.values()) else 'unknown',
                window_complete=row['at']+900<=stamp and row['at']-900>=stamp-604800,
                attribution='unknown',authorization='unknown',automated_action=False)
