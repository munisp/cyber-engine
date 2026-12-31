"""Independent single-binding review for the synthetic, unadjudicated report drills."""
import json

from cyberengine.reports import POLICIES
from cyberengine.store import canonical, digest
from scripts.assessment_review import replay


def require(ok):
    if not ok:
        raise ValueError('inconsistent scheduled case history')


def open_case_history(db, binding):
    """Use the same verified, pinned read transaction as the delivery review.

    Deferral preserves the last case pointer. A change in freshness is new evidence.
    Reconstruct the opening case and each subsequent scheduler attachment
    from the first generation using the proof, never from the current pointer.
    """
    tenant, plan, control, asset = binding
    row = db.execute('SELECT targets,generation,state,started,expires FROM plan WHERE id=?', (plan,)).fetchone()
    require(row and json.loads(row[0]) == [[control,asset]] and row[2] == 'revoked')
    policy = POLICIES[control]
    require(policy['profile'] != 'heartbeat')
    # Merge by signed sequence, never by the producer clock. Replay the
    # selection independently of the materialized case and current health.
    inputs = iter(db.execute("""SELECT a.seq,a.verb,h.body,m.until FROM audit a
        LEFT JOIN report_history h ON h.tag=a.tag
        LEFT JOIN maintenance_history m ON m.tag=a.tag
        WHERE (a.verb='maintenance' AND m.source=?)
           OR (a.verb='observation' AND h.plan=? AND h.control=? AND h.asset=?)
        ORDER BY a.seq""", (policy['source'],plan,control,asset)))
    pending = next(inputs,None)
    until = 0
    timeline = []
    last_at = row[3]
    # The audit chain has already been authenticated. Keep both types of
    # scheduler witnesses in commit order, including their multiplicity.
    receipts = iter(db.execute("""SELECT seq,verb,ref FROM audit WHERE actor='scheduler'
                                 AND verb IN ('ingest','assess') ORDER BY seq"""))
    def consume(verb, ref):
        entry = next(receipts, None)
        require(entry and tuple(entry[1:]) == (verb,ref))
        return entry[0]

    title = 'Assessment / '+control
    incident = evidence = previous = None
    attachments = []
    linked = set()
    gaps = repeats = unlinked = count = stale_events = deferred = stale = 0
    for run, at, number, raw in db.execute("""SELECT id,started,generation,results FROM assessment
                                              WHERE plan=? ORDER BY generation""", (plan,)):
        count += 1
        items = json.loads(raw)
        require(number == count and run == digest([tenant,plan,count]) and len(items) == 1)
        item = items[0]
        result = item['result']
        ref = item.get('report_ref')
        require((item['control'],item['asset']) == (control,asset) and 'signal_ref' not in item)
        require(type(at) is int and last_at <= at < row[4])
        last_at = at
        # The event (if any) and evaluation belong to the same transaction.
        # No observation or maintenance change may split the pair.
        position = 0
        reason = item['reason']
        observed = item['observed_at']
        proof = (result,ref,reason)
        if reason == 'maintenance':
            deferred += 1
        elif proof == previous:
            repeats += int(ref is not None)
        elif not incident and result=='pass':
            unlinked += 1
        else:
            require(result in ('unknown','fail','pass'))
            kind = {'unknown':'assessment_gap','fail':'assessment_failed','pass':'assessment_passed'}[result]
            evidence = digest([tenant,run,control,asset,result,observed])
            event = dict(schema_version='1.0',uid=evidence,at=at,asset=asset,kind=kind,
                         control=control,reason=item['reason'],observed_at=observed,run=run,
                         principal=None,peer=None,version=None,advisory=None,remediates=None,
                         count=None,change=None,component=None)
            if ref is None:
                gaps += 1
            else:
                require((ref,reason) not in linked)
                linked.add((ref,reason))
                stale_events += int(reason == 'stale')
                event['report_ref'] = ref
            saved = db.execute('SELECT source,kind,received,body FROM event WHERE uid=?',(evidence,)).fetchone()
            require(saved and tuple(saved)==('assessment',kind,at,canonical(event)))
            position = consume('ingest',digest(['assessment',kind,event,at]))
            if incident is None:
                opening = canonical([evidence])
                incident = digest([title,[evidence]])
            else:
                body = canonical(dict(action='assessment',result=result,evidence=evidence))
                attachments.append(('scheduler',at,body))
        require((item['incident'],item['evidence']) == (incident,evidence))
        assessed = consume('assess',digest([run,at,items]))
        while pending is not None and pending[0] < assessed:
            seq,verb,body,end = pending
            require(not position or seq < position)
            if verb == 'maintenance':
                until = end
            else:
                timeline.append(('report',json.loads(body)))
            pending = next(inputs,None)
        require((reason == 'maintenance') == (at < until))
        timeline.append(('evaluation',(at,item)))
        stale += int(reason == 'stale')
        if reason != 'maintenance':
            previous = proof
    # A deferred run cannot drain the queue. Stale observations retain
    # their source summary but can only support an unknown finding.
    replay(timeline,policy['max_age'])
    require(count==row[1] and incident and next(receipts,None) is None)
    case = db.execute('SELECT title,asset,state,ids,verifier,ack FROM incident WHERE id=?',(incident,)).fetchone()
    require(case and tuple(case)==(title,asset,'open',opening,None,None))
    binding_row = db.execute('SELECT incident,verdict,last_evidence FROM control_case WHERE control=? AND asset=?',
                             (control,asset)).fetchone()
    require(binding_row and tuple(binding_row)==(incident,previous[0],evidence))
    reviews = db.execute('SELECT actor,at,body FROM review WHERE incident=? ORDER BY seq',(incident,))
    require([tuple(r) for r in reviews]==attachments)
    timing = dict(stale_events=stale_events,stale_evaluations=stale,
                  deferred_evaluations=deferred) if stale or deferred else {}
    return dict(**timing,report_events=len(linked)-stale_events,gap_events=gaps,reused_reports=repeats,
                passes_before_case=unlinked,scheduler_updates=len(attachments))
