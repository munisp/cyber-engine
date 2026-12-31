"""Independent single-binding review for the synthetic, unadjudicated report drills."""
import json

from cyberengine.store import canonical, digest


def require(ok):
    if not ok:
        raise ValueError('inconsistent scheduled case history')


def open_case_history(db, binding):
    """Use the same verified, pinned read transaction as the delivery review.

    This drill allows initial missing evaluations and fresh reports only.
    Reconstruct the opening case and each subsequent scheduler attachment
    from the first generation using the proof, never from the current pointer.
    """
    tenant, plan, control, asset = binding
    row = db.execute('SELECT targets,generation,state FROM plan WHERE id=?', (plan,)).fetchone()
    require(row and json.loads(row[0]) == [[control,asset]] and row[2] == 'revoked')
    reports = {}
    for raw, seq in db.execute("""SELECT h.body,a.seq FROM report_history h
            JOIN audit a ON h.tag=a.tag WHERE h.plan=? AND h.control=? AND h.asset=?
            AND a.verb='observation'""", (plan,control,asset)):
        report = json.loads(raw)
        reports[digest(report)] = (report,seq)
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
    gaps = repeats = unlinked = count = 0
    for run, at, number, raw in db.execute("""SELECT id,started,generation,results FROM assessment
                                              WHERE plan=? ORDER BY generation""", (plan,)):
        count += 1
        items = json.loads(raw)
        require(number == count and run == digest([tenant,plan,count]) and len(items) == 1)
        item = items[0]
        result = item['result']
        ref = item.get('report_ref')
        require((item['control'],item['asset']) == (control,asset) and 'signal_ref' not in item)
        if ref is None:
            require(not linked and not unlinked and item['reason']=='missing' and result=='unknown'
                    and item['observed_at'] is None and 'report_ref' not in item and 'summary' not in item)
            observed, position = None, 0
        else:
            require(ref in reports and item['reason']=='reported')
            report, position = reports[ref]
            observed = report['observed_at']
            require(type(item['observed_at']) is int and item['observed_at']==observed
                    and result==report['result'] and ('summary' in item)==('summary' in report)
                    and canonical(item.get('summary')) == canonical(report.get('summary')))
        proof = (result,ref)
        if proof == previous:
            repeats += int(ref is not None)
        elif not incident and result=='pass':
            unlinked += 1
        else:
            kind = {'unknown':'assessment_gap','fail':'assessment_failed','pass':'assessment_passed'}[result]
            evidence = digest([tenant,run,control,asset,result,observed])
            event = dict(schema_version='1.0',uid=evidence,at=at,asset=asset,kind=kind,
                         control=control,reason=item['reason'],observed_at=observed,run=run,
                         principal=None,peer=None,version=None,advisory=None,remediates=None,
                         count=None,change=None,component=None)
            if ref is None:
                gaps += 1
            else:
                require(ref not in linked)
                linked.add(ref)
                event['report_ref'] = ref
            saved = db.execute('SELECT source,kind,received,body FROM event WHERE uid=?',(evidence,)).fetchone()
            require(saved and tuple(saved)==('assessment',kind,at,canonical(event)))
            require(position < consume('ingest',digest(['assessment',kind,event,at])))
            if incident is None:
                opening = canonical([evidence])
                incident = digest([title,[evidence]])
            else:
                body = canonical(dict(action='assessment',result=result,evidence=evidence))
                attachments.append(('scheduler',at,body))
        require((item['incident'],item['evidence']) == (incident,evidence))
        require(position < consume('assess',digest([run,at,items])))
        previous = proof
    require(count==row[1] and incident and next(receipts,None) is None)
    case = db.execute('SELECT title,asset,state,ids,verifier,ack FROM incident WHERE id=?',(incident,)).fetchone()
    require(case and tuple(case)==(title,asset,'open',opening,None,None))
    binding_row = db.execute('SELECT incident,verdict,last_evidence FROM control_case WHERE control=? AND asset=?',
                             (control,asset)).fetchone()
    require(binding_row and tuple(binding_row)==(incident,previous[0],evidence))
    reviews = db.execute('SELECT actor,at,body FROM review WHERE incident=? ORDER BY seq',(incident,))
    require([tuple(r) for r in reviews]==attachments)
    return dict(report_events=len(linked),gap_events=gaps,reused_reports=repeats,
                passes_before_case=unlinked,scheduler_updates=len(attachments))
