"""Measure a scheduled reread of one completed provider report across a local API restart."""
import json
import re
import secrets
import time

from cyberengine import checkpoints
from cyberengine.store import canonical, digest, load, now, txn, verify
from legacy.defense import unique_keys
from scripts.case_history import open_case_history
from scripts.lab import require, wait
from scripts.grant_history import PLAN_ACTIONS, owner_withdrawal

CADENCE = 60
HOLD_SECONDS = 3


def stopped_checkpoint(cfg, before, key):
    """Read the persisted plan without asking the scheduler to run."""
    receipt = checkpoints.seal(cfg, 'harbor', key)
    with txn(cfg, 'harbor', False) as db:
        db.execute('PRAGMA query_only=ON')
        require(verify(db, cfg, 'harbor') == receipt['body']['head'], 'checkpoint moved')
        plan = db.execute('SELECT state,generation,due,expires,cadence FROM plan WHERE id=?',
                          (before['enrollment'],)).fetchone()
        require(plan and tuple(plan) == ('active', before['generation'], before['due'],
                                         before['expires'], CADENCE), 'persisted deadline changed')
    return receipt, digest(receipt)


def continuation(lab, previous):
    """Advance the original queue proofs without re-baselining either tenant."""
    proofs, continuity = lab.checkpoints(previous)
    require(continuity == dict(harbor='reviewer_signed', summit='unchanged'),
            'unexpected provider checkpoint history')
    return proofs, continuity


def read_status(client, base, token):
    """Record the actual analyst reply with a request-specific audit reference."""
    request = secrets.token_hex(16)
    response = client.get(base + '/v1/harbor/assessment-status', params={'id': request},
                          headers={'Authorization': 'Bearer ' + token})
    require(response.status_code == 200, 'provider status unavailable')
    envelope = json.loads(response.content, object_pairs_hook=unique_keys)
    require(type(envelope) is dict and set(envelope) == {'tenant', 'data', 'audit_tag'}
            and envelope['tenant'] == 'harbor' and type(envelope['data']) is dict
            and '_read' not in envelope['data'], 'wrong provider response')
    data = envelope['data']
    proof = dict(request=request, tag=envelope['audit_tag'], worker=data['worker'])
    return data | {'_read': proof}


def reconstruct(status, bindings, proof):
    """Complete a stored evaluation using only the recorded worker clock and read ID."""
    require(type(proof) is dict and set(proof) == {'request', 'tag', 'worker'}
            and type(proof['request']) is str and re.fullmatch('[a-f0-9]{32}', proof['request'])
            and type(proof['tag']) is str and re.fullmatch('[a-f0-9]{64}', proof['tag']),
            'invalid status receipt')
    worker = proof['worker']
    require(worker is None or (type(worker) is dict and set(worker) == {'checked', 'retry_after'}
            and type(worker['checked']) is int and worker['checked'] > 0
            and worker['retry_after'] is None), 'unconfirmed scheduler health')
    return status | dict(bindings=bindings, pending_bindings=0, pending_adverse=0,
                         worker=worker, _read=proof)


def withdrawn(last, proof):
    # The API must remove positive evidence after authority ends. Preserve the
    # underlying recorded result for historical review.
    results = []
    for item in last['results']:
        if item['result'] == 'pass':
            item = {k:v for k,v in item.items() if k not in ('report_ref','signal_ref','summary')}
            item.update(result='unknown', reason='revoked', evidence=None)
        results.append(item)
    return reconstruct(last | dict(state='revoked', due=None, results=results), last['bindings'], proof)


def intervened(db, left, right, allowed=None):
    """Only a matched final withdrawal may interrupt the last read interval."""
    return db.execute("""SELECT 1 FROM audit WHERE seq>? AND seq<? AND seq IS NOT ?
        AND verb IN ('observation','assess',?,?,?,?) LIMIT 1""",
        (left, right, allowed, *PLAN_ACTIONS)).fetchone()


def match_reads(db, active, revoked, positions, cutoff, bindings, terminal_at):
    """Match requests to the original analyst, generation and withdrawal in audit order."""
    enrollment = active[0]['enrollment']
    stop = owner_withdrawal(db, 'harbor', enrollment)
    require(canonical(revoked) == canonical(withdrawn(active[-1], revoked['_read'])),
            'unexpected withdrawn response')
    seen = set()
    reads = []
    stamps = []
    for status in (*active, revoked):
        proof = status['_read']
        require(canonical(reconstruct(status, bindings, proof)) == canonical(status)
                and proof['request'] not in seen, 'inconsistent status read')
        seen.add(proof['request'])
        data = {k:v for k,v in status.items() if k != '_read'}
        expected = digest([{'id': proof['request']}, None, data])
        rows = db.execute("""SELECT seq,at FROM audit WHERE actor='harbor-analyst'
                          AND verb='assessment-status' AND tag=? AND ref=?""",
                          (proof['tag'], expected)).fetchall()
        require(len(rows) == 1, 'unmatched analyst receipt')
        reads.append(rows[0]['seq'])
        stamp = rows[0]['at']
        require(proof['worker'] is None or proof['worker']['checked'] <= stamp,
                'worker check after analyst receipt')
        stamps.append(stamp)
    require(positions[0] < reads[0] <= cutoff['seq'] < positions[1] < reads[1]
            < positions[2] < reads[2] < stop < reads[3], 'status outside scheduled interval')
    require(not intervened(db, positions[2], reads[3], stop), 'intervening enrollment change')
    # Sequence proves ordering even within a second. The independently
    # recorded times must also fit the generation and stopped checkpoints.
    ages = []
    for state, seq, stamp in zip(active, positions, stamps[:3], strict=True):
        issued, = db.execute('SELECT at FROM audit WHERE seq=?', (seq,)).fetchone()
        require(state['last_run'] <= issued <= stamp < min(state['due'], state['expires']),
                'analyst receipt outside generation')
        ages.append(stamp - state['last_run'])
    withdrawn_at, = db.execute('SELECT at FROM audit WHERE seq=?', (stop,)).fetchone()
    require(stamps[0] <= cutoff['at'] and stamps[2] <= withdrawn_at <= stamps[3] <= terminal_at,
            'analyst receipt outside checkpoint history')
    return len(reads), ages


def restart(lab, api, report, case, witness, previous, read):
    """Use the persisted deadline. Do not submit another report or request a run."""
    before = read()
    due = before['due']
    require(before['state'] == 'active' and before['enrollment'] == report['enrollment']
            and before['last_run'] + CADENCE == due and now() < due < before['expires'],
            'no active scheduled deadline')
    item, = before['results']
    require(item.get('report_ref') == digest(report) and item['reason'] == 'reported'
            and item['result'] == report['result'] and item['incident'] == case['id']
            and item['evidence'] and case['state'] == 'open', 'unbound prior evaluation')
    stopped = lab.stop('engine')
    cfg = load(lab.path)
    prior = stopped_checkpoint(cfg, before, witness)
    require(prior[0]['body']['at'] < due, 'shutdown missed deadline')
    proofs, continuity = continuation(lab, previous)
    stale = lab.reject_restart(previous)
    incomplete = lab.reject_restart([proof for proof in proofs if proof[0] == 'harbor'])
    reviewer = lab.reject_changed_reviewer(proofs)
    time.sleep(max(0, due + HOLD_SECONDS - now()))
    overdue = stopped_checkpoint(cfg, before, witness)
    require(due + HOLD_SECONDS <= overdue[0]['body']['at'] < before['expires']
            and prior[0]['body']['head'] == overdue[0]['body']['head'], 'offline evidence changed')
    match = checkpoints.confirm_restart(load(lab.path), proofs, 'harbor', overdue[0],
                                        witness.public_key(), overdue[1])
    checked = lab.engine(proofs)
    require(checked == match['checkpoint_tenants'] == 2, 'incomplete deadline recovery')
    recovered = next_run(api, before, case, read)
    following = next_run(api, recovered, case, read)
    guard = dict(checkpoint_tenants=checked, continuity=continuity, stale_exit=stale,
                 missing_peer_exit=incomplete, reviewer_exit=reviewer, matched_deadline=True)
    api('owner', 'assessment-command', dict(enrollment=before['enrollment'], command='revoke'))
    revoked = read()
    require(revoked['state'] == 'revoked' and revoked['due'] is None, 'withdrawal not visible')
    return (stopped, before, recovered, following, revoked, prior, overdue), proofs, guard


def next_run(api, before, case, read):
    due = before['due']
    # Avoid filling the audit history with polls while waiting on the real clock.
    time.sleep(max(0, due - now() - 1))
    observed = {}

    def advanced():
        status = read()
        require(status['state'] == 'active' and status['enrollment'] == before['enrollment']
                and status['expires'] == before['expires'], 'assessment authority changed')
        if status['generation'] == before['generation']:
            require(status['due'] == due, 'schedule moved')
            return False
        require(status['generation'] == before['generation'] + 1
                and due <= status['last_run'] < before['expires']
                and status['due'] == status['last_run'] + CADENCE
                and status['results'] == before['results'], 'scheduled evidence changed')
        observed.update(status)
        return True

    wait(advanced, 'post-restart provider assessment', 30)
    require(api('analyst', 'cases') == [case], 'scheduled reread changed review')
    return observed


def confirm(cfg, head, trial, witness, *, terminal_at):
    """Independently match the observed generations to the stopped, signed tenant history."""
    stopped, before, recovered, following, revoked, prior, overdue = trial
    require(stopped == 'lifespan_complete', 'incomplete shutdown')
    for status in (before, recovered, following):
        require(status['state'] == 'active' and status['enrollment'] == before['enrollment']
                and status['expires'] == before['expires'] and status['last_run'] < before['expires']
                and all(type(status[k]) is int for k in ('generation', 'last_run', 'due', 'expires'))
                and status['due'] == status['last_run'] + CADENCE
                and canonical(status['results']) == canonical(before['results']),
                'inconsistent restart boundaries')
    for earlier, later in ((before, recovered), (recovered, following)):
        require(later['generation'] == earlier['generation'] + 1
                and later['last_run'] >= earlier['due'], 'early or skipped assessment')
    for packet, pin in (prior, overdue):
        checkpoints.confirm(cfg, 'harbor', packet, witness, pin)
    start, end = prior[0]['body'], overdue[0]['body']
    due = before['due']
    require(start['head'] == end['head'] and start['seq'] == end['seq']
            and before['last_run'] <= start['at'] < due
            and due + HOLD_SECONDS <= end['at'] <= recovered['last_run'],
            'unproven offline interval')
    with txn(cfg, 'harbor', False) as db:
        db.execute('PRAGMA query_only=ON')
        require(verify(db, cfg, 'harbor') == head, 'provider checkpoint changed')
        plan = db.execute('SELECT cadence,state,generation,expires,targets FROM plan WHERE id=?',
                          (before['enrollment'],)).fetchone()
        require(plan and tuple(plan)[:4] == (CADENCE, 'revoked', following['generation'], following['expires']),
                'incomplete terminal assessment history')
        item, = before['results']
        report, = db.execute('SELECT body FROM report_history WHERE plan=?', (before['enrollment'],))
        original = json.loads(report['body'])
        require(item.get('report_ref') == digest(original) and item['reason'] == 'reported'
                and all(item[k] == original[k] for k in ('control', 'asset', 'observed_at', 'result'))
                and item['incident'] and item['evidence']
                and db.execute("SELECT 1 FROM incident WHERE id=? AND state='open'",
                               (item['incident'],)).fetchone(), 'unmatched provider case')
        positions = []
        for status in (before, recovered, following):
            row = db.execute('SELECT id,started,results FROM assessment WHERE plan=? AND generation=?',
                             (before['enrollment'], status['generation'])).fetchone()
            require(row and row['started'] == status['last_run']
                    and json.loads(row['results']) == status['results'], 'assessment readback changed')
            ref = digest([row['id'], row['started'], status['results']])
            receipt, = db.execute("""SELECT seq FROM audit WHERE actor='scheduler'
                AND verb='assess' AND ref=?""", (ref,))
            positions.append(receipt['seq'])
        require(positions[0] <= start['seq'] < positions[1] < positions[2],
                'checkpoint outside scheduler receipts')
        for left, right in zip(positions, positions[1:]):
            require(not intervened(db, left, right), 'intervening command or new evidence')
        count, ages = match_reads(db, (before, recovered, following), revoked, positions,
                                  start, json.loads(plan['targets']), terminal_at)
        binding = ('harbor', before['enrollment'], item['control'], item['asset'])
        linkage = open_case_history(db, binding)
        elapsed = recovered['last_run'] - before['last_run']
        return dict(case_history=linkage, shutdown=stopped, interval_seconds=CADENCE, elapsed_seconds=elapsed,
                    late_seconds=elapsed-CADENCE, generation=following['generation'],
                    before_due_seconds=due-start['at'], offline_past_due_seconds=end['at']-due,
                    recovery_seconds=recovered['last_run']-end['at'],
                    following_seconds=following['last_run']-recovered['last_run'],
                    verified_stopped_checkpoints=2, same_report=True, same_open_case=True,
                    manual_run=False, new_observations=0, matched_status_reads=count,
                    active_read_lag_seconds=ages)
