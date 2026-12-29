"""Measure a scheduled reread of one completed provider report across a local API restart."""
import json
import time

from cyberengine import checkpoints
from cyberengine.store import canonical, digest, load, now, txn, verify
from scripts.lab import require, wait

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


def restart(lab, api, report, case, witness, previous):
    """Use the persisted deadline. Do not submit another report or request a run."""
    before = api('analyst', 'assessment-status')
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
    recovered = next_run(api, before, case)
    following = next_run(api, recovered, case)
    guard = dict(checkpoint_tenants=checked, continuity=continuity, stale_exit=stale,
                 missing_peer_exit=incomplete, reviewer_exit=reviewer, matched_deadline=True)
    return (stopped, before, recovered, following, prior, overdue), proofs, guard


def next_run(api, before, case):
    due = before['due']
    # Avoid filling the audit history with polls while waiting on the real clock.
    time.sleep(max(0, due - now() - 1))
    observed = {}

    def advanced():
        status = api('analyst', 'assessment-status')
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


def confirm(cfg, head, trial, witness):
    """Independently match the observed generations to the stopped, signed tenant history."""
    stopped, before, recovered, following, prior, overdue = trial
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
        plan = db.execute('SELECT cadence,state,generation,expires FROM plan WHERE id=?',
                          (before['enrollment'],)).fetchone()
        require(plan and tuple(plan) == (CADENCE, 'revoked', following['generation'], following['expires']),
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
            require(not db.execute("""SELECT 1 FROM audit WHERE seq>? AND seq<?
                AND verb IN ('assessment-command','assessment-plan','observation','assess')
                LIMIT 1""", (left, right)).fetchone(), 'intervening command or new evidence')
        elapsed = recovered['last_run'] - before['last_run']
        return dict(shutdown=stopped, interval_seconds=CADENCE, elapsed_seconds=elapsed,
                    late_seconds=elapsed-CADENCE, generation=following['generation'],
                    before_due_seconds=due-start['at'], offline_past_due_seconds=end['at']-due,
                    recovery_seconds=recovered['last_run']-end['at'],
                    following_seconds=following['last_run']-recovered['last_run'],
                    verified_stopped_checkpoints=2, same_report=True, same_open_case=True,
                    manual_run=False, new_observations=0)
