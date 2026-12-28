"""Measure a scheduled reread of one completed provider report across a local API restart."""
import json
import time

from cyberengine.store import digest, now, txn, verify
from scripts.lab import require, wait

CADENCE = 60


def restart(lab, api, report, case):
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
    lab.engine()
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
    return stopped, before, observed


def confirm(cfg, head, trial):
    """Independently match the observed generations to the stopped, signed tenant history."""
    stopped, before, observed = trial
    require(stopped == 'lifespan_complete' and before['enrollment'] == observed['enrollment']
            and before['generation'] + 1 == observed['generation']
            and before['last_run'] + CADENCE == before['due'] <= observed['last_run']
            and observed['last_run'] + CADENCE == observed['due']
            and before['expires'] == observed['expires'] > observed['last_run'],
            'inconsistent restart boundaries')
    with txn(cfg, 'harbor', False) as db:
        db.execute('PRAGMA query_only=ON')
        require(verify(db, cfg, 'harbor') == head, 'provider checkpoint changed')
        plan = db.execute('SELECT cadence,state,generation,expires FROM plan WHERE id=?',
                          (before['enrollment'],)).fetchone()
        require(plan and tuple(plan) == (CADENCE, 'revoked', observed['generation'], observed['expires']),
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
        for status in (before, observed):
            row = db.execute('SELECT id,started,results FROM assessment WHERE plan=? AND generation=?',
                             (before['enrollment'], status['generation'])).fetchone()
            require(row and row['started'] == status['last_run']
                    and json.loads(row['results']) == status['results'], 'assessment readback changed')
            ref = digest([row['id'], row['started'], status['results']])
            receipt, = db.execute("""SELECT seq FROM audit WHERE actor='scheduler'
                AND verb='assess' AND ref=?""", (ref,))
            positions.append(receipt['seq'])
        require(positions[0] < positions[1] and not db.execute("""SELECT 1 FROM audit
            WHERE seq>? AND seq<? AND verb IN ('assessment-command','assessment-plan','observation','assess')
            LIMIT 1""", positions).fetchone(), 'intervening command or new evidence')
        elapsed = observed['last_run'] - before['last_run']
        require(elapsed >= CADENCE and observed['results'] == before['results'],
                'early or changed assessment')
        return dict(shutdown=stopped, interval_seconds=CADENCE, elapsed_seconds=elapsed,
                    late_seconds=elapsed-CADENCE, generation=observed['generation'],
                    same_report=True, same_open_case=True, manual_run=False, new_observations=0)
