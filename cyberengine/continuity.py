"""Exercise application recovery independently of the security case store."""
from pathlib import Path
import sqlite3, time, os, collections, json
from .store import digest

def reconcile(root, scope):
    root = Path(root)
    root.mkdir(mode=0o700)
    payments = [('s1', 'USD', 2410), ('s2', 'STN', 990), ('s3', 'USD', 70)]
    control = {'USD': (2, 2480), 'STN': (1, 990)}
    src = sqlite3.connect(root / 'source.db')
    src.executescript('CREATE TABLE ledger(id TEXT PRIMARY KEY, ccy TEXT, amount INTEGER);CREATE TABLE appt(id TEXT PRIMARY KEY,slot INTEGER);INSERT INTO appt VALUES("synthetic",1100);')
    src.executemany('INSERT INTO ledger VALUES(?,?,?)', payments)
    src.commit()
    point = sqlite3.connect(root / 'backup.db')
    src.backup(point)
    src.close()
    start = time.perf_counter()
    db = sqlite3.connect(root / 'restore.db')
    point.backup(db)
    point.close()
    db.execute('INSERT OR IGNORE INTO ledger VALUES(?,?,?)', payments[0])
    db.commit()
    totals = {a: (b, c) for a, b, c in db.execute('SELECT ccy,count(*),sum(amount) FROM ledger GROUP BY ccy')}
    equal = totals == control and db.execute('SELECT * FROM ledger ORDER BY id').fetchall() == payments
    slot = db.execute('SELECT slot FROM appt WHERE id="synthetic"').fetchone()[0]
    db.set_authorizer(lambda action, table, *rest: sqlite3.SQLITE_DENY if action == sqlite3.SQLITE_READ and table == 'appt' else sqlite3.SQLITE_OK)
    denied = False
    try:
        db.execute('SELECT * FROM appt').fetchall()
    except sqlite3.DatabaseError:
        denied = True
    db.close()
    seconds = time.perf_counter() - start
    if not (equal and denied and (slot == 1100) and (seconds <= scope['rto_seconds'])):
        raise ValueError('recovery target failed')
    return dict(restore_seconds=round(seconds, 6), lost_committed_rows=0,
        totals=totals, replay_idempotent=True, appointment_reconciled=True,
        unauthorized_read_denied=denied, scope='synthetic only', customer_signoff='pending')
