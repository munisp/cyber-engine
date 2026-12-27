"""Check local poll freshness against a separately retained latest receipt."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3

from cyberengine.catalog import SOURCES
from cyberengine.store import digest, now

STATES = ('healthy', 'maintenance', 'alarm', 'unavailable')


def location(folder, tenant, source):
    if source not in SOURCES or not re.fullmatch('[a-z][a-z0-9-]{1,39}', tenant):
        raise ValueError('invalid observation binding')
    meta = folder.stat()
    if folder.is_symlink() or meta.st_uid != os.geteuid() or meta.st_mode & 0o077:
        raise PermissionError('private monitor directory required')
    path = folder / 'health.db'
    if path.is_symlink() or (path.exists() and
            (not path.is_file() or path.stat().st_nlink != 1 or
             path.stat().st_uid != os.geteuid() or path.stat().st_mode & 0o077)):
        raise PermissionError('invalid local journal')
    return path


def check_pin(pin):
    if not isinstance(pin, str) or not re.fullmatch('[a-f0-9]{64}', pin):
        raise ValueError('latest poll receipt required')


def history(db, tenant, source):
    head = digest(['monitor-transitions-v1', tenant, source])
    count, state, at = 0, None, 0
    for row in db.execute('SELECT seq,tenant,source,state,at FROM journal ORDER BY seq'):
        if row[1:3] != (tenant, source):
            raise PermissionError('monitor scope mismatch')
        if (row[0] != count + 1 or row[3] not in STATES or row[3] == state or
                type(row[4]) is not int or row[4] < at or row[4] <= 0):
            raise ValueError('invalid monitor history')
        count, state, at = row[0], row[3], row[4]
        head = digest([head, row])
    return head, count, state, at


def receipt(head, pulse):
    return digest(['monitor-poll-v1', head, pulse])


def checked(db, tenant, source, expected):
    head, seq, state, at = history(db, tenant, source)
    check_pin(expected)
    pulse, = db.execute('SELECT epoch,polls,last_poll,max_gap,previous FROM pulse')
    epoch, polls, last, gap, previous = pulse
    check_pin(epoch)
    check_pin(previous)
    if (not seq or any(type(x) is not int for x in (polls, last, gap))
            or polls < seq or last < at or gap < 0 or last > now()
            or receipt(head, pulse) != expected):
        raise ValueError('monitor checkpoint mismatch')
    return head, seq, state, epoch, polls, last, gap


def record(folder, tenant, source, state, *, expected=None):
    """Start once in an empty directory. Every continuation requires its prior pin."""
    if state not in STATES:
        raise ValueError('invalid observation')
    path = location(folder, tenant, source)
    if expected is None:
        if path.exists():
            raise PermissionError('resume requires a separately retained pin')
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    else:
        check_pin(expected)
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=rw', uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA synchronous=FULL')
        db.execute('BEGIN IMMEDIATE')
        if expected is None:
            db.execute('CREATE TABLE journal(seq INTEGER PRIMARY KEY,tenant TEXT,source TEXT,state TEXT,at INTEGER)')
            db.execute('CREATE TABLE pulse(epoch TEXT,polls INTEGER,last_poll INTEGER,max_gap INTEGER,previous TEXT)')
            head, seq, prior, _ = history(db, tenant, source)
            epoch, polls, last, gap = secrets.token_hex(32), 0, 0, 0
        else:
            head, seq, prior, epoch, polls, last, gap = checked(db, tenant, source, expected)
        stamp = now()
        if stamp <= 0 or stamp < last:
            raise ValueError('monitor clock moved backwards')
        changed = prior != state
        if changed:
            seq += 1
            row = (seq, tenant, source, state, stamp)
            db.execute('INSERT INTO journal VALUES(?,?,?,?,?)', row)
            head = digest([head, row])
        pulse = (epoch, polls+1, stamp, max(gap, stamp-last) if polls else 0, expected or epoch)
        db.execute('DELETE FROM pulse')
        db.execute('INSERT INTO pulse VALUES(?,?,?,?,?)', pulse)
        pin = receipt(head, pulse)
        checked(db, tenant, source, pin)
        db.commit()
        return dict(state=state, changed=changed, sequence=seq, polls=polls+1, pin=pin)


def review(folder, tenant, source, expected, max_age):
    if type(max_age) is not int or not 1 <= max_age <= 3600:
        raise ValueError('invalid poll budget')
    check_pin(expected)
    path = location(folder, tenant, source)
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro', uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN')
        _, seq, state, _, polls, last, gap = checked(db, tenant, source, expected)
        age = now() - last
        if age < 0:
            raise ValueError('monitor clock moved backwards')
        stale = age > max_age
        return dict(monitor='stale' if stale else 'current',
                    last_observation='unknown' if stale else state,
                    polls=polls, transitions=seq, age_seconds=age,
                    max_gap_seconds=gap, previous_gap=gap > max_age)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('tenant')
    parser.add_argument('source', choices=SOURCES)
    parser.add_argument('--pin', required=True)
    parser.add_argument('--max-age', type=int, required=True)
    args = parser.parse_args()
    try:
        result = review(args.folder, args.tenant, args.source, args.pin, args.max_age)
    except (ValueError, OSError, sqlite3.Error):
        result = dict(monitor='unverified', last_observation='unknown')
    print(json.dumps(result))
    if result['monitor'] != 'current':
        return 3
    return STATES.index(result['last_observation'])


if __name__ == '__main__':
    raise SystemExit(main())
