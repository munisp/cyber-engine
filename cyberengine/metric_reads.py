"""Bounded, tenant-local groups of overlapping read requests. No snapshot cache."""
from collections import deque
from concurrent.futures import Future
from itertools import islice
from threading import Condition

from fastapi import HTTPException

from .engine import check, metrics, recheck_authority
from .store import audit, digest, now, txn, verify


class MetricReads:
    """Only the first waiting caller takes a group. Later arrivals await a new transaction."""
    limit = 16

    def __init__(self, cfg, tenant):
        self.cfg = cfg
        self.tenant = tenant
        self.waiting = deque()
        self.ready = Condition()

    def read(self, who, role, token, params, *, source=None):
        result = Future()
        with self.ready:
            self.waiting.append((result, who, role, token, params, source))
            self.ready.wait_for(lambda: result.done() or self.waiting[0][0] is result)
            if result.done():
                return result.result()
            group = list(islice(self.waiting, self.limit))
        try:
            replies = self._read(group)
        except Exception:
            # Never publish a response for an uncommitted or inconsistent group.
            replies = [HTTPException(503, 'operation unavailable') for _ in group]
        with self.ready:
            for reply in replies:
                target = self.waiting.popleft()[0]
                if isinstance(reply, HTTPException):
                    target.set_exception(reply)
                else:
                    target.set_result(reply)
            self.ready.notify_all()
        return result.result()

    def _read(self, group):
        cfg, t = self.cfg, self.tenant
        scope = cfg['tenants'][t]
        answers = [None] * len(group)
        active = list(range(len(group)))

        def filter_callers(stamp):
            keep = []
            for i in active:
                _, who, role, token, _, source = group[i]
                try:
                    check(token['tenant'] == t and token['exp'] > stamp, 401)
                    recheck_authority(scope, who, role, source, token, stamp)
                except HTTPException as exc:
                    answers[i] = exc
                else:
                    keep.append(i)
            return keep

        with txn(cfg, t) as db:
            # BEGIN IMMEDIATE holds the tenant writer lock through commit.
            # No logout can interleave with this snapshot.
            active = filter_callers(now())
            for i in active.copy():
                token = group[i][3]
                if db.execute('SELECT 1 FROM revoked WHERE jti=?', (token['jti'],)).fetchone():
                    answers[i] = HTTPException(401, 'unauthorized')
                    active.remove(i)
            if not active:
                return answers
            verify(db, cfg, t)
            data = metrics(db)
            active = filter_callers(now())
            refs = {i: digest([group[i][4], None, data]) for i in active}
            while active:
                # Tags form a chain. If one permission lapses, rebuild the
                # entire provisional suffix without that caller. Every retry
                # removes at least one request, bounded by the group limit.
                db.execute('SAVEPOINT metric_receipts')
                for i in active:
                    tag = audit(db, cfg, t, group[i][1], 'metrics', refs[i])
                    answers[i] = dict(tenant=t, data=data, audit_tag=tag)
                survivors = filter_callers(now())
                if len(survivors) == len(active):
                    # The outer commit also releases this savepoint.
                    break
                db.execute('ROLLBACK TO metric_receipts')
                db.execute('RELEASE metric_receipts')
                active = survivors
        return answers
