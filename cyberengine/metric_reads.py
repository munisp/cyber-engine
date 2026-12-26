"""Bounded, tenant-local groups of overlapping read requests. No snapshot cache."""
from collections import deque
from concurrent.futures import Future
from itertools import islice
from threading import Condition

from fastapi import HTTPException

from .engine import check, metrics
from .store import audit, digest, now, txn, verify


class MetricReads:
    """Only the first waiting caller takes a group. Later arrivals await a new transaction."""
    limit = 16

    def __init__(self, cfg, tenant):
        self.cfg = cfg
        self.tenant = tenant
        self.waiting = deque()
        self.ready = Condition()

    def read(self, who, role, token, params):
        result = Future()
        with self.ready:
            self.waiting.append((result, who, role, token, params))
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
        answers = []
        with txn(cfg, t) as db:
            verify(db, cfg, t)
            data = metrics(db)
            for _, who, role, token, params in group:
                try:
                    # Authentication and rate limits apply before queuing. Recheck
                    # time-sensitive authority and logout in this exact snapshot.
                    stamp = now()
                    check(token['tenant'] == t and token['exp'] > stamp, 401)
                    member = cfg['tenants'][t]['access'].get(who, {})
                    check(member.get('role') == role and member.get('until', 0) > stamp, 403)
                    check(not db.execute('SELECT 1 FROM revoked WHERE jti=?',
                                         (token['jti'],)).fetchone(), 401)
                except HTTPException as exc:
                    answers.append(exc)
                    continue
                tag = audit(db, cfg, t, who, 'metrics', digest([params, None, data]))
                answers.append(dict(tenant=t, data=data, audit_tag=tag))
        return answers
