"""Optional producer-side matching of bounded, already exported gateway metadata."""
from functools import lru_cache
import argparse
import json
from pathlib import Path
import sqlite3
import sys
from typing import Annotated, Literal

from pydantic import Field
from cyberengine.store import digest, now
from cyberengine.types import Event, HashId, Small, Strict
from legacy.defense import unique_keys

RULES = Path(__file__).resolve().parents[1]/'ops/detections'


class Record(Strict):
    uid: HashId
    at: Small
    method: Literal['GET','HEAD','POST','PUT','DELETE','OPTIONS','PATCH'] = Field(alias='cs-method')
    agent: Annotated[str,Field(alias='cs-user-agent',max_length=512,pattern=r'^[ -~]*$')]


@lru_cache(maxsize=1)
def compile_rules():
    import yara_x
    from sigma.backends.sqlite import sqliteBackend
    from sigma.collection import SigmaCollection
    sigma = SigmaCollection.from_yaml((RULES/'gateway.yml').read_text())
    query, = sqliteBackend(table='observations').convert(sigma)
    return query, yara_x.compile((RULES/'gateway.yar').read_text())


def detect(raw,asset):
    if not raw or len(raw)>131072:
        raise ValueError('size')
    records = json.loads(raw,object_pairs_hook=unique_keys)
    if type(records) is not list or not 1<=len(records)<=200:
        raise ValueError('batch')
    items = [Record.model_validate(r) for r in records]
    stamp = now()
    if len({r.uid for r in items})!=len(items) or any(not stamp-604800<=r.at<=stamp for r in items):
        raise ValueError('duplicate or invalid observation time')
    query,rules = compile_rules()
    out = []
    db = sqlite3.connect(':memory:')
    try:
        db.execute('CREATE TABLE observations(seq INTEGER PRIMARY KEY, "cs-method" TEXT,"cs-user-agent" TEXT)')
        db.executemany('INSERT INTO observations VALUES(?,?,?)',[(i,r.method,r.agent) for i,r in enumerate(items)])
        db.execute('PRAGMA query_only=ON')
        for seq,_,agent in db.execute(query):
            if rules.scan(agent.encode('ascii')).matching_rules:
                row = items[seq]
                event = Event(schema_version='1.0',uid=digest(['gateway',asset,row.uid]),
                              at=row.at,asset=asset,kind='artex_signal')
                out.append(event.model_dump(exclude_none=True))
    finally:
        db.close()
    return dict(events=out)


if __name__=='__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--asset',required=True,choices=['web','app'])
    args = p.parse_args()
    try:
        result = detect(sys.stdin.buffer.read(131073),args.asset)
    except (ValueError,TypeError,RecursionError):
        raise SystemExit('Rejected gateway batch') from None
    print(json.dumps(result))
