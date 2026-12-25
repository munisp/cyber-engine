"""Offline custodian check of one stopped synthetic relay against its local tenant ledger."""
from contextlib import closing
import json
import os
import sqlite3

from cyberengine.store import digest,txn,verify
from cyberengine.types import Observation
from scripts.signed_queue import GENESIS,POLICIES,SUPPORTED,check,private


def reconcile(cfg,binding,public,state,expected_count,expected_head):
    """Compare metadata only. Supply producer count and last signed-file hash independently."""
    tenant,plan,control,asset=binding
    check(control in SUPPORTED and asset in POLICIES[control]['assets'])
    check(type(expected_count) is int and expected_count>0 and len(public)==32)
    scope=digest([binding,public.hex(),POLICIES[control]])
    private(state)
    path=state/'delivery.sqlite'
    check(path.is_file() and not path.is_symlink() and path.stat().st_nlink==1)
    meta=path.stat()
    check(meta.st_uid==os.geteuid() and not meta.st_mode & 0o077)
    with closing(sqlite3.connect(path.absolute().as_uri()+'?mode=ro',uri=True)) as journal:
        records=journal.execute('SELECT * FROM delivery ORDER BY seq')
        return validate(cfg,binding,scope,records,expected_count,expected_head)


def validate(cfg,binding,scope,records,expected_count,expected_head,*,pending=False,anchor=None):
    """Verify one consistent ledger snapshot for either a journal or an offline recovery."""
    tenant,plan,control,asset=binding
    previous=GENESIS
    stamp=-1
    count=0
    with txn(cfg,tenant,False) as db:
        head=verify(db,cfg,tenant)
        if pending:
            target=db.execute('SELECT targets FROM plan WHERE id=?',(plan,)).fetchone()
            check(target and [control,asset] in json.loads(target[0]))
            if anchor is not None:
                check(type(anchor) is str and db.execute(
                    'SELECT 1 FROM audit WHERE tag=?',(anchor,)).fetchone())
            else:
                anchor=head
            witness=None
        total=db.execute('''SELECT count(*) FROM report_history
            WHERE plan=? AND control=? AND asset=?''',(plan,control,asset)).fetchone()[0]
        check(total==expected_count or (pending and total==expected_count-1))
        for row in records:
            seq,owner,parent,fingerprint,observation,observed,tag,duplicate=row
            count+=1
            check(seq==count and owner==scope and parent==previous and observed>stamp)
            previous,stamp=fingerprint,observed
            tail=pending and count==expected_count
            if tail:
                check(tag is None and duplicate is None)
                if total<count:
                    continue
            else:
                check(tag and duplicate in (0,1))
            stored=db.execute('''SELECT body FROM report_history
                WHERE plan=? AND control=? AND asset=? AND observed=?''',
                (plan,control,asset,observed)).fetchone()
            check(stored is not None)
            data=json.loads(stored[0])
            check(observation==digest(data))
            if tail:
                # Record the last server-side acknowledgement as evidence only.
                # Never insert a synthetic receipt in the worker journal.
                model=Observation.model_validate(data).model_dump()
                refs=[digest([{},model,dict(accepted=not dup,duplicate=dup)]) for dup in (False,True)]
                latest=db.execute('''SELECT tag FROM audit WHERE verb='assessment-report'
                    AND ref IN (?,?) ORDER BY seq DESC LIMIT 1''',refs).fetchone()
                check(latest and db.execute('''SELECT count(*) FROM audit WHERE verb='assessment-report'
                    AND ref=?''',(refs[0],)).fetchone()[0]==1)
                witness=latest[0]
                continue
            receipt=dict(accepted=not duplicate,duplicate=bool(duplicate))
            ref=digest([{},Observation.model_validate(data).model_dump(),receipt])
            matches=db.execute("""SELECT count(*) FROM audit WHERE tag=? AND ref=?
                AND verb='assessment-report'""",(tag,ref)).fetchone()[0]
            check(matches==1)
    check(count==expected_count and previous==expected_head)
    if pending:
        return dict(anchor=anchor,server_receipt=witness,
                    status='committed' if witness else 'reserved')
    return count
