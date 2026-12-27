"""Offline custodian check of one stopped synthetic relay against its local tenant ledger."""
import json

from cyberengine.store import digest,txn,verify
from cyberengine.types import Observation
from scripts.signed_queue import GENESIS,POLICIES,SUPPORTED,check,review_journal


def reconcile(cfg,binding,public,state,expected_count,expected_head):
    """Compare metadata only. Supply producer count and last signed-file hash independently."""
    tenant,plan,control,asset=binding
    check(control in SUPPORTED and asset in POLICIES[control]['assets'])
    check(type(expected_count) is int and expected_count>0 and len(public)==32)
    scope=digest([binding,public.hex(),POLICIES[control]])
    with review_journal(state) as journal:
        records=journal.execute('SELECT * FROM delivery ORDER BY seq')
        return validate(cfg,binding,scope,records,expected_count,expected_head)


def validate(cfg,binding,scope,records,expected_count,expected_head,*,pending=False,anchor=None,ledger_head=None,provenance=None):
    """Verify one consistent ledger snapshot for either a journal or an offline recovery."""
    tenant,plan,control,asset=binding
    previous=GENESIS
    stamp=-1
    count=0
    if provenance is not None:
        entries=[]
    with txn(cfg,tenant,False) as db:
        head=verify(db,cfg,tenant)
        if ledger_head is not None:
            check(type(ledger_head) is str and head==ledger_head)
        if pending:
            target=db.execute('SELECT targets FROM plan WHERE id=?',(plan,)).fetchone()
            check(target and [control,asset] in json.loads(target[0]))
            if anchor is None:
                anchor=head
            check(type(anchor) is str)
            point=db.execute('SELECT seq FROM audit WHERE tag=?',(anchor,)).fetchone()
            check(point is not None)
            witness=None
        # Resolve original acceptance and exact journal receipts in one ordered
        # audit scan. Duplicate acknowledgements cannot replace first acceptance.
        originals=set()
        required={}
        tail_refs=()
        total=db.execute('''SELECT count(*) FROM report_history
            WHERE plan=? AND control=? AND asset=?''',(plan,control,asset)).fetchone()[0]
        check(total==expected_count or (pending and total==expected_count-1))
        for row in records:
            seq,owner,parent,fingerprint,observation,observed,tag,duplicate=row
            if provenance is not None:
                entries.append([fingerprint,observation,observed,tag,duplicate])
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
            model=Observation.model_validate(data).model_dump()
            accepted,replay=[digest([{},model,dict(accepted=not dup,duplicate=dup)])
                             for dup in (False,True)]
            originals.add(accepted)
            if tail:
                tail_refs=(accepted,replay)
            else:
                check(tag not in required)
                required[tag]=(replay if duplicate else accepted,accepted)
        waiting=originals.copy()
        for seq,tag,ref in db.execute("""SELECT seq,tag,ref FROM audit
                                       WHERE verb='assessment-report' ORDER BY seq"""):
            if ref in originals:
                check(ref in waiting)
                waiting.remove(ref)
            if tag in required:
                expected,original=required.pop(tag)
                check(expected==ref and original not in waiting)
                if pending:
                    check(seq<=point[0])
            if ref in tail_refs:
                check(seq<=point[0] and tail_refs[0] not in waiting)
                witness=tag
        check(not waiting and not required)
        if provenance is not None:
            from scripts.grant_history import match_ledger
            public,grants=provenance
            grant_summary=match_ledger(db,cfg,binding,public,*grants,entries,
                                       reserved=pending and witness is None,
                                       through=point[0] if pending else None)
    check(count==expected_count and previous==expected_head)
    if pending:
        mark=dict(anchor=anchor,server_receipt=witness,
                  status='committed' if witness else 'reserved')
        if provenance is not None:
            mark['grant_history']=grant_summary
        return mark
    return grant_summary if provenance is not None else count
