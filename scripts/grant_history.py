"""Bind local provider authorization receipts to completed, signed queue packets."""
import json
import re

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cyberengine import assessment
from cyberengine.checkpoints import binding as tenant_scope
from cyberengine.store import digest, now, txn, verify
from scripts import queue_custody as custody
from scripts.signed_queue import GENESIS, POLICIES, check, verified_packet

PURPOSE = 'cyber-engine/provider-grants/v1'
FIELDS = {'tenant_scope','scope','sequence','packet','observation','deadline','issued','tags'}
MAX_GRANTS = 6600
# API and browser share one tenant database. A command from either surface
# ends a continuous grant window, including a pause and resume in one second.
PLAN_ACTIONS = ('assessment-plan', 'assessment-command',
                'desk.assessment-plan', 'desk.assessment-command')


class GrantMismatch(ValueError):
    """A signed statement disagrees with the authenticated ledger."""


def _require(value):
    if not value:
        raise GrantMismatch('provider grant history mismatch')


def owner_withdrawal(db, tenant, enrollment):
    """Match exactly one receipt in the verified ledger using its original wire format."""
    command = dict(enrollment=enrollment, command='revoke')
    result = dict(state='revoked')
    rows = db.execute("""SELECT seq,actor FROM audit WHERE
        (verb='assessment-command' AND ref=?) OR
        (verb='desk.assessment-command' AND ref=?) LIMIT 2""",
        (digest([{},command,result]), digest([command,result]))).fetchall()
    _require(len(rows)==1 and rows[0][1]==tenant+'-owner')
    return rows[0][0]


def _ledger(db, cfg, binding):
    tenant, enrollment, control, asset = binding
    source = POLICIES[control]['source']
    actor = tenant+'-'+source
    account = cfg['tenants'][tenant]['access'][actor]
    plan = db.execute('SELECT * FROM plan WHERE id=?',(enrollment,)).fetchone()
    _require(plan and assessment.targets(plan)==[[control,asset]] and
             account['role']=='collector' and account['source']==source)
    # Sequence, epoch and ordinal distinguish changes within a single clock second.
    grants, observations = {}, {}
    epoch = 0
    for seq, at, who, verb, ref, tag in db.execute(
            """SELECT seq,at,actor,verb,ref,tag FROM audit
               WHERE verb IN ('assessment-grant','observation',?,?,?,?)
               ORDER BY seq""", PLAN_ACTIONS):
        if verb in PLAN_ACTIONS:
            epoch += 1
        elif who==actor:
            if verb=='assessment-grant':
                grants[tag]=(seq, at, ref, epoch, len(grants))
            else:
                observations[tag]=(seq, at, ref, epoch)
    return plan, account, grants, observations, epoch


def _window(binding, body, ledger, after):
    plan, account, grants, _, _ = ledger
    tags, end, issued = body['tags'], body['deadline'], body['issued']
    _require(type(tags) is list and 3<=len(tags)<=MAX_GRANTS and
             type(end) is int and type(issued) is int and
             plan['started']<=issued<end<=min(plan['expires'],account['until']))
    expected = digest([{},None,dict(enrollment=binding[1],bindings=[list(binding[2:])],expires=end)])
    prior_at = plan['started']
    prior_index = epoch = None
    for tag in tags:
        _require(type(tag) is str and tag in grants)
        seq, stamp, ref, current, index = grants[tag]
        _require(seq>after and ref==expected and prior_at<=stamp<=issued)
        if prior_index is not None:
            _require(current==epoch and index==prior_index+1)
        prior_index, epoch, prior_at, after = index, current, stamp, seq
    return after, epoch


def attest(cfg,binding,public,observer,sequence,previous,packet,signature,deadline,tags):
    """Check the live grant trail before releasing a packet to a private inbox."""
    tenant = binding[0]
    check(observer.public_key().public_bytes_raw()!=public)
    scope = custody.scope_id(binding,public)
    check(type(sequence) is int and 1<=sequence<=custody.MAX_ROWS)
    check(type(previous) is str and re.fullmatch('[a-f0-9]{64}',previous)
          and (sequence==1)==(previous==GENESIS))
    obs, fingerprint = verified_packet(binding,Ed25519PublicKey.from_public_bytes(public),
                                       sequence,previous,packet,signature)
    with txn(cfg,tenant) as db:
        verify(db,cfg,tenant)
        ledger = _ledger(db,cfg,binding)
        plan, _, grants, _, epoch = ledger
        body = dict(purpose=PURPOSE,tenant_scope=tenant_scope(cfg,tenant),scope=scope,
                    sequence=sequence,packet=fingerprint,observation=digest(obs),
                    deadline=deadline,issued=now(),tags=list(tags))
        _require(plan['state']=='active' and not assessment.invalid(plan,cfg['tenants'][tenant],body['issued']))
        _, last_epoch = _window(binding,body,ledger,0)
        _require(epoch==last_epoch and body['tags'][-1]==next(reversed(grants)))
        _require(not db.execute('''SELECT 1 FROM report_history
            WHERE plan=? AND control=? AND asset=? AND observed>=?''',
            (*binding[1:],obs['observed_at'])).fetchone())
        signed = custody.sign(observer,body)
        finished = now()
        _require(body['issued'] <= finished < deadline and cfg.get('mode') == 'isolated'
                 and tenant in cfg['tenants'] and tenant_scope(cfg,tenant)==body['tenant_scope']
                 and not assessment.invalid(plan,cfg['tenants'][tenant],finished))
        return signed


def match_ledger(db,cfg,binding,public,observer,documents,expected,entries,*,reserved=False,through=None):
    """Join grants to the caller's verified tenant snapshot, including an unsent tail."""
    tenant = binding[0]
    check(public!=observer and type(documents) is list and
          0<len(documents)==len(entries)<=custody.MAX_ROWS and digest(documents)==expected)
    scoped = tenant_scope(cfg,tenant)
    scope = custody.scope_id(binding,public)
    ledger = _ledger(db,cfg,binding)
    records = db.execute("""SELECT observed,body,tag FROM report_history
        WHERE plan=? AND control=? AND asset=? ORDER BY observed""",binding[1:])
    after = total = 0
    for n,(document,entry) in enumerate(zip(documents,entries,strict=True),1):
        body = custody.authenticate(observer,document,PURPOSE,FIELDS)
        _require(body['scope']==scope and body['tenant_scope']==scoped and
                 type(body['sequence']) is int and body['sequence']==n and
                 body['packet']==entry[0] and body['observation']==entry[1])
        last, epoch = _window(binding,body,ledger,after)
        _require(through is None or last<=through)
        after = last
        total += len(body['tags'])
        if reserved and n==len(entries):
            # A reservation has no original observation to validate. Check
            # uninterrupted authority now, without simulating acceptance.
            plan = ledger[0]
            stamp = now()
            _require(through is not None and entry[3:]==[None,None] and
                     epoch==ledger[4] and plan['state']=='active' and
                     body['issued']<=stamp<body['deadline'] and
                     not assessment.invalid(plan,cfg['tenants'][tenant],stamp))
            break
        row = next(records,None)
        _require(row is not None and row['observed']==entry[2] and
                 digest(json.loads(row['body']))==entry[1] and row['tag'] in ledger[3])
        seq, stamp, ref, accepted_epoch = ledger[3][row['tag']]
        _require(seq>last and accepted_epoch==epoch and ref==entry[1] and
                 body['issued']<=stamp<body['deadline'] and (through is None or seq<=through))
    _require(next(records,None) is None)
    return dict(packets=len(documents),matched_grants=total,ordered=True,release='held')


def match(cfg,binding,public,observer,documents,expected,entries,head):
    """Join already verified archive entries to the same signed tenant audit head."""
    tenant = binding[0]
    with txn(cfg,tenant,False) as db:
        _require(verify(db,cfg,tenant)==head)
        return match_ledger(db,cfg,binding,public,observer,documents,expected,entries)
