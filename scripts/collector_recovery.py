"""Expire disposable collector grants between reservation and HTTPS delivery."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha256
import ssl
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx

from cyberengine.reports import POLICIES
from cyberengine.response_binding import RESPONSE
from cyberengine.stage import issue
from cyberengine.store import canonical, load, now, txn, verify
from scripts.lab import require
from scripts.receipt_review import reconcile
from scripts.signed_queue import EvidenceChanged, GENESIS, review_journal, step


def examples(at):
    def utc(stamp):
        return datetime.fromtimestamp(stamp,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    uid = '0172e70c-1000-4000-b000-000000000001'
    return {
        'host-configuration': ('app',dict(timestamp=at,data=dict(sca=dict(
            type='check',policy_id='local_baseline',check=dict(id='1001',result='failed'))))),
        'misp-attribute': ('web',dict(Attribute=dict(uuid=uid,timestamp=str(at),to_ids=True))),
        'indicator-lifetime': ('web',dict(type='indicator',spec_version='2.1',id='indicator--'+uid,
            created=utc(at-90),modified=utc(at),valid_from=utc(at-90),valid_until=utc(at+7200),
            revoked=False)),
        'restore-report': ('backup',dict(kind='Restore',apiVersion='velero.io/v1',
            status=dict(phase='PartiallyFailed',completionTimestamp=utc(at),errors=1,warnings=0))),
    }


def reserve(lab, tenant):
    """Use real API and journal operations, synthetic completed reports only."""
    cfg = load(lab.path)
    at = now()
    data = examples(at)

    def call(role, op, body=None):
        reply = lab.client.request('GET' if body is None else 'POST',
            lab.api+'/v1/'+tenant+'/'+op,json=body,
            headers={'Authorization':'Bearer '+issue(lab.path,tenant,role)})
        require(reply.status_code==200 and reply.json()['tenant']==tenant, 'collector drill '+op)
        return reply.json()['data']

    plan = call('owner','assessment-plan',dict(interval_seconds=300,expires=at+1200,
        bindings=[dict(control=c,asset=a) for c,(a,_) in data.items()]))['enrollment']
    tls = ssl.create_default_context(cafile=str(lab.ca))

    def prepare(control):
        asset, report = data[control]
        folder = lab.root/control
        folder.mkdir(mode=0o700)
        inbox, state = folder/'inbox', folder/'state'
        inbox.mkdir(mode=0o700)
        state.mkdir(mode=0o700)
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes_raw()
        raw = canonical(dict(tenant=tenant,enrollment=plan,control=control,asset=asset,
            observed_at=at,report=report,sequence=1,previous=GENESIS)).encode()
        pin, token = folder/'pin', folder/'token'
        for path, content in [(pin,public),(inbox/'00000001.json',raw),
                              (inbox/'00000001.sig',key.sign(raw))]:
            path.write_bytes(content)
            path.chmod(0o600)
        source = POLICIES[control]['source']
        binding = (tenant,plan,control,asset)
        args = (binding,token,pin,inbox,state)
        end = now()+5
        token.write_text(issue(lab.path,tenant,source,exp=end))
        token.chmod(0o600)
        denied = []

        def delay(request):
            if request.method=='POST':
                # Let the real token lapse after the final successful GET.
                time.sleep(max(0,end-time.time()+.1))

        def observe(response):
            if response.request.method=='POST':
                denied.append(response.status_code)
            else:
                response.read()
                require(response.status_code==200 and response.json()['data']['expires']==end,
                        'collector deadline mismatch')

        with httpx.Client(base_url=lab.api,verify=tls,trust_env=False,timeout=10,
                          event_hooks={'request':[delay],'response':[observe]}) as client:
            try:
                step(client,*args)
            except PermissionError:
                require(denied==[401],'wrong expiry response')
            else:
                raise RuntimeError('expired delivery accepted')
        with review_journal(state) as db:
            require(db.execute('SELECT seq,receipt,duplicate FROM delivery').fetchall()
                    ==[(1,None,None)],'pending reservation lost')
        return args, public, sha256(raw).hexdigest(), source

    with ThreadPoolExecutor(max_workers=4) as pool:
        pending = list(pool.map(prepare,data))
    with txn(cfg,tenant,False) as db:
        verify(db,cfg,tenant)
        require(not db.execute('SELECT 1 FROM report_history WHERE plan=?',(plan,)).fetchone(),
                'expired observation committed')

    def finish():
        matched = 0
        rejected, retries = [], []
        # Faults apply only after the real HTTPS API has accepted the packet.
        # Move one detached signature aside during response processing.
        # Reuse the other intelligence queue's reply header once and remove
        # another header once. Leave the server ledger and signed bytes intact.
        saved = []
        losses = []
        faults = {'host-configuration':'signature_missing','indicator-lifetime':'other_queue','restore-report':'missing'}
        def interrupt(response):
            if response.request.method!='POST':
                return
            response.read()
            require(response.status_code==200 and response.json()['data']['accepted'] is True,
                    'expected first acceptance')
            if fault=='signature_missing':
                signature.rename(held)
            elif fault=='other_queue':
                require(len(saved)==1 and saved[0]!=response.headers[RESPONSE],'prior reply')
                response.headers[RESPONSE]=saved[0]
            elif fault=='missing':
                del response.headers[RESPONSE]
            elif control=='misp-attribute':
                saved.append(response.headers[RESPONSE])

        with httpx.Client(base_url=lab.api,verify=tls,trust_env=False,timeout=10) as client:
            for args, public, head, source in pending:
                binding, token, _, inbox, state = args
                signature = inbox/'00000001.sig'
                held = inbox/'held.sig'
                control = binding[2]
                fault = faults.get(control)
                token.write_text(issue(lab.path,tenant,source))
                with httpx.Client(base_url=lab.api,verify=tls,trust_env=False,timeout=10,
                                  event_hooks={'response':[interrupt]}) as first:
                    try:
                        result = step(first,*args)
                    except ValueError as exc:
                        if fault=='signature_missing':
                            require(isinstance(exc,EvidenceChanged) and not signature.exists(),
                                    'missing signature went unnoticed')
                            losses.append(control)
                            held.rename(signature)
                        else:
                            require(fault and str(exc)=='Invalid collector response binding',
                                    'unexpected receipt failure')
                            rejected.append(fault)
                        with review_journal(state) as db:
                            require(db.execute('SELECT seq,receipt,duplicate FROM delivery').fetchall()
                                    ==[(1,None,None)],'fault advanced the cursor')
                    else:
                        require(not fault and result==dict(state='accepted',sequence=1),'resume lost')
                if fault:
                    require(step(client,*args)==dict(state='duplicate',sequence=1),'retry lost')
                    retries.append(control)
                require(step(client,*args)==dict(state='waiting',sequence=2),'duplicate delivery')
                matched += reconcile(cfg,binding,public,state,1,head)
        require(losses==['host-configuration'] and rejected==['other_queue','missing']
                and retries==list(faults),'unverified retries')
        deadline = time.monotonic()+25
        while True:
            status = call('analyst','assessment-status')
            require(status['enrollment']==plan,'wrong collector plan')
            if len(status['results'])==4 and not status['pending_bindings']:
                break
            require(time.monotonic()<deadline,'collector evaluation overdue')
            time.sleep(.3)
        outcomes = {item['control']:item['result'] for item in status['results']}
        require(outcomes=={'misp-attribute':'unknown','indicator-lifetime':'pass',
                           'host-configuration':'fail','restore-report':'fail'},'wrong projection')
        require(all(row['report_ref'] and bool(row['incident'])==(row['result']!='pass')
                    for row in status['results']),'missing review case')
        require(call('owner','assessment-command',dict(command='revoke',enrollment=plan))
                ==dict(state='revoked'),'collector withdrawal')
        require(matched==4,'receipt mismatch')
        return dict(scope='synthetic exports over local HTTPS',expired_posts=len(pending),
                    committed_before_renewal=0,reconciled=matched,outcomes=outcomes,revoked=True,
                    missing_signature_pending=losses,rejected_receipts=rejected,recovered_duplicates=retries)

    return finish
