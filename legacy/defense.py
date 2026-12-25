"""Offline defensive correlation of normalized synthetic event records. Apache-2.0."""
import argparse
import datetime as dt
import json
import re
from pathlib import Path

UTC = dt.timezone.utc
# kind -> permitted source, short label, reference only, D3FEND, next validation
SIGNAL = {
 'unexpected_public': ('inventory','Unapproved public service','T1595 / T1590','D3-NNI','Check the approved inventory and identify the service owner.'),
 'edge_alert': ('gateway','Unexpected request pattern','T1190','D3-ITF','Compare the gateway decision with application and query logs.'),
 'secret_flag': ('repository','Possible credential exposure','T1552','D3-LFP','Validate the opaque credential reference with the custodian.'),
 'identity_anomaly': ('identity','Unexpected identity use','T1078','D3-WSAA','Confirm the principal, token issuer and independent access decision.'),
 'process_alert': ('runtime','Unapproved process lineage','T1059','D3-PLA','Validate parent, child and deployment record with the system owner.'),
 'trust_alert': ('network','Unexpected service connection','T1021','D3-NTF','Compare both ends of this connection with the service allowlist.'),
 'share_change': ('storage','Protected file changed','T1505.003','D3-FIM','Check storage-side records and reachability before attributing persistence.'),
 'restore_failed': ('backup','Recovery test failed','Recovery','D3-RD','Record the failed restore step and test the alternative recovery point.'),
 'patch_logged': ('inventory','Patch receipt recorded','Recovery','D3-RS','Confirm running version and independently verify recovery.')
}
# Ordered by time, matched on asset or on identity. These are review leads.
PAIRS = [
 ('secret_flag','identity_anomaly','principal',15,'Exposed credential and unusual access','Identity lead',
  ['Preserve sign-in records and confirm the affected service identity','Obtain approval for session and credential changes','Verify replacement access and rejection of old sessions','Review downstream activity and confirm service health']),
 ('edge_alert','process_alert','asset',10,'Gateway and runtime anomaly','Incident lead',
  ['Preserve volatile evidence and record the service dependency map','Obtain approval for scoped containment and fallback','Verify the repaired build, trust changes and access revocation','Check application health and complete independent review']),
 ('process_alert','trust_alert','asset',15,'Runtime and trust anomaly','Network lead',
  ['Preserve host and network evidence','Confirm the expected dependency with both owners','Approve and verify the corrected trust policy','Verify continuity and absence of related activity']),
 ('share_change','process_alert','asset',20,'Storage change and runtime anomaly','Recovery lead',
  ['Preserve storage and host evidence','Approve containment and identify a clean recovery point','Verify persistence removal and credential replacement','Rehearse restore, reconcile data and obtain owner acceptance'])]
FIELDS = {'tenant','id','at','asset','principal','source','kind'}
TOKEN = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}')
def token(value):
    return isinstance(value,str) and TOKEN.fullmatch(value) is not None

def timestamp(value):
    if not isinstance(value,str) or not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z',value):
        raise ValueError('Expected UTC seconds')
    return dt.datetime.strptime(value,'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=UTC)

def unique_keys(pairs):
    result={}
    for k,v in pairs:
        if k in result:
            raise ValueError('Repeated key')
        result[k]=v
    return result

def records(lines, tenant, cutoff):
    stop=timestamp(cutoff)
    if not token(tenant):
        raise ValueError('Invalid tenant')
    seen={}
    for n,line in enumerate(lines,1):
        if n>10000 or len(line)>2048:
            raise ValueError('Input exceeds pilot limit')
        try:
            e=json.loads(line,object_pairs_hook=unique_keys)
            if type(e)!=dict or set(e)!=FIELDS or e['tenant']!=tenant:
                raise ValueError()
            if not all(token(e[x]) for x in FIELDS-{'at','principal'}):
                raise ValueError()
            if e['principal'] is not None and not token(e['principal']):
                raise ValueError()
            if e['kind'] not in SIGNAL or e['source']!=SIGNAL[e['kind']][0]:
                raise ValueError()
            if e['kind'] in ('secret_flag','identity_anomaly') and not e['principal']:
                raise ValueError()
            if timestamp(e['at'])>stop or e['id'] in seen and seen[e['id']]!=e:
                raise ValueError()
            seen[e['id']]=e
        except (ValueError, RecursionError, OverflowError):
            raise ValueError('Invalid, conflicting, future or out-of-scope record at line '+str(n)) from None
    return sorted(seen.values(),key=lambda e:(e['at'],e['id']))

def analyze(lines,tenant,cutoff):
    events=records(lines,tenant,cutoff)
    used=set()
    cases=[]
    def add(es,priority,title,owner,steps):
        used.update(e['id'] for e in es)
        cases.append(dict(id='-'.join(str(len(e['id']))+'_'+e['id'] for e in es),
                          priority=priority,title=title,owner=owner,steps=steps,events=es))
    for first,second,key,minutes,title,owner,steps in PAIRS:
        last={}
        for e in events:
            subject=e[key]
            if e['kind']==first:
                last[subject]=e
            if e['kind']==second and subject in last:
                a=last[subject]
                delta=(timestamp(e['at'])-timestamp(a['at'])).total_seconds()
                if 0<delta<=minutes*60:
                    add([a,e],'P1',title,owner,steps)
    for e in events:
        kind=e['kind']
        if e['id'] in used or kind=='patch_logged':
            continue
        if kind=='restore_failed':
            add([e],'P2',SIGNAL[kind][1],'Recovery lead',
                [SIGNAL[kind][4],'Review the dependency order and recovery point','Record measured restore time and data loss','Get business owner sign-off on the restored workflow'])
        else:
            add([e],'P2',SIGNAL[kind][1],'Service owner',
                [SIGNAL[kind][4],'Document the disposition and approval','Verify the result independently'])
    cases.sort(key=lambda c:(c['priority'],c['events'][-1]['at'],c['id']))
    return dict(tenant=tenant,cutoff=cutoff,cases=cases,events=events,
                absent=sorted({v[0] for v in SIGNAL.values()}-{e['source'] for e in events}),
                catalog=SIGNAL)

def render(report):
    # Protect the embedded JSON boundary even if future labels contain markup.
    payload=json.dumps(report,ensure_ascii=True).replace('<',r'\u003c').replace('>',r'\u003e').replace('&',r'\u0026')
    return Path(__file__).with_name('report.tpl').read_text(encoding='utf8').replace('%%REPORT%%',payload)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('file',type=Path)
    p.add_argument('--tenant',required=True)
    p.add_argument('--as-of',required=True)
    p.add_argument('--out',type=Path,required=True)
    args=p.parse_args()
    try:
        if args.file.stat().st_size>4_000_000:
            raise ValueError('Use a fixture under 4 MB')
        with args.file.open(encoding='utf8') as f:
            result=analyze(f,args.tenant,args.as_of)
        if args.out.suffix not in ('.json','.html'):
            raise ValueError('Choose .html or .json')
        body=render(result) if args.out.suffix=='.html' else json.dumps(result,indent=2)
        with args.out.open('x',encoding='utf8') as f:
            f.write(body)
    except (ValueError,OSError) as exc:
        p.error(str(exc))
