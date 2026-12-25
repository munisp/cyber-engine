"""Local assurance checks. Organizational approvals cannot be inferred from test results."""
import csv
from pathlib import Path
from .store import digest, canonical, now
BASE = Path(__file__).resolve().parents[1]
GATES={
    'client_scope':'Customer-approved service boundary, risk owner and data agreement',
    'real_sources':'Vendor integration acceptance, traffic quality and privacy tests',
    'security_review':'Independent tenant-isolation and release review',
    'availability':'Redundancy, outage recovery, load and durability targets',
    'operations':'Staffed coverage, escalation and support economics',
    'continuity':'Business owner approves measured restore and rollback results',
    'identity':'Managed identity, MFA, secrets lifecycle and key custody',
    'distribution':'Reviewed dependency, image, license and provenance evidence'}

def supplier_active(scope, principal, at):
    s = scope['supplier']
    return bool(s['until']>at and s['principal']==principal and s['owner'] in scope['owners']
                and s['incident_route'] and s['exit'] and principal in scope['principals'])

def readiness(scope):
    return {'environment':'isolated','production_ready':False,'pending':GATES,
        'scope_version':digest(scope),'supplier_access_current':supplier_active(scope,scope['supplier']['principal'],now()),
        'expired_subjects':sorted(u for u,p in scope['access'].items() if p['until']<=now()),
        'unowned_assets':sorted(k for k,v in scope['assets'].items() if v['owner'] not in scope['owners']),
        'customer_acceptance':scope['acceptance']}

def seed_gaps(db):
    if db.execute('SELECT 1 FROM gap LIMIT 1').fetchone():
        return
    with (BASE/'pilot-backlog.csv').open(encoding='utf8') as f:
        for i,r in enumerate(csv.DictReader(f),1):
            task = r['ID']
            record={'task':task,'owner':r['Proposed owner'],'state':'open','due':now()+86400*int(r['Target days'].split('-')[-1]),
                    'severity':'high' if i in [1,2,5,6,7,11,12,15,23,24,26,28,29,31] else 'medium',
                    'retest':r['Acceptance evidence required'],'evidence':None}
            db.execute('INSERT INTO gap VALUES(?,?)', (task, canonical(record)))
