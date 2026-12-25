"""Exercise four fixed, disposable integrations. No customer endpoints or external inputs."""
import json
import os
from pathlib import Path
import ssl
import tempfile

import httpx

from cyberengine.relay import relay
from cyberengine.reports import POLICIES,project
from cyberengine.stage import issue
from cyberengine.store import now
from scripts import misp_service,opencti_service,restore_service,wazuh_service
from scripts.lab import BASE,Lab,require,wait

CHECKS = {
    'wazuh': (wazuh_service,'host-configuration','app','fail'),
    'misp': (misp_service,'misp-attribute','web','fail'),
    'opencti': (opencti_service,'indicator-lifetime','web','pass'),
    'velero': (restore_service,'restore-report','backup','unknown'),
}


def exercise(lab,home,service,control,asset,expected):
    lab.engine()
    tokens = {}
    def api(actor,op,body=None,tenant='harbor',status=200):
        if actor not in tokens:
            tokens[actor] = issue(lab.path,'harbor',actor)
        r = lab.client.request('GET' if body is None else 'POST',lab.api+'/v1/'+tenant+'/'+op,
            json=body,headers={'Authorization':'Bearer '+tokens[actor]})
        require(r.status_code==status,f'{actor} {op} returned {r.status_code}, expected {status}')
        if status==200:
            return r.json()['data']

    actor = POLICIES[control]['source']
    api(actor,'assessment-grant',status=403)
    expiry = now()+900
    plan = api('owner','assessment-plan',dict(bindings=[dict(control=control,asset=asset)],
                                             interval_seconds=300,expires=expiry))
    enrollment = plan['enrollment']
    def authorized():
        grant = api(actor,'assessment-grant')
        require(grant==dict(enrollment=enrollment,bindings=[[control,asset]],expires=expiry)
                and now()<expiry,'collector grant')
    authorized()
    raw,facts = service.observe(lab,home)
    authorized()
    stamp = now()
    report = project(control,asset,raw,stamp,enrollment)
    token = lab.root/'source.token'
    export = lab.root/'report.json'
    token.write_text(tokens[actor])
    export.write_text(json.dumps(dict(tenant='harbor',asset=asset,control=control,
                                      observed_at=stamp,report=raw)))

    def forward():
        with httpx.Client(base_url=lab.api,verify=ssl.create_default_context(cafile=str(lab.ca)),
                          trust_env=False,timeout=10) as client:
            return relay(client,'harbor',enrollment,control,asset,token,export)

    require(report['result']==expected,control+' observation '+report['result'])
    api(actor,'assessment-report',report,'summit',403)
    require(forward()==dict(accepted=True,duplicate=False),'first delivery')
    lab.stop('engine')
    lab.engine()
    require(forward()==dict(accepted=False,duplicate=True),'durable replay')
    def measured():
        rows = api('analyst','assessment-status')['results']
        return len(rows)==1 and rows[0]['reason']=='reported' and all(
            rows[0][k]==report[k] for k in ('control','asset','result','observed_at'))
    wait(measured,'bound assessment',20)
    cases = api('analyst','cases')
    require(len(cases)==int(expected!='pass'),'expected case count')
    if expected!='pass':
        require(len(cases)==1 and cases[0]['title']=='Assessment / '+control,'review case')
    api('owner','assessment-command',dict(enrollment=enrollment,command='revoke'))
    api(actor,'assessment-grant',status=403)
    api(actor,'assessment-report',report,status=404)
    export.unlink()
    try:
        forward()
    except PermissionError:
        pass
    else:
        raise RuntimeError('relay ignored revocation')
    require(api('custodian','audit')['head'],'audit integrity')
    return dict(provider=facts,scheduled=True,control=control,result=report['result'],review_cases=len(cases),
                relay_blocked_before_read=True,before_opt_in=403,cross_tenant=403,replay_after_restart='duplicate',
                revoked_grant=403,revoked_report=404,audit_verified=True)


def main():
    os.umask(0o077)
    require(os.geteuid()!=0,'unprivileged account required')
    home = Path(os.environ['PROVIDERS']).resolve(strict=True)
    require(home!=BASE and BASE not in home.parents and home.stat().st_uid==os.geteuid()
            and not home.stat().st_mode & 0o077 and (home/'complete').is_file(),
            'private provisioned provider directory required')
    results = {}
    for name,args in CHECKS.items():
        with tempfile.TemporaryDirectory() as tmp:
            lab = Lab(Path(tmp))
            try:
                results[name] = exercise(lab,home,*args)
            finally:
                lab.close()
    print(json.dumps(dict(scope='isolated synthetic staging',checks=results,production='held',
                          customer_acceptance='pending'),sort_keys=True,indent=2))


if __name__=='__main__':
    main()
