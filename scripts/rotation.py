"""Exercise pinned collector key rollover using two disposable Keycloak realm imports."""
import secrets
from cyberengine.store import now
from scripts.lab import require


def exercise(lab):
    secret=secrets.token_urlsafe(36)
    first=lab.keycloak(secret,identity_only=True)
    old=lab.cfg['collector_issuer'].copy()
    lab.engine()

    def check(token,status,tenant='harbor'):
        response=lab.client.post(lab.api+'/v1/'+tenant+'/events',json={'events':[]},
            headers={'Authorization':'Bearer '+token})
        require(response.status_code==status,'collector binding '+str(response.status_code))
        if status==200:
            require(response.json()['data']['accepted']==0 and response.json()['audit_tag'],'heartbeat')

    check(first,200)
    lab.stop('keycloak')
    # Recreate only this local realm, keeping issuer, tenant, client and subject stable.
    second=lab.keycloak(secret,rollover=True,identity_only=True)
    new=lab.cfg['collector_issuer']
    require(old['key']['kid']!=new['key']['kid'] and old['key']['n']!=new['key']['n'],'key rollover')
    require(all(new[k]==v for k,v in old.items() if k!='key'),'identity changed')
    check(second,401)
    lab.stop('engine')
    start=now()
    new['previous']=dict(key=old['key'],start=start,until=start+180)
    lab.engine()
    check(first,200)
    check(second,200)
    check(second,403,'summit')
    lab.stop('engine')
    del new['previous']
    lab.engine()
    check(first,401)
    check(second,200)
    lab.stop('engine')
    lab.cfg['tenants']['harbor']['access']['harbor-gateway']['until']=now()-1
    lab.engine()
    check(second,403)
    return dict(issuer='local Keycloak re-import',new_before_pin=401,overlap=[200,200],
                retired=401,current=200,other_tenant=403,disabled=403,human_mfa=False)
