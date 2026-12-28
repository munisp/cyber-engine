"""Exercise pinned collector key rollover using two disposable Keycloak realm imports."""
import secrets
from time import monotonic_ns
from cyberengine.store import now
from scripts.lab import require


# Only short-lived synthetic realm imports use this JVM setting.
ISSUER_JVM = '-XX:TieredStopAtLevel=1'


def start_issuer(lab, secret, **options):
    """Scope the dev JVM setting to the issuer and time the complete handoff."""
    previous = lab.env.copy()
    started = monotonic_ns()
    try:
        lab.env['JAVA_OPTS_APPEND'] = ISSUER_JVM
        token = lab.keycloak(secret, **options)
    finally:
        lab.env.clear()
        lab.env.update(previous)
    return token, (monotonic_ns() - started) // 1_000_000


def exercise(lab):
    secret=secrets.token_urlsafe(36)
    first,initial_ms=start_issuer(lab,secret,identity_only=True)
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
    second,rollover_ms=start_issuer(lab,secret,rollover=True,identity_only=True)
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
    return dict(handoff_ms=dict(initial=initial_ms,rollover=rollover_ms),
                issuer='local Keycloak re-import',new_before_pin=401,overlap=[200,200],
                retired=401,current=200,other_tenant=403,disabled=403,human_mfa=False)
