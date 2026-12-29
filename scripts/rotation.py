"""Exercise pinned collector key rollover using two disposable Keycloak realm imports."""
import secrets

import jwt
from time import monotonic_ns
from cyberengine.store import now
from scripts.lab import require
from scripts.issuer_runtime import JVM as ISSUER_JVM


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


def verified_window(binding, token):
    """Measure a synthetic handoff with its own original pin, never the API's active key set."""
    key = binding['key']
    header = jwt.get_unverified_header(token)
    require(key['kty']=='RSA' and key['use']=='sig' and key['alg']=='RS256'
            and header.get('kid')==key['kid'], 'unexpected issuer pin')
    public = jwt.PyJWK.from_dict(key).key
    require(public.key_size >= 2048, 'issuer key size')
    fields = jwt.decode(token, public, algorithms=['RS256'], issuer=binding['issuer'],
                        audience='cyber-engine', options={'strict_aud':True,
                        'require':['exp','iat','iss','aud','sub','jti','azp','tenant','typ']})
    require(fields['sub']==binding['subject'] and fields['azp']==binding['client']
            and fields['tenant']==binding['tenant'] and fields['typ']=='Bearer'
            and type(fields['jti']) is str and 0 < len(fields['jti']) <= 128, 'issuer identity')
    require(all(type(fields.get(k,0)) is int for k in ('iat','exp','nbf')), 'issuer time format')
    life = fields['exp']-fields['iat']
    remaining = fields['exp']-now()
    require(0 < remaining <= life <= 300, 'issuer validity window')
    return dict(lifetime_seconds=life, remaining_seconds=remaining)


def exercise(lab):
    secret=secrets.token_urlsafe(36)
    first,initial_ms=start_issuer(lab,secret,identity_only=True)
    initial_start=lab.issuer_start.copy()
    old=lab.cfg['collector_issuer'].copy()
    lab.engine()

    def check(token,status,tenant='harbor'):
        response=lab.client.post(lab.api+'/v1/'+tenant+'/events',json={'events':[]},
            headers={'Authorization':'Bearer '+token})
        require(response.status_code==status,'collector binding '+str(response.status_code))
        if status==200:
            require(response.json()['data']['accepted']==0 and response.json()['audit_tag'],'heartbeat')

    verified_window(old,first)
    check(first,200)
    lab.stop('keycloak')
    # Recreate only this local realm, keeping issuer, tenant, client and subject stable.
    second,rollover_ms=start_issuer(lab,secret,rollover=True,identity_only=True)
    new=lab.cfg['collector_issuer']
    require(old['key']['kid']!=new['key']['kid'] and old['key']['n']!=new['key']['n'],'key rollover')
    require(all(new[k]==v for k,v in old.items() if k!='key'),'identity changed')
    check(second,401)
    windows = dict(before_pin=verified_window(new,second))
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
    windows['retired']=verified_window(old,first)
    check(second,200)
    lab.stop('engine')
    lab.cfg['tenants']['harbor']['access']['harbor-gateway']['until']=now()-1
    lab.engine()
    check(second,403)
    windows['disabled']=verified_window(new,second)
    return dict(issuer_start=dict(initial=initial_start,rollover=lab.issuer_start),
                denial_windows=windows,handoff_ms=dict(initial=initial_ms,rollover=rollover_ms),
                issuer='local Keycloak re-import',new_before_pin=401,overlap=[200,200],
                retired=401,current=200,other_tenant=403,disabled=403,human_mfa=False)
