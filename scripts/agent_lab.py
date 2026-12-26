"""Synthetic producer for the browser exercise. No remote clearance calls."""
from hashlib import sha256
import ssl

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.agents import AgentBinding, AgentReport, Safeguards, Trace, signed_bytes
from cyberengine.stage import issue, write_private
from cyberengine.store import canonical, digest, now
from scripts.agent_intake import deliver, project
from scripts.lab import require


NAME = 'github:example-org/synthetic-skill'
ARTIFACT = sha256(b'synthetic skill artifact').hexdigest()
PROVIDER = 'a' * 64
MANIFEST = digest([dict(name='case-counts', inputSchema={'type':'object'},readOnly=True)])


def policy(key):
    return dict(asset='model',identifier_digest=digest(NAME),artifact_sha256=ARTIFACT,
                manifest_digest=MANIFEST,provider_hash=PROVIDER,tools=['case-counts'],
                producer_public=key.public_key().public_bytes_raw().hex(),
                max_age=600,expires=now()+1800,read_limit=3,
                max_tool_calls=5,max_tokens=2000,max_depth=1)


def observation(binding, **changes):
    fields=dict(identifier=NAME,request_hash='sha256:'+PROVIDER,http_status=200,
                response=dict(skill_identifier=NAME,status='SECURE',integrity='MATCH'),
                tenant='harbor',observed_at=now(),artifact_sha256=ARTIFACT,manifest_digest=MANIFEST,
                trace=dict.fromkeys(Trace.model_fields,0) | dict(complete=True,runs=4,
                    max_tool_calls=2,max_tokens=1024,max_depth=1),
                safeguards=dict.fromkeys(Safeguards.model_fields,'pass'))
    return project(**binding.model_dump(),**(fields | changes))


def packet(key, evidence):
    return AgentReport(evidence=evidence,signature=key.sign(signed_bytes(evidence)).hex()).model_dump()


def seed_agent(lab):
    from scripts.desk_lab import request

    key=Ed25519PrivateKey.generate()
    enrolled=request(lab,'owner','agent-plan',policy(key))
    binding=AgentBinding(asset='model',enrollment=enrolled['enrollment'])
    token,report,pin=[lab.root / ('synthetic-agent-'+name) for name in ('token','report','pin')]
    write_private(token,issue(lab.path,'harbor','release').encode())
    write_private(pin,key.public_key().public_bytes_raw())
    # Exercise a superseded gap before the passing packet. Keep original observation times.
    from scripts.lab import wait
    gap=observation(binding,trace=None)
    request(lab,'release','agent-report',packet(key,gap))
    wait(lambda:now()>gap.observed_at,'next observation second',5)
    write_private(report,canonical(packet(key,observation(binding))).encode())
    with httpx.Client(base_url=lab.api,verify=ssl.create_default_context(cafile=str(lab.ca)),
                      trust_env=False,follow_redirects=False,timeout=10) as client:
        first=deliver(client,'harbor',binding,token,report,pin)
        repeat=deliver(client,'harbor',binding,token,report,pin)
        require(not first['duplicate'] and repeat==first|dict(duplicate=True),'agent receipt mismatch')
    return binding, key
