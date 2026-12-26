"""Exercise signed AI outcome review against a disposable local HTTPS service."""
import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.agents import AgentBinding
from cyberengine.model_assurance import ChannelChecks, WitnessProof, WitnessRecord, witness_bytes
from cyberengine.stage import issue
from cyberengine.store import digest, now
from scripts.agent_lab import observation, packet, policy
from scripts.lab import Lab, require, wait


def route(hosting):
    return dict(model_digest=digest(['synthetic', hosting, 'revision-1']), hosting=hosting)


def enrollment(producer, witness):
    return policy(producer) | dict(assurance=dict(
        channel='web', witness_public=witness.public_key().public_bytes_raw().hex(),
        approved=[route('local'), route('hosted')]))


def window(binding, witness, hosting='local', outcome='balanced', checks=None, **changes):
    """Two synthetic sources. Real producers must independently establish their outcomes."""
    report = dict(routes=[route(hosting)], complete=True, covered_runs=4,
                  continued_after_stop=False, claimed_digest=digest('balanced'))
    data = observation(binding, assurance=report | changes)
    if witness:
        record = WitnessRecord(channel='web', outcome_digest=digest(outcome) if outcome else None,
                               checks=dict.fromkeys(ChannelChecks.model_fields, 'pass')
                               if checks is None else checks)
        signature = witness.sign(witness_bytes(data, record)).hex()
        data.assurance.witness = WitnessProof(record=record, signature=signature)
    return data


def exercise(lab):
    def call(actor, op, body=None, code=200, tenant='harbor'):
        reply = lab.client.request('GET' if body is None else 'POST',
                                   lab.api+'/v1/'+tenant+'/agent-'+op, json=body,
                                   headers={'Authorization':'Bearer '+issue(lab.path, tenant, actor)})
        require(reply.status_code == code, op+' returned '+str(reply.status_code))
        if code == 200:
            return reply.json()['data']

    producer, witness = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    key = call('owner', 'plan', enrollment(producer, witness))['enrollment']
    binding = AgentBinding(asset='model', enrollment=key)
    target = binding.model_dump()
    require(call('analyst', 'status', tenant='summit')[0]['state']=='disabled', 'tenant scope')
    gap = window(binding, None)
    first = call('release', 'report', packet(producer, gap))
    require(call('analyst', 'status')[0]['result']=='unknown', 'unverified result')
    wait(lambda: now()>gap.observed_at, 'second window', 5)
    hosted = window(binding, witness, 'hosted')
    good = packet(producer, hosted)
    ref = call('release', 'report', good)
    current = target | dict(observation=ref['observation'])
    call('reviewer', 'review', current | dict(decision='approve'), 409)
    call('reviewer', 'ack', target | dict(observation=first['observation']))
    approval = call('reviewer', 'review', current | dict(decision='approve'))
    read = current | dict(approval=approval['review'], tool='case-counts')
    lab.stop('engine')
    lab.engine()
    require(call('release', 'report', good)==ref | dict(duplicate=True), 'durable replay')
    require(call('analyst', 'read', read)['remaining']==2, 'read budget')
    wait(lambda: now()>hosted.observed_at, 'third window', 5)
    local = window(binding, witness)
    call('release', 'report', packet(producer, local))
    call('analyst', 'read', read, 409)
    view = call('analyst', 'status')[0]
    require(view['reason']=='awaiting_review' and view['routes']==[route('local')], 'drift')
    wait(lambda: now()>local.observed_at, 'fourth window', 5)
    mismatch = window(binding, witness, outcome='exception')
    call('release', 'report', packet(producer, mismatch))
    view = call('analyst', 'status')[0]
    require(view['results']['outcome_match']=='fail' and view['incident'] and
            view['queue']['outstanding']==1 and not view['allowed'], 'independent result')
    call('owner', 'revoke', target)
    require(call('analyst', 'status')[0]['state']=='revoked', 'revocation')
    return dict(scope='synthetic HTTPS loopback', controls=len(view['results']),
                windows=4, missing_witness='unknown', restart_replay='duplicate',
                local_reads=1, superseded_read=409, disagreement='incident', revoked=True,
                inference=False, customer_acceptance='pending')


def run():
    with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, SVC=root):
        lab = Lab(Path(root))
        try:
            lab.engine()
            return exercise(lab)
        finally:
            lab.close()


if __name__ == '__main__':
    print(json.dumps(run(), sort_keys=True))
