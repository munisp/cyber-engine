"""Local failover and outage tests. No remote destinations, credentials or data."""
import json
import os
from pathlib import Path
import tempfile

from cyberengine.stage import issue
from scripts import quorum,standby,rotation,watchdog
from scripts.lab import Lab,require


def monitor(lab):
    folder=lab.root/'journal'
    folder.mkdir(mode=0o700)
    lab.engine()
    view=issue(lab.path,'harbor','analyst')
    feed=issue(lab.path,'harbor','inventory')
    def heartbeat():
        lab.client.post(lab.api+'/v1/harbor/events',headers={'Authorization':'Bearer '+feed},
                        json={'events':[]}).raise_for_status()
    def poll(expected,changed):
        state=watchdog.observe(lab.client,lab.api,'harbor','inventory',view)
        result=watchdog.record(folder,'harbor','inventory',state)
        require(state==expected and result['changed']==changed,'unexpected monitor transition')
        return result['sequence']
    poll('alarm',True)
    heartbeat()
    poll('healthy',True)
    lab.stop('engine')
    poll('unavailable',True)
    poll('unavailable',False)
    lab.engine()
    heartbeat()
    count=poll('healthy',True)
    require(count==4,'transition count')
    try:
        watchdog.record(folder,'summit','inventory','healthy')
    except PermissionError:
        pass
    else:
        raise RuntimeError('wrong journal binding')
    return dict(transitions=count,repeated_outage_suppressed=True,recovery='healthy',
                wrong_tenant='denied',external_delivery=False)


def run():
    if os.geteuid()==0:
        raise PermissionError('use a disposable unprivileged account')
    result=dict(scope='single-host synthetic loopback',production='held',customer_acceptance='pending')
    for name,exercise in [('postgres',standby.exercise),('kafka',quorum.exercise),
                          ('keycloak',rotation.exercise),('watchdog',monitor)]:
        with tempfile.TemporaryDirectory() as directory:
            lab=Lab(Path(directory))
            try:
                result[name]=exercise(lab)
            finally:
                lab.close()
    return result


if __name__=='__main__':
    os.umask(0o077)
    print(json.dumps(run(),sort_keys=True,indent=2))
