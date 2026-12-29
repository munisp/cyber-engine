"""Local failover and outage tests. No remote destinations, credentials or data."""
import argparse
import json
import os
from pathlib import Path
import tempfile

from cyberengine.stage import issue
from scripts import watchdog,monitor_journal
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
    pin=None
    def poll(expected,changed):
        nonlocal pin
        state=watchdog.observe(lab.client,lab.api,'harbor','inventory',view)
        result=watchdog.record(folder,'harbor','inventory',state,expected=pin)
        pin=result['pin']
        checked=monitor_journal.review(folder,'harbor','inventory',pin,60)
        require(checked['monitor']=='current' and checked['last_observation']==expected,
                'monitor liveness and source status diverged')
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
        watchdog.record(folder,'summit','inventory','healthy',expected=pin)
    except PermissionError:
        pass
    else:
        raise RuntimeError('wrong journal binding')
    return dict(transitions=count,repeated_outage_suppressed=True,recovery='healthy',
                wrong_tenant='denied',external_delivery=False)


def run():
    from scripts import quorum,standby,rotation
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
            if name=='kafka':
                result['kafka_origin']=lab.broker_files.finish()
    return result


if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--monitor-only',action='store_true',help='Use the local HTTPS API without vendor services')
    if parser.parse_args().monitor_only:
        require(os.geteuid()!=0,'unprivileged account required')
        with tempfile.TemporaryDirectory() as directory:
            os.environ.setdefault('SVC',directory)
            lab=Lab(Path(directory))
            try:
                result=dict(scope='local API monitor only',watchdog=monitor(lab))
            finally:
                lab.close()
    else:
        result=run()
    print(json.dumps(result,sort_keys=True,indent=2))
