"""Two concurrent local signed-report queues with an API restart and offline journal recovery."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
import subprocess
import sys
from pathlib import Path
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.stage import issue,write_private
from cyberengine.store import canonical,load,now,txn,verify
from scripts import queue_custody as custody
from scripts.lab import Lab,require
from scripts.signed_queue import GENESIS,step

TENANTS=('harbor','summit')
HALF=32


class Source:
    def __init__(self,lab,tenant):
        self.lab=lab
        self.tenant=tenant
        self.folder=lab.root/tenant
        self.inbox=self.folder/'inbox'
        self.state=self.folder/'state'
        for directory in (self.folder,self.inbox,self.state):
            directory.mkdir(mode=0o700)
        self.source=Ed25519PrivateKey.generate()
        self.custodian=Ed25519PrivateKey.generate()
        self.pin=self.folder/'pin'
        self.public=self.source.public_key().public_bytes_raw()
        self.second=self.custodian.public_key().public_bytes_raw()
        self.token=self.folder/'source.token'
        write_private(self.pin,self.public)
        write_private(self.token,issue(lab.path,tenant,'identity').encode())
        self.owner=issue(lab.path,tenant,'owner')
        scope=dict(control='access-policy',asset='app')
        plan=self.call('assessment-plan',dict(bindings=[scope],interval_seconds=60,expires=now()+900))
        self.binding=(tenant,plan['enrollment'],'access-policy','app')
        self.packets=[]
        self.observed=now()-2*HALF
        self.prev=GENESIS

    def call(self,op,data):
        r=self.lab.client.post(self.lab.api+'/v1/'+self.tenant+'/'+op,json=data,
                               headers={'Authorization':'Bearer '+self.owner})
        require(r.status_code==200 and r.json()['tenant']==self.tenant,'owner scope')
        return r.json()['data']

    def send(self):
        return step(self.lab.client,self.binding,self.token,self.pin,self.inbox,self.state)

    def batch(self):
        for _ in range(HALF):
            seq=len(self.packets)+1
            packet=canonical(dict(tenant=self.tenant,enrollment=self.binding[1],control='access-policy',
                asset='app',sequence=seq,observed_at=self.observed+seq,previous=self.prev,
                report={'result':seq%3!=0,'message':'omit-this-local-value'})).encode()
            signature=self.source.sign(packet)
            self.packets.append((packet,signature))
            write_private(self.inbox/f'{seq:08d}.sig',signature)
            write_private(self.inbox/f'{seq:08d}.json',packet)
            if seq==HALF+1:
                self.interrupt()
            else:
                require(self.send()==dict(state='accepted',sequence=seq),'ordered delivery')
            self.prev=sha256(packet).hexdigest()

    def interrupt(self):
        before=self.tenant=='harbor'
        self.state=self.state.rename(self.folder/'journal')
        crash=subprocess.run([sys.executable,'-m','scripts.queue_interruption'],
            input=json.dumps(dict(root=str(self.lab.root),binding=self.binding,per_tenant=True,
                                  port=self.lab.api.split(':')[-1],before_submit=before)).encode(),
            capture_output=True,timeout=40)
        require(crash.returncode==(73 if before else 74),'interruption missed')
        archive=self.checkpoint(pending=True)
        mark=archive[0]['body']['interruption']
        require(mark['status']==('reserved' if before else 'committed'),'unexpected server state')
        self.state.rename(self.folder/'interrupted')
        cfg=load(self.lab.path)
        self.state=custody.recover(cfg,self.binding,self.public,self.second,*archive,self.folder,pending=True)
        result=self.send()
        require(result==dict(sequence=HALF+1,state='accepted' if before else 'duplicate'),'retry mismatch')
        try:
            custody.confirm(cfg,self.binding,self.public,self.second,*archive,pending=True)
        except ValueError:
            pass
        else:
            raise RuntimeError('outdated pending checkpoint accepted')
        self.recovery=dict(child_exit=crash.returncode,status=mark['status'],retry=result['state'],
                           sequence=result['sequence'],stale_rejected=True)

    def checkpoint(self,pending=False):
        proof=custody.attest(self.binding,self.source,self.packets)
        backup=custody.seal(load(self.lab.path),self.binding,self.public,proof,self.state,self.custodian,
                            pending=pending)
        path=self.folder/f'batch-{len(self.packets)}.json'
        expected=custody.save(path,backup)
        raw=path.read_bytes()
        require(b'omit-this-local-value' not in raw and self.token.read_bytes() not in raw,'raw value retained')
        return (json.loads(raw),expected)

    def restore(self,archive):
        self.state.rename(self.folder/'quarantine')
        self.inbox.rename(self.folder/'prior-inputs')
        self.inbox.mkdir(mode=0o700)
        self.state=custody.recover(load(self.lab.path),self.binding,self.public,self.second,*archive,self.folder)
        result=self.send()
        require(result==dict(sequence=HALF+1,state='waiting'),'wrong restored cursor')
        return result['sequence']

    def check_history(self):
        cfg=load(self.lab.path)
        with txn(cfg,self.tenant,False) as db:
            verify(db,cfg,self.tenant)
            rows=db.execute('SELECT body FROM report_history ORDER BY observed').fetchall()
            expected=[dict(control='access-policy',asset='app',enrollment=self.binding[1],
                           observed_at=self.observed+n,result='fail' if n%3==0 else 'pass')
                      for n in range(1,2*HALF+1)]
            require([json.loads(r[0]) for r in rows]==expected,'tenant observation history')
            return len(rows)


def exercise(lab):
    lab.engine()
    lab.client.base_url=lab.api
    feeds=[Source(lab,t) for t in TENANTS]
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(Source.batch,feeds))
        archives=[feed.checkpoint() for feed in feeds]
        lab.stop('engine')
        lab.engine()
        lab.client.base_url=lab.api
        cursors=[feed.restore(a) for feed,a in zip(feeds,archives,strict=True)]
        list(pool.map(Source.batch,feeds))
    stats={}
    for i,feed in enumerate(feeds):
        cfg=load(lab.path)
        archive=feed.checkpoint()
        for source,wrong in ((feed,archives[i]),(feeds[1-i],archives[1-i])):
            try:
                custody.confirm(cfg,feed.binding,source.public,source.second,*wrong)
            except ValueError:
                pass
            else:
                raise RuntimeError('unexpected checkpoint accepted')
        feed.call('assessment-command',dict(command='revoke',enrollment=feed.binding[1]))
        feed.pin.unlink()
        try:
            feed.send()
        except PermissionError:
            pass
        else:
            raise RuntimeError('revocation ignored')
        records=custody.confirm(cfg,feed.binding,feed.public,feed.second,*archive)
        stats[feed.tenant]=dict(restored_next=cursors[i],ordered_rows=feed.check_history(),
            interruption=feed.recovery,
            verified_receipts=len(records),stale_rejected=True,cross_tenant_rejected=True,
            revoked_before_read=True,post_revocation_review='metadata only')
    return dict(scope='isolated synthetic HTTPS',api_restarts=1,tenants=stats,production='held',
                independent_custody=False,customer_acceptance='pending')


if __name__=='__main__':
    require(os.geteuid()!=0,'unprivileged account required')
    os.umask(0o077)
    os.environ.setdefault('SVC',str(Path.cwd()))
    with tempfile.TemporaryDirectory() as directory:
        lab=Lab(Path(directory))
        try:
            result=exercise(lab)
        finally:
            lab.close()
    print(json.dumps(result,indent=2,sort_keys=True))
