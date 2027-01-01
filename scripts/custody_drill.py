"""Two concurrent local signed-report queues with an API restart and offline journal recovery."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine.assessment import view
from cyberengine.stage import issue,write_private
from cyberengine.store import canonical,digest,load,now,snapshot,txn,verify
from scripts import queue_custody as custody
from scripts.lab import Lab,require,wait
from scripts.case_history import open_case_history
from scripts.receipt_review import reconcile
from scripts.anchor import seal
from scripts.publish_report import publish
from scripts.review_backlog import checked_history
from scripts.review_delivery import compare
from scripts.signed_queue import GENESIS,JournalChanged,ScopeChanged,step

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
        return step(self.lab.client,self.binding,self.token,self.pin,self.inbox,self.state,require_scope=True)

    def stage(self,seq,packet,signature):
        raw,sig=self.folder/f'{seq}.json',self.folder/f'{seq}.sig'
        write_private(raw,packet)
        write_private(sig,signature)
        fingerprint=sha256(packet).hexdigest()
        if seq==2:
            port=int(self.lab.api.split(':')[-1])
            job=dict(root=str(self.lab.root),binding=self.binding,port=port,expected=fingerprint)
            crash=subprocess.run([sys.executable,'-m','scripts.publication_interruption'],
                input=json.dumps(job).encode(),env=self.lab.env,capture_output=True,timeout=40)
            partial=self.tenant=='harbor'
            require(crash.returncode==(75 if partial else 76),'publisher interruption missed')
            target=self.inbox/'00000002.json'
            detached=self.inbox/'00000002.sig'
            require(target.exists()!=partial and detached.read_bytes()==signature,'partial publication')
            saved=detached.stat().st_ino
            if partial:
                require(self.send()==dict(state='waiting',sequence=2),'premature delivery')
            else:
                saved_json=target.stat().st_ino
            cmd=[sys.executable,'-m','scripts.publish_report',*self.binding,self.token,self.pin,
                 self.inbox,self.state,raw,sig,'--expected',fingerprint,'--ca',self.lab.ca,'--port',str(port)]
            retry=subprocess.run(cmd,env=self.lab.env,capture_output=True,timeout=40)
            outcome='staged' if partial else 'unchanged'
            require(retry.returncode==0 and json.loads(retry.stdout)==dict(sequence=2,state=outcome),
                    'publisher retry failed')
            require(saved==detached.stat().st_ino and (partial or target.stat().st_ino==saved_json),
                    'published files replaced')
            self.publication=dict(child_exit=crash.returncode,retry=outcome,waiting_checked=partial,
                                  existing_files_preserved=True)
        else:
            result=publish(self.lab.client,self.binding,self.token,self.pin,self.inbox,self.state,
                           raw,sig,fingerprint)
            require(result==dict(state='staged',sequence=seq),'publication failed')
        require((self.inbox/f'{seq:08d}.json').read_bytes()==packet,'publisher changed report')
        raw.unlink()
        sig.unlink()

    def batch(self,before_interrupt=None):
        for _ in range(HALF):
            seq=len(self.packets)+1
            packet=canonical(dict(tenant=self.tenant,enrollment=self.binding[1],control='access-policy',
                asset='app',sequence=seq,observed_at=self.observed+seq,previous=self.prev,
                report={'result':None if seq%6==5 else seq%3!=0,'message':'omit-this-local-value'})).encode()
            signature=self.source.sign(packet)
            self.packets.append((packet,signature))
            self.stage(seq,packet,signature)
            if seq==HALF+1:
                if before_interrupt:
                    before_interrupt()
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
        restored=json.loads(raw)
        decision=compare(load(self.lab.path),self.binding,self.public,self.second,
                         restored,expected,self.state,pending=pending)
        require(decision['acknowledged_rows']==len(self.packets)-int(pending),'checkpoint mismatch')
        return (restored,expected)

    def restore(self,archive,peer_marker):
        self.state.rename(self.folder/'quarantine')
        self.inbox.rename(self.folder/'prior-inputs')
        self.inbox.mkdir(mode=0o700)
        self.state=custody.recover(load(self.lab.path),self.binding,self.public,self.second,*archive,self.folder)
        marker=self.inbox/'.scope'
        denied=[]
        for label in ('missing','peer'):
            if label=='peer':
                write_private(marker,peer_marker)
            try:
                self.send()
            except ScopeChanged:
                denied.append(label)
            else:
                raise RuntimeError('restored relay ignored publisher scope')
        self.publication['restore_denials']=denied
        (self.folder/'prior-inputs'/'.scope').replace(marker)
        result=self.send()
        require(result==dict(sequence=HALF+1,state='waiting'),'wrong restored cursor')
        return result['sequence']

    def pause_batch(self):
        self.batch()
        # Freeze each tenant independently before waiting on the peer or signing backups.
        wait(self.evaluations,'initial assessment')
        result=self.call('assessment-command',dict(command='pause',enrollment=self.binding[1]))
        require(result==dict(state='paused'),'owner pause failed')
        self.check_pause()

    def check_pause(self):
        try:
            self.send()
        except PermissionError:
            return
        raise RuntimeError('paused source still authorized')

    def resume(self):
        result=self.call('assessment-command',dict(command='resume',enrollment=self.binding[1]))
        require(result['state']=='active','owner resume failed')

    def evaluations(self, stopped=False):
        """Compare committed results to the independent per-tenant delivery journal."""
        cfg=load(self.lab.path)
        with txn(cfg,self.tenant,False) as db:
            verify(db,cfg,self.tenant)
            expected=[]
            body=None
            for raw, in db.execute('SELECT body FROM report_history ORDER BY observed'):
                body=json.loads(raw)
                if body['result']!='pass':
                    expected.append((body['observed_at'],body['result'],digest(body)))
            actual=[]
            latest=None
            for raw, in db.execute('SELECT results FROM assessment WHERE plan=? ORDER BY generation',
                                   (self.binding[1],)):
                item,=json.loads(raw)
                if 'report_ref' not in item:
                    continue
                latest=item['observed_at'],item['result'],item['report_ref']
                if item['result']!='pass':
                    actual.append(latest)
            require(actual==expected[:len(actual)],'out of order or duplicate adverse assessment')
            if stopped:
                require(0<len(actual)<len(expected),'restart requires partially consumed backlog')
                status = view(db, cfg['tenants'][self.tenant], now(), None)
                require(status['state']=='paused' and status['enrollment']==self.binding[1],
                        'unexpected stopped plan')
                self.pending=len(expected)-len(actual)
                self.queued=dict(failures=sum(row[1]=='fail' for row in expected[len(actual):]),
                                 unknowns=sum(row[1]=='unknown' for row in expected[len(actual):]),
                                 latest_pass_pending=True,next_report=expected[len(actual)][1])
                self.prefix=actual
                return True
            if len(self.packets)==HALF:
                return bool(actual)
            require(actual[:len(self.prefix)]==self.prefix,'lost assessment prefix')
            if not body or actual!=expected or latest!=(body['observed_at'],'pass',digest(body)):
                return False
            self.drain=dict(failures=sum(row[1]=='fail' for row in actual),
                            unknowns=sum(row[1]=='unknown' for row in actual),
                            ordered_references=len(actual),partial_restart=True,
                            restart_consumed=len(self.prefix),restart_pending=self.pending,paused_queue=self.queued,
                            final_pass_sequence=latest[0]-self.observed)
            return True

    def check_history(self):
        cfg=load(self.lab.path)
        with txn(cfg,self.tenant,False) as db:
            verify(db,cfg,self.tenant)
            rows=db.execute('SELECT body FROM report_history ORDER BY observed').fetchall()
            expected=[dict(control='access-policy',asset='app',enrollment=self.binding[1],
                           observed_at=self.observed+n,result='fail' if n%3==0 else
                           'unknown' if n%6==5 else 'pass')
                      for n in range(1,2*HALF+1)]
            require([json.loads(r[0]) for r in rows]==expected,'tenant observation history')
            return len(rows)


def isolate_damage(blocked,peer,archive):
    """Both queues have 32 receipts and the first queue has report 33 ready."""
    cfg=load(blocked.lab.path)
    with closing(sqlite3.connect(blocked.state/'delivery.sqlite')) as db,db:
        changed=db.execute('DELETE FROM delivery WHERE seq=?',(HALF//2,))
        require(changed.rowcount==1,'interior receipt not removed')
    try:
        blocked.send()
    except JournalChanged:
        pass
    else:
        raise RuntimeError('damaged relay accepted next report')
    try:
        custody.seal(cfg,blocked.binding,blocked.public,archive[0]['body']['manifest'],
                     blocked.state,blocked.custodian)
    except ValueError:
        pass
    else:
        raise RuntimeError('damaged journal could be sealed')
    # Require an independently advancing peer while the damaged relay is stopped.
    peer.batch()
    peer_count=peer.check_history()
    with txn(cfg,blocked.tenant,False) as db:
        verify(db,cfg,blocked.tenant)
        count=db.execute('SELECT count(*) FROM report_history').fetchone()[0]
        require(count==HALF,'damaged relay changed server history')
    blocked.state.rename(blocked.folder/'damaged')
    blocked.state=custody.recover(cfg,blocked.binding,blocked.public,blocked.second,*archive,blocked.folder)
    return dict(tenant=blocked.tenant,missing_sequence=HALF//2,server_rows=count,
                peer_rows=peer_count,delivery_blocked=True,seal_blocked=True)


def review_after_withdrawal(cfg,feed,peer,archive):
    """Change only the identity marker in a stopped copy, keeping all SQL rows intact."""
    manifest=archive[0]['body']['manifest']
    def compare_archive(folder):
        return compare(cfg,feed.binding,feed.public,feed.second,*archive,folder)
    isolated=feed.folder/'swapped'
    isolated.mkdir(mode=0o700)
    write_private(isolated/'journal.id',(peer.state/'journal.id').read_bytes())
    with closing(sqlite3.connect((feed.state/'delivery.sqlite').as_uri()+'?mode=ro',uri=True)) as src, \
            closing(sqlite3.connect(isolated/'delivery.sqlite')) as dst:
        src.backup(dst)
    def review(folder):
        return reconcile(cfg,feed.binding,feed.public,folder,len(feed.packets),feed.prev)
    rejected=[]
    for label,operation in [
        ('review',lambda:review(isolated)),
        ('compare',lambda:compare_archive(isolated)),
        ('seal',lambda:custody.seal(cfg,feed.binding,feed.public,manifest,isolated,feed.custodian)),
    ]:
        try:
            operation()
        except JournalChanged:
            rejected.append(label)
        else:
            raise RuntimeError('mismatched tenant marker accepted')
    count=review(feed.state)
    require(count==2*HALF,'missing receipts after withdrawal')
    result=compare_archive(feed.state)
    require(result['matched_rows']==count,'archive comparison')
    return dict(swapped_marker_denials=rejected,original_receipts=count,archive_match=result)


def restore_stopped(lab, feeds, stats):
    """Take both store types offline. Rebuild only from separately retained inputs."""
    cfg=load(lab.path)
    proofs={}
    for feed in feeds:
        tenant=feed.tenant
        root=lab.root/('backup-'+tenant)
        root.mkdir(mode=0o700)
        keys=root/tenant
        keys.mkdir(mode=0o700)
        for name in ('audit.key','backup.key'):
            write_private(keys/name,(cfg['_root']/tenant/name).read_bytes())
        policy=dict(mode='isolated',issuer=cfg['issuer'],tenants={tenant:cfg['tenants'][tenant]})
        write_private(root/'settings',canonical(policy).encode())
        auditor=Ed25519PrivateKey.generate()
        receipt=seal(cfg,tenant,auditor)
        require(snapshot(cfg,tenant,root/'current')==receipt['body']['head'],'inconsistent snapshot')
        feed.earlier.rename(root/'earlier')
        write_private(root/'receipt',canonical(receipt).encode())
        write_private(root/'auditor',auditor.public_key().public_bytes_raw())
        write_private(root/'producer',feed.public)
        write_private(root/'custodian',feed.second)
        (feed.folder/f'batch-{2*HALF}.json').rename(root/'archive')
        proofs[tenant]=(root,digest(receipt),feed.archive_pin,sha256((root/'current').read_bytes()).hexdigest())
    lab.path.parent.rename(lab.root/'stopped-api')
    for feed in feeds:
        feed.folder.rename(lab.root/('stopped-'+feed.tenant))
    for feed,peer in (feeds,feeds[::-1]):
        root,audit_pin,archive_pin,current_pin=proofs[feed.tenant]
        other,_,other_pin,_=proofs[peer.tenant]
        earlier=sha256((root/'earlier').read_bytes()).hexdigest()
        rejected=[]
        for label,image,image_pin,archive,expected in [
            ('before_withdrawal','earlier',earlier,root/'archive',archive_pin),
            ('peer_archive','current',current_pin,other/'archive',other_pin),
            ('image_digest','current',earlier,root/'archive',archive_pin),
            ('current','current',current_pin,root/'archive',archive_pin)]:
            result=subprocess.run([sys.executable,'-m','scripts.restore_delivery',root/'settings',
                 *feed.binding,root/'producer',root/'custodian',archive,root/'auditor',root/'receipt',
                 root/image,'--case-history','--expected',expected,'--audit-expected',audit_pin,'--image-sha256',image_pin],
                 capture_output=True,env=lab.env,timeout=40)
            if label!='current':
                require(result.returncode==2 and not result.stdout and
                        result.stderr.startswith(b'Recovery blocked.'),'untrusted recovery')
                rejected.append(label)
            else:
                require(result.returncode==0,'paired restore failed')
                restored=json.loads(result.stdout)
                original=stats[feed.tenant]
                require(restored==dict(**original['offline_review']['archive_match'],
                        history=original['history'],case_history=original['case_history'],revoked=True,promoted=False,
                        pending_operations=0,customer_acceptance='pending'),'inconsistent recovered history')
                original['paired_restore']=dict(rejected=rejected,**restored)


def check_cut(cfg,feed,proof):
    """Paused live gauges omit inactive work. Replay the exact signed history instead."""
    receipt,key,pin=proof
    history=checked_history(cfg,feed.binding,receipt,key,pin,paused=True)
    head=receipt['body']['head']
    require(history==dict(reports=HALF,failures=sum(row[1]=='fail' for row in feed.prefix),
            unknowns=sum(row[1]=='unknown' for row in feed.prefix),
            outstanding_adverse=feed.pending,latest_referenced=False,paused_queue=feed.queued),
            'paused history mismatch')
    with txn(cfg,feed.tenant,False) as db:
        require(verify(db,cfg,feed.tenant)==head,'changed restart head')
        status=view(db,cfg['tenants'][feed.tenant],now(),None)
        require(status['state']=='paused' and status['enrollment']==feed.binding[1] and
                status['bindings']==[list(feed.binding[2:])],'changed paused enrollment')


def guarded_resume(lab,feeds):
    proofs,_=lab.checkpoints(None)
    lab.cfg['require_restart_checkpoints']=True
    lab.path.write_text(canonical(dict(lab.cfg,checkpoint_reviewers=lab.review_policy)))
    cfg=load(lab.path)
    heads={}
    for tenant,_,path,pin in proofs:
        receipt=json.loads(path.read_bytes())
        require(digest(receipt)==pin,'changed restart receipt')
        heads[tenant]=(receipt,lab.witnesses[tenant].public_key(),pin)
    require(len(proofs)==len(feeds)==len(heads) and set(heads)=={f.tenant for f in feeds},
            'incomplete restart coverage')
    for feed in feeds:
        check_cut(cfg,feed,heads[feed.tenant])
    missing=lab.reject_restart(proofs[:-1])
    swapped=lab.reject_restart([(a[0],*b[1:]) for a,b in zip(proofs,reversed(proofs),strict=True)])
    count=lab.engine(checkpoints=proofs)
    lab.client.base_url=lab.api
    for feed in feeds:
        check_cut(load(lab.path),feed,heads[feed.tenant])
        feed.check_pause()
    # Do not resume either tenant until both histories and grant denials agree.
    for feed in feeds:
        feed.resume()
    return dict(checkpoint_tenants=count,missing_exit=missing,swapped_exit=swapped,
                paused_replays=2*len(feeds),denied_grants=2*len(feeds),owner_resumes=len(feeds))


def exercise(lab):
    lab.engine()
    lab.client.base_url=lab.api
    feeds=[Source(lab,t) for t in TENANTS]
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(Source.pause_batch,feeds))
        shutdown=lab.stop('engine')
        archives=[feed.checkpoint() for feed in feeds]
        for feed in feeds:
            feed.evaluations(stopped=True)
        restart=guarded_resume(lab,feeds)
        restart['shutdown']=shutdown
        markers=[(feed.inbox/'.scope').read_bytes() for feed in feeds]
        cursors=[feed.restore(a,peer) for feed,a,peer in zip(feeds,archives,reversed(markers),strict=True)]
    damage=[]
    feeds[0].batch(lambda:damage.append(isolate_damage(feeds[0],feeds[1],archives[0])))
    incident,=damage
    wait(lambda:all(feed.evaluations() for feed in feeds),'adverse backlog recovery',seconds=150)
    stats={}
    for i,feed in enumerate(feeds):
        cfg=load(lab.path)
        headers = {'Authorization':'Bearer '+feed.owner, 'Accept':'text/plain'}
        response = lab.client.get(lab.api+'/v1/'+feed.tenant+'/assessment-metrics',headers=headers)
        require(response.status_code==200, 'drained metrics unavailable')
        for gauge in ('pending_bindings','pending_adverse'):
            require('cyberengine_assessment_'+gauge+' 0' in response.text.splitlines(),
                    'incomplete assessment drain')
        feed.drain['drained_gauges'] = 2
        archive=feed.checkpoint()
        for source,wrong in ((feed,archives[i]),(feeds[1-i],archives[1-i])):
            try:
                custody.confirm(cfg,feed.binding,source.public,source.second,*wrong)
            except ValueError:
                pass
            else:
                raise RuntimeError('unexpected checkpoint accepted')
        feed.archive_pin=archive[1]
        feed.earlier=feed.folder/'before-withdrawal'
        snapshot(cfg,feed.tenant,feed.earlier)
        feed.call('assessment-command',dict(command='revoke',enrollment=feed.binding[1]))
        feed.pin.unlink()
        try:
            publish(lab.client,feed.binding,feed.token,feed.pin,feed.inbox,feed.state,
                    feed.folder/'absent.json',feed.folder/'absent.sig','0'*64)
        except PermissionError:
            feed.publication.update(revoked_before_read=True,packets=len(feed.packets))
        else:
            raise RuntimeError('publisher ignored withdrawal')
        try:
            feed.send()
        except PermissionError:
            pass
        else:
            raise RuntimeError('revocation ignored')
        records=custody.confirm(cfg,feed.binding,feed.public,feed.second,*archive)
        audit_key=Ed25519PrivateKey.generate()
        receipt=seal(cfg,feed.tenant,audit_key)
        history=checked_history(cfg,feed.binding,receipt,audit_key.public_key(),digest(receipt),quality=True)
        with txn(cfg,feed.tenant,False) as db:
            db.execute('PRAGMA query_only=ON')
            require(verify(db,cfg,feed.tenant)==receipt['body']['head'],'changed case checkpoint')
            linkage=open_case_history(db,feed.binding)
        quality=history.pop('quality')
        require(quality['outcomes']['fail']==feed.drain['failures'] and
                quality['outcomes']['unknown']==feed.drain['unknowns']+quality['reasons']['missing'] and
                quality['last_evaluation']==dict(result='pass',reason='reported'),
                'unexpected scheduled outcomes after withdrawal')
        require(history==dict(reports=len(records),failures=feed.drain['failures'],
                unknowns=feed.drain['unknowns'],outstanding_adverse=0,latest_referenced=True),
                'assessment replay after withdrawal')
        stats[feed.tenant]=dict(history=history,quality=quality,restored_next=cursors[i],ordered_rows=feed.check_history(),
            interruption=feed.recovery,assessments=feed.drain,publication=feed.publication,
            offline_review=review_after_withdrawal(cfg,feed,feeds[1-i],archive),
            verified_receipts=len(records),stale_rejected=True,cross_tenant_rejected=True,
            case_history=linkage,revoked_before_read=True,post_revocation_review='metadata only')
    lab.stop('engine')
    restore_stopped(lab,feeds,stats)
    return dict(scope='isolated synthetic HTTPS',api_restarts=1,guarded_resume=restart,tenants=stats,journal_damage=incident,production='held',
                independent_custody=False,customer_acceptance='pending')


def aging(lab):
    """Recover a stale pass and a stale failure, each followed by a deferral."""
    from scripts.restore_delivery import rehearse
    lab.engine()
    lab.client.base_url = lab.api
    cfg = load(lab.path)
    saved = {}
    for tenant in TENANTS:
        feed = Source(lab,tenant)
        plan = feed.binding[1]
        packet = canonical(dict(tenant=tenant,enrollment=plan,control='access-policy',asset='app',
                                sequence=1,previous=GENESIS,observed_at=now()-960,
                                report={'result':tenant=='harbor'})).encode()
        feed.packets.append((packet,feed.source.sign(packet)))
        feed.stage(1,*feed.packets[0])
        require(feed.send()==dict(state='accepted',sequence=1),'old observation not delivered')

        def result(generation):
            with txn(cfg,tenant,False) as db:
                row = db.execute('SELECT results FROM assessment WHERE plan=? AND generation=?',
                                 (plan,generation)).fetchone()
                return json.loads(row[0])[0] if row else None

        wait(lambda:result(1),'stale evaluation',seconds=25)
        first = result(1)
        require(first['result']=='unknown' and first['reason']=='stale' and first['evidence'],
                'stale evidence used as current')
        answer = lab.client.post(f'/v1/{tenant}/maintenance',
            headers={'Authorization':'Bearer '+issue(lab.path,tenant,'admin')},
            json=dict(source='identity',expires=now()+180))
        require(answer.status_code==200,'maintenance failed')
        feed.call('assessment-command',dict(command='run',enrollment=plan))
        wait(lambda:result(2),'deferred evaluation',seconds=25)
        second = result(2)
        require(second['result']=='deferred' and second['reason']=='maintenance'
                and second['evidence']==first['evidence'] and second['incident']==first['incident'],
                'maintenance replaced evidence')
        archive = feed.checkpoint()
        feed.call('assessment-command',dict(command='revoke',enrollment=plan))
        saved[tenant] = (feed,archive,first,second)
    lab.stop('engine')
    results = {}
    for tenant,(feed,archive,first,second) in saved.items():
        key = Ed25519PrivateKey.generate()
        receipt = seal(cfg,tenant,key)
        image = lab.root/(tenant+'.sealed')
        require(snapshot(cfg,tenant,image)==receipt['body']['head'],'aging snapshot mismatch')
        with txn(cfg,tenant,False) as db:
            db.execute('PRAGMA query_only=ON')
            require(verify(db,cfg,tenant)==receipt['body']['head'],'moved aging checkpoint')
            before = open_case_history(db,feed.binding)
        restored = rehearse(cfg,feed.binding,feed.public,feed.second,*archive,
                            key.public_key().public_bytes_raw(),receipt,digest(receipt),
                            image,sha256(image.read_bytes()).hexdigest(),case_history=True)
        require(restored['case_history']==before and restored['revoked'] and not restored['promoted'],
                'aging case changed on recovery')
        results[tenant] = dict(evaluations=[first['result'],second['result']],
                               source_failures=restored['history']['failures'],case_history=before,
                               matched_rows=restored['matched_rows'],revoked=restored['revoked'],
                               promoted=restored['promoted'],pending=restored['pending_operations'])
    return results


def contention(lab):
    """Hold one real tenant writer while the peer ingests and evaluates a signed gap."""
    lab.engine()
    lab.client.base_url = lab.api
    cfg = load(lab.path)
    blocked,peer = (Source(lab,t) for t in TENANTS)

    def submit(feed,value):
        raw = canonical(dict(tenant=feed.tenant,enrollment=feed.binding[1],control='access-policy',
                             asset='app',sequence=1,previous=GENESIS,observed_at=now(),
                             report={'result':value})).encode()
        feed.stage(1,raw,feed.source.sign(raw))
        require(feed.send()==dict(state='accepted',sequence=1),'contention report refused')

    def evaluated(feed,expected):
        with txn(cfg,feed.tenant,False) as db:
            rows = db.execute('SELECT generation,results FROM assessment').fetchall()
            if not rows:
                return False
            verify(db,cfg,feed.tenant)
            (generation,body), = rows
            item, = json.loads(body)
            (report,), = db.execute('SELECT body FROM report_history WHERE plan=?',(feed.binding[1],))
            require(generation==1 and item['report_ref']==digest(json.loads(report))
                    and item['reason']=='reported' and item['result']==expected
                    and item['evidence'] and item['incident'],'wrong contended evaluation')
            return True

    submit(blocked,False)
    with txn(cfg,blocked.tenant) as held:
        due,generation = held.execute("SELECT due,generation FROM plan WHERE state='active'").fetchone()
        require(generation==0 and now()<due,'missed lock window')
        head = verify(held,cfg,blocked.tenant)
        # Allow a full polling interval before the peer's report exists.
        # The stalled writer waits up to five seconds in store.txn.
        time.sleep(max(0,due+1.1-time.time()))
        start = time.time_ns()
        submit(peer,None)
        wait(lambda:evaluated(peer,'unknown'),'peer assessment',seconds=8)
        end = time.time_ns()
        submitted_ms = (start-due*10**9)//10**6
        confirmed_ms = (end-due*10**9)//10**6
        require(1000<=submitted_ms<confirmed_ms<5000 and
                confirmed_ms//1000>=submitted_ms//1000+2,'peer missed tenant lock window')
        require(verify(held,cfg,blocked.tenant)==head and
                not held.execute('SELECT 1 FROM assessment').fetchone(),'blocked history changed')
    wait(lambda:evaluated(blocked,'fail'),'stalled tenant recovery',seconds=15)
    for feed in (blocked,peer):
        result = feed.call('assessment-command',dict(command='revoke',enrollment=feed.binding[1]))
        require(result==dict(state='revoked'),'contention withdrawal failed')
        feed.check_pause()
    shutdown = lab.stop('engine')
    require(evaluated(blocked,'fail') and evaluated(peer,'unknown'),'lost contended evaluation')
    return dict(blocked=blocked.tenant,peer=peer.tenant,submitted_after_due_ms=submitted_ms,
                confirmed_after_due_ms=confirmed_ms,peer_result='unknown',recovered_result='fail',
                matched_reports=2,withdrawals=2,shutdown=shutdown)


def run_contention():
    with tempfile.TemporaryDirectory() as directory:
        lab = Lab(Path(directory))
        try:
            return contention(lab)
        finally:
            lab.close()


def run_aging():
    with tempfile.TemporaryDirectory() as directory:
        lab = Lab(Path(directory))
        try:
            return aging(lab)
        finally:
            lab.close()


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
    result['aging'] = run_aging()
    result['contention'] = run_contention()
    print(json.dumps(result,indent=2,sort_keys=True))
