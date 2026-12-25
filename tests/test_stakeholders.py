"""Access and local review lifecycles under synthetic identities only."""
import json
import unittest
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor

from cyberengine.stage import issue
from cyberengine.store import txn,now,snapshot,recover
from cyberengine.api import create
from cyberengine.assurance import GATES
from tests import test_service as base


class Stakeholders(unittest.TestCase):
    setUpClass = classmethod(base.Platform.setUpClass.__func__)
    tearDownClass = classmethod(base.Platform.tearDownClass.__func__)
    setUp = base.Platform.setUp
    request = base.Platform.request
    token = base.Platform.token
    subject='harbor-member-1'

    def invite(self,previous=None):
        return self.request('admin','stakeholder-invite',dict(subject=self.subject,capabilities=[7,16],
            expires=now()+300,previous=previous))['tag']

    def act(self,user,action,previous,code=200,token=None):
        return self.request(user,'stakeholder-decision',dict(subject=self.subject,action=action,
                            previous=previous),code,token=token)

    def activate(self,previous=None):
        invitation=self.invite(previous)
        approval=self.act('owner','approve',invitation)['tag']
        session=issue(self.path,'harbor','member-1')
        active=self.act('member-1','accept',approval,token=session)
        return active['tag'],session

    def test_invitation_boundary(self):
        body=dict(subject=self.subject,capabilities=[1],expires=now()+300)
        for role in ('member-1','owner','reviewer','analyst','worker'):
            self.request(role,'stakeholder-invite',body,403)
        for subject in ['summit-member-1','harbor-owner','harbor-gateway','not-enrolled']:
            self.request('admin','stakeholder-invite',body|dict(subject=subject),403)
        for bad in [dict(capabilities=x) for x in [[],[0],[17],[True],[2,2]]]+[
                dict(expires=now()-1),dict(expires=now()+90000),dict(role='admin')]:
            self.request('admin','stakeholder-invite',body|bad,422)
        tag=self.invite()
        self.act('admin','approve',tag,403)
        self.act('member-2','accept',tag,403)
        self.act('owner','approve','0'*64,409)
        self.request('member-1','capability-board',code=403)

    def test_approval_requires_fresh_identity_and_mfa(self):
        early=issue(self.path,'harbor','member-1')
        approved=self.act('owner','approve',self.invite())['tag']
        self.act('member-1','accept',approved,403,early)
        self.act('member-1','accept',approved,403,issue(self.path,'harbor','member-1',amr=[]))
        self.request('member-1','capability-board',code=403,token=issue(self.path,'harbor','member-1'))
        declined=self.act('member-1','decline',approved,token=issue(self.path,'harbor','member-1'))
        self.assertEqual(declined['state'],'declined')
        self.request('member-1','capability-board',code=403)

    def test_read_only_and_cross_tenant(self):
        tag,token=self.activate()
        view=self.request('member-1','capability-board',token=token)
        self.assertEqual([c['id'] for c in view['capabilities']],[7,16])
        for key in ('required_evidence','tag','subject','contacts','owner','audit_tag'):
            self.assertNotIn('"'+key+'":',json.dumps(view))
        self.request('member-1','capability-board',code=403,t='summit',token=token)
        for op in ('cases','timeline','scope','audit','gaps','access','release-status','assessment-overview'):
            self.request('member-1',op,code=403,token=token)
        for op in ('gap','assessment-plan','release-review','decision','dispatch','events'):
            self.request('member-1',op,{},403,token=token)
        self.assertEqual(len(self.request('member-1','stakeholder-status',token=token)),1)
        self.act('member-1','revoke',tag,403,token)

    def test_revoke_restart_and_reapproval(self):
        tag,old=self.activate()
        revoked=self.act('owner','revoke',tag)['tag']
        with base.TestClient(create(self.path)) as restarted:
            self.c=restarted
            self.request('member-1','capability-board',code=403,token=old)
            _,new=self.activate(revoked)
            self.request('member-1','capability-board',code=403,token=old)
            self.request('member-1','capability-board',token=new)
            self.request('member-1','logout',{},token=new)
            self.request('member-1','capability-board',code=401,token=new)

    def test_expiry_and_scope_change(self):
        _,token=self.activate()
        with patch('cyberengine.stakeholders.now',return_value=now()+301):
            self.request('member-1','capability-board',code=403,token=token)
            self.assertEqual(self.request('owner','stakeholder-status')[0]['state'],'expired')
        self.scope['assets']['web']['owner']='risk'
        self.request('member-1','capability-board',code=403,token=token)
        self.assertEqual(self.request('owner','stakeholder-status')[0]['state'],'superseded')

    def test_racing_approvals(self):
        tag=self.invite()
        token=self.token('owner')
        def approve(_):
            return self.c.post('/v1/harbor/stakeholder-decision',headers={'Authorization':'Bearer '+token},
                json=dict(subject=self.subject,action='approve',previous=tag)).status_code
        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(sorted(pool.map(approve,range(2))),[200,409])

    def test_tampered_membership_and_backup(self):
        _,token=self.activate()
        path=self.path.parent/'member.backup'
        head=snapshot(self.cfg,'harbor',path)
        self.assertTrue(recover(self.cfg,'harbor',path,head,self.path.parent/'member-copy')['policy_matches'])
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE assurance_history SET body=json_set(body,'$.capabilities[0]',1)")
        self.request('member-1','capability-board',code=503,token=token)
        self.request('custodian','audit',code=503)

    def test_mapping(self):
        board=self.request('owner','capability-board')
        cards=board['capabilities']
        self.assertEqual([c['id'] for c in cards],list(range(1,17)))
        self.assertEqual(sorted(x['task'] for c in cards for x in c['tasks']),[f'NW-{n:03d}' for n in range(1,33)])
        self.assertEqual({g for c in cards for g in c['gates']},set(GATES))
        self.assertTrue(all(c['remaining'] and c['demonstrated'] and c['acceptance']=='pending'
                            and c['verified_local']==0 for c in cards))
        self.assertFalse(board['production_ready'])

    def retest(self):
        row=self.request('owner','gaps')[0]
        return dict(task=row['task'],due=row['due'],owner='risk',severity=row['severity'],
                    retest=row['test'],evidence=row['required_evidence'],state='retest')

    def test_binds_task_retention_and_review(self):
        request=self.retest()
        self.request('owner','gap',request|dict(evidence='0'*64),409)
        self.request('owner','gap',request|dict(task='NW-002',retest='test_02_privacy'),409)
        self.request('owner','gap',request|dict(retest='test_02_privacy'),422)
        self.request('owner','gap',request,409,t='summit')
        self.request('reviewer','gap',request,403)
        result=self.request('owner','gap',request)
        verify=request|dict(previous=result['tag'],state='verified_local')
        self.request('owner','gap',verify,403)
        for change in [dict(owner='dev'),dict(severity='low'),dict(due=now()+4),dict(evidence='0'*64)]:
            self.request('reviewer','gap',verify|change,409)
        closed=self.request('reviewer','gap',verify)
        self.assertEqual(closed['acceptance'],'pending')
        self.request('reviewer','gap',verify,409)
        with patch('cyberengine.stakeholders.now',return_value=now()+86401):
            self.assertEqual(self.request('owner','gaps')[0]['state'],'expired')
        self.request('owner','gap',request|dict(previous=closed['tag'],state='open',evidence=None))
        self.assertEqual(self.request('owner','gaps')[0]['state'],'open')
        self.request('reviewer','gap',verify,409)

    def test_superseded_and_deleted_retest(self):
        request=self.retest()
        submit=self.request('owner','gap',request)
        self.scope['assets']['web']['owner']='risk'
        self.assertEqual(self.request('owner','gaps')[0]['state'],'superseded')
        self.request('reviewer','gap',request|dict(previous=submit['tag'],state='verified_local'),409)
        with txn(self.cfg,'harbor') as db:
            db.execute('DELETE FROM assurance_history')
        self.request('owner','gaps',code=503)

    def test_register_edit_detected(self):
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE gap SET body=json_set(body,'$.severity','low')")
        self.request('owner','capability-board',code=503)
        self.request('custodian','audit',code=503)

    def test_export_limits_and_private_output(self):
        from scripts.stakeholder_view import render,save
        _,token=self.activate()
        board=self.request('member-1','capability-board',token=token)
        html=render(board)
        self.assertEqual(html.count('<details>'),2)
        for marker in ('NW-004','<script','harbor-member-1','audit_tag',token):
            self.assertNotIn(marker,html)
        board['capabilities'][0]['name']='<img src="example">'
        self.assertNotIn('<img',render(board))
        out=self.path.parent/'member-view.html'
        save(board,out)
        self.assertEqual(out.stat().st_mode & 0o777,0o600)
        with self.assertRaises(FileExistsError):
            save(board,out)
        with self.assertRaises(ValueError):
            render(board|dict(production_ready=True))
        with self.assertRaises(ValueError):
            render(board|dict(capabilities=[]))
