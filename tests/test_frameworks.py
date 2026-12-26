"""Independent controls for scoped comparisons, program reviews and provider clearances."""
import json
import unittest
from unittest.mock import patch
from cyberengine.catalog import ATTESTATIONS, RULES
from cyberengine.frameworks import ELIGIBLE
from cyberengine.mitre import CATALOG, SIGNALS
from cyberengine.store import now,txn
from scripts.layer import extract
from tests import test_service as base
from tests import test_assessment


class FrameworkTests(unittest.TestCase):
    setUpClass = classmethod(base.Platform.setUpClass.__func__)
    tearDownClass = classmethod(base.Platform.tearDownClass.__func__)
    setUp = base.Platform.setUp
    token = base.Platform.token
    request = base.Platform.request
    emit = base.Platform.emit
    cases = base.Platform.cases
    enroll = test_assessment.ScanSuite.enroll
    act = test_assessment.ScanSuite.act
    run_due = test_assessment.ScanSuite.run_due
    report = test_assessment.ScanSuite.report

    def program(self,event,reference='DM.4.1',framework='inform',code=200,**kwargs):
        return self.request('reviewer','program-review',dict(framework=framework,items=[
            dict(reference=reference,evidence=event['uid'])]),code,**kwargs)

    def test_catalog_references(self):
        ids = CATALOG['mapped_by_domain']
        self.assertEqual({k:len(v) for k,v in ids.items()},dict(enterprise=32,mobile=7,ics=12,atlas=10))
        self.assertEqual(len(CATALOG['atlas_ids']),240)
        self.assertEqual(set().union(*ids.values())-set(SIGNALS),{'T1590'})
        for domain,rows in ids.items():
            self.assertLessEqual(set(rows),set(CATALOG[domain+'_ids']))
        self.assertEqual(len(set(CATALOG['engage'])),31)
        self.assertEqual(len(set(CATALOG['inform'])),81)
        for k,groups in ELIGIBLE.items():
            refs = {i if k=='engage' else i.rsplit('.',1)[0] for i in CATALOG[k]}
            self.assertLessEqual(set(groups),refs)
            self.assertLessEqual(set().union(*groups.values()),set(RULES))

    def test_domain_review(self):
        for domain,asset,kind,tid in [('mobile','phone','mobile_data','T1533'),
                                      ('ics','plant','plant_access','T0859'),
                                      ('atlas','model','model_policy','AML.T0051')]:
            with self.subTest(domain=domain):
                e = base.ev(kind,tid,asset)
                self.emit(e)
                body = dict(domain=domain,origin='internal',asset=asset,start=e['at']-3,end=e['at'],
                            release='2026.12' if domain=='atlas' else '20.2',
                            expected=[dict(technique=tid,evidence=e['uid'])])
                review = self.request('reviewer','exercise-comparison',body)
                self.assertEqual(review['results'],{tid:'linked'})
                drafts = review['blueprints']
                self.assertEqual(set(drafts),{'executive','intrusion_analysis','campaign','threat_actor'})
                self.assertTrue(drafts['intrusion_analysis']['d3fend_candidates'])
                self.assertEqual(drafts['campaign']['causal_relationships'],[])
                self.assertIsNone(drafts['threat_actor']['actor'])
                self.assertNotIn(e['uid'],json.dumps(review))
                if domain=='atlas':
                    self.assertIsNone(review['navigator'])
                    self.assertIsNone(review['attack_flow'])
                else:
                    layer = json.dumps(review['navigator'])
                    self.assertEqual(extract(layer,domain),[dict(technique=tid)])
                    with self.assertRaises(ValueError):
                        extract(layer,'enterprise')
                    root,action = review['attack_flow']['objects']
                    self.assertEqual(root['start_refs'],[action['id']])
                    self.assertNotIn('command_ref',action)
                for changes,status in [(dict(asset='app'),403),(dict(expected=[dict(technique='T1595')]),422),
                           (dict(release='20.2' if domain=='atlas' else '2026.12'),422)]:
                    self.request('reviewer','exercise-comparison',body|changes,status)

    def test_scope_and_clearance_pairing(self):
        e = base.ev('mobile_outage','a','phone',now()-10)
        other = base.ev('mobile_outage','b','phone',now()-10)
        self.emit(e|dict(asset='plant'),code=403)
        self.request('runtime','events',dict(events=[e]),403)
        self.emit(e)
        self.emit(other)
        c = next(c for c in self.cases() if e['uid'] in c['ids'])
        def decision(actor,action,uid,code=200):
            return self.request(actor,'decision',dict(case=c['id'],action=action,basis='telemetry',evidence=uid),code)
        decision('analyst','ack',e['uid'])
        good = base.ev('mobile_outage_cleared','resolved','phone',remediates=e['uid'])
        self.emit(good|dict(remediates='0'*64),code=422)
        self.emit(good|dict(at=e['at']),code=422)
        self.emit(good|dict(kind='mobile_data_cleared'),code=422)
        self.emit(good|dict(kind='device_ok'),code=422)
        wrong = base.ev('mobile_outage_cleared','unrelated','phone',remediates=other['uid'])
        self.emit(wrong)
        decision('reviewer','verify',wrong['uid'],422)
        self.emit(good)
        decision('owner','verify',good['uid'],403)
        decision('reviewer','verify',good['uid'])
        self.assertEqual(decision('owner','close',good['uid'])['state'],'closed')

    def test_all_attestations(self):
        for kind,(_,_,typ,_) in ATTESTATIONS.items():
            asset = dict(mobile='phone',repository='repo',industrial='plant',ai='model')[typ]
            event = base.ev(kind,kind,asset,now()-15)
            self.emit(event)
            self.emit(base.ev(kind+'_cleared',kind+'-done',asset,remediates=event['uid']))
        self.assertEqual(len(self.cases()),len(ATTESTATIONS))
        self.request('custodian','audit')

    def test_program_context_only(self):
        event = base.ev('artex_signal')
        self.emit(event)
        result = self.program(event)
        self.assertIsNone(result['maturity_score'])
        self.assertEqual(len(result['remaining']),21)
        self.assertEqual(self.program(event,'EAC0001','engage')['linked_context'],['EAC0001'])
        self.program(event,'DM.8.1',code=422)
        self.program(event,'DM.4.999',code=422)
        self.program(event,code=422,t='summit')
        self.request('owner','program-review',dict(framework='inform',items=[
            dict(reference='DM.4.1',evidence=event['uid'])]),403)
        self.request('reviewer','program-review',dict(framework='inform',items=[
            dict(reference='DM.4.1',evidence=event['uid'])]*2),422)
        case, = self.cases()
        for actor,action in [('analyst','ack'),('reviewer','false_positive')]:
            self.request(actor,'decision',dict(action=action,case=case['id'],basis='approved_change',
                                             evidence=event['uid']))
        self.program(event,code=422)

    def test_program_rechecks_assessment_grant(self):
        plan = self.enroll()
        self.report(plan)
        row, = self.run_due(plan)
        event = {'uid':row['evidence']}
        self.program(event,'TE.5.1')
        self.act(plan,'pause')
        self.program(event,'TE.5.1',code=409)
        self.act(plan,'revoke')
        self.program(event,'TE.5.1',code=409)

    def test_program_integrity(self):
        event = base.ev('edge_alert')
        self.emit(event)
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE event SET source='identity'")
        self.program(event,code=503)

    def test_expired_and_unknown_evidence_remain_unlinked(self):
        plan = self.enroll()
        self.report(plan,'unknown',now()-10)
        gap, = self.run_due(plan)
        self.program({'uid':gap['evidence']},'TE.5.1',code=422)
        self.report(plan,'fail',now()-5)
        failed, = self.run_due(plan)
        self.program({'uid':failed['evidence']},'TE.5.1')
        self.report(plan,'pass')
        self.program({'uid':failed['evidence']},'TE.5.1',code=409)
        good, = self.run_due(plan)
        self.program({'uid':good['evidence']},'TE.5.1')
        with patch('cyberengine.frameworks.now',return_value=now()+1201):
            self.program({'uid':good['evidence']},'TE.5.1',code=409)

    def test_verification_blocks_tampered_clearance(self):
        event = base.ev('model_integrity','original','model',now()-10)
        self.emit(event)
        case, = self.cases()
        self.request('analyst','decision',dict(case=case['id'],action='ack',basis='telemetry',
                                               evidence=event['uid']))
        good = base.ev('model_integrity_cleared','proof','model',remediates=event['uid'])
        self.emit(good)
        with txn(self.cfg,'harbor') as db:
            db.execute('UPDATE event SET source=? WHERE uid=?',('identity',good['uid']))
        self.request('reviewer','decision',dict(case=case['id'],action='verify',basis='telemetry',
                                                 evidence=good['uid']),503)
        self.request('analyst','cases',code=503)
        # Inspect the disposable store directly because the case API now fails closed.
        with txn(self.cfg,'harbor',False) as db:
            row=db.execute('SELECT state,verifier FROM incident WHERE id=?',(case['id'],)).fetchone()
            self.assertEqual(tuple(row),('acknowledged',None))
            self.assertEqual(db.execute('SELECT count(*) FROM review WHERE incident=?',
                                        (case['id'],)).fetchone()[0],1)

    def test_reused_signal_denied_across_multiple_techniques(self):
        event = base.ev('model_access','model','model')
        self.emit(event)
        body = dict(domain='atlas',origin='internal',asset='model',release='2026.12',
            start=event['at']-1,end=event['at'],expected=[
                dict(technique=k,evidence=event['uid']) for k in ['AML.T0040','AML.T0044']])
        self.request('reviewer','exercise-comparison',body,422)
        body['expected'][1].pop('evidence')
        review = self.request('reviewer','exercise-comparison',body)
        self.assertEqual(review['linked'],1)
        self.assertEqual(review['blueprints']['executive']['intelligence_gaps'],['AML.T0044'])

    def test_program_does_not_link_an_overdue_pass(self):
        plan = self.enroll()
        self.report(plan,'fail',now()-8)
        self.run_due(plan)
        self.report(plan,'pass',now()-4)
        proof = {'uid':self.run_due(plan)[0]['evidence']}
        self.program(proof,'TE.5.1')
        due = self.request('analyst','assessment-status')['due']
        with patch('cyberengine.frameworks.now',return_value=due+1):
            self.program(proof,'TE.5.1',code=409)
