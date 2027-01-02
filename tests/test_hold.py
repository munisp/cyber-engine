"""Fabricated organizations only. Local evidence review cannot grant release authority."""
import concurrent.futures
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from cyberengine.api import create
from cyberengine.store import now,txn
from tests import test_service as base


class HoldTests(unittest.TestCase):
    setUpClass = classmethod(base.Platform.setUpClass.__func__)
    tearDownClass = classmethod(base.Platform.tearDownClass.__func__)
    setUp = base.Platform.setUp
    token = base.Platform.token
    request = base.Platform.request
    emit = base.Platform.emit
    cases = base.Platform.cases

    def state(self,tenant='harbor'):
        return self.request('reviewer','release-status',t=tenant)

    def submit(self):
        version = self.state()['version']
        request = dict(gate='identity',action='submit',version=version)
        tag = self.request('owner','release-review',request)['tag']
        return request|dict(previous=tag,action='examine')

    def test_independent_reviewer_and_no_production_operation(self):
        request = self.submit()
        self.request('owner','release-review',request,403)
        self.request('admin','release-review',request,403)
        self.request('reviewer','release-review',request|dict(action='approve'),422)
        self.request('reviewer','release-review',request|dict(production_ready=True),422)
        self.request('reviewer','release-review',request|dict(gate='invalid'),422)
        self.request('reviewer','release-review',request|dict(gate='operations'),409)
        result = self.request('reviewer','release-review',request)
        self.assertEqual(result['local_review'],'examined')
        self.assertFalse(result['production_ready'])
        self.request('reviewer','release-review',request,409)
        view = self.state()
        self.assertEqual(view['release'],'held')
        self.assertEqual(len(view['gates']),8)
        self.assertEqual({row['acceptance'] for row in view['gates'].values()},{'pending'})

    def test_revocation_and_corrections(self):
        request = self.submit()
        for actor,action,state in [('reviewer','request_changes','changes_requested'),
                                   ('owner','submit','submitted'),('reviewer','examine','examined'),
                                   ('owner','withdraw','withdrawn')]:
            receipt = self.request(actor,'release-review',request|dict(action=action))
            self.assertEqual(receipt['local_review'],state)
            request['previous'] = receipt['tag']
        self.request('reviewer','release-review',request,409)
        self.request('custodian','audit')

    def test_tenant_and_current_scope(self):
        request = self.submit()
        self.request('reviewer','release-review',request,409,t='summit')
        self.request('reviewer','release-review',request,403,t='summit',token=self.token('reviewer'))
        self.assertEqual(self.state('summit')['gates']['identity']['local_review'],'unreviewed')
        self.scope['public_routes']=[]
        self.request('reviewer','release-review',request,409)
        self.assertEqual(self.state()['gates']['identity']['local_review'],'superseded')

    def test_concurrent_decisions(self):
        request = self.submit()
        def decide(action):
            r = self.c.post('/v1/harbor/release-review',headers={'Authorization':'Bearer '+self.token('reviewer')},
                            json=request|dict(action=action))
            return r.status_code
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            self.assertEqual(sorted(pool.map(decide,['examine','request_changes'])),[200,409])

    def test_expiry_and_stale_checkpoint(self):
        request = self.submit()
        expires = self.state()['gates']['identity']['last']['expires']
        with patch('cyberengine.release_review.now',return_value=expires):
            self.request('reviewer','release-review',request,409)
            self.assertEqual(self.state()['gates']['identity']['local_review'],'expired')
        with patch('cyberengine.release_review.artifact_set',return_value='0'*64):
            self.request('reviewer','release-review',request,409)
            self.assertEqual(self.state()['gates']['identity']['local_review'],'superseded')

    def test_provider_evidence_bound_to_release_and_continuity(self):
        gates = self.state()['gates']
        for gate in ('real_sources','continuity'):
            self.assertIn('providers.json',gates[gate]['artifacts'])
            self.assertEqual(gates[gate]['acceptance'],'pending')
        from scripts.checkpoint import NAME,REPORTS
        with tempfile.TemporaryDirectory() as d,patch('cyberengine.release_review.BASE',Path(d)):
            (Path(d)/'evidence').mkdir()
            for path in [Path(NAME),*(Path('evidence')/f for f in REPORTS)]:
                (Path(d)/path).write_bytes(path.read_bytes())
            self.assertEqual(self.state()['release'],'held')
            self.assertEqual({name for g in gates.values() for name in g['artifacts']}, REPORTS)
            for filename in sorted(REPORTS):
                with self.subTest(filename=filename):
                    target = Path(d)/'evidence'/filename
                    saved = target.read_bytes()
                    target.write_bytes(b'{}')
                    self.request('reviewer','release-status',code=503)
                    target.write_bytes(saved)
            self.assertEqual(self.state()['release'],'held')
            manifest = Path(d)/NAME
            raw = manifest.read_text()
            manifest.write_text('{"version":1,'+raw[1:])
            self.request('reviewer','release-status',code=503)
            manifest.unlink()
            manifest.symlink_to(Path(NAME).resolve())
            self.request('reviewer','release-status',code=503)

    def test_no_evidence_on_missing_files(self):
        with tempfile.TemporaryDirectory() as d,patch('cyberengine.release_review.BASE',Path(d)):
            self.request('reviewer','release-status',code=503)

    def test_modified_review_blocked(self):
        self.submit()
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE release_review SET body=json_set(body,'$.state','examined')")
        self.request('custodian','audit',code=503)
        self.request('reviewer','release-status',code=503)

    def test_deleted_reviews_detected_after_restart(self):
        request = self.submit()
        self.app = create(self.path)
        with base.TestClient(self.app) as client:
            self.c = client
            self.request('reviewer','release-review',request)
            with txn(self.cfg,'harbor') as db:
                db.execute('DELETE FROM release_review')
            self.request('reviewer','release-status',code=503)

    def test_config_cannot_assert_acceptance(self):
        cfg = json.loads(self.path.read_text())
        cfg['tenants']['harbor']['acceptance']='accepted'
        with tempfile.TemporaryDirectory() as d:
            f = Path(d)/'settings.json'
            f.write_text(json.dumps(cfg))
            with self.assertRaises(HTTPException):
                create(f)

    def test_gateway_time_scope_and_privacy(self):
        stamp = now()-1800
        marker = base.ev('artex_signal','marker',at=stamp)
        self.emit(marker)
        request = dict(evidence=marker['uid'])
        for e in [base.ev('process_alert','early',at=stamp-901),
                  base.ev('process_alert','late',at=stamp+901),
                  base.ev('process_alert','other',asset='web',at=stamp)]:
            self.emit(e)
        first = self.request('reviewer','gateway-review',request)
        self.assertEqual(first['context'],'unknown')
        self.assertTrue(first['window_complete'])
        self.emit(base.ev('identity_anomaly','additional',principal='partner',at=stamp+900))
        before = self.cases()
        result = self.request('reviewer','gateway-review',request)
        self.assertEqual(result['additional_open_alerts'],{'runtime':0,'identity':1,'network':0})
        self.assertEqual(self.cases(),before)
        for secret in [marker['uid'],'partner','harbor']:
            self.assertNotIn(secret,json.dumps(result))
        self.request('admin','maintenance',dict(source='identity',expires=now()+100))
        self.assertIsNone(self.request('reviewer','gateway-review',request)['additional_open_alerts']['identity'])

    def test_gateway_closed_and_untrusted_inputs(self):
        marker = base.ev('artex_signal','marker')
        self.emit(marker)
        request = dict(evidence=marker['uid'])
        self.request('reviewer','gateway-review',request,422,t='summit')
        self.request('analyst','gateway-review',request,403)
        self.request('reviewer','gateway-review',request|dict(target='example.invalid'),422)
        case, = self.cases()
        for actor,action in [('analyst','ack'),('reviewer','false_positive')]:
            self.request(actor,'decision',dict(action=action,case=case['id'],
                basis='approved_change',evidence=marker['uid']))
        self.request('reviewer','gateway-review',request,422)


class PreflightTests(unittest.TestCase):
    def setUp(self):
        from scripts.checkpoint import REPORTS
        self.data = {'evidence/'+f:(Path('evidence')/f).read_bytes() for f in REPORTS}
        from scripts.native_pins import LOCKS
        for source in ('ops/tasks.txt','pilot-backlog.csv','config/mitre.json',*LOCKS):
            self.data[source]=Path(source).read_bytes()
        self.data['example.py']=b'synthetic'
        self.seal()

    def seal(self):
        from scripts.checkpoint import NAME,inventory
        self.data[NAME] = json.dumps(inventory(self.data)).encode()

    def test_resealed_indexer_report_needs_both_checks_and_ordered_exits(self):
        for name, path, checks in [('opencti',['search'],6), ('wazuh',[],10)]:
            root=['checks',name,'provider',*path,'lifecycle']
            exits=root+['exits']
            self.assert_evidence_rejected('providers',[
                (root,{}), (root+['cluster_checks'],checks-1), (root+['cluster_checks'],float(checks)),
                (exits,[]), (exits+[0,'phase'],'final'), (exits+[0,'status'],-9),
                (exits+[-1,'status'],0), (exits+[-1,'status'],143.0)])
        self.assert_evidence_rejected('providers',[
            (['checks','wazuh','provider','lifecycle','exits',i,'status'],143) for i in (2,3)])

    def test_changed_native_sources_cannot_be_resealed(self):
        from scripts.native_pins import LOCKS
        from scripts.preflight import inspect
        for path in LOCKS:
            original=self.data[path]
            self.data[path]+=b' '
            self.seal()
            with self.subTest(path=path), self.assertRaisesRegex(ValueError,'native input'):
                inspect(self.data)
            self.data[path]=original

    def test_resealed_provider_inputs_require_before_and_after_checks(self):
        for profile, key in [('wazuh','security'), ('velero','velero'), ('opencti','graphql'),
                             ('misp','mispjson'), ('cluster','k8saudit')]:
            prefix=[] if profile=='cluster' else ['checks',profile]
            path=prefix+['inputs',key]
            self.assert_evidence_rejected('cluster' if not prefix else 'providers',[
                (path,None), (path+['sha256'],'0'*64), (path+['before_use'],0),
                (path+['after_stop'],True), (path+['after_stop'],0)])
        self.assert_evidence_rejected('providers',[
            (['checks','velero','inputs','velero','before_use'],16),
            (['checks','wazuh','inputs','launcher','before_use'],4),
            (['checks','opencti','inputs','securityadmin','before_use'],3)])

    def test_production_check_never_approves(self):
        from scripts.preflight import inspect
        report = inspect(self.data)
        self.assertEqual(report['release'],'held')
        self.assertFalse(report['production_ready'])
        self.assertEqual(len(report['pending']),8)
        self.data['example.py']=b'changed'
        with self.assertRaises(ValueError):
            inspect(self.data)

    def test_rehashed_claims_are_insufficient(self):
        from scripts.preflight import inspect
        for name,key,value in [('services','production','approved'),('mitre','tool_execution',True),
                               ('stream','missing_or_extra_rows',1),('cluster','workloads',1),
                               ('frameworks','effectiveness','certified')]:
            path = 'evidence/'+name+'.json'
            saved = self.data[path]
            self.data[path]=json.dumps(json.loads(saved)|{key:value}).encode()
            self.seal()
            with self.assertRaises(ValueError):
                inspect(self.data)
            self.data[path]=saved

    def test_resealed_local_issuer_source_and_startup_must_match(self):
        from scripts.preflight import inspect
        from scripts.issuer_runtime import distribution
        for name, path in [('desk', ['issuer_start']), ('services', ['issuer_start']),
                           ('resilience', ['keycloak','issuer_start','initial']),
                           ('resilience', ['keycloak','issuer_start','rollover'])]:
            self.assert_evidence_rejected(name, [(path, None)] + [
                (path+[field], value) for field, value in [
                    ('distribution','0'*64), ('realm','other'), ('ready_ms',90_001),
                    ('ready_ms',True), ('copy_ms',0), ('metadata_bound',1),
                    ('signing_bits',1024), ('build_ms',240_001)]])
        source = 'ops/services.lock.json'
        self.data[source] = self.data[source].replace(distribution().encode(), b'0'*64)
        self.seal()
        with self.assertRaises(ValueError):
            inspect(self.data)

    def test_rollover_cannot_hide_copy_or_rebuilds_in_ready_time(self):
        from scripts.preflight import check_resilience
        report = json.loads(self.data['evidence/resilience.json'])
        issuer = report['keycloak']
        for stage, start in issuer['issuer_start'].items():
            old = issuer['handoff_ms'][stage]
            issuer['handoff_ms'][stage] = start['copy_ms'] + start['ready_ms'] - 1
            with self.assertRaises(ValueError):
                check_resilience(report)
            issuer['handoff_ms'][stage] = old
        issuer['issuer_start']['rollover']['build_ms'] += 1
        with self.assertRaises(ValueError):
            check_resilience(report)

    def test_opencti_requires_both_application_roles_to_retire(self):
        prefix=['checks','opencti','provider']
        self.assert_evidence_rejected('providers',[
            (prefix+['application_scope_checks'],value) for value in (True,2,3.0,4)]+[
            (prefix+['search','reader','application_withdrawals_checked'],value)
            for value in (True,4,5.0,6)])

    def test_opencti_scope_requires_both_index_fences_and_retirement_after_restart(self):
        reader=['checks','opencti','provider','search','reader']
        self.assert_evidence_rejected('providers', [
            (reader+[key],value) for key,value in (
                ('revision_bound_reads',1),('observer_checks',3),('separation_checks',5),
                ('retired_observer_denials',1),('retired_reader_denials',1),
                ('retired_service_denials',2),('fixture_checks',4),
                ('identical_rewrites_rejected',True),('restarts',1))])

    def test_resealed_opencti_recovery_requires_a_verified_interruption(self):
        prefix=['checks','opencti','provider']
        self.assert_evidence_rejected('providers',[(prefix+fields,value) for fields,value in [
            (['interruption_exit'],0),(['interruption_exit'],-15),(['interruption_exit'],-9.0),
            (['launches'],[]),(['launches',0,'phase'],'planned_restart'),
            (['launches',1,'ready_ms'],True),(['launches',2,'ready_ms'],0),
            (['launches',2,'phase'],'planned_restart'),(['launches',2,'ready_ms'],600000),
            (['recovered_ms'],0),(['recovered_ms'],600000),(['recovered_ms'],True),
            (['reader_handoff_verified'],1),(['application_position_checks'],5),
            (['platform_restarts'],1),(['anonymous_denials'],2),(['graphql_reads'],2)]])

    def test_opencti_receipt_requires_ordered_recovery_under_local_custody(self):
        prefix=['checks','opencti','provider','receipt']
        self.assert_evidence_rejected('providers',[(prefix+fields,value) for fields,value in [
            ([],{}),(['independent_custody'],True),(['independent_custody'],0),
            (['writer_exits'],[74,73]),(['writer_exits'],[73,74.0]),
            (['incomplete_refusals'],True),(['incomplete_refusals'],0),
            (['verified_phases'],[]),(['verified_phases',0],'after_interruption'),
            (['verified_phases',1],'planned_restart'),(['verified_phases',2],'after_withdrawal'),
            (['verified_phases',3],'reader_handoff')]])

    def test_opencti_recovery_time_must_include_the_last_launch(self):
        from scripts.preflight import inspect
        path='evidence/providers.json'
        report=json.loads(self.data[path])
        row=report['checks']['opencti']['provider']
        row['recovered_ms']=row['launches'][2]['ready_ms']-1
        self.data[path]=json.dumps(report).encode()
        self.seal()
        with self.assertRaises(ValueError):
            inspect(self.data)

    def test_shortened_opencti_history_rejected_even_if_all_summaries_match(self):
        from scripts.preflight import inspect
        path='evidence/providers.json'
        report=json.loads(self.data[path])
        row=report['checks']['opencti']
        row['bound_grants']=row['grant_tls_connections']=126
        row['cadence']['offline_replay']['provenance']['matched_grants']=126
        for item in [row['chain'],*row['signed_queue']['interruptions']]:
            item['grant_history']['matched_grants']=126
        self.data[path]=json.dumps(report).encode()
        self.seal()
        with self.assertRaises(ValueError):
            inspect(self.data)

    def test_rehashed_search_claims_are_rejected(self):
        from scripts.preflight import inspect
        path='evidence/providers.json'
        baseline=self.data[path]
        for scope,key,value in [('search','verified_tls',1),('search','wrong_ca_rejected',False),
                                ('search','anonymous',200),('search','separate_index',200),
                                ('search','retired',200),('search','reader',None),
                                ('reader','fields',9),('reader','lifecycle_matched',1),
                                ('reader','excluded',200),('reader','search',200),
                                ('reader','retired',200),('reader','pattern','extra'),
                                ('reader','restarts',True),('reader','scoped_reads',1),
                                ('reader','retired_service_denials',1),('reader','search_denials',1),
                                ('reader','exclusions',1),('reader','fixture_checks',2),('provider','platform_restarts',0),
                                ('provider','graphql_reads',1),('provider','anonymous_denials',1),
                                ('provider','lifecycle_preserved',1)]:
            obj=json.loads(baseline)
            provider=obj['checks']['opencti']['provider']
            search=provider['search']
            target={'provider':provider,'search':search,'reader':search['reader']}[scope]
            if value is None:
                del target[key]
            else:
                target[key]=value
            self.data[path]=json.dumps(obj).encode()
            self.seal()
            with self.subTest(scope=scope,key=key),self.assertRaises(ValueError):
                inspect(self.data)

    def test_rehashed_member_scope_and_coverage(self):
        from scripts.preflight import inspect
        path='evidence/loopback.json'
        original=self.data[path]
        for key,value in [('assigned',[1,7,16]),('raw_cases',200),('cross_tenant',200),('revoked',200),
                          ('production_accepted',1),('other_tenant_verified',False),
                          ('local_retests',31),('owner_confirmation',200),('coverage',{})]:
            obj=json.loads(original)
            obj['stakeholders'][key]=value
            self.data[path]=json.dumps(obj).encode()
            self.seal()
            with self.assertRaises(ValueError):
                inspect(self.data)

    def test_console_grant_history_requires_interruption_and_recovery(self):
        self.assert_evidence_rejected('desk', [
            (['grant_continuity', field], value) for field, value in
            [('paused', 200), ('revoked', 200), ('matched_grants', 0), ('recovered_reports', True),
             ('prior_attestation_blocked', False), ('prior_seal_blocked', 1)]])

    def test_rehashed_console_claims(self):
        from scripts.preflight import inspect
        name='evidence/desk.json'
        baseline=json.loads(self.data[name])
        for key,value in [('production','approved'),('customer_acceptance','accepted'),
                          ('restart_session',200),('receipts_recovered',1),('csrf',200),
                          ('invalid_code',200),('report_printed',1),('coverage',100),
                          ('score',100),('synthetic_peers',0),('member_denial',200),
                          ('stale_closure',200),('replacement_reverified',1)]:
            with self.subTest(key=key):
                self.data[name]=json.dumps(baseline|{key:value}).encode()
                self.seal()
                with self.assertRaises(ValueError):
                    inspect(self.data)

    def test_rehashed_financial_claims(self):
        self.assert_evidence_rejected('desk', [(['financial','submitted'],True),
                                               (['financial','gap_visible_then_revoked'],'NG'),
                                               (['financial','member_denied'],200)])
        self.assert_evidence_rejected('financial', [
            (['ghana_senegal', field], value) for field, value in [
                ('signed_extracts',5), ('duplicate_retries',0), ('sender_exit_codes',[0,74]),
                ('recovered_receipts',1), ('revoked_retries_denied',0), ('conflicts_rejected',True),
                ('pending_replacements_blocked',True), ('release','accepted'),
                ('restart_reviews',True), ('external_actions',1)]])

    def test_rehashed_financial_history_cannot_erase_an_open_period(self):
        self.assert_evidence_rejected('financial', [
            (['nigeria','profiles',profile,field], value)
            for profile,field,value in [
                ('psp','outstanding',0), ('psp','historical_unknowns',1),
                ('deposit_bank','closed',True), ('psp','revisions',2),
                ('deposit_bank','withdrawn',1), ('deposit_bank','historical_failures',0),
                ('psp','customer_acceptance','approved')]] + [
            (['nigeria',field],1) for field in [
                'peer_pins_denied','changed_pins_denied','unchanged_heads',
                'signed_extracts','recovered_receipts','revoked_retries_denied','sender_interruptions']]
            + [(['external_actions'],False), (['release'],'approved')])

    def test_rehashed_agent_console_claims(self):
        self.assert_evidence_rejected('desk',[
            (['agent_review',field],value) for field,value in [
                ('synthetic',False),('external_execution',True),('controls',15),
                ('replay','accepted'),('member_denial',200),('revoked',1),('local_reads',0),('restart_denial',200),('prior_gap_acknowledged',1)]])

    def test_rehashed_assessment_review_claims(self):
        from scripts.preflight import inspect
        path='evidence/loopback.json'
        original=self.data[path]
        for key,value in [('intermediate_gaps',True),('stale_closure',200),
                          ('stale_verification',200),('unverified_closure',200),
                          ('verification_reset',1),('runs',3),('review',{})]:
            with self.subTest(field=key):
                report=json.loads(original)
                scan=report['assessments']
                target=scan if key in ('runs','review') else scan['review']
                self.assertIn(key,target)
                target[key]=value
                self.data[path]=json.dumps(report).encode()
                self.seal()
                with self.assertRaises(ValueError):
                    inspect(self.data)

    def test_wrong_test_class_cannot_back_a_task(self):
        from scripts.preflight import inspect
        path='evidence/regression.txt'
        self.data[path]=self.data[path].replace(b'Platform.test_32_remediation',b'Other.test_32_remediation')
        self.seal()
        with self.assertRaises(ValueError):
            inspect(self.data)

    def test_custody_overclaims_do_not_release(self):
        from scripts.preflight import inspect
        path='evidence/loopback.json'
        original=self.data[path]
        for field,bad in [('independent_custody',True),('production_approved',True),('local_packets',7),
                          ('audit_prefix_checked',False),('distinct_keys_required',False)]:
            document=json.loads(original)
            document['custody'][field]=bad
            self.data[path]=json.dumps(document).encode()
            self.seal()
            with self.assertRaises(ValueError):
                inspect(self.data)

    def test_rehashed_failed_regression(self):
        from scripts.preflight import inspect
        self.data['evidence/regression.txt']=self.data['evidence/regression.txt'].replace(
            b'... ok',b'... FAIL',1)
        self.seal()
        with self.assertRaises(ValueError):
            inspect(self.data)

    def test_resealed_provider_checks_require_internal_authorization(self):
        self.assert_evidence_rejected('providers',[
            (['checks',name,'bound_grants'],v)
            for name in ('misp','opencti','wazuh','velero')
            for v in (True,2,30.0,None,6601)])

    def test_grant_tls_counts_must_match_authenticated_results(self):
        rows=json.loads(self.data['evidence/providers.json'])['checks']
        self.assert_evidence_rejected('providers',[
            (['checks',name,'grant_tls_connections'],bad)
            for name,row in rows.items() for n in [row['bound_grants']]
            for bad in (True,n-1,n+1,float(n),None)])

    def test_misp_counts_must_cover_the_fixed_exchanges_even_when_all_totals_agree(self):
        from scripts.preflight import inspect
        path='evidence/providers.json'
        original=self.data[path]
        for count in (113,173,174,175,187,188,189,200,201,202,221,229,248,250):
            report=json.loads(original)
            row=report['checks']['misp']
            row['bound_grants']=row['grant_tls_connections']=count
            row['cadence']['offline_replay']['provenance']['matched_grants']=count
            for item in [row['chain'],*row['signed_queue']['interruptions']]:
                item['grant_history']['matched_grants']=count
            self.data[path]=json.dumps(report).encode()
            self.seal()
            with self.subTest(count=count),self.assertRaises(ValueError):
                inspect(self.data)

    def test_misp_storage_loss_needs_two_distinct_recoveries_before_expiry(self):
        path=['checks','misp','provider','reader','storage_interruptions']
        phases=json.loads(self.data['evidence/providers.json'])['checks']['misp']['provider']['reader']['storage_interruptions']
        one,both=phases['one_withdrawn'],phases['both_withdrawn']
        changes=[(path,{}),(path,None),(path,dict(one_withdrawn=one)),
                 (path,dict(one_withdrawn=both,both_withdrawn=one)),
                 (path,dict(one_withdrawn=one,both_withdrawn=one)),
                 (path,dict(one_withdrawn=one|dict(verified_ms=150000),
                            both_withdrawn=both|dict(verified_ms=150000)))]
        for phase in phases:
            changes.extend((path+[phase,'verified_ms'],value) for value in (0,-1,True,1.0,300000))
            changes.extend((path+[phase,'exit_status'],value) for value in (0,-15,9,-9.0))
        self.assert_evidence_rejected('providers',changes)

    def test_misp_storage_loss_needs_local_checks_even_when_totals_match(self):
        path=['checks','misp','provider','reader','storage_interruptions']
        changes=[]
        for phase in ('one_withdrawn','both_withdrawn'):
            checks=path+[phase,'checks']
            for key in ('receipt_reopens','setup_reads','recovered_denials','ownership_checks',
                        'storage_restarts','restarts','peer_recoveries','reads'):
                changes.extend((checks+[key],value) for value in (0,True,1.0))
        self.assert_evidence_rejected('providers',changes)

    def test_resealed_misp_evidence_requires_every_revision_and_read_check(self):
        path=['checks','misp','provider','reader']
        self.assert_evidence_rejected('providers',[
            (path+[key],value) for key,value in [
                ('revision_denials',['event_time','row_time']),
                ('revision_denials',['row_id','row_time','event_time']),
                ('revision_denials',['event_time','row_time','row_time']),
                ('receipt_reopens',3),('receipt_reopens',4.0),('ownership_checks',25),('storage_restarts',2),('recovered_denials',4),
                ('setup_reads',6),('ownership_checks',26.0),('receipt_reopens',4),
                ('setup_reads',7),('ownership_checks',26),('storage_restarts',3),
                ('reads',6),('restarts',4),('peer_recoveries',1),('recovered_denials',5)]])

    def test_velero_snapshot_recovery_cannot_imply_restored_data_or_access(self):
        path=['checks','velero','provider','snapshot']
        self.assert_evidence_rejected('providers',[(path,None)]+[
            (path+[key],bad) for key in ('metadata_revisions','matched_audit_ids','withdrawn_denials')
            for bad in (3,5,4.0,True)]+[
            (path+[key],bad) for key,bad in [('controller',True),('resume_authorized',True),
            ('damaged_snapshot_rejected',False),('nodes',1),('workloads',1),('scope','data'),
            ('restore_ms',0),('export_ms',1.0),('startup_and_review_ms',True),('startup_and_review_ms',0),('startup_and_review_ms',600000)]])

    def test_velero_requires_complete_metadata_audit(self):
        path=['checks','velero','provider','audit']
        self.assert_evidence_rejected('providers',[(path,None),(path+['level'],'RequestResponse'),
            (path+['policy_rechecked'],False),(path+['policy_rechecked'],1)]+[
            (path+[key],bad) for key,n in [
                ('boots',4),('closed_files',4),('ready_reads',6),('control_reads',26),('matched_pairs',6),('cli_reads',16),('bracketed_cli_reads',6),
                ('scope_denials',24),('list_denials',12),('withdrawal_denials',8),('metadata_reads',24),
                ('partial_denials',2),('retained_restore',1),('prefix_reads',3),('interrupted_prefixes',1)]
            for bad in (n-1,n+1,float(n),True,None)])

    def test_velero_requires_an_independent_replay_of_the_same_trace(self):
        path=['checks','velero','provider','audit_replay']
        http=json.loads(self.data['evidence/providers.json'])['checks']['velero']['provider']['audit']['http_receipts']
        self.assert_evidence_rejected('providers',[(path,None)]+[(path+[k],bad) for k,bad in [
            ('signed_boots',3),('signed_boots',4.0),('verified_http',http-1),
            ('verified_http',http+1),('verified_cli',15),('matched_pairs',7),
            ('stale_rejected',False),('wrong_scope_rejected',False),
            ('isolated_process',1),('isolated_process',False),('resume_authorized',True),
            ('independent_custody',True)]])

    def test_velero_requires_recovery_after_interrupted_publication(self):
        path=['checks','velero','provider','audit_replay','handoff']
        self.assert_evidence_rejected('providers',[(path,None)]+[(path+[k],bad) for k,bad in [
            ('publisher_exit',0),('publisher_exit',86.0),('recovered_boots',3),('matched_pairs',7),
            ('replacement_rejected',False),('independent_custody',True),('resume_authorized',True)]])

    def test_velero_requires_http_receipts_and_corresponding_grants(self):
        path=['checks','velero','provider','audit','http_receipts']
        audit=json.loads(self.data['evidence/providers.json'])['checks']['velero']['provider']['audit']
        n=audit['http_receipts']
        retry=path[:-1]+['retry_responses']
        self.assert_evidence_rejected('providers',
            [(path,v) for v in (n-1,n+1,float(n),True,None,3300)]+
            [(retry,v) for v in (-1,audit['retry_responses']+1,0.0,False,None)])

    def test_velero_requires_both_server_exits_and_discarded_cli_result(self):
        path=['checks','velero','provider','interruption']
        self.assert_evidence_rejected('providers',[(path,None)]+[
            (path+['exits',server],bad) for server in ('kubernetes','etcd')
            for bad in (-15,-9.0,0,None)]+[
            (path+[key],bad) for key,bad in [
                ('discarded_reads',True),('discarded_reads',0),('discarded_reads',2),
                ('peer_denials',1),('peer_denials',2.0),('peer_denials',3),
                ('recovery_ms',True),('recovery_ms',0),('recovery_ms',1.0),
                ('recovery_ms',600000),('recovery_ms',None)]])

    def test_velero_recovery_requires_fresh_scope_and_empty_plane(self):
        path=['checks','velero','provider','isolation']
        self.assert_evidence_rejected('providers',[(path+[key],old) for key,old in [
            ('restarts',2),('empty_checks',3),('retired_denials',3),('scoped_reads',5),
            ('name_denials',5),('namespace_denials',5),('list_denials',5)]])

    def test_velero_recovery_requires_both_signed_pairs_and_fresh_process_checks(self):
        path=['checks','velero','provider','receipts']
        self.assert_evidence_rejected('providers',[(path,None)]+[
            (path+[key],value) for key,value in [
                ('sealed',1),('fresh_process_reads',3),('fresh_process_reads',4.0),
                ('closing_checks',5),('independent_custody',True),('swapped_reader',True),
                ('swapped_namespace',0)]])

    def test_resealed_velero_evidence_requires_final_restore_observations(self):
        path=['checks','velero','provider','isolation']
        self.assert_evidence_rejected('providers',[(path+[key],bad) for key in
            ('late_revision_rejected','late_replacement_rejected','late_withdrawal_rejected',
             'closing_metadata_checks') for bad in (None,0,True,1.0,5,7)])

    def test_velero_requires_backup_only_denial_and_reader_file_evidence(self):
        path=['checks','velero','provider']
        for section,counts in [('backup',dict(metadata_reads=18,backup_only_denial=403,restore_still_readable=1)),
                               ('receipts',dict(cli_reads_checked=16,config_replacements_rejected=1,receipt_replacements_rejected=1))]:
            self.assert_evidence_rejected('providers',[
                (path+[section,key],bad) for key,count in counts.items()
                for bad in (None,True,count-1,count+1,float(count))])

    def test_velero_failure_is_a_separate_control_on_both_sides_of_restart(self):
        path=['checks','velero','provider','failure_control']
        self.assert_evidence_rejected('providers',[(path,None),
            (['checks','velero','result'],'fail'),(path+['phase'],'Completed'),
            (path+['result'],'unknown')]+[(path+[side],bad)
                for side in ('before_restart','after_restart') for bad in (None,True,0,2,1.0)])

    def test_velero_cannot_shorten_the_bound_grant_trail(self):
        from scripts.preflight import inspect
        path='evidence/providers.json'
        report=json.loads(self.data[path])
        row=report['checks']['velero']
        short=245+2*(row['provider']['audit']['http_receipts']+16)+1+2+14+4+29
        row['bound_grants']=row['grant_tls_connections']=short
        row['cadence']['offline_replay']['provenance']['matched_grants']=short
        for item in [row['chain'],*row['signed_queue']['interruptions']]:
            item['grant_history']['matched_grants']=short
        self.data[path]=json.dumps(report).encode()
        self.seal()
        with self.assertRaises(ValueError):
            inspect(self.data)

    def test_velero_requires_paired_metadata_and_scope_checks(self):
        path=['checks','velero','provider','backup']
        self.assert_evidence_rejected('providers',[(path,None)]+[
            (path+[key],value) for key,value in [
                ('verified_pairs',5),('changes_during_read_rejected',True),('metadata_only',1),('revision_rejected',False),
                ('replacement_rejected',False),('name_denials',0),('namespace_denials',5),
                ('list_denials',6.0),('retired_denials',3),('restored_data',True)]])

    def test_interrupted_grant_checks_require_evidence_at_both_stages(self):
        self.assert_evidence_rejected('providers',[
            (['checks',provider,'signed_queue','interruptions',index,*fields],value)
            for provider in ('misp','opencti','velero','wazuh') for index in (0,1)
            for fields,value in [(['grant_history','packets'],True),
                                 (['grant_history','matched_grants'],0),
                                 (['grant_history','ordered'],1),
                                 (['grant_history','release'],'approved'),
                                 (['rejected_inputs'],['omitted'])]])

    def test_provider_recovery_requires_all_restart_guards(self):
        self.assert_evidence_rejected('providers', [
            (['checks', provider, *path, *field], value)
            for provider in ('misp', 'opencti', 'wazuh', 'velero')
            for path in (['cadence', 'guard'], ['case_fault'], ['scope_fault'])
            for field, value in [
                (['checkpoint_tenants'], 1), (['checkpoint_tenants'], 2.0),
                (['continuity', 'harbor'], 'initial'), (['continuity', 'summit'], 'reviewer_signed'),
                *([(['stale_exit'], 0), (['reviewer_exit'], 3.0), (['missing_peer_exit'], None),
                   (['matched_deadline'], 1)] if path[0] == 'cadence' else
                  [(['corrupt_exit'], 0), (['fault_copy'], False)])]])

    def test_provider_restart_cannot_claim_a_manual_or_early_evaluation(self):
        self.assert_evidence_rejected('providers', [
            (['checks',provider,'cadence',key],bad)
            for provider in ('misp','opencti','wazuh','velero')
            for key,bad in [('shutdown','unknown'),('generation',True),('generation',1),
                            ('elapsed_seconds',59),('interval_seconds',300),('late_seconds',-1),
                            ('before_due_seconds',0),('before_due_seconds',True),
                            ('verified_stopped_checkpoints',1),('offline_past_due_seconds',2),
                            ('recovery_seconds',-1),('following_seconds',59),('following_seconds',900),
                            ('new_observations',False),('new_observations',1),('manual_run',True),
                            ('same_report',False),('same_open_case',False)]])

    def test_provider_repeated_reads_do_not_increase_coverage(self):
        self.assert_evidence_rejected('providers', [
            (['checks',provider,'chain','history','quality']+path,bad)
            for provider in ('misp','opencti','wazuh','velero')
            for path,bad in [([],None),(['distinct_references'],2),(['repeat_references'],0),
                             (['pending_latest_pass'],True),(['superseded_passes'],1),
                             (['last_evaluation','reason'],'missing'),(['reasons','reported'],1),
                             (['reasons','missing'],False),(['reasons','stale'],1),
                             (['outcomes','deferred'],1)]])

    def test_replayed_provider_quality_keeps_unknown_distinct_from_missing(self):
        root=['checks','velero','chain','history','quality']
        self.assert_evidence_rejected('providers',[
            (root+['outcomes','unknown'],0), (root+['last_evaluation','result'],'pass'),
            (root+['reasons','reported'],0),
            (['checks','opencti','chain','history','quality','reasons','missing'],0)])

    def test_completed_provider_recovery_requires_bound_history_after_withdrawal(self):
        self.assert_evidence_rejected('providers',[
            (['checks',provider]+path,bad)
            for provider in ('misp','opencti','wazuh','velero')
            for path,bad in [(['chain','grant_bound'],1),(['chain','grant_bound'],False),
                             (['drained_recovery','after_withdrawal'],False),
                             (['drained_recovery','rejected'],['omitted','wrong_pin']),
                             (['drained_recovery','rejected'],['omitted']*3)]])

    def test_grant_history_must_reconcile_all_provider_checks(self):
        self.assert_evidence_rejected('providers',[
            (['checks',provider,'chain','grant_history',field],bad)
            for provider in ('misp','opencti','wazuh','velero')
            for field,bad in [('packets',True),('ordered',1),('matched_grants',0),
                              ('matched_grants',None),('release','accepted')]])
        self.assert_evidence_rejected('providers',[
            (['checks',provider,'grant_rejections'],['missing','deadline'])
            for provider in ('misp','opencti','wazuh','velero')])

    def test_resealed_provider_pass_preserves_prior_gap(self):
        path=['checks','opencti','provider','initial_gap']
        self.assert_evidence_rejected('providers',[(path,None)]+[
            (path+[key],bad) for key,bad in [('result','pass'),('reason','stale'),('state','closed'),
                ('new_evidence',False),('same_case',1),('same_case',False)]])

    def test_rehashed_provider_overclaims(self):
        from scripts.preflight import inspect
        name = 'evidence/providers.json'
        original = self.data[name]
        changes = [('velero','result','pass'),('velero','controller',True),
                   ('velero','restored_data',True),('velero','other_resource',200),
                   ('wazuh','plugins',['job-scheduler','index-management']),
                   ('wazuh','manager',True),('wazuh','agent',True),('wazuh','duplicate',201),
                   ('misp','core_server',False),('misp','imported',0),('misp','imported',True),
                   ('opencti','unauthenticated','allowed'),('opencti','review_cases',0),
                   ('misp','revoked_report',200),('opencti','replay_after_restart','accepted'),
                   ('wazuh','relay_blocked_before_read',False),('misp','cross_tenant',200)]
        for service,key,value in changes:
            with self.subTest(service=service,field=key):
                report = json.loads(original)
                row = report['checks'][service]
                target = row if key in row else row['provider']
                self.assertIn(key,target)
                target[key]=value
                self.data[name] = json.dumps(report).encode()
                self.seal()
                with self.assertRaises(ValueError):
                    inspect(self.data)

    def test_unknown_provider_fields_are_not_public_evidence(self):
        from scripts.preflight import inspect
        path='evidence/providers.json'
        original=self.data[path]
        for name in ('opencti','misp','wazuh','velero'):
            report=json.loads(original)
            report['checks'][name]['provider']['raw']='extra'
            self.data[path]=json.dumps(report).encode()
            self.seal()
            with self.subTest(name=name),self.assertRaises(ValueError):
                inspect(self.data)

    def test_rehashed_restart_and_reader_claims(self):
        from scripts.preflight import inspect
        path='evidence/providers.json'
        original=self.data[path]
        changes={'misp':('reader',dict(distinct_key=False,loopback_only=1,read_only=False,
                lifetime_seconds=0,reads=5,restarts=1,storage_restarts=1,ownership_checks=3,
                recovered_denials=2,peer_recoveries=True,unchanged=False,revoked='allowed',setup_control=403,
                organizations=1,private_events=1,anonymous_denials=2,cross_org_denials=3,
                existence_denials=3,existence_controls=0,retired_denials=1,peer_preserved=1,setup_reads=1)),
                 'velero':('isolation',dict(restarts=1,scoped_reads=4,namespace_denials=4,
                name_denials=4,list_denials=4,nodes=False,retired=200,revision_preserved=1,
                replacement_rejected=False,readers=1,empty_checks=2,revision_rejected=False,
                peer_preserved=1,retired_denials=2))}
        for name,(section,fields) in changes.items():
            for field,value in fields.items():
                report=json.loads(original)
                report['checks'][name]['provider'][section][field]=value
                self.data[path]=json.dumps(report).encode()
                self.seal()
                with self.subTest(provider=name,field=field),self.assertRaises(ValueError):
                    inspect(self.data)

    def test_resealed_provider_chain_must_match_its_own_observation(self):
        self.assert_evidence_rejected('providers',[
            (['checks',name,'chain',*path],bad)
            for name in ('misp','wazuh','velero','opencti')
            for path,bad in [(['matched_rows'],True),(['acknowledged_rows'],0),(['pending_sequence'],1),
                             (['release'],'approved'),(['customer_acceptance'],'accepted'),
                             (['history','reports'],2),(['history','outstanding_adverse'],1),
                             (['history','latest_referenced'],1),(['history','latest_referenced'],False),
                             (['history','failures'],int(name not in ('misp','wazuh'))),
                             (['history','unknowns'],int(name!='velero'))]])

    def test_misp_module_recovery_requires_discard_and_pinned_reopens(self):
        self.assert_evidence_rejected('providers',[
            (['checks','misp','provider','recovery',field],bad)
            for field,bad in [('export_opens',4),('export_opens',5.0),
                              ('discarded_responses',0),('discarded_responses',True),
                              ('interruption_exit',0),('independent_custody',True)]])

    def test_resealed_misp_module_restart_needs_both_imports(self):
        self.assert_evidence_rejected('providers',[
            (['checks','misp','provider',field],bad)
            for field,bad in [('module_restarts',True),('module_restarts',0),
                              ('receipt_checks',1),('receipt_checks',2.0),('import_checks',1),('empty_checks',1)]])

    def test_resealed_index_evidence_requires_distinct_observer_checks(self):
        self.assert_evidence_rejected('providers',[
            (['checks','wazuh','provider','isolation',key],wrong)
            for key,wrong in [('generation_bound_reads',6),('mid_read_rejections',True),
                              ('stale_generation_rejections',0),('identical_recreations',1.0),
                              ('reader_settings_denials',3),('observer_retired_denials',1),
                              ('observer_document_denials',0),('observer_tenant_denials',None)]])

    def test_resealed_sca_writer_must_lose_each_process_in_order(self):
        prefix=['checks','wazuh']
        receipt=prefix+['provider','receipt']
        self.assert_evidence_rejected('providers',[(prefix+['bound_grants'],135),
            (receipt+['unbound_checkpoint_rejections'],0),
            (receipt+['prior_checkpoint_rejections'],0),(receipt+['prior_checkpoint_rejections'],True)]
            +[(receipt+['writer_exits'],bad) for bad in ([74,73],[73],[0,74],[73.0,74],None)])

    def test_resealed_sca_receipt_requires_scope_and_fresh_process_checks(self):
        root=['checks','wazuh']
        path=root+['provider','receipt']
        self.assert_evidence_rejected('providers',[(path,None),(root+['bound_grants'],125)]
            +[(path+[key],bad) for key,bad in [('role_swap',True),('premature_rotation',0),
              ('verified_restarts',2),('stable_input_checks',4),('stable_input_checks',5.0),
              ('closing_checks',0),('independent_custody',True),
              ('separate_host',True)]])

    def test_resealed_indexer_retention_requires_both_read_modes_in_each_phase(self):
        path=['checks','wazuh','provider','rotation','retained_checks']
        changes=[(path,{}),(path,None)]
        for phase in ('before_stop','recovered','after_denials'):
            changes.extend([(path+[phase],{}),
                            (path+[phase],dict(realtime=8,refreshed=0,stable_indexes=2)),
                            (path+[phase],dict(realtime=4,refreshed=4,stable_indexes=2,agent=True))])
            for key,expected in [('realtime',4),('refreshed',4),('stable_indexes',2)]:
                changes.extend((path+[phase,key],v) for v in (True,float(expected),expected-1,expected+1))
        self.assert_evidence_rejected('providers',changes)

    def test_resealed_indexer_grant_total_requires_all_retention_checks(self):
        from scripts.preflight import inspect
        path='evidence/providers.json'
        original=self.data[path]
        for count in (176,200,224,247,249):
            report=json.loads(original)
            row=report['checks']['wazuh']
            row['bound_grants']=row['grant_tls_connections']=count
            row['cadence']['offline_replay']['provenance']['matched_grants']=count
            for item in [row['chain'],*row['signed_queue']['interruptions']]:
                item['grant_history']['matched_grants']=count
            self.data[path]=json.dumps(report).encode()
            self.seal()
            with self.subTest(count=count), self.assertRaises(ValueError):
                inspect(self.data)

    def test_resealed_rotation_requires_every_phase_and_recovery(self):
        root=['checks','wazuh']
        path=root+['provider','rotation']
        self.assert_evidence_rejected('providers',[(path,None),(root+['bound_grants'],58),
            (root+['provider','isolation','restarts'],2),(root+['provider','isolation','generation_checks'],4)]
            +[(path+['denied_pairs',phase],bad) for phase,bad in
              [('before',True),('gap',2),('switched',1),('restarted',1),('closed',2)]]
            +[(path+[key],bad) for key,bad in [('cutover_ms',True),('restart_ms',0),('restart_ms',600000),
               ('scoped_reads',1),('excluded_documents',1),('permission_denials',9),('pki_revoked',True)]])

    def test_resealed_indexer_evidence_requires_forced_recovery_after_withdrawal(self):
        root=['checks','wazuh']
        path=root+['provider']
        self.assert_evidence_rejected('providers',[
            (root+['bound_grants'],138),(path+['receipt','verified_restarts'],3),
            (path+['rotation','denied_pairs','recovered_closed'],2),
            (path+['rotation','withdrawn_ms'],0),(path+['rotation','withdrawn_ms'],True),
            (path+['rotation','withdrawn_ms'],600000)]
            +[(path+['isolation',key],bad) for key,bad in [
                ('rotated_exit',0),('withdrawn_exit',-15),('withdrawn_exit',-9.0),
                ('restarts',3),('generation_checks',6)]])

    def test_indexer_evidence_after_rehash(self):
        from scripts.preflight import inspect
        path='evidence/providers.json'
        original=self.data[path]
        for key,value in [('fields',7),('document_denials',0),('tls_denials',1),('unassigned_denials',0),('tenant_denials',3),
                          ('search_denials',0),('scoped_reads',4.0),('restarts',True),('restarts',1),
                          ('generation_checks',3),('replacement_rejections',True),('replacement_rejections',0),
                          ('retired_denials',1),('retained_reads',1),
                          ('revoked',200),('remaining_reader',403),('production_approved',True)]:
            with self.subTest(key=key):
                report=json.loads(original)
                report['checks']['wazuh']['provider']['isolation'][key]=value
                self.data[path]=json.dumps(report).encode()
                self.seal()
                with self.assertRaises(ValueError):
                    inspect(self.data)

    def test_provider_publication_cannot_claim_early_delivery(self):
        self.assert_evidence_rejected('providers',[
            (['checks',provider,'signed_queue','publication',key],bad)
            for provider in ('wazuh','opencti','misp','velero')
            for key,bad in [('blocked_before_visibility',[]),('retry','accepted'),
                            ('direct_replacements_blocked',['plain','signed','signature']),
                            ('direct_replacements_blocked',['plain','plain','signature','pin']),
                            ('repeat','staged'),('preserved_pair',1),('reservations',1),
                            ('observations',False),('observations',1),('release','approved')]])

    def test_changed_direct_input_cannot_claim_a_confirmed_receipt(self):
        self.assert_evidence_rejected('loopback',[
            (['assessments','first_receipt',key],bad) for key,bad in [
                ('server','duplicate'),('local','confirmed'),('retry','accepted'),
                ('history_rows',True),('history_rows',2),('production_accepted',True)]])
        self.assert_evidence_rejected('providers',[
            (['checks',provider,'signed_queue','direct_receipts',key],bad)
            for provider in ('wazuh','opencti','misp','velero')
            for key,bad in [('withheld',['plain','signed','signature','signature']),
                            ('withheld',['signed','signature','pin']),
                            ('stable_replays',1),('matched_duplicates',4),
                            ('matched_duplicates',6.0),('confirmed_changed_input',True)]])

    def test_rehashed_queue_claims(self):
        from scripts.preflight import inspect
        name='evidence/providers.json'
        original=self.data[name]
        for service in ('wazuh','opencti','misp','velero'):
            for field,value in [('replaced_while_pending',[]),('replaced_while_pending',['packet']),
                                ('replaced_while_pending',['signature','signature']),
                                ('replaced_while_pending',['signature','scope']),
                                ('replaced_while_pending',['signature','scope','packet','pin']),
                                ('replaced_while_pending',['signature','scope','packet','pin','pin']),
                                ('replaced_while_pending',['signature']),('scope_denials',['missing']),
                                ('scope_denials',['missing','missing']),
                                ('journal_rejections',[]),('journal_rejections',['lost_reservation']),
                                ('seal_denials',[]),('review_denials',['changed_duplicate','lost_database']),
                                ('child_exit',0),('committed_before_exit',1),('receipt_linked',False),
                                ('reconciled','accepted'),('history_rows',True),('history_rows',2),
                                ('revoked_before_read',False),('interruptions',[]),('restored_sequence',2.0),
                                ('restored_sequence',1),('restored_receipt',1),('restored_receipt',False)]:
                with self.subTest(service=service,field=field):
                    report=json.loads(original)
                    report['checks'][service]['signed_queue'][field]=value
                    self.data[name]=json.dumps(report).encode()
                    self.seal()
                    with self.assertRaises(ValueError):
                        inspect(self.data)

    def test_custody_requires_progress_before_lock_timeout_and_bound_verdicts(self):
        self.assert_evidence_rejected('custody', [(['contention'],None)]+[
            (['contention',key],bad) for key,bad in [
                ('submitted_after_due_ms',999),('submitted_after_due_ms',4900),
                ('confirmed_after_due_ms',2999),('confirmed_after_due_ms',5000),
                ('confirmed_after_due_ms',3500.0),('blocked','summit'),('peer','harbor'),
                ('peer_result','pass'),('recovered_result','unknown'),('matched_reports',True),
                ('withdrawals',1),('shutdown','forced')]])

    def test_resealed_custody_cannot_count_superseded_or_stale_evidence_as_fresh(self):
        for tenant in ('harbor','summit'):
            prefix=['tenants',tenant,'quality']
            self.assert_evidence_rejected('custody',[(prefix+fields,bad) for fields,bad in [
                (['distinct_references'],31),(['repeat_references'],False),
                (['superseded_passes'],33),(['pending_latest_pass'],True),
                (['reasons','missing'],-1),(['reasons','stale'],1),
                (['outcomes','fail'],20),(['outcomes','unknown'],9),
                (['last_evaluation','result'],'unknown')]])

    def test_rehashed_custody_claims(self):
        from scripts.preflight import inspect
        path='evidence/custody.json'
        original=self.data[path]
        for key,bad in [('api_restarts',True),('independent_custody',True),('customer_acceptance','accepted'),
                        ('production','approved'),('tenants',{}),('ordered_rows',63),('verified_receipts',65),
                        ('offline_review',{}),('restored_next',1),('stale_rejected',1),('cross_tenant_rejected',False),
                        ('revoked_before_read',False),('post_revocation_review','producer files')]:
            with self.subTest(key=key):
                report=json.loads(original)
                target=report if key in report else report['tenants']['summit']
                target[key]=bad
                self.data[path]=json.dumps(report).encode()
                self.seal()
                with self.assertRaises(ValueError):
                    inspect(self.data)

    def test_custody_restart_requires_two_paused_histories_and_refusals(self):
        self.assert_evidence_rejected('custody',[
            (['guarded_resume',field],bad) for field,bad in [
                ('missing_exit',0),('swapped_exit',True),('checkpoint_tenants',1),
                ('paused_replays',2),('denied_grants',3),('owner_resumes',2.0),
                ('shutdown','terminated')]])

    def test_custody_queue_must_match_source_order_even_if_total_is_unchanged(self):
        for tenant in ('harbor','summit'):
            prefix=['tenants',tenant,'assessments','paused_queue']
            queued=json.loads(self.data['evidence/custody.json'])['tenants'][tenant]['assessments']['paused_queue']
            other='unknown' if queued['next_report']=='fail' else 'fail'
            self.assert_evidence_rejected('custody',[
                (prefix,dict(queued,failures=queued['failures']-1,unknowns=queued['unknowns']+1)),
                (prefix+['latest_pass_pending'],1),(prefix+['next_report'],other),
                (prefix+['unknowns'],float(queued['unknowns'])),(prefix,None)])

    def test_paired_restore_cannot_hide_missing_evidence_or_grant_authority(self):
        for tenant in ('harbor','summit'):
            prefix=['tenants',tenant,'paired_restore']
            self.assert_evidence_rejected('custody',[
                (prefix+[field],bad) for field,bad in [
                    ('promoted',True),('revoked',False),('pending_operations',False),
                    ('matched_rows',63),('acknowledged_rows',64.0),('pending_sequence',64),
                    ('customer_acceptance','accepted'),('release','approved'),('rejected',[])]]
                + [(prefix+['history',field],bad) for field,bad in [
                    ('reports',63),('failures',20),('unknowns',0),('outstanding_adverse',1),
                    ('latest_referenced',1)]])

    def test_resealed_publication_cannot_conflate_staging_and_acceptance(self):
        self.assert_evidence_rejected('custody',[
            (['tenants',tenant,'publication',field],bad)
            for tenant in ('harbor','summit')
            for field,bad in [('packets',63),('child_exit',74),('retry','accepted'),
                              ('waiting_checked',1),('revoked_before_read',False),
                              ('restore_denials',[]),('restore_denials',['missing','missing']),
                              ('existing_files_preserved',False),('submitted',True)]])

    def test_resealed_offline_review_must_match_the_entire_archive(self):
        self.assert_evidence_rejected('custody',[
            (['tenants',tenant,'offline_review','archive_match',field],bad)
            for tenant in ('harbor','summit')
            for field,bad in [('matched_rows',63),('acknowledged_rows',64.0),
                              ('pending_sequence',64),('release','approved')]])

    def test_resealed_assessment_recovery_requires_both_tenant_histories(self):
        self.assert_evidence_rejected('custody',[
            (['tenants',tenant,'assessments',field],bad)
            for tenant in ('harbor','summit')
            for field,bad in [('failures',20),('unknowns',0),('ordered_references',30),
                              ('partial_restart',False),('partial_restart',1),
                              ('restart_consumed',0),('restart_pending',15),
                              ('restart_pending',True),('drained_gauges',1),
                              ('final_pass_sequence',62),('accepted',True)]])

    def test_resealed_history_replay_requires_both_tenants(self):
        self.assert_evidence_rejected('custody',[
            (['tenants',tenant,'history',field],bad)
            for tenant in ('harbor','summit')
            for field,bad in [('reports',63),('failures',20),('unknowns',0),('outstanding_adverse',1),
                              ('latest_referenced',1),('latest_referenced',False)]])

    def test_rehashed_journal_damage_claims(self):
        from scripts.preflight import inspect
        path='evidence/custody.json'
        original=self.data[path]
        for key,value in [('server_rows',33),('peer_rows',32),('tenant','summit'),
                          ('delivery_blocked',1),('seal_blocked',False),('missing_sequence',32)]:
            with self.subTest(field=key):
                report=json.loads(original)
                report['journal_damage'][key]=value
                self.data[path]=json.dumps(report).encode()
                self.seal()
                with self.assertRaises(ValueError):
                    inspect(self.data)

    def test_restart_evidence_requires_two_heads_and_observed_denials(self):
        self.assert_evidence_rejected('providers',[
            (['checks',provider,'signed_queue','interruptions',index,field],bad)
            for provider in ('misp','opencti','wazuh','velero')
            for index,field,bad in [(0,'checkpoint_tenants',1),(1,'checkpoint_tenants',2.0),
                                    (0,'stale_exit',3),(1,'stale_exit',None),(1,'stale_exit',0)]])
        self.assert_evidence_rejected('stream',[
            (['guarded_restarts',0,'checkpoint_tenants'],True),
            (['guarded_restarts',1,'stale_exit'],3.0),
            (['guarded_restarts'],[]),
            (['crash_recovery','checkpoint_tenants'],1),
            (['crash_recovery','stale_exit'],0)])

    def test_signed_review_requires_real_denial_observations(self):
        self.assert_evidence_rejected('providers',[
            (['checks',provider,'signed_queue','interruptions',i,'reviewer_exit'],bad)
            for provider in ('misp','opencti','wazuh','velero')
            for i,bad in [(0,3),(1,None),(1,3.0),(1,0)]])
        self.assert_evidence_rejected('stream',[
            (['guarded_restarts',0,'reviewer_exit'],3),
            (['guarded_restarts',1,'reviewer_exit'],False),
            (['crash_recovery','reviewer_exit'],None),
            (['crash_recovery','continuity','harbor'],'advanced')])

    def test_renewal_evidence_distinguishes_growth_from_idle_peers(self):
        self.assert_evidence_rejected('providers',[
            (['checks',provider,'signed_queue','interruptions',i,'continuity',tenant],bad)
            for provider in ('misp','opencti','velero','wazuh')
            for i,tenant,bad in [(0,'harbor','advanced'),(0,'summit','unchanged'),
                                 (1,'harbor','initial'),(1,'harbor','advanced'),(1,'summit','reviewer_signed')]])
        self.assert_evidence_rejected('stream',[
            (['guarded_restarts',0,'continuity'],{}),
            (['guarded_restarts',1,'continuity','summit'],'unchanged'),
            (['crash_recovery','continuity','harbor'],'initial')])

    def test_interruption_evidence_cannot_swap_delivery_states(self):
        from scripts.preflight import inspect
        for kind in ('providers','custody'):
            path='evidence/'+kind+'.json'
            original=self.data[path]
            try:
                for key,bad in [('child_exit',74),('history_rows',False),('pending_preserved',1),
                                ('retry','duplicate'),('sequence',32),('stale_rejected',1)]:
                    with self.subTest(kind=kind,key=key):
                        report=json.loads(original)
                        if kind=='providers':
                            row=report['checks']['misp']['signed_queue']['interruptions'][0]
                        else:
                            row=report['tenants']['harbor']['interruption']
                        if key not in row:
                            continue
                        row[key]=bad
                        self.data[path]=json.dumps(report).encode()
                        self.seal()
                        with self.assertRaises(ValueError):
                            inspect(self.data)
            finally:
                self.data[path]=original
                self.seal()

    def assert_evidence_rejected(self,name,mutations):
        from scripts.preflight import inspect
        path=f'evidence/{name}.json'
        original=self.data[path]
        for fields,value in mutations:
            report=json.loads(original)
            target=report
            for key in fields[:-1]:
                target=target[key]
            target[fields[-1]]=value
            self.data[path]=json.dumps(report).encode()
            self.seal()
            with self.subTest(report=name,path=fields),self.assertRaises(ValueError):
                inspect(self.data)
        self.data[path]=original
        self.seal()

    def test_resealed_kafka_route_requires_each_tenant_and_phase(self):
        writes=json.loads(self.data['evidence/resilience.json'])['kafka']['write_checks']
        path=['kafka','write_checks',2,'routes']
        old=dict(leader=writes[1]['leaders']['harbor'],in_sync=[2,3])
        ready=dict(leader=writes[2]['leaders']['harbor'],in_sync=[1,2,3])
        first=path+[0,'observations']
        self.assert_evidence_rejected('resilience',[
            (path, writes[2]['routes'][:-1]), (path+[0,'tenant'],'summit'),
            (first,[]), (first,[old]), (first,[old]*20+[ready]),
            (first,[dict(old,leader=5-old['leader']),ready]),
            (first,[ready,ready]), (first,[dict(ready,in_sync=[True,2,3])]),
            (first,[dict(ready,leader=float(ready['leader']))]),
            (['kafka','write_checks',0,'routes',0,'observations'],[dict(ready,leader=1)]*2)])

    def test_resealed_reader_history_requires_interruption_and_complete_replay(self):
        path=['kafka','write_checks',2,'readers']
        history=json.loads(self.data['evidence/resilience.json'])['kafka']['write_checks'][2]['readers']
        index,=[i for i,row in enumerate(history) if row['outcome']=='retired']
        changes=[(path,None),(path,history[-2:]),(path,history[:-1]),(path,history[:-2]+history[-1:]),
                 (path+[index,'verified'],11),(path+[index,'verified'],12.0),
                 (path+[index,'ranges'],True),(path+[index,'tenant'],'harbor'),
                 (path+[index,'outcome'],'watermark_lost'),
                 (path+[len(history)-1,'ranges'],1),(path+[len(history)-2,'verified'],23)]
        self.assert_evidence_rejected('resilience',changes)

    def test_resealed_kafka_writes_need_both_prefixes_reports_and_ordered_marks(self):
        changes = []
        marks = json.loads(self.data['evidence/resilience.json'])['kafka']['recovery_marks_us']
        for bad in [marks[:3], [True,*marks[1:]], [marks[0],marks[0],*marks[2:]],
                    [marks[1],marks[0],*marks[2:]], [*marks[:3],marks[3]+1000]]:
            changes.append((['kafka','recovery_marks_us'],bad))
        for i in range(3):
            path = ['kafka','write_checks',i]
            for tenant in ('harbor','summit'):
                changes.extend([(path+['verified_reports',tenant],11),
                                (path+['prefixes',tenant],float(i*12)),
                                (path+['prefixes',tenant],i*12+1),
                                (path+['leaders',tenant], [2,1,False][i])])
            changes.extend([(path+['phase'],'other'),(path+['verified_reports'],{'harbor':12})])
        self.assert_evidence_rejected('resilience', changes)

    def test_resealed_broker_evidence_requires_both_inventories_and_every_launch(self):
        for name in ('services','resilience'):
            self.assert_evidence_rejected(name, [
                (['kafka_origin'],None),
                (['kafka_origin','checks'],['format','shutdown']),
                (['kafka_origin','inventory'],'0'*64),
                (['kafka_origin','files'],True),
                (['kafka_origin','sha256'],'0'*64),
            ])

    def test_rehashed_readiness_claims_require_current_synthetic_scope(self):
        self.assert_evidence_rejected('loopback',[
            (['readiness','scope_version'],'unverified'),(['readiness','scope_version'],None),
            (['readiness','supplier_access_current'],1),(['readiness','supplier_access_current'],False),
            (['readiness','unowned_assets'],['app']),(['readiness','expired_subjects'],['owner']),
            (['readiness','approval'],'production')])

    def test_rehashed_workflow_restore_and_scope_claims_are_rejected(self):
        self.assert_evidence_rejected('loopback',[
            (['workflow','copies',0,'receipts'],1),(['workflow','copies',1,'witnesses'],3),
            (['workflow','copies',2,'edit_rejected'],False),(['workflow','copies',2,'head_verified'],1),
            (['workflow','older_copy_rejected'],False),(['workflow','independent_anchor'],True),
            (['workflow','external_effects'],False),(['recovery','pending_reconciliation'],0),
            (['recovery','policy_matches'],False),(['recovery','receipt'],1),
            (['local_integrations'],['production']),(['policy'],'customer approved'),
            (['environment'],'external'),(['synthetic_profiles'],[]),(['paired_rules'],4.0),
            (['metrics','events'],57),(['metrics','event_bytes'],0),(['metrics','p95_seconds'],-1),
            (['metrics','by_state','closed'],2),(['metrics','pending'],1),
            (['production_accepted'],True)])

    def test_rehashed_service_claims_require_both_routes_and_actual_observations(self):
        self.assert_evidence_rejected('services',[
            (['scope'],'customer'),(['assessments','access-policy'],'pass'),
            (['assessments','build-policy'],'pass'),(['assessments','extra'],'pass'),
            (['prometheus','current'],True),(['prometheus','failed_controls'],0),
            (['opa'],['outage blocked dispatch']),(['openbao'],[]),(['keycloak'],[]),
            (['offline_sensors'],['live']),(['recovery'],'pending'),(['netbox'],'all visible'),
            (['delivery','harbor','kafka_messages'],2.0),(['delivery','summit','raw'],'extra'),
            (['delivery','harbor','redis'],'permanent')])
        self.assert_evidence_rejected('cluster',[
            (['workloads'],False),(['cases'],True),(['falco_alerts'],0),
            (['components'],['Falco runtime']),(['runtime_monitoring'],True),
            (['checkpoint_tenants'],1),(['peer_receipts_rejected'],0),
            (['interruption'],'graceful'),(['customer_acceptance'],'accepted'),
            (['release'],'approved'),(['tenants','harbor','history','matched_events'],True),
            (['tenants','summit','peer_manifest_rejected'],False),
            (['tenants','harbor','history','matched_receipts'],True),
            (['tenants','summit','peer_receipt_rejected'],False),
            (['tenants','summit','stored_events'],2),(['tenants','harbor','duplicate'],200)])

    def test_resealed_reference_and_acceptance_substitutions_are_rejected(self):
        from scripts.preflight import inspect
        for name,old,new in [('config/mitre.json',b'S9069',b'S9999'),
                             ('evidence/acceptance.csv',b'Delivery lead',b'Approved'),
                             ('pilot-backlog.csv',b'Delivery lead',b'Pending'),
                             ('ops/tasks.txt',b'Obtain signed scope',b'Claim acceptance')]:
            original=self.data[name]
            self.assertIn(old,original)
            self.data[name]=original.replace(old,new,1)
            self.seal()
            with self.subTest(name=name),self.assertRaises(ValueError):
                inspect(self.data)
            self.data[name]=original
        self.seal()

    def test_fixture_verdicts_cannot_be_replaced_by_native_verdicts(self):
        from scripts.preflight import inspect
        path='evidence/loopback.json'
        loop=json.loads(self.data[path])
        # Both controls have equal weights. Swapping them preserves aggregate rates.
        first=loop['assessments']['first']
        first['misp-attribute'],first['restore-report']='fail','unknown'
        self.data[path]=json.dumps(loop).encode()
        self.seal()
        with self.assertRaises(ValueError):
            inspect(self.data)

    def test_rehashed_evidence_must_cover_all_signed_and_reenrollment_paths(self):
        self.assert_evidence_rejected('providers',[
            (['checks',provider,'enrollment_check',key],value)
            for provider in ('misp','opencti','wazuh','velero')
            for key,value in [('signed_replay','accepted'),('prior_rejected',['signed']),
                              ('new_rows',False),('new_rows',1),('revoked_before_read',1)]])
        self.assert_evidence_rejected('loopback',[
            (['assessments','signed_reports'],value) for value in (18,True,19.0)])

    def test_assessment_summary_cannot_add_assurance_or_hide_review_state(self):
        self.assert_evidence_rejected('loopback',[
            (['assessments','production_accepted'],True),
            (['assessments','overview','overdue'],1),
            (['assessments','overview','awaiting_review'],True),
            (['assessments','overview','counts','deferred'],False),
            (['assessments','overview','compliant'],True),
            (['assessments','profiles'],['access-policy']*19)])

    def test_sample_receipts_and_pooled_rank_survive_rehash(self):
        path=['sampled_reads']
        self.assert_evidence_rejected('loopback',[
            (path+['tenants',t,k],v) for t in ('harbor','summit') for k,v in (
                ('verified_receipts',40.0),('verified_receipts',39),('p95_ms',-1.0),
                ('slowest_ms',[4.,3.,2.,1.]),('slowest_ms',[1.,3.,2.,4.,5.]),
                ('slowest_ms',[5.,4.,3.,2.,True]))]+[
            (path+['p95_ms'],1e90),(path+['tenants'],{})])

    def test_incomplete_loopback_or_recovery_claims_fail_review(self):
        self.assert_evidence_rejected('loopback',[
            (['live_vendor_services'],False),(['sampled_reads','completed'],0),
            (['sampled_reads','p95_ms'],0.0),(['business_recovery','restore_seconds'],-1.0),
            (['business_recovery','lost_committed_rows'],False),
            (['business_recovery','unauthorized_read_denied'],False),
            (['business_recovery','totals','STN',1],991)])

    def test_all_gate_replays_must_be_rejected(self):
        self.assert_evidence_rejected('loopback',[
            (['custody','rejected_packets',name],7)
            for name in ('tenant','gate','withdrawn','superseded')
        ]+[
            (['custody','rejected_packets','superseded'],8.0),
            (['custody','rejected_packets','extra'],8),
            (['release_review','production_accepted'],False)])

    def test_rehashed_context_cannot_be_promoted_to_evidence(self):
        self.assert_evidence_rejected('frameworks',[
            (['domains','enterprise'],dict(mapped=32,synthetic_links=32,context_only=0)),
            (['domains','atlas','synthetic_links'],9),(['synthetic'],1),(['d3fend_reference_ids'],56),
            (['schema_checked_objects'],0),(['invalid_extensions_rejected'],0),(['flow_bundles'],4)])
        self.assert_evidence_rejected('mitre',[
            (['comparison','T1190'],'linked'),(['comparison','T1003'],'linked'),
            (['effectiveness'],'verified'),(['matching_signals'],True),(['synthetic'],False),
            (['gateway_review','authorization'],'authorized'),(['gateway_review','window_complete'],True),
            (['gateway_review','software_reference'],'T1595'),(['cross_tenant'],200)])
        for domain in ('enterprise','ics','mobile'):
            self.assert_evidence_rejected(domain+'.layer',[
                (['techniques',0,'comment'],'Reviewer-linked signal only'),
                (['techniques',0,'enabled'],1),(['techniques',0,'techniqueID'],'T0000'),
                (['customDataURL'],'external'),(['domain'],'other-attack')])

    def test_both_delivery_paths_required(self):
        from scripts.preflight import inspect
        path = 'evidence/services.json'
        original = self.data[path]
        for tenant in ('harbor','summit'):
            for key,value in [(None,None),('cross_tenant_read_rows',1),
                              ('committed_before_exit',False),('temporal_attempts',[1,1]),
                              ('restarted_consumer_offsets',[1,2]),('indexed_receipts',True),('indexed_receipts',2)]:
                report = json.loads(original)
                if key:
                    report['delivery'][tenant][key] = value
                else:
                    del report['delivery'][tenant]
                self.data[path] = json.dumps(report).encode()
                self.seal()
                with self.assertRaises(ValueError):
                    inspect(self.data)

    def test_conflicting_provider_keys_are_rejected(self):
        from scripts.preflight import inspect
        name = 'evidence/providers.json'
        self.data[name] = self.data[name].replace(b'"production":', b'"production":"approved","production":',1)
        self.seal()
        with self.assertRaisesRegex(ValueError,'Repeated key'):
            inspect(self.data)

    def test_partial_report_arrival_requires_distinct_gaps_and_open_reviews(self):
        self.assert_evidence_rejected('loopback',[
            (['assessments','late_reports'], {}),
            (['assessments','late_reports','backup-current'], 'pass'),
            (['assessments','late_reports','cloud-compliance'], 'unknown'),
            (['assessments','runs'], 4),
            (['assessments','overview','awaiting_review'], 1),
            (['metrics','events'], 35), (['metrics','by_state','open'], 32)])

    def test_rehashed_dashboard_and_signature_overclaims(self):
        from scripts.preflight import inspect
        path = 'evidence/loopback.json'
        original = self.data[path]
        for key,value in [('coverage_percent',100),('failed_weight_percent',0),
                          ('awaiting_review',0),('modified_export_rejected',False),
                          ('duplicate_recognized',False),('signed_extracts',0)]:
            with self.subTest(field=key):
                report = json.loads(original)
                scan = report['assessments']
                target = scan['overview'] if key in scan['overview'] else scan
                self.assertIn(key,target)
                target[key]=value
                self.data[path]=json.dumps(report).encode()
                self.seal()
                with self.assertRaises(ValueError):
                    inspect(self.data)

    def test_resealed_provider_evidence_requires_independent_case_replay(self):
        self.assert_evidence_rejected('providers',[
            (['checks',name,'cadence','case_history',field],bad)
            for name in ('misp','opencti','velero','wazuh')
            for field,bad in [('report_events',True),('report_events',0),('gap_events',2),
                              ('passes_before_case',1),('scheduler_updates',-1),('reused_reports',0)]])

    def test_resealed_recovery_cannot_credit_stale_or_deferred_proof(self):
        for name,wrong in [('harbor',1),('summit',0)]:
            prefix=['aging',name]
            self.assert_evidence_rejected('custody',[
                (prefix+path,bad) for path,bad in [
                    (['evaluations'],['pass','deferred']),(['source_failures'],wrong),
                    (['promoted'],True),(['revoked'],False),(['matched_rows'],True),
                    (['pending'],1),(['case_history','stale_events'],0),
                    (['case_history','report_events'],1),(['case_history','scheduler_updates'],1),
                    (['case_history','deferred_evaluations'],False)]])

    def test_restored_cases_must_match_both_live_tenant_histories(self):
        self.assert_evidence_rejected('custody',[
            (['tenants',name]+suffix+['case_history',field],bad)
            for name in ('harbor','summit') for suffix in ([],['paired_restore'])
            for field,bad in [('report_events',31),('scheduler_updates',0),('passes_before_case',3),
                              ('gap_events',False),('reused_reports',-1)]])

    def test_provider_read_lags_must_fit_signed_schedule(self):
        checks = json.loads(self.data['evidence/providers.json'])['checks']
        self.assert_evidence_rejected('providers', [
            (['checks', name, 'cadence', 'active_read_lag_seconds'], ages)
            for name in ('misp', 'opencti', 'velero', 'wazuh')
            for ages in (None, [], [1, 2], [0, 0, 0, 0], [0, -1, 0], [0, 0, 60],
                         [0, False, 0], [0, 1.0, 0],
                         [61-checks[name]['cadence']['before_due_seconds'], 0, 0])])

    def test_provider_review_needs_all_four_status_receipts(self):
        self.assert_evidence_rejected('providers', [
            (['checks', name, 'cadence', 'matched_status_reads'], count)
            for name in ('misp', 'opencti', 'velero', 'wazuh')
            for count in (None, True, 3, 4.0, 5)])

    def test_offline_provider_review_must_match_original_authority_and_delivery(self):
        self.assert_evidence_rejected('providers',[
            (['checks',name,'cadence','offline_replay','provenance',field],bad)
            for name in ('misp','opencti','velero','wazuh')
            for field,bad in [('distinct_keys',4),('matched_grants',0),('deliveries',True),
                              ('same_terminal_head',False),('journal_required',True),
                              ('independent_custody',True),('rejected',[])]])

    def test_provider_snapshots_preserve_withdrawals_and_observation_outcome(self):
        self.assert_evidence_rejected('providers',[
            (['checks',name,'cadence','offline_replay','snapshot',field],bad)
            for name in ('misp','opencti','velero','wazuh')
            for field,bad in [('rechecked_files',6),('rechecked_files',7.0),('revoked_plans',1),('result','pass' if name != 'opencti' else 'unknown'),
                              ('pending_operations',False),('distinct_keys',5),('promoted',True),
                              ('rejected',['different_image','different_pin','peer_tenant']),
                              ('resume_authorized',True),('rejected',[])]])

    def test_detached_reviews_require_both_input_counts_and_sidecar_refusals(self):
        self.assert_evidence_rejected('providers', [
            (['checks',name,'cadence','offline_replay',*part,field],bad)
            for name in ('misp','opencti','velero','wazuh')
            for part,count,previous in [
                ([],6,['different_enrollment','swapped_keys','wrong_digest','swapped_status']),
                (['provenance'],4,['missing_grants','swapped_status','grant_as_delivery','resigned_order'])]
            for field,bad in [('rechecked_files',count-1),('rechecked_files',float(count)),
                              ('rechecked_files',True),('rejected',previous)]])

    def test_resealed_provider_cadence_requires_quarantined_review(self):
        self.assert_evidence_rejected('providers',[
            (['checks',name,'cadence','offline_replay',field],bad)
            for name in ('misp','opencti','velero','wazuh')
            for field,bad in [('promoted',True), ('independent_custody',True), ('rejected',[]),
                              ('matched_generations',3.0), ('release','approved'),
                              ('customer_acceptance','accepted')]])

    def test_resealed_provider_case_fault_requires_recovery_under_active_grant(self):
        self.assert_evidence_rejected('providers',[
            (['checks',provider,'case_fault',key],value)
            for provider in ('wazuh','misp','opencti','velero')
            for key,value in [('change','not tested'),('scheduler','ran'),('grant',403),('cases',200),
                              ('report',404),('overview',200),('command',503.0),('peer','unavailable'),
                              ('ledger_unchanged',1),('restored_grant',403),('cases_restored',False),
                              ('metrics',200),('metrics_restored',0),
                              ('replay','accepted')]])

    def test_rehashed_scope_fault_requires_isolation_and_normal_denial_after_recovery(self):
        self.assert_evidence_rejected('providers',[
            (['checks',provider,'scope_fault',key],value)
            for provider in ('wazuh','misp','opencti','velero')
            for key,value in [('scheduler','ran'),('grant',403),('report',200),
                              ('command',503.0),('overview',200),('peer','unavailable'),
                              ('ledger_unchanged',1),('restored_grant',503),('restored_report',503)]])

    def test_each_provider_recovery_requires_reconciled_withdrawals_and_receipt(self):
        self.assert_evidence_rejected('providers',[
            (['checks',name,'quarantine',key],value)
            for name in ('wazuh','misp','opencti','velero')
            for key,value in [('duplicate_linked',1),('history_rows',True),('withdrawals',1),
                              ('wrong_tenant','allowed'),('evaluated','accepted'),('case_checked',1),
                              ('rejected',['receipt','reactivation'])]])

    def test_passive_review_requires_restart_replacement_and_fresh_approval(self):
        self.assert_evidence_rejected('loopback',[
            (['source_recovery','passive_review',field],bad) for field,bad in [
                ('after_restart',False),('same_second',1),('pending','pass'),
                ('prior_closure',200),('prior_verification',200),('unreviewed_closure',200),
                ('unchanged_reused',False),('reviewed_case','verified'),('revoked',False)]])

    def test_resealed_passive_review_requires_retention_and_tied_history(self):
        path=['source_recovery','passive_review','history']
        self.assert_evidence_rejected('loopback',[(path,None)]+[
            (path+[key],bad) for key,bad in [('evaluations',3),('confirmed',4),('unknown',True),
                ('deferred',1),('tied_evaluations',1),('matched_receipts',1),('retained_batches',1)]])

    def test_recovery_requires_both_receipt_faults_and_correct_retries(self):
        path=['source_recovery','collector_recovery']
        self.assert_evidence_rejected('loopback',[
            (path+['missing_signature_pending'],[]),
            (path+['missing_signature_pending'],['indicator-lifetime']),
            (path+['recovered_duplicates'],['indicator-lifetime','restore-report']),
            (path+['rejected_receipts'],['missing']),
            (path+['recovered_duplicates'],['indicator-lifetime','indicator-lifetime']),
            (path+['recovered_duplicates'],['misp-attribute','restore-report'])])

    def test_collector_recovery_requires_exact_counts_and_unknown_preservation(self):
        path=['source_recovery','collector_recovery']
        self.assert_evidence_rejected('loopback',[
            (path+[field],bad) for field,bad in [
                ('expired_posts',3),('reconciled',4.0),('committed_before_renewal',False),
                ('scope','native services'),('revoked',False)]]+[
            (path+['outcomes',key],bad) for key,bad in [
                ('misp-attribute','pass'),('restore-report','pass'),
                ('indicator-lifetime','unknown'),('host-configuration','unknown')]])

    def test_source_recovery_requires_both_denials_and_exact_monitor_transitions(self):
        self.assert_evidence_rejected('loopback',[
            (['source_recovery','monitor',field],bad) for field,bad in [
                ('stopped','current'),('coverage','healthy'),('resumed','stale'),
                ('gap_over_one_second',1),('polls',1),('transitions',2),('old_pin','current')]])
        self.assert_evidence_rejected('loopback', [(['recovery','audit'],45), (['recovery','audit'],62)])
        self.assert_evidence_rejected('loopback',[
            (['source_recovery',field],bad) for field,bad in [
                ('denied_writes',[503]),('api_restarts',1),('dropped',0),
                ('head_preserved',1),('peer','unavailable'),
                ('transitions',['alarm','maintenance','healthy','maintenance'])]])

    def test_rehashed_crash_and_hold_claims_are_checked_per_tenant(self):
        path=['crash_recovery']
        self.assert_evidence_rejected('stream',[
            (path+['recovered','summit'],9999),(path+['recovered','harbor'],10000.0),
            (path+['termination'],'clean'),(path+['offline_deletions_rejected'],1),
            (path+['hold_edits_rejected'],1),(path+['hold_denials'],0),
            (path+['source_edits_rejected'],5),(path+['source_edits_rejected'],6.0),
            (path+['peer_expiry'],'blocked'),(path+['cross_tenant_release'],200),
            (path+['authorized_release'],1),(path+['production_accepted'],True)])

    def test_rehashed_sender_claims_require_exact_counts_and_hold(self):
        self.assert_evidence_rejected('stream',[
            (['crash_recovery','sender_history',tenant,key],value)
            for tenant in ('harbor','summit')
            for key,value in [('matched_events',9999),('matched_batches',200.0),('matched_receipts',199),
                              ('customer_acceptance','approved'),('release','approved')]])

    def test_pre_loss_inventory_requires_exact_review_and_no_promotion(self):
        path = ['crash_recovery', 'pre_loss_images']
        changes = [(path, {})]
        for t in ('harbor', 'summit'):
            row = path + [t]
            changes += [(row+[field], value) for field, value in [
                ('final_tip_matched', 1), ('image_verified', False), ('reviewer_signed', False),
                ('matched_receipts', 199), ('pending_operations', False), ('promoted', True),
                ('resume_authorized', True), ('customer_acceptance', 'approved')]]
            changes.append((row+['retention','tenant_hold'], t != 'harbor'))
        self.assert_evidence_rejected('stream', changes)

    def test_retention_claims_bind_each_sender_and_checkpoint(self):
        for name, prefix, suffix in [
                ('cluster', ['tenants'], ['history']),
                ('stream', ['crash_recovery','sender_history'], []),
                ('stream', ['interrupted_senders','tenants'], ['review'])]:
            changes = []
            for tenant in ('harbor','summit'):
                path = prefix + [tenant] + suffix + ['retention']
                for field, value in [('tenant_hold', 0), ('stored_events', 0),
                                     ('retired_events', True), ('fully_retired_batches', 1),
                                     ('partially_retired_batches', 1), ('reverified_batches', 0),
                                     ('authorized_to_delete', True)]:
                    changes.append((path+[field],value))
            self.assert_evidence_rejected(name, changes)

    def test_stopped_review_requires_independent_process_and_no_resume(self):
        self.assert_evidence_rejected('stream', [
            ([section, 'tenants', tenant, 'after_exit', field], bad)
            for section in ('interrupted_senders','partial_senders')
            for tenant in ('harbor','summit')
            for field, bad in [('reviewer_exit',0),('supervisor_exit',0),('review_exit',0),
                               ('rejected',['peer','pin','image']),
                               ('promoted',True),('resume_authorized',True),('matched_receipts',True)]])

    def test_resealed_interruption_requires_original_sender_files(self):
        self.assert_evidence_rejected('stream', [
            ([section, 'tenants', tenant, 'handoff', field], bad)
            for section in ('interrupted_senders', 'partial_senders')
            for tenant in ('harbor','summit')
            for field, bad in [('copy_exit', 0), ('copy_exit', 74), ('copy_unchanged', 1),
                               ('copy_unchanged', False), ('prefix_matched', False)]])

    def test_resealed_recovery_requires_rejection_and_safe_retry_for_each_prefix(self):
        self.assert_evidence_rejected('stream', [
            ([section, 'tenants', tenant, 'archive', field], value)
            for section in ('interrupted_senders', 'partial_senders')
            for tenant in ('harbor', 'summit')
            for field, value in [('archive_preserved',False), ('empty_target_preserved',1),
                                 ('invalid_ledger_hidden',False), ('restored_events',True),
                                 ('restored_events',0), ('promoted',True)]])

    def test_resealed_rollback_needs_both_key_changes_and_no_provisional_rows(self):
        self.assert_evidence_rejected('stream', [
            ([section,'tenants',tenant,'key_rollback',field], value)
            for section in ('interrupted_senders', 'partial_senders')
            for tenant in ('harbor', 'summit')
            for field, value in [('blocked',['different']), ('blocked',['identical','identical']),
                                 ('events_per_attempt',50.0), ('retained_events',51),
                                 ('unchanged_head',1), ('unchanged_health',False)]])

    def test_resealed_prefix_review_must_exclude_the_unverified_suffix(self):
        changes = []
        for tenant in ('harbor','summit'):
            path = ['interrupted_senders','tenants',tenant,'prefix_review']
            changes.append((path,None))
            for key,bad in [('witness_tip_matched',False),('captured_without_receipt',0),
                            ('committed_batches',2),('unverified_batches',0),('matched_receipts',True),
                            ('verified_capture_seals',3),('verified_witness_records',3.0),
                            ('resume_authorized',True),('review_required',False)]:
                changes.append((path+[key],bad))
        self.assert_evidence_rejected('stream',changes)

    def test_partial_send_requires_open_receipt_and_exact_capture_boundary(self):
        changes = []
        for tenant in ('harbor','summit'):
            path = ['partial_senders','tenants',tenant]
            changes.append((path+['prefix_review','unverified_batches'], 1))
            for key,value in [('captured_not_attempted',2), ('unverified_batches',0),
                              ('witness_tip_matched',1), ('receipt_status','confirmed'),
                              ('planned_batches',3), ('resume_authorized',True),
                              ('ledger_status','committed' if tenant=='summit' else 'absent_at_checkpoint')]:
                changes.append((path+['review',key],value))
        self.assert_evidence_rejected('stream',changes)

    def test_interrupted_senders_cannot_be_promoted_to_complete_deliveries(self):
        changes = [(['interrupted_senders','checkpoint_tenants'],1)]
        for tenant in ('harbor','summit'):
            path = ['interrupted_senders','tenants',tenant]
            changes.extend([(path+['sender_exit'],0), (path+['revoked_status'],200),
                            (path+['recovered_events'],0)])
            for key,value in [('interrupted_at',2.0),('matched_receipts',2),
                              ('receipt_status','confirmed'),('resume_authorized',True),
                              ('ledger_status','unknown'),('committed_events',0),
                              ('review_required',1),('customer_acceptance','approved')]:
                changes.append((path+['review',key],value))
        self.assert_evidence_rejected('stream',changes)

    def test_resealed_metric_receipts_must_match_both_tenants(self):
        path=['loaded_metrics']
        self.assert_evidence_rejected('stream',[
            (path+['verified_receipts','harbor'],7),(path+['verified_receipts','summit'],8.0),
            (path+['revoked_denials'],0),(path+['cross_tenant_denials'],False),
            (path+['concurrency'],1),(path+['max_ms'],0.0),(path+['max_ms'],float('nan')),
            (path+['max_ms'],float('inf')),(path+['max_ms'],True)])

    def test_resealed_read_recovery_requires_continuity_and_new_receipts(self):
        path=['loaded_metrics','after_restart']
        self.assert_evidence_rejected('stream',[
            (path+['continuity','harbor'],'initial'),(path+['checkpoint_tenants'],1),
            (path+['termination'],'clean'),(path+['stale_exit'],0),
            (path+['verified_receipts','summit'],7),(path+['verified_with_new','harbor'],8),
            (path+['verified_with_new','summit'],9.0),(path+['revoked_denials'],0),
            (path+['cross_tenant_denials'],True),(path+['production_accepted'],True),
            (path,None)])

    def test_loaded_delivery_preserves_unknown_and_requires_two_positive_timings(self):
        self.assert_evidence_rejected('stream',[
            (['loaded_assessments',tenant,'signed_delivery_ms'],ms)
            for tenant in ('summit','harbor') for ms in (0.0,-1.0,1,True,float('nan'),float('inf'))
        ]+[
            (['loaded_assessments','summit','result'],'pass'),
            (['loaded_assessments','summit','review_case'],False),
            (['loaded_assessments','harbor','review_case'],0),
            (['loaded_assessments','harbor','replay'],'accepted'),
            (['loaded_assessments','harbor','revoked_grant'],200)])

    def test_provider_shutdown_proof_required_at_each_boundary(self):
        self.assert_evidence_rejected('providers', [
            (['checks', name, *path], 'forced')
            for name in ('misp','opencti','velero','wazuh')
            for path in (['signed_queue','interruptions',0,'shutdown'],
                         ['signed_queue','interruptions',1,'shutdown'],
                         ['case_fault','before_fault'], ['case_fault','before_restore'],
                         ['scope_fault','before_fault'], ['scope_fault','before_restore'])])

    def test_clean_stop_requires_signal_and_same_process_completion(self):
        import signal
        from scripts.lab import verify_shutdown
        complete = b'INFO: Application shutdown complete.\n'
        finished = b'INFO: Finished server process [23]\n'
        with tempfile.TemporaryDirectory() as d:
            output = Path(d)/'shutdown.log'
            output.write_bytes(complete+finished)
            self.assertEqual(verify_shutdown(-signal.SIGTERM, 23, output), 'lifespan_complete')
            for status, pid, lines in [(-signal.SIGKILL, 23, complete+finished),
                                       (-signal.SIGTERM, 24, complete+finished),
                                       (-signal.SIGTERM, 23, finished),
                                       (-signal.SIGTERM, 23, finished+complete)]:
                output.write_bytes(lines)
                with self.subTest(status=status, pid=pid, output=lines), self.assertRaises(RuntimeError):
                    verify_shutdown(status, pid, output)

    def test_planned_shutdown_drains_idle_tls_and_refuses_an_exited_api(self):
        from contextlib import redirect_stderr
        from io import StringIO
        import os
        from scripts.lab import Lab
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, SVC=d), redirect_stderr(StringIO()):
            lab = Lab(Path(d))
            try:
                lab.engine()
                old = lab.client
                self.assertTrue(old.get(lab.api+'/healthz').is_success)
                self.assertEqual(lab.stop('engine'), 'lifespan_complete')
                self.assertTrue(old.is_closed)
                lab.engine()
                self.assertTrue(lab.client.get(lab.api+'/healthz').is_success)
                child = lab.jobs['engine']
                child.kill()
                child.wait(5)
                with self.assertRaisesRegex(RuntimeError, 'exited before'):
                    lab.stop('engine')
            finally:
                lab.close()

    def test_resealed_shutdown_requires_completion_and_exact_phase_totals(self):
        path = ['pacing','restart_phases_us']
        phases = json.loads(self.data['evidence/stream.json'])['pacing']['restart_phases_us']
        first, second = phases
        self.assert_evidence_rejected('stream',[
            (['guarded_restarts',0,'shutdown'],'forced'),
            (['guarded_restarts',1,'shutdown'],True),
            (path,[]), (path+[0,'stale_refusal'],False),
            (path+[1],dict(second, pinning=0, shutdown=second['shutdown']+second['pinning'])),
            (path+[0,'startup'],first['startup']+1),
            (path+[0],dict(first, reviewer_refusal=1, signing=first['signing']-1)),
            (path+[1],dict(second, shutdown=0, signing=second['signing']+second['shutdown'])),
            (path+[1],dict(second, unexpected=0)),
            (path+[1],dict(second, stale_refusal=0, startup=second['startup']+second['stale_refusal'])),
            (path+[1,'validation'],float(second['validation']))])

    def test_resealed_restart_read_evidence_requires_both_checks_before_review(self):
        checks = json.loads(self.data['evidence/stream.json'])['release_checks']
        changes = [(['release_checks'], checks[:1])]
        for i, group in enumerate(checks):
            key = ['release_checks', i]
            a, b = sorted(group['live_us'].values())
            changes.extend([
                (key+['verified_backlog'], {}),
                (key+['verified_backlog','harbor','events'], 1),
                (key+['verified_backlog','summit','batches'], True),
                (key+['verified_reads','harbor'], 2), (key+['verified_reads','summit'], 3.0),
                (key+['live_us'], {'harbor':a}), (key+['live_us','harbor'], [True, a[1]]),
                (key+['live_us'], {'harbor':a, 'summit':[a[1]-1, b[1]]}),
                (key+['live_us','harbor'], [0, 1]),
                (key+['review_us'], [b[1]-1, group['review_us'][1]]),
                (key+['review_us'], [b[1], 2**63])])
        self.assert_evidence_rejected('stream', changes)

    def test_restart_step_order_and_retention_survive_resealing(self):
        report = json.loads(self.data['evidence/stream.json'])
        kept = ['crash_recovery','retained_reads']
        changes = [(kept, {}), (kept+['summit'], [])]
        for i, group in enumerate(report['release_checks']):
            for t, points in group['completed_us'].items():
                path = ['release_checks',i,'completed_us',t]
                changes.extend([(path, {}), (path+['audit'], True),
                                (path+['audit'], group['live_us'][t][0]),
                                (path+['before'], points['rejection']),
                                (path+['rejection'], points['before']-1),
                                (path+['after'], points['after']-1),
                                (kept+[t,i,'after_batch'], (133,66)[i]),
                                (kept+[t,i,'verified_reads'], 3.0),
                                (kept+[t,i,'verified_reads'], 2)])
        self.assert_evidence_rejected('stream', changes)

    def test_recovery_rejects_resealed_journal_claims_for_every_reader(self):
        for name, paths in [
                ('stream', [['crash_recovery','supervisor','tenants',t] for t in ('harbor','summit')]),
                ('providers', [['checks',t,'cadence','offline_replay','snapshot']
                               for t in ('misp','opencti','wazuh','velero')])]:
            self.assert_evidence_rejected(name,[
                (path+['handoff',field],bad) for path in paths
                for field,bad in [('writer_exits',[79,78]),('writer_exits',[78,79.0]),
                                  ('unpublished_exits',{}),('unpublished_exits',dict(prepare=dict(partial=80,synced=82),
                                      record=dict(partial=81,synced=83.0))),
                                  ('pinned',dict(writer_exit=86.0,confirmed=True,downgrade_rejected=True,
                                      rewrite_rejected=True,independent_custody=False)),
                                  ('pinned',{}), ('pinned',dict(writer_exit=86,confirmed=True,downgrade_rejected=True,
                                      rewrite_rejected=False,independent_custody=False)),
                                  ('pinned',dict(writer_exit=86,confirmed=1,downgrade_rejected=True,
                                      rewrite_rejected=True,independent_custody=False)),
                                  ('linked',{}),
                                  ('linked',dict(exits=[85,84],read_only_confirmation=True,copy_rejected=True)),
                                  ('linked',dict(exits=[84,85],read_only_confirmation=1,copy_rejected=True)),
                                  ('linked',dict(exits=[84,85],read_only_confirmation=True,copy_rejected=False)),
                                  ('incomplete_rejected',False),('confirmed_without_rewrite',1),
                                  ('resume_authorized',True)]])

    def test_resealed_archive_publication_requires_each_writer_exit_and_read_only_rebuild(self):
        root = ['crash_recovery', 'publication']
        changes = [(root, {})]
        for tenant in ('harbor', 'summit'):
            path = root + [tenant]
            changes.extend((path + ['exits', point], 0) for point in ('partial','synced','linked','published'))
            changes.extend([(path + ['replacement_rejected'], 1), (path + ['resume_authorized'], True),
                            (path + ['incomplete_rejected'], 1), (path + ['reconstructed','linked','events'], 9999),
                            (path + ['reconstructed','published','receipts'], 200.0)])
        self.assert_evidence_rejected('stream', changes)

    def test_resealed_supervisor_recovery_requires_both_offline_histories(self):
        root = ['crash_recovery','supervisor']
        changes = [(root, {}), (root+['exit_code'], 0), (root+['original_removed'], 1)]
        for tenant in ('harbor','summit'):
            path = root+['tenants',tenant]
            changes.extend([(path+['tenant'], 'unbound'), (path+['events'], 9999),
                            (path+['rebuilt'], {}), (path+['rebuilt','events'], 9999),
                            (path+['rebuilt','batches'], 200.0), (path+['rebuilt','receipts'], 199),
                            (path+['delivery'], {}), (path+['delivery','final_tip_matched'], 1),
                            (path+['delivery','verified_captures'], 199), (path+['delivery','signed_records'], 400),
                            (path+['rechecked_files'], 8.0), (path+['independent_custody'], True),
                            (path+['windows',1,'verified_reads'], 2), (path+['promoted'], True),
                            (path+['resume_authorized'], True), (path+['rejected'], ['missing_anchor'])])
        self.assert_evidence_rejected('stream', changes)

    def paced(self, samples, pauses=(25,27), *, after_receipts=False):
        from scripts.stream import capture_summary, pacing_summary, delivery_phases
        tracks = {t: [] for t in samples}
        barriers = []
        for i in range(200):
            due = i*600_000
            if i in (66,133):
                last = max(v[-1][1] for v in tracks.values())
                start = last if after_receipts else max(last, due)
                barriers.append([start, start+pauses[len(barriers)]])
                # Two distinct one-microsecond launches precede batch 67.
                due = max(due, barriers[-1][1] + (2 if i == 66 else 0))
            for t, track in tracks.items():
                start = max(due, track[-1][1] if track else 0)
                track.append([start, start+round(samples[t][i]*1_000_000)])
        elapsed = max(120_000_000, *(v[-1][1] for v in tracks.values()))
        phases = [dict(pinning=1, shutdown=2, file_join=1, signing=1, startup=4, validation=p-9-2*i,
                       stale_refusal=i, reviewer_refusal=i) for i,p in enumerate(pauses)]
        stored = {t:[i*600_000 for i in range(200)] for t in samples}
        replays = []
        for i, (_, end) in enumerate(barriers):
            ready = end-phases[i]['validation']
            replays.append({})
            for tenant,delay in [('harbor',0),('summit',1)]:
                first=barriers[i][0]+1+delay
                joining=ready-1+delay*3
                replays[-1][tenant]=dict(queued_us=first,first_us=first,replayed_us=first+1,
                    permitted_us=joining,joining_us=joining,last_us=joining+1,turn_wait_us=0,
                    review_overlap_us=1,overlap_us=int(delay==0),records=(133,267)[i])
        return pacing_summary(tracks, barriers, elapsed, phases, replays) | dict(
            delivery_phases=delivery_phases(tracks, {
                t:[[a+1,b-1] for a,b in track] for t,track in tracks.items()}),
            renewal=dict(review_us=[barriers[1][0]+4,barriers[1][0]+5], approval_us=barriers[1][0]+5),
            startup_checks=[dict(dispatched_us=end-phase['validation']-3,
                                 rechecked_us=end-phase['validation']-1)
                            for (_,end),phase in zip(barriers,phases,strict=True)],
            listener_notified_us=[end-phase['validation']-2
                                  for (_,end),phase in zip(barriers,phases,strict=True)],
            planned_imports_us=[[0,1], [barriers[0][1],barriers[0][1]+1]],
            refusal_checks={
                role:dict(reason=reason,imports_us=[barriers[0][1]+n,barriers[0][1]+n+1])
                for n,(role,reason) in enumerate((('stale','audit_tail'),('reviewer','signature')),1)},
            release_checks=[dict(live_us=dict(harbor=[end-10,end-6],summit=[end-6,end-2]),
                                 ledger_us=dict(harbor=[end-6,end-5],summit=[end-2,end-1]),
                                 guarded_passes=1+int(end%600_000==0 and end<120_000_000),
                                 completed_us={t:dict(audit=a+1,before=a+2,rejection=a+3,after=a+4)
                                               for t,a in [('harbor',end-10),('summit',end-6)]},
                                 extensions_us=[end] if end%600_000==0 and end<120_000_000 else [],
                                 review_us=[end-1,end],verified_reads=dict(harbor=3,summit=3),
                                 verified_backlog={t:dict(batches=n,events=n*50) for t in tracks})
                            for first,(_,end) in zip((66,133),barriers)
                            for n in [max(0,min(200,end//600_000+1)-first)]],
            capture=capture_summary(stored,tracks,barriers))

    def test_restart_uses_remaining_time_only_after_both_receipts(self):
        from scripts.stream import finish_window
        for count in (66, 133):
            rows = {t:[[i*600_000, i*600_000+delay] for i in range(count)]
                    for t,delay in [('harbor',100_000),('summit',200_000)]}
            at = rows['summit'][-1][1]
            finish_window(rows, count, lambda: at, self.fail)
            with self.assertRaises(RuntimeError):
                finish_window(rows, count, lambda: at-1, self.fail)
            with self.assertRaises(RuntimeError):
                finish_window({'harbor':rows['harbor']}, count, lambda: at, self.fail)
            due = (count-1)*600_000
            for stamp in ([due-1,at], [due,due], [due,True], [due,float(at)]):
                rows['summit'][-1] = stamp
                with self.assertRaises(RuntimeError):
                    finish_window(rows, count, lambda: at, self.fail)
            rows['summit'].pop()
            with self.assertRaises(RuntimeError):
                finish_window(rows, count, lambda: at, self.fail)

    def test_final_window_preserves_whole_interval_even_with_early_wakeup(self):
        from scripts.stream import finish_window
        rows = {t:[[i*600_000, i*600_000+100_000] for i in range(200)]
                for t in ('harbor','summit')}
        times = iter((119_500_000,119_900_000,120_000_000))
        waits = []
        finish_window(rows, 200, lambda: next(times), waits.append)
        self.assertEqual(waits,[.5,.1])
        finish_window(rows, 200, lambda: 120_100_000, self.fail)

    def test_early_checks_preserve_due_times_backlog_and_later_deadlines(self):
        from scripts.preflight import check_stream
        baseline = json.loads(self.data['evidence/stream.json'])
        result = self.paced({'harbor':[.1]*200,'summit':[.2]*200},
                            (1_230_000,100_000), after_receipts=True)
        check_stream(baseline | result)
        timing = result['pacing']
        self.assertEqual(timing['restart_schedule'], [
            dict(last_receipt_us=39_200_000, gap_us=0, before_due_us=400_000,
                 first_slot_us=600_000, beyond_first_slot_us=230_000),
            dict(last_receipt_us=79_400_000, gap_us=0, before_due_us=100_000,
                 first_slot_us=0, beyond_first_slot_us=0)])
        for tenant, track in timing['send_and_receipt_us'].items():
            self.assertEqual(track[133][0],79_800_000)
            # The two 200 ms sends at Summit finish 30,002 us after the
            # second deadline. Harbor catches up on its second send.
            self.assertEqual(timing['tenants'][tenant]['missed_slots'], {'harbor':1,'summit':2}[tenant])
            self.assertEqual(track[67][1], {'harbor':40_630_002,'summit':40_830_002}[tenant])
            self.assertEqual(result['release_checks'][1]['verified_backlog'][tenant]['batches'],0)
        # Recomputing the schedule cannot legitimize pausing before the slower receipt.
        timing['send_and_receipt_us']['summit'][65][1] += 1
        timing['restart_schedule'][0].update(last_receipt_us=39_200_001, gap_us=-1)
        with self.assertRaises(ValueError):
            check_stream(baseline | result)

    def test_early_restart_does_not_permit_early_or_overlapping_delivery(self):
        from scripts.preflight import check_pacing
        for delay, invalid in ((100_000, 39_599_999), (800_000, 39_899_999)):
            sample = self.paced({t:[.1]*200 for t in ('harbor','summit')}, (delay,100_000),
                                after_receipts=True)
            timing = sample['pacing']
            def validate():
                check_pacing(timing, sample['duration_seconds'], sample['latency_windows'],
                             sample['p95_batch_ms'])
            validate()
            # Start one microsecond before the due time or the end of checks.
            # Preserve the duration and recompute any change to the worst age.
            track = timing['send_and_receipt_us']['harbor']
            track[66] = [invalid, invalid+100_000]
            if delay > 500_000:
                timing['tenants']['harbor']['worst_due_to_receipt_us'] = invalid+100_000-39_600_000
            with self.assertRaises(ValueError):
                validate()

    def test_prior_backlog_cannot_be_charged_to_restart_checks(self):
        from scripts.stream import restart_schedule
        samples = {t:[[0,0] for _ in range(133)] for t in ('harbor','summit')}
        samples['summit'][65][1] = 40_300_000
        samples['harbor'][132][1] = 80_000_000
        windows = restart_schedule(samples, [[40_310_000,40_320_000],[80_100_000,80_500_000]])
        self.assertEqual(windows, [
            dict(last_receipt_us=40_300_000, gap_us=10_000, before_due_us=0,
                 first_slot_us=0, beyond_first_slot_us=10_000),
            dict(last_receipt_us=80_000_000, gap_us=100_000, before_due_us=0,
                 first_slot_us=300_000, beyond_first_slot_us=100_000)])

    def test_delivery_origin_counts_require_every_cut_and_both_tenants(self):
        path = ['witness','delivery_origins']
        changes = [(path,None),(path,{})]
        for tenant in ('harbor','summit'):
            changes.append((path+[tenant],{}))
            for phase,n in [('pause_66',66),('pause_133',133),('before_reopen',200),
                            ('reopened',200),('closing',200)]:
                cut = path+[tenant,phase]
                changes.extend([(cut,None),(cut+['batches'],n-1),
                                (cut+['manifest_files'],3.0),(cut+['delivery_files'],n),
                                (cut+['journal_files'],4*n),(cut+['independent_custody'],True)])
        self.assert_evidence_rejected('stream',changes)

    def test_resealed_restart_schedule_cannot_shift_or_omit_either_window(self):
        path = ['pacing','restart_schedule']
        changes = [(path, [])]
        for index in (0,1):
            changes.extend((path+[index,key], False) for key in
                           ('last_receipt_us','before_due_us','gap_us','first_slot_us','beyond_first_slot_us'))
            changes.append((path+[index,'gap_us'], -1))
        self.assert_evidence_rejected('stream', changes)

    def test_release_cannot_omit_a_batch_due_at_the_decision(self):
        from scripts.preflight import check_stream
        baseline = json.loads(self.data['evidence/stream.json'])
        result = self.paced({t:[.1]*200 for t in ('harbor','summit')}, (600_000, 600_000))
        check_stream(baseline | result)
        check = result['release_checks'][0]
        self.assertEqual(check['verified_backlog']['harbor']['batches'], 2)
        when = check['review_us'][1]
        for invalid in ([], [True], [when-1], [when+1], [when,when], [float(when)]):
            check['extensions_us'] = invalid
            with self.assertRaises(ValueError):
                check_stream(baseline | result)
        check['extensions_us'] = [when]
        check['verified_backlog']['summit'] = dict(batches=1, events=50)
        with self.assertRaises(ValueError):
            check_stream(baseline | result)

    def test_delivery_phases_reject_incomplete_or_shifted_evidence(self):
        changes = [(['delivery_phases'], {})]
        report = json.loads(self.data['evidence/stream.json'])
        for t, samples in report['pacing']['send_and_receipt_us'].items():
            start, end = samples[0]
            root = ['delivery_phases',t]
            calls = root+['submit_and_reply_us']
            changes.extend([(calls, []), (calls+[0], [start,end-1]),
                            (calls+[0], [start+1,end]), (calls+[0], [end-1,start+1]),
                            (calls+[0,0], True), (calls+[199,1], 2**63)])
            for field in ('reserve','request','record'):
                changes.append((root+['p95_us',field], 0))
        self.assert_evidence_rejected('stream', changes)

    def test_phase_percentiles_use_individual_batch_durations(self):
        from scripts.stream import delivery_phases
        from scripts.preflight import check_delivery_phases
        tracks = {t:[[i*500, i*500+400] for i in range(200)] for t in ('harbor','summit')}
        calls = {t:[[a+1,a+2+i] for i,(a,b) in enumerate(track)] for t,track in tracks.items()}
        report = delivery_phases(tracks, calls)
        self.assertEqual(report['harbor']['p95_us'], dict(reserve=1, request=190, record=388))
        check_delivery_phases(report, dict(send_and_receipt_us=tracks))
        calls['summit'].pop()
        with self.assertRaises(RuntimeError):
            delivery_phases(tracks, calls)

    def test_restart_requires_replay_after_own_reads_before_joint_release(self):
        stream=json.loads(self.data['evidence/stream.json'])
        changes=[]
        for i,group in enumerate(stream['release_checks']):
            key=['release_checks',i]
            changes.extend([(key+['guarded_passes'],True),
                            (key+['guarded_passes'],group['guarded_passes']+1),
                            (key+['ledger_us'],{})])
            for tenant,(start,end) in group['ledger_us'].items():
                changes.extend([(key+['ledger_us',tenant],bad) for bad in (
                    [start,start],[True,end],[start,group['review_us'][0]+1],
                    [group['live_us'][tenant][1]-1,end])])
        self.assert_evidence_rejected('stream',changes)

    def test_renewal_requires_both_review_and_stale_refusal_before_approval(self):
        stream = json.loads(self.data['evidence/stream.json'])
        phase = stream['pacing']['restart_phases_us'][1]
        end = stream['pacing']['restart_checks_us'][1][0] + phase['pinning'] + phase['shutdown'] + phase['file_join']
        refused = end + phase['stale_refusal']
        marks = stream['renewal']
        self.assert_evidence_rejected('stream', [
            (['renewal'], {}),
            (['renewal','review_us'], [end-1,end]),
            (['renewal','review_us'], [end,marks['approval_us']+1]),
            (['renewal','review_us'], [end,end]),
            (['renewal','review_us'], [True,refused]),
            (['renewal','approval_us'], float(marks['approval_us'])),
            (['renewal','approval_us'], refused + phase['signing']),
            (['renewal'], dict(review_us=[end,end+1],approval_us=refused-1))])

    def test_startup_breakdown_rejects_missing_and_misordered_boundaries(self):
        stream=json.loads(self.data['evidence/stream.json'])
        changes=[(['startup_checks'],[]),(['startup_checks'],stream['startup_checks'][::-1])]
        for i,notice in enumerate(stream['listener_notified_us']):
            for name in ('dispatched_us','rechecked_us'):
                changes.extend([(['startup_checks',i,name],bad) for bad in (notice,True,0,2**63)])
        self.assert_evidence_rejected('stream',changes)

    def test_listener_observations_must_fall_inside_each_guarded_start(self):
        report = json.loads(self.data['evidence/stream.json'])
        path = ['listener_notified_us']
        notices = report[path[0]]
        timing = report['pacing']
        changes = [(path, []), (path, notices[::-1]), (path, notices[:1]), (path, notices+[0])]
        for i, phase in enumerate(timing['restart_phases_us']):
            ready = timing['restart_checks_us'][i][1] - phase['validation']
            for value in (False, float(notices[i]), ready - phase['startup'], ready, ready+1):
                changes.append((path+[i], value))
        self.assert_evidence_rejected('stream', changes)

    def test_every_recovery_boundary_requires_both_original_receipt_pairs(self):
        self.assert_evidence_rejected('stream', [(['read_file_checks'], None),
            (['read_file_checks','unexpected'], 4)] + [
            (['read_file_checks',name], bad) for name in ('before_archive','after_archive',
                'before_recovery_start','after_recovery_start','closing') for bad in (2,4.0,True)])

    def test_preparation_belongs_to_the_prior_delivery_window(self):
        report = json.loads(self.data['evidence/stream.json'])
        pauses = report['pacing']['restart_checks_us']
        self.assert_evidence_rejected('stream', [
            (['signed_handoffs'], 2.0), (['signed_handoffs'], 1),
            (['planned_imports_us'], []), (['planned_imports_us',0], [False,1]),
            (['planned_imports_us',0], [2,2]), (['planned_imports_us',1], [0,1]),
            (['planned_imports_us',0,1], pauses[0][0]+1),
            (['planned_imports_us',1,0], pauses[0][1]-1),
            (['planned_imports_us',1,0], pauses[1][0])])

    def test_restart_refusals_require_distinct_preparations_and_exact_reasons(self):
        report = json.loads(self.data['evidence/stream.json'])
        start = report['refusal_checks']['stale']['imports_us'][0]
        pause = report['pacing']['restart_checks_us'][1][0]
        sent = min(track[66][0] for track in report['pacing']['send_and_receipt_us'].values())
        self.assert_evidence_rejected('stream', [
            (['refusal_checks'], {}), (['refusal_checks','reviewer'], None),
            (['refusal_checks','stale','reason'], 'signature'),
            (['refusal_checks','reviewer','reason'], 'audit_tail'),
            (['refusal_checks','reviewer','imports_us'], [start, pause]),
            (['refusal_checks','reviewer','imports_us'], [sent+1, pause]),
        ] + [(['refusal_checks',role,'imports_us'],bad)
             for role in ('stale','reviewer')
             for bad in ([False,1],[0,1],[start,start],[start,pause+1],[start,float(pause)],[])])

    def test_resealed_restart_needs_both_exact_ledger_prefixes(self):
        changes = []
        for i in range(2):
            path = ['guarded_restarts', i, 'matched_prefix']
            changes.append((path, {}))
            for t in ('harbor','summit'):
                row = path+[t]
                changes.extend([(row+['rebuilt'],None),
                                (row+['rebuilt','batches'],(133,66)[i]),
                                (row+['rebuilt','events'],(3300.0,6650.0)[i]),
                                (row+['rebuilt','events'],(3299,6651)[i]),
                                (row+['receipts'], (133,66)[i]),
                                (row+['original_deliveries'], (133,66)[i]),
                                (row+['original_deliveries'], (66.0,133.0)[i]),
                                (row+['events'], (3300.0,6650.0)[i]),
                                (row+['live_tail'], 1), (row+['live_tail'], False)])
        self.assert_evidence_rejected('stream',changes)

    def test_resealed_timing_cannot_invent_parallel_recovery(self):
        path = ['pacing','sender_replay']
        changes = [(path, []), (path+[1], {})]
        for i, count in enumerate((133,267)):
            for tenant in ('harbor','summit'):
                row = path+[i,tenant]
                changes.extend([(row+['first_us'],0), (row+['last_us'],2**63),
                                (row+['review_overlap_us'],True), (row+['review_overlap_us'],2**63),
                                (row+['joining_us'],0), (row+['replayed_us'],2**63),
                                (row+['overlap_us'],True), (row+['overlap_us'],2**63),
                                (row+['records'],float(count)), (row+['records'],count-1)])
        self.assert_evidence_rejected('stream',changes)

    def test_prepared_files_can_span_shutdown_but_ledger_waits_for_both_checks(self):
        from scripts.preflight import check_stream
        baseline = json.loads(self.data['evidence/stream.json'])
        result = self.paced({t:[.1]*200 for t in ('harbor','summit')}, (26,26))
        timing = result['pacing']
        start = timing['restart_checks_us'][1][0]
        row = timing['sender_replay'][1]['summit']
        # Drain [1,3), finish replay [3,4), stale check and signing [4,6).
        row.update(queued_us=start+2, first_us=start+2, replayed_us=start+4,
                   permitted_us=start+7, joining_us=start+7, last_us=start+8,
                   turn_wait_us=0, drain_overlap_us=1, post_shutdown_us=1,
                   review_overlap_us=2, overlap_us=1)
        check_stream(baseline | result)
        for changes in (dict(drain_overlap_us=True), dict(post_shutdown_us=2),
                        dict(drain_overlap_us=2, post_shutdown_us=0),
                        dict(queued_us=start, turn_wait_us=2),
                        dict(replayed_us=start+5,post_shutdown_us=2,review_overlap_us=3),
                        dict(permitted_us=start+6, joining_us=start+6)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                timing['sender_replay'][1]['summit'] = row | changes
                check_stream(baseline | result)

    def test_resealed_early_replay_claims_require_both_clock_intersections(self):
        stream = json.loads(self.data['evidence/stream.json'])
        changes = []
        for i, group in enumerate(stream['pacing']['sender_replay']):
            for tenant, row in group.items():
                for key in ('drain_overlap_us','post_shutdown_us'):
                    path = ['pacing','sender_replay',i,tenant,key]
                    changes.extend([(path,row[key]+1), (path,False)])
        self.assert_evidence_rejected('stream', changes)

    def test_replay_wait_time_is_excluded_and_early_ledger_reads_rejected(self):
        from scripts.preflight import check_stream
        baseline = json.loads(self.data['evidence/stream.json'])
        result = self.paced({t:[.1]*200 for t in ('harbor','summit')}, (26,26))
        timing = result['pacing']
        row = timing['sender_replay'][1]['summit']
        start = timing['restart_checks_us'][1][0]
        row.update(queued_us=start+1,first_us=start+2,replayed_us=start+3,
                   permitted_us=start+7,joining_us=start+12,turn_wait_us=6,
                   last_us=start+13,review_overlap_us=1,overlap_us=0)
        check_stream(baseline | result)
        for key, value in [('first_us',start+1), ('joining_us',start+6),
                           ('replayed_us',start+7), ('overlap_us',1), ('review_overlap_us',3)]:
            original = row[key]
            row[key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                check_stream(baseline | result)
            row[key] = original

    def test_recovery_turns_cannot_overlap_even_with_correct_durations(self):
        from scripts.preflight import check_stream
        baseline=json.loads(self.data['evidence/stream.json'])
        for offset in (0,1,2):
            result=self.paced({t:[.1]*200 for t in ('harbor','summit')})
            group=result['pacing']['sender_replay'][0]
            first=group['harbor']['joining_us']
            row=group['summit']
            group['harbor']['last_us']=first+2
            row.update(permitted_us=first, joining_us=first+offset, last_us=first+offset+1,
                       turn_wait_us=offset, overlap_us=int(offset==0))
            if offset==2:
                check_stream(baseline|result)
            else:
                with self.assertRaises(ValueError):
                    check_stream(baseline|result)

    def test_resealed_turn_wait_requires_both_intervals(self):
        baseline=json.loads(self.data['evidence/stream.json'])
        changes=[]
        for i,replay in enumerate(baseline['pacing']['sender_replay']):
            for tenant,row in replay.items():
                path=['pacing','sender_replay',i,tenant]
                changes.extend([(path+['turn_wait_us'],row['turn_wait_us']+1),
                                (path+['turn_wait_us'],False),
                                (path+['queued_us'],row['first_us']+1),
                                (path+['permitted_us'],row['joining_us']+1)])
        self.assert_evidence_rejected('stream',changes)

    def test_startup_overlap_excludes_time_after_api_ready(self):
        from scripts.preflight import check_stream
        baseline = json.loads(self.data['evidence/stream.json'])
        result = self.paced({t:[.1]*200 for t in ('harbor','summit')}, (26,26))
        row = result['pacing']['sender_replay'][0]['harbor']
        row['last_us'] += 2
        check_stream(baseline | result)
        row['overlap_us'] += 2
        with self.assertRaises(ValueError):
            check_stream(baseline | result)

    def test_lost_reply_requires_separate_receipt_and_commit_evidence(self):
        for blocked,peer in [('harbor','summit'),('summit','harbor')]:
            prefix=['lost_replies',blocked]
            missing=['reviews',blocked]
            complete=['reviews',peer]
            self.assert_evidence_rejected('stream',[(prefix+path,bad) for path,bad in [
                (['peer'],blocked), (['closed_after_headers'],503), (['retry_blocked'],1),
                (['peer_batches_after_loss'],4), (['revoked_denials'],1),
                (missing+['receipt_status'],'confirmed'),(missing+['matched_receipts'],2),
                (missing+['ledger_status'],'unknown'),(missing+['committed_events'],4),
                (missing+['review_required'],False),(missing+['resume_authorized'],True),
                (complete+['retention','reverified_batches'],5),(complete+['matched_receipts'],6.0),
                (complete+['final_tip_matched'],False),(complete+['resume_authorized'],True)]])

    def test_lost_reply_images_need_both_signed_histories_and_keep_receipt_unknown(self):
        for blocked,peer in [('harbor','summit'),('summit','harbor')]:
            prefix = ['lost_replies',blocked,'images']
            self.assert_evidence_rejected('stream',[(prefix+path,bad) for path,bad in [
                ([],{}), ([blocked,'intent_tip_matched'],False), ([blocked,'receipt_status'],'confirmed'),
                ([blocked,'review_required'],False), ([blocked,'captured_not_attempted'],3),
                ([blocked,'pending_operations'],False), ([blocked,'promoted'],True),
                ([blocked,'matched_receipts'],2), ([blocked,'verified_capture_seals'],5),
                ([peer,'image_verified'],False), ([peer,'reviewer_signed'],False),
                ([peer,'final_tip_matched'],False), ([peer,'resume_authorized'],True),
                ([peer,'retention','stored_events'],23)]])

    def test_lost_reply_only_drains_current_peer_window(self):
        from scripts.stream import LostReply, publish_window
        for blocked,peer in [('harbor','summit'),('summit','harbor')]:
            calls={blocked:[],peer:[]}
            def send(t,n):
                calls[t].append(n)
                if t==blocked and n==4:
                    raise LostReply(t,n)
            # A single executor slot forces one entire sender before its peer.
            with concurrent.futures.ThreadPoolExecutor(1) as pool, self.assertRaises(LostReply) as outcome:
                publish_window(pool,send,3,8,lambda:100,1)
            self.assertEqual((outcome.exception.tenant,outcome.exception.index),(blocked,4))
            self.assertEqual(calls,{blocked:[3,4],peer:[3,4,5,6,7]})

    def test_both_missing_replies_require_review(self):
        from scripts.stream import LostReply, publish_window
        def send(t,n):
            raise LostReply(t,n)
        with concurrent.futures.ThreadPoolExecutor(2) as pool, self.assertRaises(ExceptionGroup) as caught:
            publish_window(pool,send,0,3,lambda:100,1)
        self.assertEqual([(e.tenant,e.index) for e in caught.exception.exceptions],[('harbor',0),('summit',0)])

    def test_misbound_or_unexpected_sender_failure_stops_both(self):
        from scripts.stream import LostReply, publish_window
        for problem in (LostReply('summit',0), LostReply('harbor',True), LostReply('harbor',1),
                        ValueError('changed receipt'),PermissionError('withdrawn')):
            calls=[]
            def send(t,n):
                calls.append((t,n))
                raise problem
            with concurrent.futures.ThreadPoolExecutor(1) as pool, self.assertRaises((ValueError,PermissionError)):
                publish_window(pool,send,0,3,lambda:100,1)
            self.assertEqual(calls,[('harbor',0)])

    def test_sender_saves_peer_receipts_without_waiting_for_slow_tenant(self):
        from threading import Event
        from scripts.stream import publish_window
        peer = Event()
        order = {'harbor':[], 'summit':[]}
        def send(t, n):
            if t == 'harbor' and n == 0:
                self.assertTrue(peer.wait(3))
            order[t].append(n)
            if t == 'summit' and n == 2:
                peer.set()
        from time import monotonic_ns
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            publish_window(pool, send, 0, 3, lambda: monotonic_ns()//1000, 1)
        self.assertEqual(order, {'harbor':[0,1,2], 'summit':[0,1,2]})

    def test_sender_does_not_retry_uncertain_batch_or_enter_next_window(self):
        from scripts.stream import publish_window
        sent = []
        def send(t, n):
            if t == 'summit':
                sent.append(n)
                if n == 2:
                    raise OSError('receipt not durable')
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            with self.assertRaises(OSError):
                publish_window(pool, send, 0, 5, lambda: 100, 1)
        self.assertEqual(sent,[0,1,2])

    def test_final_deadline_partitions_captures_sends_and_receipts(self):
        from scripts.scorecard import window_close
        self.assertEqual(window_close([0,10,40,41],[[0,40],[40,42],[43,44],[45,49]],10),
                         dict(uncaptured=1,queued=1,awaiting_receipt=1,confirmed=1,drain_us=9))
        # An earlier miss does not imply a backlog at the final deadline.
        self.assertEqual(window_close([0,10],[[0,15],[16,19]],10),
                         dict(uncaptured=0,queued=0,awaiting_receipt=0,confirmed=2,drain_us=0))

    def test_final_deadline_rejects_missing_or_incoherent_timestamps(self):
        from scripts.scorecard import window_close
        for saved,track in [([],[]),([0],[[0,10],[10,20]]),([0,10],[[0,10]]),
                            ([0,9],[[0,1],[10,20]]),([False],[[0,1]]),([1],[[0,1]]),
                            ([0,10],[[0,15],[10,16]]),([0],[[1,1]])]:
            with self.subTest(saved=saved,track=track),self.assertRaises(ValueError):
                window_close(saved,track,10)

    def test_late_batch_accounting_uses_finite_schedule_and_exact_boundaries(self):
        from scripts.scorecard import receipt_backlog
        # Exact-deadline receipts are on time. A start at deadline is too late.
        self.assertEqual(receipt_backlog([[0,10],[20,21],[21,30]],10),
                         dict(peak=1,at_send=1,in_flight=0,on_time_tail=1))
        # Two deadlines pass during the first batch, then a late final batch
        # must not invent future work after the schedule has ended.
        self.assertEqual(receipt_backlog([[0,21],[21,22],[22,29],[30,500]],10),
                         dict(peak=2,at_send=1,in_flight=2,on_time_tail=0))
        self.assertEqual(receipt_backlog([[0,10],[10,20]],10),
                         dict(peak=0,at_send=0,in_flight=0,on_time_tail=2))

    def test_late_time_counts_only_uncovered_intervals_per_receipt(self):
        from scripts.scorecard import overdue_time
        # First deadline at 10, capture at 12. The pause ends at 21,
        # leaving one unit before delivery. Batch two waits on batch one.
        result = overdue_time([12,16], [[22,28],[30,34]], [[23,26],[31,33]],
                              10, [[8,21]], [4])
        self.assertEqual(result, dict(capture=2, prior=8, restart=5, validation=4,
                                     waiting=3, reserve=2, request=5, record=3))
        self.assertEqual(sum(result.values()), (28-10)+(34-20))

    def test_deadlines_inside_each_delivery_phase_and_exact_completion(self):
        from scripts.scorecard import overdue_time
        for deadline, expected in [(3,(1,3,2)),(4,(0,3,2)),(6,(0,1,2)),
                                   (7,(0,0,2)),(8,(0,0,1)),(9,(0,0,0))]:
            times = overdue_time([0], [[2,9]], [[4,7]], deadline, [], [])
            self.assertEqual((times['reserve'],times['request'],times['record']),expected)
            self.assertEqual(sum(times.values()),9-deadline)

    def test_delivery_rejects_conflicting_pauses_and_malformed_phases(self):
        from scripts.scorecard import overdue_time
        for calls, pauses, validation in [
                ([],[],[]), ([[5,5]],[],[]), ([[True,6]],[],[]),
                ([[5,6]],[[1,3]],[]), ([[5,6]],[[1,5]],[1]),
                ([[5,6]],[[1,3],[2,4]],[1,1]), ([[5,6]],[[1,3]],[3]),
                ([[5,6]],[[1,3]],[True])]:
            with self.subTest(calls=calls,pauses=pauses,validation=validation),self.assertRaises(ValueError):
                overdue_time([1], [[4,8]], calls, 10, pauses, validation)

    def test_late_receipts_partition_at_each_original_deadline(self):
        from scripts.scorecard import deadline_states
        # First receipt on time. Two queued batches straddle resume. A later
        # deadline expires while the earlier send is still in progress.
        track = [[0,10], [25,26], [30,32], [32,51], [51,52], [61,62]]
        self.assertEqual(deadline_states([0,20,21,31,44,61], track, 10, [[10,25]]),
                         dict(uncaptured=1, paused=1, behind_prior=1, waiting=1, sending=1))
        self.assertEqual(deadline_states([11], [[12,15]], 10, [[0,12]]),
                         dict(uncaptured=1, paused=0, behind_prior=0, waiting=0, sending=0))
        with self.assertRaises(ValueError):
            deadline_states([0,1], [[0,1],[10,11]], 10, [])

    def test_restart_split_counts_only_strictly_overdue_deadlines(self):
        from scripts.preflight import check_stream
        baseline = json.loads(self.data['evidence/stream.json'])
        result = self.paced({t:[.1]*200 for t in ('harbor','summit')}, (1_200_000, 600_001))
        check_stream(baseline | result)
        for tenant in ('harbor','summit'):
            self.assertEqual(result['capture'][tenant]['resume_windows'], [
                dict(overdue=1, saved=1, drain_us=100_002, later_misses=1),
                dict(overdue=1, saved=1, drain_us=100_000, later_misses=0)])

    def test_restart_split_preserves_uncaptured_and_never_counts_the_next_window(self):
        from scripts.preflight import check_capture, check_stream
        from scripts.stream import capture_summary
        baseline = json.loads(self.data['evidence/stream.json'])
        result = self.paced({t:[.1]*200 for t in ('harbor','summit')}, (45_000_000, 700_000))
        check_stream(baseline | result)
        # This review extends into the next window. All due captures are
        # checked even though only 67 can be sent before the next pause.
        self.assertEqual(result['release_checks'][0]['verified_backlog']['summit'],
                         dict(batches=76, events=3800))
        times = {t:r['captured_us'] for t,r in result['capture'].items()}
        pauses = result['pacing']['restart_checks_us']
        # A capture on resumption counts as saved. The next occurs after resumption.
        times['harbor'][132] = pauses[0][1]
        for i in range(133,200):
            times['harbor'][i] = max(times['harbor'][i], times['harbor'][i-1]+1)
        times['summit'][132:] = [max(pauses[0][1]+100+i*10,(132+i)*600_000) for i in range(68)]
        result['capture'] = capture_summary(times, result['pacing']['send_and_receipt_us'], pauses)
        # The capture summary remains valid, but cannot support a claim
        # that both senders verified all due files before resumption.
        check_capture(result['capture'], result['pacing'])
        with self.assertRaises(ValueError):
            check_stream(baseline | result)
        for tenant, saved in [('harbor',67),('summit',66)]:
            self.assertEqual(result['capture'][tenant]['resume_windows'][0],
                             dict(overdue=67, saved=saved, drain_us=6_700_002, later_misses=0))

    def test_resealed_restart_split_needs_both_tenants_and_both_windows(self):
        changes = []
        for tenant in ('harbor','summit'):
            path = ['capture',tenant,'resume_windows']
            changes.append((path, []))
            for n in (0,1):
                for key, value in [('saved',True),('overdue',68),('drain_us',-1),('later_misses',68)]:
                    changes.append((path+[n,key],value))
        self.assert_evidence_rejected('stream', changes)

    def test_deadlines_include_checkpoint_time_and_unresolved_backlog(self):
        from scripts.preflight import check_stream
        baseline = json.loads(self.data['evidence/stream.json'])
        samples = {'harbor':[.1]*200,'summit':[.1]*133+[.6]*67}
        # Keep the pause plus both process launches at exactly 1.5 seconds.
        result = self.paced(samples, (1_499_998, 500_000))
        check_stream(baseline | result)
        h = result['pacing']['tenants']['harbor']
        s = result['pacing']['tenants']['summit']
        # The third batch after the first restart meets its deadline exactly.
        self.assertEqual(h,dict(p95_due_to_receipt_us=100_000, worst_due_to_receipt_us=1_600_000,
                                missed_slots=2,first_on_time_after_restart=[69,134]))
        self.assertEqual(s['missed_slots'],69)
        self.assertEqual(s['first_on_time_after_restart'],[69,None])
        self.assertEqual(s['p95_due_to_receipt_us'],1_100_000)

    def test_resealed_pacing_rejects_inconsistent_receipts_and_barriers(self):
        p=['pacing']
        changes=[(p+['elapsed_us'],120_000_000.0),(p+['restart_checks_us'],[]),
                 (p+['restart_checks_us',0,0],39_599_999),(p+['restart_checks_us',1,1],0)]
        for t in ('harbor','summit'):
            track=p+['send_and_receipt_us',t]
            stats=p+['tenants',t]
            changes.extend([(track,[]),(track+[0,0],False),(track+[1,0],599_999),
                            (track+[66,0],39_600_000),(track+[199,1],2**63),
                            (stats+['missed_slots'],True),(stats+['worst_due_to_receipt_us'],1),
                            (stats+['p95_due_to_receipt_us'],0),
                            (stats+['first_on_time_after_restart'],[1,1])])
        self.assert_evidence_rejected('stream',changes)

    def test_stream_latency_separates_tenants_and_restart_boundaries(self):
        from scripts.stream import latency_summary
        from scripts.preflight import check_stream
        baseline=json.loads(self.data['evidence/stream.json'])
        samples={'harbor':[.1]*66+[.2]*67+[.3]*67,
                 'summit':[.6]*63+[.7]*3+[.4]*63+[.8]*4+[.5]*67}
        result=self.paced(samples)
        check_stream(baseline|result)
        self.assertEqual(result['p95_batch_ms'],600.0)
        self.assertEqual(result['latency_windows']['summit'],[
            dict(first_batch=1,batches=66,p95_ms=600.,max_ms=700.,above_interval=3),
            dict(first_batch=67,batches=67,p95_ms=800.,max_ms=800.,above_interval=4),
            dict(first_batch=134,batches=67,p95_ms=500.,max_ms=500.,above_interval=0)])
        samples['harbor'][-14:]=[.9]*14
        slow=self.paced(samples)
        self.assertEqual(slow['p95_batch_ms'],700.0)
        check_stream(baseline|slow)
        with self.assertRaises(ValueError):
            check_stream(baseline|slow|dict(p95_batch_ms=600.0))
        samples['summit'].pop()
        with self.assertRaises(RuntimeError):
            latency_summary(samples)

    def test_capture_recovery_requires_matching_counts_for_each_tenant(self):
        changes=[]
        for tenant in ('harbor','summit'):
            partial=['interrupted_senders','tenants',tenant]
            complete=['crash_recovery','sender_history',tenant]
            changes.extend((partial+['paired_loss_rejected'], value) for value in (False, None, 1))
            changes.extend((partial+['triple_loss_rejected'], value) for value in (False, None, 1))
            for path,count in [(partial+['preserved_captures'],2),
                               (partial+['capture_floor_before_restart'],2),
                               (partial+['review','witnessed_capture_floor'],3),
                               (complete+['witnessed_capture_floor'],200),
                               (partial+['review','verified_capture_seals'],3),
                               (complete+['verified_capture_seals'],200),
                               (partial+['appended_after_restart'],1),
                               (partial+['review','verified_capture_pins'],3),
                               (complete+['verified_capture_pins'],200)]:
                changes.extend((path,value) for value in (None,True,float(count),count+1,count-1))
        self.assert_evidence_rejected('stream', changes)

    def test_original_capture_evidence_requires_both_complete_tenants(self):
        key = ['witness', 'original_captures']
        self.assert_evidence_rejected('stream', [
            (key, {}), (key, {'harbor':400}), (key+['summit'],199),
            (key+['harbor'],200.0), (key+['summit'], True)])

    def test_resealed_witness_counts_cannot_authorize_replay_or_claim_custody(self):
        partial = ['interrupted_senders','tenants','harbor']
        complete = ['crash_recovery','sender_history','summit']
        self.assert_evidence_rejected('stream',[
            (['witness','independent_custody'],True),
            (['witness','verified_records','harbor'],[133,266,401]),
            (partial+['first_exit'],0), (partial+['position_handoff'],True),
            (partial+['recovered_prefix'],True),
            (partial+['review','verified_witness_records'],5),
            (partial+['review','captured_batches'],2),
            (complete+['verified_witness_records'],400),
            (complete+['captured_batches'],201),
            (complete+['resume_authorized'],True)])

    def test_resealed_stream_cannot_count_provisional_response_as_receipt(self):
        root = ['provisional_senders']
        tenant = root+['tenants','summit']
        review = tenant+['review']
        self.assert_evidence_rejected('stream', [
            (root,None), (root+['checkpoint_tenants'],1), (tenant+['revoked_status'],200),
            (tenant+['replay_blocked'],False), (tenant+['sender_exit'],0),
            (review+['provisional_tag_matched'],1), (review+['matched_receipts'],2),
            (review+['ledger_status'],'absent_at_checkpoint'), (review+['receipt_status'],'confirmed'),
            (review+['verified_witness_records'],5), (review+['resume_authorized'],True)])

    def test_resealed_stream_requires_persistence_before_reservation(self):
        prefix = ['capture', 'harbor']
        self.assert_evidence_rejected('stream', [
            (['capture'], None), (prefix+['captured_us', 2], 0),
            (prefix+['captured_us', 2], True), (prefix+['captured_us', 2], 2**63),
            (prefix+['p95_due_to_disk_us'], -1), (prefix+['late'], False),
            (prefix+['peak_unconfirmed'], 0), (prefix+['during_restart'], [-1, -1]),
            (['interrupted_senders', 'tenants', 'summit', 'replay_blocked'], False)])

    def test_resealed_stream_windows_require_consistent_samples(self):
        path=['latency_windows']
        self.assert_evidence_rejected('stream',[
            (['interval_ms'],600.0),(path,{}),(path+['harbor'],[]),
            (path+['summit',1,'first_batch'],66),(path+['harbor',0,'batches'],67),
            (path+['summit',0,'above_interval'],True),(path+['harbor',2,'above_interval'],68),
            (path+['summit',2,'max_ms'],0.0),(path+['harbor',1,'p95_ms'],float('nan')),
            (path+['harbor',1,'max_ms'],float('inf')),(['p95_batch_ms'],0.000001)])

    def test_both_ingestion_restarts_require_checked_ledgers(self):
        from scripts.preflight import inspect
        path = 'evidence/stream.json'
        original = self.data[path]
        for key,value in [('restart_ledger_checks',2),('rejected_mixed_batches',0),
                          ('duration_seconds',119.99),('duration_seconds',float('inf')),
                          ('p95_batch_ms',float('nan')),('p95_batch_ms',0.0),
                          ('missing_or_extra_rows',False),('scope','live'),('tenants',2.0),
                          ('restart_rows_per_tenant',[3300,3300]),('tenant_denials',1)]:
            self.data[path]=json.dumps(json.loads(original)|{key:value}).encode()
            self.seal()
            with self.assertRaises(ValueError):
                inspect(self.data)
