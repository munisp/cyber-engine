"""Independent policy and data checks. Actual service checks run under make providers."""
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import yaml

from scripts import cti_search, indexer_access


class SearchTests(unittest.TestCase):
    def setUp(self):
        temp=TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.uid='00000000-0000-4000-8000-00000000000a'
        self.index='opencti_stix_domain_objects-000001'
        self.row=dict(id=self.uid,standard_id='indicator--00000000-0000-4000-8000-00000000000b')
        self.times=dict(created='2026-01-01T00:00:00Z',modified='2026-01-01T00:01:00Z',
                        valid_from='2026-01-01T00:00:00Z',valid_until='2026-01-01T06:00:00Z',revoked=False)
        self.source=dict(internal_id=self.uid,standard_id=self.row['standard_id'],entity_type='Indicator',
                         **self.times)
        self.document=dict(_id=self.uid,_index=self.index,found=True,_source=self.source)
        self.reference=dict(id=self.row['standard_id'],spec_version='2.1',type='indicator',
                            pattern='excluded',name='fixture',**self.times)
        self.encoded='$2b$12$'+'x'*53

    def read(self,name):
        path=self.root/(name+'.yml')
        self.assertEqual(path.stat().st_mode & 0o777,0o600)
        data=yaml.safe_load(path.read_text())
        del data['_meta']
        return data

    def test_disjoint_roles_and_retirement(self):
        indexer_access.policies(self.root,(),service_hash=self.encoded)
        self.assertEqual(self.read('internal_users'),{'cti_service':{'hash':self.encoded}})
        self.assertEqual(self.read('roles_mapping'),{'cti_platform':{'users':['cti_service']}})
        policy=self.read('roles')['cti_platform']
        self.assertEqual(policy['index_permissions'],[dict(index_patterns=['opencti_*'],
            allowed_actions=['indices:admin/*','indices:data/*','indices:monitor/*'])])
        self.assertNotIn('*',policy['cluster_permissions'])
        cfg=self.read('config')['config']['dynamic']
        self.assertFalse(cfg['http']['anonymous_auth_enabled'])
        self.assertEqual(cfg['authc']['service_auth']['http_authenticator']['type'],'basic')
        self.assertFalse(cfg['authc']['service_auth']['transport_enabled'])
        indexer_access.policies(self.root,(),indicator=self.uid)
        self.assertEqual(self.read('internal_users'),{})
        self.assertEqual(set(self.read('config')['config']['dynamic']['authc']),{'cert_auth'})
        self.assertEqual(self.read('roles_mapping'),{
            'cti_evidence':{'users':['cti_reader']},'cti_generation':{'users':['cti_observer']}})
        roles=self.read('roles')
        self.assertEqual(set(roles),{'cti_evidence','cti_generation'})
        self.assertEqual(roles['cti_generation'],dict(index_permissions=[
            dict(index_patterns=[self.index],allowed_actions=['indices:monitor/settings/get'])]))
        self.assertEqual(set(roles['cti_evidence']),{'index_permissions'})
        rule,=roles['cti_evidence']['index_permissions']
        self.assertEqual(rule['allowed_actions'],['indices:data/read/get'])
        self.assertEqual(rule['index_patterns'],[self.index])
        self.assertEqual(json.loads(rule['dls']),{'ids':{'values':[self.uid]}})
        self.assertCountEqual(rule['fls'],list(self.source))
        indexer_access.policies(self.root,())
        for name in ('internal_users','roles','roles_mapping'):
            self.assertEqual(self.read(name),{})

    def test_position_policy_is_tied_to_active_service_and_one_field(self):
        indexer_access.policies(self.root,(),service_hash=self.encoded,position_for=self.uid)
        roles=self.read('roles')
        self.assertEqual(set(roles),{'cti_platform','cti_position','cti_epoch'})
        self.assertEqual(self.read('roles_mapping'),{
            'cti_position':{'users':['cti_position']},'cti_epoch':{'users':['cti_epoch']},
            'cti_platform':{'users':['cti_service']}})
        self.assertEqual(roles['cti_position'],dict(index_permissions=[
            dict(index_patterns=[self.index],allowed_actions=['indices:data/read/get'],
                 fls=['internal_id'],dls=json.dumps({'ids':{'values':[self.uid]}}))]))
        self.assertEqual(roles['cti_epoch'],dict(index_permissions=[
            dict(index_patterns=[self.index],allowed_actions=['indices:monitor/settings/get'])]))
        indexer_access.policies(self.root,(),indicator=self.uid)
        for name in ('roles','roles_mapping'):
            self.assertEqual(set(self.read(name)),{'cti_generation','cti_evidence'})
        self.assertFalse(self.read('internal_users'))

    def test_position_policy_fails_closed_before_writing_files(self):
        for tenants,opts in [((),{}),(('harbor',),dict(service_hash=self.encoded)),
                             ((),dict(service_hash=self.encoded,indicator=self.uid))]:
            with self.assertRaises(RuntimeError):
                indexer_access.policies(self.root,tenants,position_for=self.uid,**opts)
        for bad in (True,'*',self.uid+'/extra',self.uid.upper()):
            with self.assertRaises(ValueError):
                indexer_access.policies(self.root,(),position_for=bad,service_hash=self.encoded)
        self.assertFalse(list(self.root.iterdir()))

    def test_reject_mixed_or_malformed_scope(self):
        for tenants,opts in [(('harbor',),dict(service_hash=self.encoded)),
                             (('harbor',),dict(indicator=self.uid)),
                             ((),dict(indicator=self.uid,service_hash=self.encoded)),
                             ((),dict(service_hash='invalid'))]:
            with self.assertRaises(RuntimeError):
                indexer_access.policies(self.root,tenants,**opts)
        for uid in ('*',self.uid.upper(),self.uid+'/extra','00000000-0000-0000-0000-000000000000',True):
            with self.assertRaises(ValueError):
                indexer_access.policies(self.root,(),indicator=uid)
        self.assertFalse(list(self.root.iterdir()))

    def test_invalid_binding_or_withdrawal_precedes_any_index_access(self):
        def denied():
            raise PermissionError('withdrawn')
        other=dict(id='00000000-0000-4000-8000-00000000000c',
                   standard_id='indicator--00000000-0000-4000-8000-00000000000d')
        # No lab, client or endpoint is available. Denial must precede fixture access.
        with self.assertRaises(PermissionError):
            cti_search.collect(None,None,self.row,other,self.reference,denied,indexer=None,application_pin=None)
        with self.assertRaises(RuntimeError):
            cti_search.collect(None,None,self.row,self.row,self.reference,denied,indexer=None,application_pin=None)
        with self.assertRaises(ValueError):
            cti_search.collect(None,None,self.row,other|{'id':'*'},self.reference,denied,indexer=None,application_pin=None)

    def test_only_stix_lifecycle_leaves_the_reader(self):
        observed=cti_search.project(self.document,self.row,self.reference)
        self.assertEqual(observed,dict(type='indicator',spec_version='2.1',id=self.row['standard_id'],**self.times))
        self.reference['revoked']=self.source['revoked']=True
        self.assertIs(cti_search.project(self.document,self.row,self.reference)['revoked'],True)

    def test_reject_cross_document_and_lifecycle_drift(self):
        changes=[('found',1),('_index',self.index+'-old'),('_id','other')]
        sources=[dict(pattern='excluded'),dict(name='fixture'),dict(internal_id='other'),
                 dict(standard_id='other'),dict(entity_type='Report'),dict(revoked=0),dict(revoked=True)]
        sources.extend({k:'2026-01-01T01:01:00Z'} for k in self.times if k!='revoked')
        for key,value in changes+[('_source',self.source|s) for s in sources]:
            with self.subTest(field=key),self.assertRaises(RuntimeError):
                cti_search.project(self.document|{key:value},self.row,self.reference)
        for field in self.times:
            altered=deepcopy(self.document)
            del altered['_source'][field]
            with self.assertRaises(RuntimeError):
                cti_search.project(altered,self.row,self.reference)
        for drift in (dict(spec_version='2.0'),dict(type='malware'),dict(id='other')):
            with self.assertRaises(RuntimeError):
                cti_search.project(self.document,self.row,self.reference|drift)

    def graphql(self,**edits):
        record=dict(self.row,toStix=json.dumps(self.reference),revoked=False)
        return dict(data=dict(indicator=record|edits))

    def test_restart_uses_only_bound_lifecycle_fields(self):
        from scripts.opencti_service import lifecycle
        expected=dict(id=self.row['standard_id'],type='indicator',spec_version='2.1',**self.times)
        before=lifecycle(self.graphql(),self.row)
        self.assertEqual(before,expected)
        # OpenCTI may omit a false revoked value in STIX. GraphQL must still supply it.
        stix=self.reference|dict(name='other display name')
        del stix['revoked']
        self.assertEqual(lifecycle(self.graphql(toStix=json.dumps(stix)),self.row,before),expected)

    def test_graphql_denies_partial_and_ambiguous_results(self):
        from scripts.opencti_service import lifecycle
        raw=json.dumps(self.reference)
        changes=[self.graphql()|dict(errors=[dict(message='partial')]),
                 self.graphql(id=self.uid[:-1]+'d'),self.graphql(standard_id='wrong'),
                 self.graphql(revoked=0),self.graphql(revoked=True),
                 self.graphql(toStix='{"revoked":false,'+raw[1:])]
        for key,value in [('revoked',0),('type','other'),('spec_version','2.0'),('id','different'),
                          ('valid_from',self.times['valid_until']),('created',self.times['valid_until']),
                          ('modified','invalidZ'),('valid_until',None)]:
            changes.append(self.graphql(toStix=json.dumps(self.reference|{key:value})))
        for n,response in enumerate(changes):
            with self.subTest(case=n),self.assertRaises((RuntimeError,ValueError)):
                lifecycle(response,self.row)

    def test_same_identifier_does_not_allow_replaced_evidence(self):
        from scripts.opencti_service import lifecycle
        before=lifecycle(self.graphql(),self.row)
        for key,value in [('created','2026-01-01T00:00:00.001Z'),
                          ('modified','2026-01-01T00:01:00.001Z'),
                          ('valid_from','2026-01-01T00:00:01Z'),
                          ('valid_until','2026-01-01T06:00:01Z'),('revoked',True)]:
            changed=self.reference|{key:value}
            response=self.graphql(toStix=json.dumps(changed),revoked=changed['revoked'])
            self.assertNotEqual(lifecycle(response,self.row),before)
            with self.subTest(field=key),self.assertRaises(RuntimeError):
                lifecycle(response,self.row,before)

    def test_reference_boolean_must_be_typed(self):
        with self.assertRaises(RuntimeError):
            cti_search.project(self.document,self.row,self.reference|{'revoked':0})

    def test_indexer_restart_cannot_switch_credential_modes(self):
        from scripts.wazuh_service import start_indexer
        from types import SimpleNamespace
        lab=SimpleNamespace(root=self.root)
        directory=self.root/'indexer'
        directory.mkdir()
        for cti in (True,False):
            config={'cluster.name':'staging-indexer','node.name':'disposable',
                    **indexer_access.settings(service=not cti)}
            (directory/'opensearch.yml').write_text(yaml.safe_dump(config))
            with self.assertRaisesRegex(RuntimeError,'profile changed'):
                start_indexer(lab,self.root,restart=True,cti_restart=cti)
        with self.assertRaisesRegex(RuntimeError,'cannot install'):
            start_indexer(lab,self.root,restart=True,service_hash=self.encoded)
        with self.assertRaisesRegex(RuntimeError,'missing restart'):
            start_indexer(lab,self.root,cti_restart=True)

    def test_unavailable_index_does_not_prove_exclusion(self):
        import httpx
        denied=dict(found=False)
        cti_search.verify_exclusion(httpx.Response(404,json=denied))
        for status,body in [(403,denied),(503,denied),(200,dict(found=True)),
                            (404,dict(error='index_not_found')),(404,dict(found=0)),
                            (404,dict(found=False,error='missing')),(404,dict(found=False,_source={}))]:
            with self.subTest(status=status,body=body),self.assertRaises(RuntimeError):
                cti_search.verify_exclusion(httpx.Response(status,json=body))

    def test_absent_or_swapped_index_fixture_invalidates_scope_check(self):
        source=self.source|dict(name='fixture',pattern='excluded')
        doc=self.document|dict(_source=source)
        cti_search.verify_fixture(doc,self.row)
        for change in (dict(found=False),dict(_index='other'),dict(_id='other'),
                       dict(_source=source|dict(internal_id='other')),
                       dict(_source=source|dict(standard_id='other')),
                       dict(_source=source|dict(pattern=''))):
            with self.subTest(fields=list(change)),self.assertRaises(RuntimeError):
                cti_search.verify_fixture(doc|change,self.row)

    def test_revision_rejects_identical_rewrites_and_invalid_ordinals(self):
        doc=self.document|dict(_version=1,_seq_no=0,_primary_term=1)
        pin=cti_search.position(doc,self.row)
        self.assertEqual(pin,(self.index,self.uid,1,0,1))
        cti_search.same_position(doc,self.row,pin)
        for key in ('_version','_seq_no','_primary_term'):
            with self.subTest(key=key),self.assertRaises(cti_search.RevisionChanged):
                cti_search.same_position(doc|{key:doc[key]+1},self.row,pin)
            for invalid in (True,None,1.0,-1,2**63):
                with self.subTest(key=key,value=invalid),self.assertRaises(RuntimeError):
                    cti_search.position(doc|{key:invalid},self.row)
        for change in (dict(_id='other'),dict(_index='peer'),dict(found=1),
                       dict(_version=0),dict(_primary_term=0)):
            with self.assertRaises(RuntimeError):
                cti_search.position(doc|change,self.row)

    def settings(self,uuid):
        import httpx
        return httpx.Response(200,json={self.index:dict(settings=dict(index=dict(uuid=uuid)))},
                              request=httpx.Request('GET','https://127.0.0.1/'))

    def test_generation_rejects_ambiguous_or_unrelated_settings(self):
        import httpx
        uuid='a'*22
        self.assertEqual(cti_search.generation(self.settings(uuid)),uuid)
        for bad in (None,True,'a'*21,'/'*22,uuid+'='):
            with self.assertRaises(RuntimeError):
                cti_search.generation(self.settings(bad))
        valid=self.settings(uuid)
        for bad in (valid.content.replace(b'"uuid":',b'"uuid":"other","uuid":'),
                    valid.content.replace(self.index.encode(),b'other'),
                    valid.content.replace(b'"uuid":',b'"extra":1,"uuid":')):
            with self.assertRaises((RuntimeError,ValueError)):
                cti_search.generation(httpx.Response(200,content=bad,request=valid.request))

    def test_projection_rechecks_generation_and_grant_before_release(self):
        import httpx
        from unittest.mock import Mock
        uuid='a'*22
        doc=self.document|dict(_version=1,_seq_no=5,_primary_term=2)
        pin=cti_search.position(doc,self.row)
        response=httpx.Response(200,json=doc,request=httpx.Request('GET','https://127.0.0.1/'))
        for before,after,limit,expected in [(uuid,uuid,4,None),('b'*22,uuid,4,cti_search.RevisionChanged),
                                            (uuid,'b'*22,4,cti_search.RevisionChanged),
                                            (uuid,uuid,0,PermissionError),(uuid,uuid,1,PermissionError),
                                            (uuid,uuid,3,PermissionError)]:
            observer,reader=Mock(),Mock()
            observer.get.side_effect=[self.settings(before),self.settings(after)]
            reader.get.return_value=response
            grant=Mock(side_effect=[None]*limit+[PermissionError('expired')])
            def run():
                return cti_search.bound_projection(observer,reader,self.row,self.reference,uuid,pin,grant)
            with self.subTest(before=before,after=after,limit=limit):
                if expected:
                    self.assertRaises(expected,run)
                else:
                    self.assertEqual(run(),cti_search.project(doc,self.row,self.reference))
                    self.assertEqual(grant.call_count,4)
                self.assertEqual(reader.get.call_count,int(before==uuid and limit>=2))
                if limit==0:
                    observer.get.assert_not_called()

    def test_application_scope_rejects_field_drift_and_premature_handoff(self):
        import httpx
        from unittest.mock import Mock
        other=dict(id=self.uid[:-1]+'b')
        def reply(code,body=None):
            return httpx.Response(code,json=body,request=httpx.Request('GET','https://127.0.0.1/'))
        doc=self.document|dict(_version=7,_primary_term=1,_seq_no=9,_source={'internal_id':self.uid})
        expected=cti_search.position(doc,self.row)
        normal=[reply(403)]*4+[reply(404,{'found':False}),reply(200,doc)]
        for index,replacement in [
                (None,None),*[(n,reply(200,doc)) for n in range(5)],
                (4,reply(404,dict(found=False,error='unavailable'))),
                (5,reply(200,doc|dict(_source=self.source))),
                (5,reply(200,doc|dict(_source={'internal_id':other['id']}))),
                (5,reply(200,doc|dict(fields={}))),
                (5,reply(200,doc|dict(_primary_term=False)))]:
            with self.subTest(index=index):
                replies=normal.copy()
                if index is not None:
                    replies[index]=replacement
                epoch,position,future,grant=Mock(),Mock(),Mock(),Mock()
                epoch.get.return_value=replies[0]
                position.get.side_effect=[replies[i] for i in (1,2,4,5)]
                future.get.return_value=replies[3]
                args=(epoch,position,future,self.row,other,grant)
                if index is not None:
                    self.assertRaises(RuntimeError,cti_search.check_application_scope,*args)
                else:
                    self.assertEqual(cti_search.check_application_scope(*args),expected)
                    self.assertEqual(grant.call_count,7)
                    target='/'+self.index+'/_doc/'
                    epoch.get.assert_called_once_with(target+self.uid)
                    future.get.assert_called_once_with(target+self.uid)
                    self.assertEqual([call.args[0] for call in position.get.call_args_list],
                        [cti_search.SETTINGS,'/'+self.index+'/_search',target+other['id'],target+self.uid])

    def test_expired_application_grant_blocks_remaining_isolation_requests(self):
        from unittest.mock import Mock
        import httpx
        other=dict(id=self.uid[:-1]+'b')
        doc=self.document|dict(_version=7,_primary_term=1,_seq_no=9,_source={'internal_id':self.uid})
        for n in range(7):
            epoch,position,future=Mock(),Mock(),Mock()
            grant=Mock(side_effect=[None]*n+[PermissionError()])
            denied=httpx.Response(403)
            epoch.get.return_value=future.get.return_value=denied
            position.get.side_effect=[denied,denied,httpx.Response(404,json={'found':False}),
                httpx.Response(200,json=doc,request=httpx.Request('GET','https://127.0.0.1/'))]
            self.assertRaises(PermissionError,cti_search.check_application_scope,epoch,position,
                              future,self.row,other,grant)
            self.assertEqual(sum(c.get.call_count for c in (epoch,position,future)),n)

    def test_service_readiness_is_separate_from_withdrawal(self):
        import httpx
        self.assertFalse(cti_search.retired_service_ready(httpx.Response(503)))
        self.assertTrue(cti_search.retired_service_ready(httpx.Response(401)))
        for code in (200,302,403,404,429,500,502):
            with self.assertRaisesRegex(RuntimeError,str(code)):
                cti_search.retired_service_ready(httpx.Response(code))
        for code in (200,401,404,503):
            with self.assertRaisesRegex(RuntimeError,str(code)):
                cti_search.require_denial(httpx.Response(code),'reader')

    def test_withdrawal_requires_explicit_denials_and_closing_authorization(self):
        from unittest.mock import MagicMock,patch
        for first,second,count,exc in [(403,403,3,None),(200,403,3,RuntimeError),
                (403,200,3,RuntimeError),(404,403,3,RuntimeError),(403,503,3,RuntimeError),
                *[(403,403,i,PermissionError) for i in range(3)]]:
            with self.subTest(first=first,second=second,limit=count):
                reader,observer=MagicMock(),MagicMock()
                reader.__enter__.return_value.get.return_value.status_code=first
                observer.__enter__.return_value.get.return_value.status_code=second
                grant=MagicMock(side_effect=[None]*count+[PermissionError()])
                with patch.object(indexer_access,'client',side_effect=[reader,observer]) as access:
                    args=(self.root,'https://127.0.0.1:9443',self.row,grant)
                    if exc:
                        self.assertRaises(exc,cti_search.confirm_withdrawal,*args)
                    else:
                        cti_search.confirm_withdrawal(*args)
                        self.assertEqual(grant.call_count,3)
                    self.assertEqual([call.args[2] for call in access.call_args_list],
                                     ['cti_position','cti_epoch'])

    def test_application_revision_requires_metadata_only_and_a_closing_grant(self):
        import httpx
        from unittest.mock import Mock
        uuid='a'*22
        doc=dict(_index=self.index,_id=self.uid,_version=3,_seq_no=5,_primary_term=1,found=True)
        pin=(uuid,cti_search.position(doc,self.row))
        for extra,after,limit,exc in [
                ({},uuid,4,None),({},'b'*22,4,cti_search.RevisionChanged),
                ({'_source':self.source},uuid,4,RuntimeError),({'fields':{}},uuid,4,RuntimeError),
                ({'found':1},uuid,4,RuntimeError),({'_id':'wrong'},uuid,4,RuntimeError),
                *[({},uuid,n,PermissionError) for n in range(4)]]:
            observer,reader=Mock(),Mock()
            response=httpx.Response(200,json=doc|extra,request=httpx.Request('GET','https://127.0.0.1/'))
            observer.get.side_effect=[self.settings(uuid),self.settings(after)]
            reader.get.return_value=response
            grant=Mock(side_effect=[None]*limit+[PermissionError('expired')])
            with self.subTest(extra=list(extra),after=after,limit=limit):
                if exc:
                    self.assertRaises(exc,cti_search.application_position,observer,reader,self.row,grant)
                else:
                    self.assertEqual(cti_search.application_position(observer,reader,self.row,grant),pin)
                    self.assertEqual(grant.call_count,4)
                    reader.get.assert_called_once_with('/'+self.index+'/_doc/'+self.uid,params={'_source':'false'})
                    self.assertEqual([call.args for call in observer.get.call_args_list],
                                     [(cti_search.SETTINGS,)]*2)
                if limit<4:
                    self.assertEqual(observer.get.call_count+reader.get.call_count,limit)

    def test_application_handoff_rejects_same_lifecycle_after_replacement(self):
        doc=self.document|dict(_version=1,_seq_no=2,_primary_term=1)
        original=('a'*22,cti_search.position(doc,self.row))
        cti_search.require_position(original,original)
        for uuid,patch in [('b'*22,{}),('a'*22,dict(_version=2)),
                           ('a'*22,dict(_seq_no=9)),('a'*22,dict(_primary_term=3))]:
            current=(uuid,cti_search.position(doc|patch,self.row))
            with self.subTest(uuid=uuid,field=list(patch)),self.assertRaises(cti_search.RevisionChanged):
                cti_search.require_position(current,original)

    def test_startup_and_seed_reject_partial_or_ambiguous_graphql(self):
        import httpx
        from scripts.opencti_service import graphql_result
        def check(payload,field,status=200,media='application/json'):
            response=httpx.Response(status,headers={'content-type':media},content=payload,
                                    request=httpx.Request('POST','http://127.0.0.1/graphql'))
            return graphql_result(response,field)
        for field in ('about','indicatorAdd','indicator'):
            valid=json.dumps(dict(data={field:{'version':'synthetic'}}))
            self.assertEqual(check(valid,field),json.loads(valid))
            for payload in ['[]','{"data":null}', '{"data":{"other":{}}}',
                            '{"errors":[],'+valid[1:], '{"data":{},'+valid[1:],
                            '{"errors":[{"message":"partial"}],'+valid[1:],
                            json.dumps(dict(data={field:None}))]:
                with self.subTest(field=field,payload=payload),self.assertRaises((ValueError,RuntimeError)):
                    check(payload,field)
            with self.assertRaises(RuntimeError):
                check(valid,field,202)
            with self.assertRaises(RuntimeError):
                check(valid,field,media='text/html')

    def test_startup_diagnostic_reports_only_fixed_child_labels_and_statuses(self):
        from scripts.opencti_service import require_running
        from unittest.mock import Mock
        jobs={name:Mock() for name in ('epmd','rabbit','cache','objects','wazuh','platform','private')}
        for child in jobs.values():
            child.poll.return_value=None
        jobs['private'].poll.return_value=1
        require_running(jobs,'initial')
        jobs['platform'].poll.return_value=0
        jobs['cache'].poll.return_value=-9
        with self.assertRaises(RuntimeError) as error:
            require_running(jobs,'planned_restart')
        self.assertEqual(str(error.exception),'OpenCTI planned_restart child exit cache=-9, platform=0')

    def test_interruption_requires_a_running_private_process_group(self):
        import signal
        import subprocess
        import sys
        from types import SimpleNamespace
        from scripts.opencti_service import interrupt_platform
        for separate in (False,True):
            with subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)'],
                                  start_new_session=separate) as child:
                try:
                    lab=SimpleNamespace(jobs={'platform':child})
                    if separate:
                        self.assertEqual(interrupt_platform(lab),-signal.SIGKILL)
                        self.assertNotIn('platform',lab.jobs)
                    else:
                        with self.assertRaises(RuntimeError):
                            interrupt_platform(lab)
                        self.assertIsNone(child.poll())
                finally:
                    if child.poll() is None:
                        child.kill()
                    child.wait(5)
                with self.assertRaises(RuntimeError):
                    interrupt_platform(SimpleNamespace(jobs={'platform':child}))
