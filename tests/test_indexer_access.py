"""Offline checks for the fixed staging policy and document boundary."""
import copy
import json
from ipaddress import ip_address
from pathlib import Path
import tempfile
import unittest

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage
import httpx
import yaml

from scripts import indexer_access as access
from scripts.wazuh_service import (UID,EXCLUDED,RevisionChanged,check_hidden,
    check_revision,payload,read,revision,selected,check_inactive,start_indexer)


class IndexerIsolation(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_initializer_checks_hidden_fields_against_the_original_body(self):
        from cyberengine.store import digest
        from scripts.wazuh_service import confirm_fixture
        source={'agent':{'id':'001','name':'initial'},'note':'original'}
        expected=digest(source)
        for uid,seq in ((UID,0),(EXCLUDED,1)):
            pin=('harbor',uid,1,seq,1)
            doc=dict(found=True,_index=access.index('harbor'),_id=uid,
                     _version=1,_seq_no=seq,_primary_term=1,_source=source)
            confirm_fixture(doc,'harbor',uid,pin,expected)
            for change in (dict(_source={'agent':source['agent']}),
                           dict(_source=source|{'agent':{'id':'001','name':'changed'}}),
                           dict(_source=source|{'extra':True}),
                           dict(_version=2),dict(_primary_term=2),dict(_seq_no=seq+1)):
                with self.subTest(uid=uid,change=change), self.assertRaises(RevisionChanged):
                    confirm_fixture(doc|change,'harbor',uid,pin,expected)

    def test_same_body_cannot_cross_fixture_or_tenant_boundary(self):
        from cyberengine.store import digest
        from scripts.wazuh_service import confirm_fixture
        pin=('summit',EXCLUDED,1,1,1)
        doc=dict(found=True,_index=access.index('summit'),_id=EXCLUDED,
                 _version=1,_seq_no=1,_primary_term=1,_source={'note':'same'})
        expected=digest(doc['_source'])
        confirm_fixture(doc,'summit',EXCLUDED,pin,expected)
        for change in (dict(_index=access.index('harbor')),dict(_id=UID),
                       dict(_version=True),dict(_seq_no=1.0),dict(_primary_term=True),
                       dict(found=1),dict(found=False),dict(fields={}),dict(_source=[])):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                confirm_fixture(doc|change,'summit',EXCLUDED,pin,expected)
        for other in (('harbor',EXCLUDED,1,1,1),('summit',UID,1,1,1)):
            with self.assertRaises(RevisionChanged):
                confirm_fixture(doc,'summit',EXCLUDED,other,expected)
        with self.assertRaises(RuntimeError):
            confirm_fixture(doc|dict(_id='other'),'summit','other',
                            ('summit','other',1,1,1),expected)

    def test_retention_requires_an_active_grant_before_access(self):
        from scripts.wazuh_service import verify_copies
        def expired():
            raise PermissionError('expired grant')
        with self.assertRaisesRegex(PermissionError,'expired grant'):
            verify_copies(None,{},{},{},{'harbor':'expected'},expired)

    def test_only_exact_local_endpoint_before_credential_access(self):
        self.assertEqual(access.loopback_port('https://127.0.0.1:12345'),'12345')
        for base in ('http://127.0.0.1:12345','https://localhost:12345','https://127.0.0.1:443',
                     'https://127.0.0.1:65536','https://127.0.0.1:8443/index',
                     'https://127.0.0.1:8443@example.invalid','https://example.invalid:8443'):
            with self.subTest(base=base),self.assertRaises(RuntimeError):
                access.client(self.root,base,'harbor')
        with self.assertRaises(RuntimeError):
            access.client(self.root,'https://127.0.0.1:8443','unknown')

    def test_roles_have_one_index_and_one_action(self):
        def config(name):
            data=yaml.safe_load((self.root/(name+'.yml')).read_text())
            del data['_meta']
            return data
        for active in [('harbor','summit'),('harbor',),()]:
            access.policies(self.root,active)
            self.assertEqual(config('roles_mapping'),{'read_'+t:{'users':[t]} for t in active} |
                             {'generation_'+t:{'users':['generation_'+t]} for t in active})
            self.assertEqual(config('roles'),{'read_'+t:{'index_permissions':[
                {'index_patterns':['wazuh-alerts-4.x-'+t],'allowed_actions':['indices:data/read/get'],
                'fls':['timestamp','agent.id','data.sca.type','data.sca.policy_id','data.sca.check.id','data.sca.check.result'],
                'dls':json.dumps({'ids':{'values':[UID]}})}]}
                for t in active} | {'generation_'+t:{'index_permissions':[
                    {'index_patterns':['wazuh-alerts-4.x-'+t],
                     'allowed_actions':['indices:monitor/settings/get']}]} for t in active})
            self.assertEqual(config('internal_users'),{})
            dynamic=config('config')['config']['dynamic']
            self.assertIs(dynamic['http']['anonymous_auth_enabled'],False)
            self.assertEqual(list(dynamic['authc']),['cert_auth'])
            self.assertEqual(dynamic['authc']['cert_auth']['http_authenticator']['type'],'clientcert')
            audit=config('audit')['config']['audit']
            self.assertIs(audit['log_request_body'],False)
            self.assertIs(audit['exclude_sensitive_headers'],True)
        for name in ('*','harbor*','harbor,summit','setup','unassigned'):
            with self.assertRaises(RuntimeError):
                access.roles([name])

    def test_successors_replace_only_harbor_mappings(self):
        def policy():
            return {f.name:f.read_bytes() for f in self.root.glob('*.yml')}
        access.policies(self.root,('harbor',))
        previous=policy()
        access.policies(self.root,())
        self.assertEqual(set(yaml.safe_load((self.root/'roles_mapping.yml').read_text())),{'_meta'})
        access.policies(self.root,('harbor',),rotated=True)
        changed=policy()
        self.assertEqual(set(changed),set(previous))
        self.assertEqual([name for name in changed if changed[name]!=previous[name]],['roles_mapping.yml'])
        mapping=yaml.safe_load(changed['roles_mapping.yml'])
        del mapping['_meta']
        self.assertEqual(mapping,{'read_harbor':{'users':['next_harbor']},
                                  'generation_harbor':{'users':['next_generation_harbor']}})
        access.policies(self.root,())
        self.assertEqual(set(yaml.safe_load((self.root/'roles_mapping.yml').read_text())),{'_meta'})

    def test_rotation_rejects_mixed_profiles_before_writing(self):
        for active,options in [((),{}),(('summit',),{}),(access.TENANTS,{}),
                               (('harbor',),{'indicator':'sample'}),(('harbor',),{'service_hash':'sample'}),
                               (('harbor',),{'position_for':'sample'}),(('harbor',),{'rotated':1})]:
            with self.subTest(active=active,options=options),self.assertRaisesRegex(RuntimeError,'rotation'):
                access.policies(self.root,active,**({'rotated':True}|options))
            self.assertFalse(list(self.root.iterdir()))
        for options in ({},{'restart':True,'cti_restart':True},{'restart':True,'service_hash':'sample'}):
            with self.subTest(options=options),self.assertRaisesRegex(RuntimeError,'rotation'):
                start_indexer(None,None,rotated=True,**options)

    def test_withdrawal_requires_two_explicit_denials(self):
        def check(first,second):
            with (httpx.Client(base_url='https://127.0.0.1',transport=httpx.MockTransport(
                      lambda r:httpx.Response(first))) as reader,
                  httpx.Client(base_url='https://127.0.0.1',transport=httpx.MockTransport(
                      lambda r:httpx.Response(second))) as observer):
                check_inactive(reader,observer,'harbor',lambda:None)
        check(403,403)
        for code in (200,401,404,429,503):
            for first,second in [(code,403),(403,code)]:
                with self.subTest(first=first,second=second),self.assertRaisesRegex(RuntimeError,'denial'):
                    check(first,second)

    def test_grant_loss_stops_withdrawal_at_each_boundary(self):
        events=[]
        class Local:
            def get(self,path):
                events.append(path)
                return httpx.Response(403)
        for limit in range(3):
            events.clear()
            def grant():
                if len(events)==limit:
                    raise PermissionError('expired')
            with self.assertRaises(PermissionError):
                check_inactive(Local(),Local(),'harbor',grant)
            prefix='/wazuh-alerts-4.x-harbor/'
            self.assertEqual(events,[prefix+'_doc/'+UID,prefix+'_settings/index.uuid'][:limit])

    def test_short_lived_identities_and_transport(self):
        conf=self.root/'indexer'
        conf.mkdir()
        access.credentials(self.root,conf)
        read=lambda p:x509.load_pem_x509_certificate(p.read_bytes())
        issuer=read(conf/'issuer.pem')
        subjects=set()
        keys=set()
        for who in ('node','setup','unassigned','cti_reader','cti_observer','cti_epoch','cti_position','harbor','summit','generation_harbor','generation_summit',*access.ROTATED):
            folder=conf if who=='node' else self.root
            cert=read(folder/(who+'.pem'))
            cert.verify_directly_issued_by(issuer)
            self.assertEqual(cert.subject.rfc4514_string(),'CN='+who)
            self.assertLessEqual((cert.not_valid_after_utc-cert.not_valid_before_utc).total_seconds(),1860)
            self.assertEqual((folder/(who+'.key')).stat().st_mode&0o777,0o600)
            purposes=cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            self.assertIn(Usage.CLIENT_AUTH,purposes)
            self.assertEqual(Usage.SERVER_AUTH in purposes,who=='node')
            if who=='node':
                names=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                self.assertEqual(names.get_values_for_type(x509.IPAddress),[ip_address('127.0.0.1')])
            subjects.add(cert.subject)
            keys.add(cert.public_key().public_numbers().n)
        self.assertEqual(len(keys),13)
        self.assertEqual(len(subjects),13)
        settings=access.settings()
        self.assertEqual(settings['plugins.security.authcz.admin_dn'],['CN=setup'])
        self.assertEqual(settings['plugins.security.nodes_dn'],['CN=node'])
        self.assertEqual(settings['plugins.security.ssl.http.clientauth_mode'],'REQUIRE')
        self.assertIs(settings['plugins.security.ssl.http.enabled'],True)
        self.assertIs(settings['plugins.security.ssl.transport.enforce_hostname_verification'],True)

    def test_record_must_match_tenant_agent_and_check(self):
        row=dict(found=True,_index='wazuh-alerts-4.x-harbor',_id=UID,
                 _source=dict(timestamp='2026-01-01T12:00:00Z',agent=dict(id='001'),data=dict(sca=dict(type='check',
                    policy_id='local_baseline',check=dict(id='1001',result='failed')))))
        self.assertEqual(selected(row,'harbor'),row['_source'])
        for path,value in [('found',1),('_id','x'),('_index','wazuh-alerts-4.x-summit'),
                           ('_source.agent.id','002'),('_source.data.sca.type','summary'),
                           ('_source.data.sca.policy_id','other'),('_source.data.sca.check.id','1002')]:
            item=copy.deepcopy(row)
            target=item
            *fields,field=path.split('.')
            for key in fields:
                target=target[key]
            target[field]=value
            with self.subTest(path=path),self.assertRaises(RuntimeError):
                selected(item,'harbor')


class ScaContinuity(unittest.TestCase):
    def setUp(self):
        self.doc=dict(found=True,_index='wazuh-alerts-4.x-harbor',_id=UID,_version=1,
                      _seq_no=0,_primary_term=1,_source=dict(timestamp='2026-01-01T12:00:00Z',
                      agent=dict(id='001'),data=dict(sca=dict(type='check',policy_id='local_baseline',
                      check=dict(id='1001',result='failed')))))
        self.pin=revision(self.doc,'harbor')
        self.expected=copy.deepcopy(self.doc['_source'])

    def test_identity_includes_every_revision_component_and_tenant(self):
        check_revision(self.doc,'harbor',self.pin)
        for key in ('_version','_seq_no','_primary_term'):
            doc=self.doc.copy()
            old=doc.pop(key)
            with self.subTest(key=key),self.assertRaises(RuntimeError):
                revision(doc,'harbor')
            for wrong in [bool(old),float(old),str(old),old-1,None]:
                with self.subTest(key=key,value=wrong),self.assertRaises(RuntimeError):
                    revision(dict(doc,**{key:wrong}),'harbor')
            doc[key]=old+1
            self.assertEqual(selected(doc,'harbor'),self.expected)
            with self.subTest(key=key),self.assertRaises(RevisionChanged):
                check_revision(doc,'harbor',self.pin)
        other=dict(self.doc,_index='wazuh-alerts-4.x-summit')
        with self.assertRaises(RevisionChanged):
            check_revision(other,'summit',self.pin)
        with self.assertRaises(RuntimeError):
            revision(other,'harbor')

    def test_rejects_projection_expansion_and_missing_nested_fields(self):
        for path in [(),('agent',),('data',),('data','sca'),('data','sca','check')]:
            doc=copy.deepcopy(self.doc)
            obj=doc['_source']
            for name in path:
                obj=obj[name]
            obj['note']='excluded'
            with self.subTest(path=path),self.assertRaises(RuntimeError):
                selected(doc,'harbor')
            del obj['note']
            obj.popitem()
            with self.subTest(path=path),self.assertRaises(RuntimeError):
                selected(doc,'harbor')

    def test_exclusion_is_a_document_specific_negative_response(self):
        hidden=dict(found=False,_id=EXCLUDED,_index=self.doc['_index'])
        check_hidden(httpx.Response(404,json=hidden),'harbor')
        for value in [dict(hidden,found=0),dict(hidden,_source={}),dict(hidden,error='missing'),
                      dict(hidden,_id=UID),dict(hidden,_index='wazuh-alerts-4.x-summit'),{}]:
            with self.subTest(value=value),self.assertRaises(RuntimeError):
                check_hidden(httpx.Response(404,json=value),'harbor')
        with self.assertRaises(RuntimeError):
            check_hidden(httpx.Response(403,json=hidden),'harbor')

    def test_duplicate_metadata_or_nested_result_fails_closed(self):
        for data in [b'{"_version":2,"_version":1}',b'{"check":{"result":"failed","result":"passed"}}']:
            with self.subTest(data=data),self.assertRaises(ValueError):
                payload(httpx.Response(200,content=data))

    def test_grant_must_survive_the_read(self):
        # Local unit test of ordering only. Provider evidence comes from the native drill.
        events=[]
        def authorized():
            events.append('grant')
            if 'read' in events:
                raise PermissionError('withdrawn')
        def response(request):
            self.assertEqual(request.url.path,'/wazuh-alerts-4.x-harbor/_doc/'+UID)
            events.append('read')
            return httpx.Response(200,json=self.doc)
        with httpx.Client(base_url='https://127.0.0.1:8443',trust_env=False,
                          transport=httpx.MockTransport(response)) as reader:
            with self.assertRaises(PermissionError):
                read(reader,'harbor',authorized,self.expected,self.pin)
            self.assertEqual(events,['grant','read','grant'])
            with self.assertRaises(PermissionError):
                read(reader,'harbor',authorized,self.expected,self.pin)
            self.assertEqual(events,['grant','read','grant','grant'])
            self.assertEqual(read(reader,'harbor',lambda:None,self.expected,self.pin),self.expected)
            self.doc['fields']={'note':['excluded']}
            with self.assertRaises(RuntimeError):
                read(reader,'harbor',lambda:None,self.expected,self.pin)

    def test_settings_must_name_one_exact_index_and_one_field(self):
        from scripts.wazuh_service import generation
        name=self.doc['_index']
        body={name:dict(settings=dict(index=dict(uuid='A'*22)))}
        def get(obj):
            def response(req):
                self.assertEqual(req.url.path,'/'+name+'/_settings/index.uuid')
                return httpx.Response(200,json=obj)
            with httpx.Client(base_url='https://127.0.0.1:8443',trust_env=False,
                              transport=httpx.MockTransport(response)) as client:
                return generation(client,'harbor')
        self.assertEqual(get(body),'A'*22)
        for obj in [{}, {access.index('summit'):body[name]},body|{'other':{}},
                    {name:dict(settings=dict(index=dict(uuid='A'*22,extra=True)))}]:
            with self.assertRaises(RuntimeError):
                get(obj)
        for uuid in [None,1,True,[],{},'_na_',' ','x'*21,'a'*23,'A'*21+'!']:
            with self.subTest(uuid=uuid),self.assertRaises(RuntimeError):
                get({name:dict(settings=dict(index=dict(uuid=uuid)))})

    def checked(self,answers,events,grant):
        from scripts.wazuh_service import stable_index
        name=self.doc['_index']
        responses=iter(answers)
        def respond(req):
            events.append('settings')
            value=next(responses)
            if isinstance(value,int):
                return httpx.Response(value)
            return httpx.Response(200,json={name:dict(settings=dict(index=dict(uuid=value)))})
        with httpx.Client(base_url='https://127.0.0.1:8443',trust_env=False,
                          transport=httpx.MockTransport(respond)) as observer:
            with stable_index(observer,'harbor','A'*22,grant):
                events.append('document')
                return self.expected

    def test_stable_generation_brackets_projection_and_rechecks_grant(self):
        events=[]
        self.assertEqual(self.checked(['A'*22]*2,events,lambda:events.append('grant')),self.expected)
        self.assertEqual(events,['grant','settings','grant','document','grant','settings','grant'])

    def test_same_document_in_new_generation_is_discarded(self):
        from scripts.wazuh_service import GenerationChanged
        for replies,order in [(['B'*22],['settings']),
                              (['A'*22,'B'*22],['settings','document','settings'])]:
            events=[]
            with self.assertRaises(GenerationChanged):
                self.checked(replies,events,lambda:None)
            self.assertEqual(events,order)

    def test_observer_unavailable_does_not_fall_back_to_revision(self):
        for status in (403,404,503):
            for replies in [[status],['A'*22,status]]:
                events=[]
                with self.subTest(replies=replies),self.assertRaises(httpx.HTTPStatusError):
                    self.checked(replies,events,lambda:None)
                self.assertEqual(events.count('document'),len(replies)-1)

    def test_grant_loss_around_settings_stops_further_reads(self):
        for i,expected in enumerate([[],['settings'],['settings','document'],
                                     ['settings','document','settings']]):
            events=[]
            valid=iter(range(i))
            def grant():
                if next(valid,None) is None:
                    raise PermissionError
            with self.subTest(i=i),self.assertRaises(PermissionError):
                self.checked(['A'*22]*2,events,grant)
            self.assertEqual(events,expected)

    def test_recovery_rejects_new_index_with_same_name(self):
        from collections import Counter
        from unittest.mock import Mock,patch
        from scripts.wazuh_service import recover
        def response(request):
            if request.url.path.startswith('/_cluster/health/'):
                return httpx.Response(200,json=dict(status='yellow',active_primary_shards=1,initializing_shards=0))
            name=request.url.path.split('/')[1]
            return httpx.Response(200,json={name:{'settings':{'index':{'uuid':'B'*22}}}})
        lab=Mock()
        counts=Counter()
        url='https://127.0.0.1:8443'
        client=httpx.Client(base_url=url,trust_env=False,transport=httpx.MockTransport(response))
        indexer=Mock()
        indexer.start.return_value=(url,'2.19.8')
        with (patch.object(access,'client',return_value=client),
             self.assertRaisesRegex(RuntimeError,'index generation changed')):
            recover(lab,indexer,{'harbor':'A'*22,'summit':'B'*22},lambda:None,counts,lambda:None)
        self.assertEqual(counts,Counter())


class IndexerContinuity(unittest.TestCase):
    """State-machine tests only. Service results come from make providers."""

    def setUp(self):
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        from scripts.wazuh_service import IndexerRun

        self.lab = SimpleNamespace(root=None, jobs={}, stop=self.planned)
        self.grant = Mock()
        self.run = IndexerRun(self.lab, None, self.grant, cti=True)
        self.status = 143
        self.cluster = 'x'*22
        self.enterContext(patch('scripts.wazuh_service.start_indexer', self.launch))
        self.enterContext(patch('scripts.wazuh_service.os.getpgid', lambda pid: pid))
        self.enterContext(patch.object(access,'client',self.client))

    def launch(self, lab, home, **options):
        from unittest.mock import Mock
        lab.jobs['wazuh'] = Mock(pid=42, returncode=None)
        lab.jobs['wazuh'].poll.return_value = None
        return 'https://127.0.0.1:8443','2.19.8'

    def client(self, root, base, who):
        self.assertEqual(who, 'setup')
        def root_response(request):
            self.assertEqual(request.url.path, '/')
            return httpx.Response(200,json=dict(cluster_uuid=self.cluster,
                                               cluster_name='staging-indexer',name='disposable'))
        return httpx.Client(base_url=base,transport=httpx.MockTransport(root_response),trust_env=False)

    def planned(self, name):
        self.lab.jobs.pop(name).returncode = self.status
        return self.status

    def test_public_summary_omits_private_identity_and_requires_closing_grants(self):
        self.run.start()
        for phase in ('reader','retired'):
            self.run.stop(phase)
            self.run.start(restart=True,cti_restart=True)
        self.assertEqual(self.run.finish(), dict(cluster_checks=6,exits=[
            dict(phase=p,status=143) for p in ('reader','retired','final')]))
        self.assertEqual(self.grant.call_count,12)
        with self.assertRaises(RuntimeError):
            self.run.start(restart=True,cti_restart=True)

    def test_replacement_cluster_at_reopen_or_stop_is_not_rebound(self):
        self.run.start()
        self.cluster='y'*22
        with self.assertRaisesRegex(RuntimeError,'cluster changed'):
            self.run.stop('reader')
        self.assertEqual(self.run.exits,[])
        self.cluster='x'*22
        self.run.stop('reader')
        self.cluster='z'*22
        with self.assertRaisesRegex(RuntimeError,'cluster changed'):
            self.run.start(restart=True,cti_restart=True)
        self.assertEqual(self.run.checks,2)
        self.assertEqual(self.run.cluster,'x'*22)

    def test_unknown_cluster_on_initial_start_is_refused(self):
        self.cluster='_na_'
        with self.assertRaisesRegex(RuntimeError,'cluster changed'):
            self.run.start()
        self.assertIsNone(self.run.cluster)

    def test_expired_second_grant_does_not_commit_a_read(self):
        self.run.start()
        self.grant.side_effect=[None,PermissionError()]
        with self.assertRaises(PermissionError):
            self.run.stop('reader')
        self.assertEqual(self.run.checks,1)
        self.assertEqual(self.run.exits,[])

    def test_wrong_phase_dead_or_replaced_process_and_kill_fallback(self):
        self.run.start()
        proc=self.run.proc
        with self.assertRaisesRegex(RuntimeError,'unexpected indexer stop'):
            self.run.finish()
        self.lab.jobs['wazuh']=object()
        with self.assertRaisesRegex(RuntimeError,'original live'):
            self.run.stop('reader')
        self.lab.jobs['wazuh']=proc
        proc.poll.return_value=143
        with self.assertRaisesRegex(RuntimeError,'original live'):
            self.run.stop('reader')
        proc.poll.return_value=None
        self.status=-9
        with self.assertRaisesRegex(RuntimeError,'unconfirmed indexer exit'):
            self.run.stop('reader')
        self.assertEqual(self.run.exits,[])


class WithdrawalRecovery(unittest.TestCase):
    def test_only_owned_session_can_be_interrupted(self):
        import subprocess
        import sys
        from types import SimpleNamespace
        from scripts.wazuh_service import interrupt_indexer
        for own in (False,True):
            with subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'],
                                  start_new_session=own) as proc:
                lab=SimpleNamespace(jobs={'wazuh':proc})
                try:
                    if own:
                        self.assertEqual(interrupt_indexer(lab),-9)
                        self.assertEqual(lab.jobs,{})
                    else:
                        with self.assertRaisesRegex(RuntimeError,'live indexer'):
                            interrupt_indexer(lab)
                        self.assertIsNone(proc.poll())
                        proc.terminate()
                        proc.wait(5)
                        with self.assertRaisesRegex(RuntimeError,'live indexer'):
                            interrupt_indexer(lab)
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def test_expired_grant_stops_before_interruption(self):
        from scripts.wazuh_service import recover
        def expired():
            raise PermissionError
        for phase in ('rotated','withdrawn'):
            with self.assertRaises(PermissionError):
                recover(None,None,None,expired,{},None,phase=phase)
        with self.assertRaisesRegex(RuntimeError,'recovery phase'):
            recover(None,None,None,expired,{},None,phase='other')

    def test_closed_restart_cannot_install_or_switch_assignments(self):
        for args in ({},{'restart':True,'rotated':True},{'restart':True,'cti_restart':True},
                     {'restart':True,'service_hash':'sample'}):
            with self.assertRaisesRegex(RuntimeError,'withdrawn restart'):
                start_indexer(None,None,closed=True,**args)

    def test_denials_need_two_retained_revisions(self):
        from scripts.wazuh_service import verify_retained
        pins={t:(t,UID,1,0,1) for t in access.TENANTS}
        def check(change):
            grants=[]
            def reply(request):
                tenant=access.TENANTS[len(grants)//2]
                self.assertEqual(request.url.path,'/'+access.index(tenant)+'/_doc/'+UID)
                doc=dict(found=True,_index=access.index(tenant),_id=UID,_version=1,_seq_no=0,_primary_term=1)
                if tenant=='summit':
                    doc.update(change)
                return httpx.Response(200,json=doc)
            with httpx.Client(base_url='https://127.0.0.1',transport=httpx.MockTransport(reply)) as client:
                verify_retained(client,pins,lambda:grants.append(True))
            self.assertEqual(len(grants),4)
        check({})
        for change in [dict(found=False),dict(found=1),dict(_index=access.index('harbor')),
                       dict(_seq_no=1),dict(_version=2),dict(_primary_term=2),dict(_id=EXCLUDED)]:
            with self.subTest(change=change),self.assertRaises(RuntimeError):
                check(change)

    def test_unmapped_readiness_only_defers_initialization(self):
        from scripts.wazuh_service import unmapped_ready
        self.assertFalse(unmapped_ready(httpx.Response(503)))
        self.assertTrue(unmapped_ready(httpx.Response(403)))
        for status in (200,302,401,404,429,500):
            with self.subTest(status=status),self.assertRaisesRegex(RuntimeError,'unmapped'):
                unmapped_ready(httpx.Response(status))
