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
        self.assertEqual(self.read('roles_mapping'),{'cti_evidence':{'users':['cti_reader']}})
        roles=self.read('roles')
        self.assertEqual(set(roles),{'cti_evidence'})
        self.assertEqual(set(roles['cti_evidence']),{'index_permissions'})
        rule,=roles['cti_evidence']['index_permissions']
        self.assertEqual(rule['allowed_actions'],['indices:data/read/get'])
        self.assertEqual(rule['index_patterns'],[self.index])
        self.assertEqual(json.loads(rule['dls']),{'ids':{'values':[self.uid]}})
        self.assertCountEqual(rule['fls'],list(self.source))
        indexer_access.policies(self.root,())
        for name in ('internal_users','roles','roles_mapping'):
            self.assertEqual(self.read(name),{})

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
            cti_search.collect(None,None,self.row,other,self.reference,denied)
        with self.assertRaises(RuntimeError):
            cti_search.collect(None,None,self.row,self.row,self.reference,denied)
        with self.assertRaises(ValueError):
            cti_search.collect(None,None,self.row,other|{'id':'*'},self.reference,denied)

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
