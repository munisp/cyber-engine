"""Offline checks for the fixed staging policy and document boundary."""
import copy
import json
from ipaddress import ip_address
from pathlib import Path
import tempfile
import unittest

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage
import yaml

from scripts import indexer_access as access
from scripts.wazuh_service import UID,selected


class IndexerIsolation(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))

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
            self.assertEqual(config('roles_mapping'),{'read_'+t:{'users':[t]} for t in active})
            self.assertEqual(config('roles'),{'read_'+t:{'index_permissions':[
                {'index_patterns':['wazuh-alerts-4.x-'+t],'allowed_actions':['indices:data/read/get'],
                'fls':['timestamp','agent.id','data.sca.type','data.sca.policy_id','data.sca.check.id','data.sca.check.result'],
                'dls':json.dumps({'ids':{'values':[UID]}})}]}
                for t in active})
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

    def test_short_lived_identities_and_transport(self):
        conf=self.root/'indexer'
        conf.mkdir()
        access.credentials(self.root,conf)
        read=lambda p:x509.load_pem_x509_certificate(p.read_bytes())
        issuer=read(conf/'issuer.pem')
        subjects=set()
        keys=set()
        for who in ('node','setup','unassigned','cti_reader','harbor','summit'):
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
        self.assertEqual(len(keys),6)
        self.assertEqual(len(subjects),6)
        settings=access.settings()
        self.assertEqual(settings['plugins.security.authcz.admin_dn'],['CN=setup'])
        self.assertEqual(settings['plugins.security.nodes_dn'],['CN=node'])
        self.assertEqual(settings['plugins.security.ssl.http.clientauth_mode'],'REQUIRE')
        self.assertIs(settings['plugins.security.ssl.http.enabled'],True)
        self.assertIs(settings['plugins.security.ssl.transport.enforce_hostname_verification'],True)

    def test_record_must_match_tenant_agent_and_check(self):
        row=dict(found=True,_index='wazuh-alerts-4.x-harbor',_id=UID,
                 _source=dict(agent=dict(id='001'),data=dict(sca=dict(type='check',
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
