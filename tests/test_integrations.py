"""Reject ambiguous external identities and incomplete or mismatched evidence."""
import json
from pathlib import Path
import secrets
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException

from cyberengine.api import authenticate
from cyberengine.bridge import receipt, seal, unpack, index
from cyberengine.reports import project
from cyberengine.store import now
from scripts.sensors import packet


class Receipts(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.case = dict(id='a'*64,p=1,created=now(),owner='sensitive',asset='example')
        self.item = receipt('harbor',self.case)

    def test_projection(self):
        self.assertEqual(set(self.item),{'ref','priority','tenant','created'})
        self.assertNotEqual(receipt('summit',self.case)['ref'],self.item['ref'])
        self.assertNotIn(self.case['id'],json.dumps(self.item))
        self.assertEqual(unpack(seal(self.item,self.key),self.key,'harbor'),self.item)

    def test_authentication(self):
        msg = seal(self.item,self.key)
        for value in (msg[:-1],msg+b' ',b'x'*1025,b'',None):
            with self.assertRaises(ValueError):
                unpack(value,self.key,'harbor')
        with self.assertRaises(ValueError):
            unpack(msg,secrets.token_bytes(32),'harbor')
        with self.assertRaises(ValueError):
            unpack(msg,self.key,'summit')

    def test_minimal_schema(self):
        for change in [dict(priority=True),dict(priority=3),dict(ref='A'),dict(tenant='other'),
                       dict(created=0),dict(created=2**64),dict(name='extra')]:
            with self.assertRaises(ValueError):
                unpack(seal(self.item|change,self.key),self.key,'harbor')

    def test_local_search_only(self):
        for url in ['https://example.invalid','http://127.0.0.1:8000/test','http://localhost:8000',
                    'http://127.0.0.1:8100?field=x','http://foo@127.0.0.1:8123']:
            with self.assertRaises(ValueError):
                index(None,url,self.item)

    def test_openreports(self):
        obj = dict(kind='ClusterReport',apiVersion='openreports.io/v1alpha1',results=[])
        check = lambda: project('workload-policy','node',obj,now(),'a'*64)['result']
        self.assertEqual(check(),'unknown')
        obj['results'] = [{'result':'pass'}]
        self.assertEqual(check(),'pass')
        obj['results'].append({'result':'fail'})
        self.assertEqual(check(),'fail')
        obj['apiVersion'] = 'unrecognized'
        with self.assertRaises(ValueError):
            check()

    def test_sbom_file_is_not_a_versioned_dependency(self):
        obj = dict(bomFormat='CycloneDX',specVersion='1.7',components=[{'type':'file','name':'manifest'}])
        check = lambda: project('sbom-inventory','repo',obj,now(),'a'*64)['result']
        self.assertEqual(check(),'fail')
        obj['components'].append(dict(type='library',name='demo',version='1'))
        self.assertEqual(check(),'pass')
        obj['components'].append(dict(type='library',name='unversioned'))
        self.assertEqual(check(),'fail')

    def test_packet_marker(self):
        self.assertEqual(packet()[24+16+14+20+8:], b'LAB-RECEIPT')

    def test_manifest(self):
        items = json.loads(Path('ops/services.lock.json').read_text())
        self.assertEqual(len({i['url'] for i in items}),len(items))
        for i in items:
            self.assertRegex(i['sha256'],'^[a-f0-9]{64}$')
            self.assertTrue(i['url'].startswith('https://'))


class Issuer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cls.public = dict(jwt.algorithms.RSAAlgorithm.to_jwk(cls.key.public_key(),as_dict=True),
                          kid='local',alg='RS256',use='sig')

    def setUp(self):
        self.profile = dict(role='collector',source='gateway',until=now()+60)
        self.cfg = dict(issuer='primary',_pub=self.key.public_key(),
            tenants={'harbor':{'access':{'harbor-gateway':self.profile}}},
            collector_issuer=dict(issuer='bound',subject='service',tenant='harbor',
                                  identity='harbor-gateway',client='gateway',key=self.public))

    def auth(self,**claims):
        fields = dict(sub='service',azp='gateway',aud='cyber-engine',tenant='harbor',
                      iss='bound',iat=now(),exp=now()+300,jti='session',typ='Bearer')
        token = jwt.encode(fields|claims,self.key,algorithm='RS256',headers={'kid':'local'})
        return authenticate(self.cfg,'harbor','Bearer '+token)

    def test_rotation_evidence_needs_a_live_original_pin_and_scoped_claims(self):
        from scripts.rotation import verified_window
        stamp = now()
        binding = self.cfg['collector_issuer']
        claims = dict(sub='service',azp='gateway',aud='cyber-engine',tenant='harbor',
                      iss='bound',iat=stamp-10,exp=stamp+240,jti='session',typ='Bearer')
        def measure(**changes):
            value = jwt.encode(claims|changes,self.key,algorithm='RS256',headers={'kid':'local'})
            return verified_window(binding,value)
        measured = measure()
        self.assertEqual(measured['lifetime_seconds'],250)
        self.assertTrue(0 < measured['remaining_seconds'] <= 240)
        for bad in [dict(exp=stamp-1),dict(exp=stamp+291),dict(tenant='summit'),
                    dict(azp='other'),dict(aud=['cyber-engine']),dict(exp=float(stamp+10))]:
            with self.subTest(bad=bad), self.assertRaises((RuntimeError,jwt.PyJWTError)):
                measure(**bad)
        binding['key'] = self.public|dict(kid='replacement')
        with self.assertRaisesRegex(RuntimeError,'issuer pin'):
            measure()

    def test_service_only(self):
        self.assertEqual(self.auth()[:3],('harbor-gateway','collector','gateway'))
        for update in [dict(role='owner'),dict(role='worker'),dict(role='collector',source='network')]:
            self.profile.update(update)
            with self.assertRaises(HTTPException):
                self.auth(amr=['mfa'])

    def test_issuer_bounds(self):
        for change in [dict(sub='other'),dict(iss='primary'),dict(tenant='summit'),
                       dict(azp='other'),dict(typ='ID'),dict(aud=['cyber-engine','account']),
                       dict(exp=now()+360),dict(nbf=now()+60),dict(iat=now()+60)]:
            with self.assertRaises(HTTPException):
                self.auth(**change)

    def test_previous_pin_cutoff_and_validity(self):
        current=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        binding=self.cfg['collector_issuer']
        binding['key']=dict(jwt.algorithms.RSAAlgorithm.to_jwk(current.public_key(),as_dict=True),
                            kid='next',alg='RS256',use='sig')
        stamp=now()
        prior=dict(key=self.public,start=stamp,until=stamp+180)
        binding['previous']=prior
        self.assertEqual(self.auth(iat=stamp-1,exp=stamp+100)[1],'collector')
        self.assertEqual(self.auth(iat=stamp-1,exp=stamp+240,_deadline=stamp+300)[3]['_deadline'],
                         prior['until'])
        self.assertEqual(self.auth(iat=stamp-1,exp=stamp+100)[3]['_deadline'],stamp+100)
        for bad in [dict(until=stamp),dict(start=stamp+20),dict(until=stamp+301),dict(until=True),
                    dict(key=self.public|dict(use='enc')),dict(key=binding['key']|dict(kid='local')),
                    dict(key=self.public|dict(kid='next')),dict(key=self.public|dict(alg='RS512'))]:
            binding['previous']=prior|bad
            with self.assertRaises(HTTPException):
                self.auth(iat=stamp-1,exp=stamp+100)
        binding['previous']=prior|dict(start=stamp-20)
        with self.assertRaises(HTTPException):
            self.auth(iat=stamp-10,exp=stamp+100)
        del binding['previous']
        with self.assertRaises(HTTPException):
            self.auth()

    def test_no_local_fallback_for_unknown_external_key(self):
        stamp=now()
        claims=dict(iss='primary',sub='harbor-gateway',jti='sample',aud='cyber-engine',tenant='harbor',
                    nbf=stamp,iat=stamp,exp=stamp+120)
        value=jwt.encode(claims,self.key,algorithm='RS256',headers={'kid':'unexpected'})
        with self.assertRaises(HTTPException):
            authenticate(self.cfg,'harbor','Bearer '+value)
