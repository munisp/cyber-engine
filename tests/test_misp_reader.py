"""Pure contract checks. Only make providers exercises the live MISP services."""
import unittest
from uuid import uuid4

import httpx

from scripts.misp_core import check_exclusion, private_attribute, reader_policy


class MispReaderTests(unittest.TestCase):
    def test_reader_binding_does_not_coerce_permissions_or_accept_reused_keys(self):
        raw='A'*40
        previous={'B'*40,'C'*40}
        key=dict(read_only=True,user_id='101',allowed_ips=['127.0.0.1'],expiration='300',
                 id='7',authkey_raw=raw)
        reader_policy(key,101,300,previous)
        for patch in (dict(read_only=1),dict(read_only=False),dict(user_id='102'),
                      dict(user_id=101.0),dict(allowed_ips=[]),dict(allowed_ips=['127.0.0.1','::1']),
                      dict(expiration=301),dict(expiration='0300'),dict(id=True),dict(id='0'),
                      dict(id='1/2'),dict(authkey_raw='B'*40),dict(authkey_raw='C'*40),
                      dict(authkey_raw=raw[:-1])):
            with self.subTest(field=next(iter(patch))),self.assertRaises(RuntimeError):
                reader_policy(key|patch,101,300,previous)

    def test_sibling_denial_must_be_specific_and_contain_no_export(self):
        uid=str(uuid4())
        path='/index.php/attributes/view/attributes/view/'+uid+'.json'
        error=dict(name='Invalid attribute',message='Invalid attribute',url=path)
        check_exclusion(httpx.Response(405,json=error),uid)
        for code,patch in ((200,{}),(401,{}),(403,{}),(404,{}),(500,{}),
                           (405,dict(Attribute={})),(405,dict(debug='extra')),
                           (405,dict(name='Invalid method')),(405,dict(message='Invalid method')),
                           (405,dict(url=path+'?extra')),(405,dict(url=path.replace(uid,str(uuid4()))))):
            with self.subTest(status=code,field=list(patch)),self.assertRaises(RuntimeError):
                check_exclusion(httpx.Response(code,json=error|patch),uid)

    def test_only_the_selected_private_fixture_can_reach_import(self):
        uid=str(uuid4())
        item=dict(uuid=uid,event_id='7',timestamp='123',value='sample',to_ids=False,
                  deleted=False,type='text',category='Other',comment='')
        args=(uid,'sample','7')
        projected=private_attribute(item|dict(extra='omit'),*args)
        self.assertEqual(projected,{k:v for k,v in item.items() if k!='event_id'})
        for patch in (dict(event_id='8'),dict(uuid=str(uuid4())),dict(value='other'),
                      dict(type='other'),dict(category='Private'),dict(comment='extra'),
                      dict(to_ids=0),dict(to_ids=True),dict(deleted=0),dict(deleted=True)):
            with self.subTest(field=next(iter(patch))),self.assertRaises(RuntimeError):
                private_attribute(item|patch,*args)

    def test_recovered_event_still_belongs_to_the_same_private_organization(self):
        from scripts.misp_core import event_binding
        uid=str(uuid4())
        event=dict(uuid=uid,distribution='0',org_id='101',orgc_id='101',id='7')
        self.assertEqual(event_binding(event,101,uid),'7')
        for changed in [dict(uuid=str(uuid4())),dict(org_id=102),dict(orgc_id=102),
                        dict(distribution=1),dict(id=True),dict(id='07')]:
            with self.subTest(changed=changed),self.assertRaises(RuntimeError):
                event_binding(event|changed,101,uid)

    def test_expiry_and_generic_errors_cannot_count_as_revocation(self):
        from scripts.misp_core import retired
        from time import time
        error=dict(message='denied',name='Forbidden',url='/attributes/view')
        retired(httpx.Response(403,json=error),time()+60)
        for status,seconds,extra in [(403,-1,{}),(404,60,{}),(500,60,{}),(200,60,{}),
                                     (403,60,dict(message='')),(403,60,dict(Attribute={}))]:
            with self.subTest(status=status,seconds=seconds,extra=extra),self.assertRaises(RuntimeError):
                retired(httpx.Response(status,json=error|extra),time()+seconds)
        with self.assertRaises(ValueError):
            retired(httpx.Response(403,content=b'{"message":"denied","message":"again"}'),time()+60)

    def test_module_receives_only_import_fields_and_returns_one_matching_result(self):
        from scripts.misp_service import import_body,check_result
        from base64 import b64decode
        import json
        row=dict(value='synthetic record',category='Other',type='text',comment='',to_ids=False)
        payload=import_body(row|dict(uuid=str(uuid4()),timestamp='123',event_id='7',extra='omit'))
        self.assertEqual(json.loads(b64decode(payload['data'])),{'response':[{'Event':{'Attribute':[row]}}]})
        expected=dict(values=row['value'],categories='Other',types='text',comment='',to_ids=False)
        check_result(dict(results=[expected]),row)
        for changed in [dict(results=[]),dict(results=[expected,expected]),
                        dict(results=[expected],error='partial'),dict(results=[expected|dict(to_ids=0)]),
                        dict(results=[expected|dict(values='other')]),dict(results=[expected|dict(extra='omit')])]:
            with self.subTest(changed=changed),self.assertRaises(RuntimeError):
                check_result(changed,row)
