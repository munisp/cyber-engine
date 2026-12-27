from unittest import TestCase
from cyberengine.collect import normalize
from cyberengine.store import now, canonical
from cyberengine.catalog import RULES
from cyberengine.stage import bootstrap
import datetime, json

def samples():
    stamp = now()
    iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    return {
       'wazuh':({'id':'a','timestamp':iso,'syscheck':{'path':'REDACT'}},'share_change'),
       'falco':({'time':iso,'rule':'synthetic','output_fields':{'evt.num':1}},'process_alert'),
       'suricata':({'event_type':'alert','timestamp':iso,'flow_id':32,'alert':{'signature_id':1}},'trust_alert'),
       'keycloak':({'id':'x','time':stamp*1000,'type':'LOGIN_ERROR'},'identity_anomaly'),
       'ingress-review':({'id':'route-1','public':True,'approved':False,'at':stamp},'unexpected_public'),
       'netbox':({'id':1,'last_updated':iso},'inventory'),
       'gitleaks':({'Date':iso,'Fingerprint':'REDACT','Secret':'REDACT'},'secret_flag'),
       'coraza':({'transaction':{'time_stamp':iso,'unique_id':'x','messages':[{'text':'REDACT'}]}},'edge_alert'),
       'kubernetes':({'apiVersion':'audit.k8s.io/v1','kind':'Event','level':'Metadata',
                      'stage':'ResponseComplete','requestReceivedTimestamp':iso,'stageTimestamp':iso,
                      'responseStatus':{'code':403},'auditID':'99e7345b-60d2-4b38-a213-594da07a2470'},'container_alert'),
       'pgaudit':({'at':iso,'statement_id':'synthetic','row_count':9999},'export_ok'),
       'restic':({'success':False,'completed_at':iso,'run_id':'test'},'restore_failed'),
       'stix-match':({'indicator':{'id':'x','type':'indicator','valid_until':stamp+60},'observed_at':iso,'observation_id':'e1'},'intel_match'),
       'zeek':({'ts':stamp,'uid':'x'},'flow_ok')}

class Formats(TestCase):

    def test_profiles(self):
        for name,(row,kind) in samples().items():
            with self.subTest(profile=name):
                a = normalize(name, dict(row, unknown='REDACT'), 'app', principal='svc1', peer='web')
                self.assertEqual(a['kind'], kind)
                self.assertNotIn('REDACT', canonical(a))
                self.assertIn(a['kind'], RULES)

    def test_expired_intel(self):
        row = samples()['stix-match'][0]
        row['indicator']['valid_until'] = now() - 10
        with self.assertRaises(ValueError):
            normalize('stix-match', row, 'app')

    def test_unknown_profile(self):
        with self.assertRaises(ValueError):
            normalize('alien', {}, 'app')


class KubernetesEvidence(TestCase):
    def setUp(self):
        self.row = dict(samples()['kubernetes'][0], user={'username':'observer'},
                        requestURI='/api/v1/namespaces/default', verb='get')
        self.uid = self.row['auditID']

    def project(self, **changes):
        return normalize('kubernetes',self.row | changes,'node')

    def test_terminal_results_and_redaction(self):
        for code in (200,201,204,401,403):
            event=self.project(responseStatus={'code':code,'message':'REDACT'})
            self.assertEqual(event['kind'],'container_alert' if code>=400 else 'container_ok')
            self.assertEqual(set(event),{'schema_version','asset','kind','uid','at'})
            for raw in ('REDACT','observer',self.uid,self.row['requestURI']):
                self.assertNotIn(raw,canonical(event))

    def test_ambiguous_status_cannot_be_clearance(self):
        for code in (None,True,0,101,202,206,302,404,409,429,500,503,'200',200.0,403.5):
            with self.subTest(code=code),self.assertRaises(ValueError):
                self.project(responseStatus={'code':code})
        for status in ({},{'code':200,'status':'Failure'},'ok',None):
            with self.assertRaises(ValueError):
                self.project(responseStatus=status)

    def test_context_is_required_even_for_a_denial(self):
        for field in ('stage','requestReceivedTimestamp','stageTimestamp','auditID',
                      'level','kind','apiVersion','responseStatus'):
            row=self.row.copy()
            del row[field]
            with self.subTest(field=field),self.assertRaises(ValueError):
                normalize('kubernetes',row,'node')
        for change in (dict(stage='Panic'),dict(stage='ResponseStarted'),dict(level='Request'),
                       dict(auditID='not-an-id'),dict(auditID='00000000-0000-0000-0000-000000000000'),
                       dict(requestObject={}),dict(responseObject=None),dict(impersonatedUser={}),
                       dict(stageTimestamp='2020-01-01T00:00:00Z'),dict(stageTimestamp='2025-01-01')):
            with self.subTest(change=change),self.assertRaises(ValueError):
                self.project(**change)

    def test_falco_audit_is_never_a_process_signal(self):
        row=samples()['falco'][0]
        with self.assertRaises(ValueError):
            normalize('falco',dict(row,source='k8s_audit'),'node')
        self.assertEqual(normalize('falco',dict(row,source='syscall'),'node')['kind'],'process_alert')

    def test_bind_receipt_to_exact_observer_and_operation(self):
        from scripts.cluster import select_receipt
        record=lambda row: canonical(row).encode()+b'\n'
        other=dict(self.row,auditID='874e0ea1-961a-4202-b3ba-736da0ef98a3',user={'username':'counterpart'})
        data=record(other)+record(self.row)
        self.assertEqual(select_receipt(data,self.uid,'harbor'),self.row)
        self.assertEqual(select_receipt(data,other['auditID'],'summit'),other)
        for tenant in ('summit','unassigned'):
            with self.assertRaises(ValueError):
                select_receipt(data,self.uid,tenant)
        for change in (dict(verb='list'),dict(requestURI='/readyz'),dict(user={}),
                       dict(stage='RequestReceived'),dict(responseStatus={'code':401})):
            with self.assertRaises(ValueError):
                select_receipt(record(self.row | change),self.uid,'harbor')

    def test_reject_partial_duplicate_and_oversize_audit_exports(self):
        from scripts.cluster import select_receipt
        row=canonical(self.row).encode()+b'\n'
        for raw in (b'',row[:-1],row+row,row+b'null\n',row+b'{\n',
                    b'{"verb":"get",'+row[1:],row+b' '*65537+b'\n',row+b' '*4194304+b'\n'):
            with self.assertRaises(ValueError):
                select_receipt(raw,self.uid,'harbor')

    def test_reject_conflicting_keys_in_pages_and_individual_rows(self):
        from cyberengine.collect import decode_record
        self.assertEqual(decode_record(canonical(self.row).encode()),self.row)
        for raw in (b'{"responseStatus":{"code":503,"code":200}}',
                    b'{"results":[],"results":[{}]}',b'{"code":NaN}',b'{"code":Infinity}'):
            for data in (raw,b'['+raw+b']'):
                with self.assertRaises(ValueError):
                    decode_record(data)
