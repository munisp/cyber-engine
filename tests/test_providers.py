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
       'kubernetes':({'requestReceivedTimestamp':iso,'responseStatus':{'code':403},'auditID':'test'},'container_alert'),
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
