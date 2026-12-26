"""Local report projections only. These are not provider service acceptance tests."""
import datetime
import json
import unittest
from cyberengine.reports import project
from cyberengine.store import now,digest
from tests.test_assessment import fixtures


def utc(at):
    return datetime.datetime.fromtimestamp(at,datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def exports(at):
    uid = '0172e70c-1000-4000-b000-000000000001'
    return {
        'restore-report':('backup',dict(kind='Restore',apiVersion='velero.io/v1',
            status=dict(phase='PartiallyFailed',completionTimestamp=utc(at),errors=1,warnings=0))),
        'indicator-lifetime':('web',dict(type='indicator',spec_version='2.1',id='indicator--'+uid,
            created=utc(at-90),modified=utc(at),valid_from=utc(at-90),valid_until=utc(at+7200),
            revoked=False,pattern='REDACT')),
        'misp-attribute':('web',dict(Attribute=dict(uuid=uid,timestamp=str(at),value='REDACT',
            to_ids=True)))}


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.at = now()
        self.inputs = exports(self.at) | fixtures(self.at)

    def check(self,key,outcome,raw=None):
        asset,original = self.inputs[key]
        result = project(key,asset,raw or original,self.at,digest('plan'))
        self.assertEqual(result['result'],outcome)
        self.assertNotIn('REDACT',json.dumps(result))

    def test_misp_requires_explicit_flags(self):
        key = 'misp-attribute'
        self.check(key,'unknown')
        raw = self.inputs[key][1]['Attribute']
        for fields,state in [(dict(deleted=False),'pass'),(dict(deleted=True),'fail'),
                             (dict(deleted=False,to_ids=False),'fail'),(dict(deleted='false'),'unknown')]:
            self.check(key,state,{'Attribute':raw|fields})
        for fields in [dict(uuid='x'),dict(timestamp=str(self.at+1))]:
            with self.assertRaises(ValueError):
                self.check(key,'pass',{'Attribute':raw|fields})

    def test_stix_projection(self):
        key = 'indicator-lifetime'
        self.check(key,'pass')
        raw = self.inputs[key][1]
        for fields,state in [(dict(revoked=True),'fail'),(dict(revoked=0),'unknown'),
                             (dict(valid_until=utc(self.at)),'fail'),
                             (dict(valid_until=utc(self.at+30)),'unknown'),
                             (dict(valid_from=utc(self.at+30)),'unknown')]:
            self.check(key,state,raw|fields)
        for fields in [dict(type='note'),dict(id='indicator--bad'),dict(modified=utc(self.at+1)),
                       dict(valid_until=utc(self.at-100)),dict(created=utc(self.at)[:-1])]:
            with self.assertRaises(ValueError):
                self.check(key,'pass',raw|fields)

    def test_velero_outcome(self):
        key = 'restore-report'
        self.check(key,'fail')
        raw = self.inputs[key][1]
        status = raw['status']|dict(phase='Completed',errors=0)
        for fields,state in [({},'pass'),(dict(errors=2),'fail'),(dict(warnings=1),'unknown'),
                             (dict(phase='InProgress'),'unknown'),(dict(failureReason='REDACT'),'fail'),
                             (dict(restoreItemOperationsFailed=1),'fail')]:
            self.check(key,state,raw|dict(status=status|fields))
        for fields in [dict(errors=False),dict(startTimestamp=utc(self.at+1)),dict(warnings=-1)]:
            with self.assertRaises(ValueError):
                self.check(key,'pass',raw|dict(status=status|fields))

    def test_wazuh_selector_and_status(self):
        key = 'host-configuration'
        self.check(key,'pass')
        raw = self.inputs[key][1]
        sca = raw['data']['sca']
        sca['check']['result']='not applicable'
        self.check(key,'unknown')
        sca['check']['result']='failed'
        self.check(key,'fail')
        sca['check']['id']='1002'
        with self.assertRaises(ValueError):
            self.check(key,'pass')

    def test_original_clocks_and_unsorted_rows(self):
        for key in ['host-configuration','endpoint-baseline','cloud-compliance','misp-attribute',
                    'indicator-lifetime','restore-report']:
            self.at -= 1
            with self.assertRaises(ValueError):
                self.check(key,'pass')
            self.at += 1
        rows = [dict(result='pass',timestamp=dict(seconds=self.at-x)) for x in [20,2]]
        for seq in (rows,rows[::-1]):
            value = project('workload-policy','node',dict(kind='PolicyReport',results=seq),self.at,digest('p'))
            self.assertEqual(value['observed_at'],self.at-20)

    def test_pending_restore_keeps_creation_time(self):
        raw = dict(kind='Restore',apiVersion='velero.io/v1',
                   metadata=dict(creationTimestamp=utc(self.at-200),uid='REDACT'))
        for fields in [{},dict(status={}),dict(status=dict(errors=0,warnings=0))]:
            row = project('restore-report','backup',raw|fields,self.at,digest('plan'))
            self.assertEqual((row['observed_at'],row['result']),(self.at-200,'unknown'))
            self.assertNotIn('REDACT',json.dumps(row))
        self.check('restore-report','fail',raw|dict(status=dict(validationErrors=['REDACT'])))

    def test_pending_restore_rejects_invalid_status_and_time(self):
        raw = dict(kind='Restore',apiVersion='velero.io/v1',
                   metadata=dict(creationTimestamp=utc(self.at)))
        for fields in [dict(status=None),dict(status=[]),dict(status='Completed'),
                       dict(metadata=dict(creationTimestamp=utc(self.at+1)))]:
            with self.assertRaises(ValueError):
                project('restore-report','backup',raw|fields,self.at,digest('plan'))

    def test_restore_suboperations_and_hooks(self):
        key='restore-report'
        raw=self.inputs[key][1]
        good=dict(phase='Completed',errors=0,warnings=0,completionTimestamp=utc(self.at))
        counters=dict(restoreItemOperationsAttempted=2,restoreItemOperationsCompleted=2,
                      restoreItemOperationsFailed=0)
        def check(state,fields):
            self.check(key,state,raw|dict(status=good|fields))
        check('pass',counters|dict(hookStatus=dict(hooksAttempted=1,hooksFailed=0),
                                   progress=dict(totalItems=2,itemsRestored=2)))
        check('fail',dict(hookStatus=dict(hooksAttempted=1,hooksFailed=1)))
        for fields in [dict(restoreItemOperationsAttempted=3),dict(restoreItemOperationsCompleted=2),
                       counters|dict(restoreItemOperationsCompleted=1),
                       dict(restoreItemOperationsAttempted=1,restoreItemOperationsCompleted=1),
                       dict(hookStatus=dict(hooksAttempted=1)),dict(progress={}),
                       dict(progress=dict(itemsRestored=1,totalItems=2)),
                       dict(progress=dict(itemsRestored=0,totalItems=0))]:
            with self.subTest(fields=fields):
                check('unknown',fields)
        for fields in [dict(restoreItemOperationsAttempted=True),dict(restoreItemOperationsCompleted=-1),
                       dict(hookStatus=dict(hooksFailed=False)),dict(progress=dict(itemsRestored='1')),
                       dict(progress=None),dict(hookStatus=[])]:
            with self.subTest(fields=fields),self.assertRaises(ValueError):
                check('pass',fields)

    def test_restore_clock_order_including_subseconds(self):
        key='restore-report'
        raw=self.inputs[key][1]
        base=utc(self.at-10)[:-1]
        status=dict(phase='Completed',completionTimestamp=base+'.400Z',startTimestamp=base+'.300Z',
                    errors=0,warnings=0)
        def check(created,updates):
            self.check(key,'pass',raw|dict(metadata=dict(creationTimestamp=created),status=status|updates))
        check(base+'.200Z',{})
        for created,updates in [(base+'.350Z',{}),(base+'.100Z',dict(startTimestamp=base+'.401Z')),
                                (utc(self.at+2),{}),(False,{}),(base+'.100Z',dict(startTimestamp=''))]:
            with self.subTest(created=created),self.assertRaises(ValueError):
                check(created,updates)
