"""The report path may describe a past exercise but cannot start one or modify a case."""
import json
import unittest

from cyberengine.mitre import CATALOG, MAPPED, ACTIVE
from cyberengine.store import now, txn
from scripts.layer import extract
from tests import test_service as base


class Mapping(unittest.TestCase):
    setUpClass = classmethod(base.Platform.setUpClass.__func__)
    tearDownClass = classmethod(base.Platform.tearDownClass.__func__)
    setUp = base.Platform.setUp
    token = base.Platform.token
    request = base.Platform.request
    emit = base.Platform.emit
    cases = base.Platform.cases

    def sample(self):
        e = base.ev('artex_signal', 'gateway')
        self.emit(e)
        return dict(origin='navigator',release='20.2',asset='app',start=e['at']-60,end=e['at'],
                    expected=[dict(technique='T1595',evidence=e['uid'])])

    def compare(self,body,status=200,**kw):
        return self.request('reviewer','exercise-comparison',body,code=status,**kw)

    def test_catalog(self):
        result = self.request('analyst','mitre-coverage')
        self.assertEqual(result['artex_id'],'S9069')
        self.assertEqual(len(MAPPED),32)
        self.assertEqual(len(CATALOG['candidates']),55)
        self.assertEqual(len(ACTIVE),706)
        self.assertEqual(result['domains']['ics']['mapped'],12)
        self.assertEqual(result['domains']['mobile']['mapped'],7)
        self.assertIn('unassessed',result.values())
        self.assertNotIn('enterprise_ids',result)

    def test_tenant_denial(self):
        body = self.sample()
        self.compare(body,422,t='summit')
        self.compare(body,403,t='summit',token=self.token('reviewer'))
        self.request('analyst','exercise-comparison',body,403)
        self.request('gateway','mitre-coverage',code=403)
        self.request('runtime','events',dict(events=[base.ev('artex_signal','wrong')]),403)
        self.assertEqual(self.request('analyst','mitre-coverage',t='summit')['artex_signals_7d'],0)
        self.assertEqual(self.request('analyst','mitre-coverage')['artex_signals_7d'],1)

    def test_link_and_gap(self):
        body = self.sample()
        body['expected'].extend([dict(technique='T1059'),dict(technique='T1003')])
        before = self.cases()
        res = self.compare(body)
        self.assertEqual(res['results'],dict(T1595='linked',T1059='no_link',T1003='unmapped'))
        self.assertEqual(res['effectiveness'],'unassessed')
        self.assertEqual(before,self.cases())
        self.assertNotIn('harbor',json.dumps(res))
        self.assertNotIn(body['expected'][0]['evidence'],json.dumps(res))
        self.assertEqual(len(extract(json.dumps(res['navigator']))),3)
        self.assertFalse(self.request('analyst','readiness')['production_ready'])

    def test_mismatches(self):
        x = self.sample()
        for change in [dict(asset='db'),dict(start=x['end']+1),dict(end=x['end']-1),
                       dict(release='19.0'),dict(origin='untrusted'),dict(start=0),
                       dict(expected=x['expected']*2),dict(expected=[]),
                       dict(expected=[dict(technique='T9999')]),dict(target='example.invalid'),
                       dict(expected=[x['expected'][0]|dict(technique='T1059')])]:
            self.compare(x|change,422)
        self.compare(x|dict(asset='absent'),403)

    def test_cannot_link_closed_or_false_positive_case(self):
        x = self.sample()
        case, = self.cases()
        for role,action in [('analyst','ack'),('reviewer','false_positive')]:
            self.request(role,'decision',dict(case=case['id'],action=action,basis='approved_change',
                                            evidence=x['expected'][0]['evidence']))
        self.compare(x,422)

    def test_bad_integrity(self):
        x = self.sample()
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE event SET hash='invalid'")
        self.compare(x,503)

    def test_layer_minimization(self):
        layer = self.request('owner','mitre-coverage')['navigator']
        layer['links'] = [{'url':'https://example.invalid/'}]
        layer['techniques'][0]['enabled'] = False
        safe = extract(json.dumps(layer))
        self.assertEqual(len(safe),31)
        self.assertTrue(all(set(row)=={'technique'} for row in safe))
        for change in [dict(domain='mobile-attack'),dict(customDataURL='https://example.invalid/'),
                       dict(techniques=[]),dict(techniques=[dict(techniqueID='T9999')])]:
            with self.assertRaises(ValueError):
                extract(json.dumps(layer|change))
        for bad in [b'x'*1048577,b'{"a":1,"a":2}']:
            with self.assertRaises(ValueError):
                extract(bad)
