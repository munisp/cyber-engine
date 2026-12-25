import unittest,json
from pathlib import Path
if __package__:
    from .defense import analyze,render,PAIRS,SIGNAL
else:
    from defense import analyze,render,PAIRS,SIGNAL
TENANT='harbor-demo'
STOP='2026-12-20T10:00:00Z'
sample=[json.loads(l) for l in Path(__file__).with_name('examples').joinpath('clinic.ndjson').read_text().splitlines()]
def run(es):
    return analyze(map(json.dumps,es),TENANT,STOP)
class DefenseTests(unittest.TestCase):
    def test_pilot(self):
        r=run(sample)
        self.assertEqual([c['priority'] for c in r['cases']],['P1']*3+['P2']*2)
        self.assertEqual(r['absent'],['network'])
    def test_every_pair(self):
        for a,b,k,window,title,*_ in PAIRS:
            def make(kind,n,m):
                return dict(sample[1],id=str(n),kind=kind,source=SIGNAL[kind][0],at=f'2026-12-20T08:{m:02d}:00Z')
            one=make(a,1,0)
            self.assertEqual(run([one,make(b,2,window)])['cases'][0]['title'],title)
            for other in [make(b,2,0),make(b,2,window+1),dict(make(b,2,5),**{k:'other'})]:
                self.assertEqual([c['priority'] for c in run([one,other])['cases']],['P2','P2'])
    def test_tenant(self):
        with self.assertRaises(ValueError): run([sample[1],dict(sample[2],tenant='foreign')])
    def test_dedup(self):
        self.assertEqual(run(sample+sample),run(sample))
    def test_conflict(self):
        with self.assertRaises(ValueError): run([sample[1],dict(sample[1],asset='other')])
    def test_order(self):
        self.assertEqual(run(sample),run(sample[::-1]))
    def test_ambiguous(self):
        with self.assertRaises(ValueError): analyze(['{"id":"a",'+json.dumps(sample[1])[1:]],TENANT,STOP)
    def test_redaction_boundary(self):
        for change in [dict(raw='secret'),dict(principal=None),dict(asset='<b>'),dict(source='gateway'),dict(kind='bogus')]:
            with self.assertRaises(ValueError):run([dict(sample[1],**change)])
    def test_times(self):
        for t in ['2027-01-01T00:00:00Z','today','2026-02-30T00:00:00Z']:
            with self.assertRaises(ValueError):run([dict(sample[1],at=t)])
    def test_patch_is_context(self):
        self.assertEqual(run([sample[7]])['cases'],[])
        self.assertEqual(run(sample)['cases'],run(sample[:7]+sample[8:])['cases'])
    def test_render(self):
        self.assertNotIn('%%REPORT%%',render(run([])))
        self.assertNotIn('</script><img',render({'a':'</script><img'}))
    def test_no_signals(self):
        self.assertEqual(len(run([])['absent']),8)
    def test_reversed_time(self):
        r=run([sample[1],dict(sample[2],at='2026-12-20T08:00:00Z')])
        self.assertTrue(all(c['priority']=='P2' for c in r['cases']))
    def test_latest_event(self):
        r=run([sample[1],dict(sample[1],at='2026-12-20T08:23:00Z',id='new'),sample[2]])
        self.assertEqual(r['cases'][0]['events'][0]['id'],'new')
        self.assertEqual(r['cases'][1]['events'][0]['id'],'e02')
if __name__=='__main__':unittest.main()
