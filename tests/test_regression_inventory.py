import unittest

from scripts.regression_inventory import verify_results


class RegressionEvidence(unittest.TestCase):
    def setUp(self):
        self.files={'tests/test_sample.py':b"""raise RuntimeError('never import a candidate')
class A:
    def test_scope(self): pass
class B:
    def test_scope(self): pass
"""}
        self.rows=[f'test_scope (tests.test_sample.{cls}.test_scope) ... ok' for cls in 'AB']

    def check(self,rows):
        text='\n'.join([*rows,'','-'*70,f'Ran {len(rows)} tests in 0.004s','','OK',''])
        verify_results(self.files|{'evidence/regression.txt':text.encode()})

    def test_matches_qualified_names_without_import(self):
        self.check(self.rows[::-1])

    def test_duplicates_omissions_and_renames_fail(self):
        a,b=self.rows
        for rows in ([a,a],[a],[a,b,b],[a,b.replace('sample','unknown')],
                     [a,b.replace('scope','other',1)],[a,b.replace('ok','skipped')]):
            with self.subTest(rows=rows),self.assertRaises(ValueError):
                self.check(rows)

    def test_new_or_shadowed_test_invalidates_old_record(self):
        original=self.files['tests/test_sample.py']
        for name in ('test_scope','test_tail'):
            with self.subTest(name=name),self.assertRaises(ValueError):
                self.files['tests/test_sample.py']=original+f'    def {name}(self): pass\n'.encode()
                self.check(self.rows)
