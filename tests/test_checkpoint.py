import json
import unittest
from scripts.checkpoint import NAME,REPORTS,inventory,verify


class CheckpointTests(unittest.TestCase):
    def test_source_and_reports_are_bound(self):
        files = {'evidence/'+k:b'example' for k in REPORTS}
        files['implementation.py'] = b'input'
        files[NAME] = json.dumps(inventory(files)).encode()
        verify(dict(reversed(list(files.items()))))
        for change in [{'implementation.py':b'changed'},{'added.py':b'new'},
                       {'evidence/services.json':b'other'},{'evidence/unexpected':b'extra'}]:
            with self.assertRaises(ValueError):
                verify(files|change)
        del files['evidence/mitre.json']
        with self.assertRaises(ValueError):
            verify(files)
