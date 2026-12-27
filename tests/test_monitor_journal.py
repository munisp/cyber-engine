"""Independent poll continuity, scope and offline freshness checks."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from scripts.monitor_journal import record, review


class MonitorJournal(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.path = self.folder/'health.db'
        self.scope = self.folder, 'harbor', 'gateway'
        clock = patch('scripts.monitor_journal.now', return_value=1000)
        self.clock = clock.start()
        self.addCleanup(clock.stop)
        self.pin = record(*self.scope, 'healthy')['pin']

    def test_freshness_boundary_and_stopped_poller(self):
        before = self.path.read_bytes()
        self.clock.return_value += 30
        self.assertEqual(review(*self.scope,self.pin,30)['last_observation'],'healthy')
        self.clock.return_value += 1
        result = review(*self.scope,self.pin,30)
        self.assertEqual((result['monitor'],result['last_observation']),('stale','unknown'))
        self.assertEqual(self.path.read_bytes(),before)

    def test_resumed_steady_state_preserves_gap_without_duplicate_alerts(self):
        pin = self.pin
        for at in (1005,1100,1100,1105):
            self.clock.return_value = at
            row = record(*self.scope,'healthy',expected=pin)
            self.assertFalse(row['changed'])
            self.assertNotEqual(pin,row['pin'])
            pin = row['pin']
        self.assertEqual(review(*self.scope,pin,30), dict(
            monitor='current',last_observation='healthy',polls=5,transitions=1,
            max_gap_seconds=95,previous_gap=True,age_seconds=0))
        with closing(sqlite3.connect(self.path)) as db:
            for table in ('journal','pulse'):
                self.assertEqual(db.execute('SELECT count(*) FROM '+table).fetchone(),(1,))

    def test_active_monitor_and_unavailable_service_are_distinct(self):
        for state in ('alarm','maintenance','unavailable'):
            self.clock.return_value += 5
            self.pin = record(*self.scope,state,expected=self.pin)['pin']
            row = review(*self.scope,self.pin,5)
            self.assertEqual((row['monitor'],row['last_observation'],row['previous_gap']),
                             ('current',state,False))

    def test_history_and_summary_edits_block_review_and_append(self):
        for state in ('alarm','healthy'):
            self.pin = record(*self.scope,state,expected=self.pin)['pin']
        original = self.path.read_bytes()
        for edit in ("UPDATE journal SET state='maintenance' WHERE seq=2",
                     "UPDATE journal SET tenant='summit' WHERE seq=1",
                     "UPDATE journal SET source='inventory' WHERE seq=3",
                     'DELETE FROM journal WHERE seq=2','DELETE FROM journal WHERE seq=3',
                     'UPDATE journal SET at=999 WHERE seq=1','UPDATE pulse SET polls=4',
                     'UPDATE pulse SET max_gap=100','UPDATE pulse SET last_poll=1001',
                     'UPDATE pulse SET previous=epoch','DELETE FROM pulse',
                     'INSERT INTO pulse SELECT * FROM pulse'):
            with self.subTest(edit=edit):
                self.path.write_bytes(original)
                with closing(sqlite3.connect(self.path)) as db:
                    db.execute(edit)
                    db.commit()
                altered = self.path.read_bytes()
                with self.assertRaises((ValueError,PermissionError)):
                    review(*self.scope,self.pin,10)
                with self.assertRaises((ValueError,PermissionError)):
                    record(*self.scope,'healthy',expected=self.pin)
                self.assertEqual(altered,self.path.read_bytes())

    def test_old_snapshot_rejected_with_latest_pin(self):
        original = self.path.read_bytes()
        new = record(*self.scope,'healthy',expected=self.pin)['pin']
        self.path.write_bytes(original)
        with self.assertRaises(ValueError):
            review(*self.scope,new,10)
        with self.assertRaises(ValueError):
            record(*self.scope,'alarm',expected=new)

    def test_missing_database_cannot_be_recreated_by_resume_or_review(self):
        self.path.unlink()
        with self.assertRaises(sqlite3.Error):
            review(*self.scope,self.pin,10)
        with self.assertRaises(sqlite3.Error):
            record(*self.scope,'healthy',expected=self.pin)
        self.assertFalse(self.path.exists())
        self.assertNotEqual(record(*self.scope,'healthy')['pin'],self.pin)

    def test_private_paths_and_scope(self):
        for scope in [(self.folder,'summit','gateway'),(self.folder,'harbor','inventory')]:
            with self.assertRaises(PermissionError):
                review(*scope,self.pin,30)
        self.path.chmod(0o644)
        with self.assertRaises(PermissionError):
            review(*self.scope,self.pin,30)
        self.path.chmod(0o600)
        other = self.folder/'other'
        self.path.rename(other)
        self.path.symlink_to(other)
        with self.assertRaises(PermissionError):
            review(*self.scope,self.pin,30)
        self.path.unlink()
        self.path.hardlink_to(other)
        with self.assertRaises(PermissionError):
            record(*self.scope,'healthy',expected=self.pin)

    def test_clock_rollback_and_invalid_budget_fail_closed(self):
        for budget in (True,0,1.0,3601):
            with self.assertRaises(ValueError):
                review(*self.scope,self.pin,budget)
        self.clock.return_value = 999
        with self.assertRaises(ValueError):
            review(*self.scope,self.pin,10)
        with self.assertRaises(ValueError):
            record(*self.scope,'alarm',expected=self.pin)

    def test_two_writers_cannot_advance_the_same_pin(self):
        def write(state):
            try:
                return record(*self.scope,state,expected=self.pin)
            except ValueError:
                return None
        with ThreadPoolExecutor(2) as pool:
            winner, = filter(None,pool.map(write,['healthy','alarm']))
        self.assertEqual(review(*self.scope,winner['pin'],30)['polls'],2)

    def test_unpinned_reopen_and_untrusted_pins_refused(self):
        with self.assertRaises(PermissionError):
            record(*self.scope,'healthy')
        for pin in ('','f'*63,'a'*64,False):
            with self.assertRaises(ValueError):
                record(*self.scope,'healthy',expected=pin)
        self.assertEqual(review(*self.scope,self.pin,30)['polls'],1)
