"""Commit history follows the saved case evidence, including later test receipts."""
from copy import deepcopy
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'app'))
from p4.contracts import digest
from p4.workflow import latest, save
from p52.owner_experience.commit_monitor import CommitMonitor, reading
from p52.store import Store


class CommitHistoryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        source = root/'fixture'
        (source/'.git').mkdir(parents=True)
        self.store = Store(root/'cases')
        project = Mock(side_effect=lambda meta,state: state['model'])
        self.monitor = CommitMonitor(SimpleNamespace(store=self.store,project=project,
                                                   review_source=lambda meta,state: source))
        self.initial = self.make_case('a',commit_watch=dict(enabled=True,tip='c'*40))
        self.intermediate = self.make_case('b',commit_series=self.initial)
        self.make_case('c',commit_series=self.initial)

    def make_case(self, symbol, **extra):
        meta = self.store.create(dict(has_report=True,format_version='standalone-alpha/1',**extra))
        folder = self.store.path(meta['id'])/'journal'
        folder.mkdir()
        area = dict(name='Reliability',state='unknown',color='Grey')
        model = dict(source_revision=symbol*40,decision_dashboard={'areas':[area]})
        save(folder,dict(revision=0,owner_view={'scope':'committed source'},model=model),'source-measurement')
        self.store.update(meta['id'],commit_reading=reading(model))
        return meta['id']

    def test_intermediate_revision_reflects_newly_saved_test_results(self):
        def reliability():
            timeline = self.monitor.status(self.initial)
            row = next(row for row in timeline['rows'] if row['id']==self.intermediate)
            return row['areas'][0]

        self.assertEqual(reliability()['state'],'unknown')
        folder = self.store.path(self.intermediate)/'journal'
        tick = folder.stat()
        original = latest(folder)
        revised = deepcopy(original)
        revised['model']['decision_dashboard']['areas'][0].update(state='passed',color='Green')
        save(folder,revised,'record-test-result',digest(original))
        os.utime(folder, ns=(tick.st_atime_ns,tick.st_mtime_ns))
        self.assertEqual(reliability(),dict(name='Reliability',state='passed',color='Green'))

    def test_saved_history_remains_visible_without_original_checkout(self):
        self.monitor.health.review_source = Mock(side_effect=ValueError('Moved source'))
        timeline = self.monitor.status(self.initial)
        self.assertTrue(timeline['eligible'])
        self.assertFalse(timeline['can_follow'])
        self.assertEqual(timeline['status'],'blocked')
        self.assertEqual([row['commit'][0] for row in timeline['rows']],['a','b','c'])


if __name__ == '__main__':
    unittest.main()
