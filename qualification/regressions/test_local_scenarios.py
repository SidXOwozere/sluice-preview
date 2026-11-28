"""Exercise local CSV mapping, case replay and the hosted staging boundary."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'app'))
from p4.workflow import latest
from p52.owner_experience import engineering_agent
from p52.owner_experience.transport.server import Application


BRIEF = '# Sample archive\nCreate a sample archive. Retain change history for 18 months. Use the existing barcode readers.'
HEADER = 'scenario,initial_state,action,required_outcome'
CSV = ('\ufeffaction,scenario,required_outcome,initial_state\r\n'
       'Two operators claim a sample,claim-07,Exactly one claim succeeds,Sample is in the intake tray\r\n'
       '"Read label, then scan",Read label,"Show ""unclassified""",Unknown barcode\r\n'
       '"Print label\nwith barcode",print a label,Print once,Printer is ready\r\n')


class LocalScenarioTests(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.directory = Path(private.name).resolve()
        self.app = Application(self.directory / 'cases', [])
        self.addCleanup(self.app.close)

    def create(self, text, **fields):
        return self.app.health.create(dict(project='greenfield', objective=BRIEF, supplied_data=text, **fields))

    def test_local_mapping_export_and_reopen(self):
        with patch.object(engineering_agent, 'available', return_value=True), patch.object(engineering_agent, 'collect') as worker:
            case = self.create(CSV, investigate=True)
            worker.assert_not_called()
        plan = case['scenario_plan']
        self.assertEqual(plan['status'], 'Proposed')
        self.assertIn('Retain change history for 18 months.', plan['brief_constraints'])
        self.assertNotIn('# Sample archive', plan['brief_constraints'])
        self.assertNotIn('Create a sample archive.', plan['brief_constraints'])
        retained = next(item for item in plan['constraint_coverage'] if '18 months' in item['text'])
        self.assertEqual((retained['status'], retained['scenario_ids']), ('Separate check', []))
        rows = plan['scenarios']
        self.assertEqual([(s['id'], s['action'], s['required_outcome']) for s in rows], [
            ('claim-07', 'Two operators claim a sample', 'Exactly one claim succeeds'),
            ('Read label', 'Read label, then scan', 'Show "unclassified"'),
            ('print a label', 'Print label\nwith barcode', 'Print once')])
        tasks = {}
        for task in plan['tasks']:
            self.assertTrue(set(task['depends']) <= tasks.keys())
            self.assertNotIn(task['id'], tasks)
            tasks[task['id']] = task
        self.assertIn('controlled clock', tasks[retained['task_id']]['detail'])
        self.assertIn(retained['task_id'], plan['tasks'][-1]['depends'])
        decisions = {row['id']: row for row in plan['decisions']}
        checks = {row['id']: row for row in plan['checks']}
        for item in rows:
            self.assertEqual(tasks[item['task_id']]['scenario_ids'], [item['id']])
            decision = decisions[item['decision_id']]
            self.assertEqual(decision['scenario_id'], item['id'])
            check = checks[item['check_id']]
            self.assertEqual((check['status'], check['scenario_id'], check['task_id']),
                             ('Planned', item['id'], item['task_id']))
            self.assertEqual((check['initial_state'], check['action'], check['expected']),
                             (item['initial_state'], item['action'], item['required_outcome']))
            for field in ('initial_state', 'action', 'required_outcome'):
                self.assertIn(item[field], decision['detail'])
        self.assertIn('barrier', checks[rows[0]['check_id']]['method'])
        self.assertNotEqual(tasks[rows[0]['task_id']]['depends'], tasks[rows[1]['task_id']]['depends'])
        self.assertIn('Transactional state', case['architecture']['mermaid'])
        self.assertNotIn('Identity check', case['architecture']['mermaid'])
        self.assertGreaterEqual(len(plan['options']), 2)
        self.assertIn(plan['recommendation']['title'], [option['title'] for option in plan['options']])
        self.assertEqual(plan['source_sha256'], hashlib.sha256(CSV.encode()).hexdigest())
        folder = self.app.store.path(case['id'])
        state = latest(folder / 'journal')
        self.assertEqual(len(state['contract']['requirements']), 4)
        self.assertEqual(state['owner_view']['supplied_data'], '')
        self.assertEqual((folder / 'inputs/scenarios.csv').read_bytes(), CSV.encode())
        self.assertEqual(self.app.health.get(case['id'])['scenario_plan'], plan)
        evidence = self.app.health.engineering_evidence(case['id'])
        self.assertEqual(evidence['scenario_csv'], CSV)
        self.assertEqual(evidence['scenario_plan'], plan)
        self.assertEqual(evidence['architecture'], case['architecture'])
        (folder / 'inputs/scenarios.csv').write_text(CSV + 'x')
        with self.assertRaisesRegex(ValueError, 'retained scenario CSV'):
            self.app.health.engineering_evidence(case['id'])

    def test_malformed_csv_fails_before_case_or_worker_creation(self):
        self.app.health.ai_advice_enabled = True
        with patch.object(engineering_agent, 'available', return_value=True), patch.object(engineering_agent, 'collect') as worker:
            for text, error in [
                ('example,thing\n1,two', 'four columns'), (HEADER, 'at least one'),
                (HEADER + '\nA,a,b,', 'four nonempty'), (HEADER + '\nA,a,b,c,d', 'four nonempty'),
                (HEADER + '\nA,a,b,c\na,d,e,f', 'repeats the scenario identifier'),
                (HEADER + '\nA,"a,b,c', 'invalid quoting'),
                (HEADER.replace('action', 'scenario'), 'four columns'),
            ]:
                with self.subTest(text=text), self.assertRaisesRegex(ValueError, error):
                    self.create(text, supplied_data_format='scenario-csv', investigate=True)
            self.assertEqual(self.app.store.list(), [])
            worker.assert_not_called()

    def test_explicitly_shared_notes_keep_csv_out_of_hosted_working_set(self):
        self.app.health.ai_advice_enabled = True
        with (patch.object(engineering_agent, 'available', return_value=True),
              patch('p52.owner_experience.service.threading.Thread') as thread):
            case = self.create(CSV, supplied_data_format='scenario-csv', investigation_notes='Consult the public operator guide.', investigate=True)
            thread.return_value.start.assert_called_once()
        folder = self.app.store.path(case['id'])
        def capture_inputs(root, revision):
            self.assertEqual((root / 'BRIEF.txt').read_text(), BRIEF)
            self.assertEqual((root / 'supplied-data.txt').read_text(), 'Consult the public operator guide.')
            self.assertEqual(json.loads((root / 'measurements.json').read_text())['receipts'], [])
            self.assertEqual(sorted(p.name for p in root.rglob('*') if p.is_file()),
                             ['BRIEF.txt', 'measurements.json', 'supplied-data.txt'])
            self.assertNotIn('Unknown barcode', ''.join(p.read_text() for p in root.rglob('*') if p.is_file()))
            return dict(status='withheld', exit_status=1)
        # Use the actual staged subject and measurement producer. Stop before invoking a provider.
        with (patch.object(engineering_agent, 'transfer_scan', side_effect=capture_inputs) as scanner,
              patch.object(engineering_agent, 'run_cli') as cli):
            engineering_agent.collect(self.app.health, case['id'])
            scanner.assert_called_once()
            cli.assert_not_called()
        self.assertIn('text transfer scan', engineering_agent.retained(folder, latest(folder / 'journal'))['message'])

    def test_free_form_without_csv_preserves_legacy_intake(self):
        legacy = 'Illustrative notes, including commas.\nObserve the amber indicator.'
        case = self.create(legacy)
        state = latest(self.app.store.path(case['id']) / 'journal')
        self.assertNotIn('scenario_plan', case)
        self.assertEqual(state['owner_view']['supplied_data'], legacy)
        self.assertNotIn('scenario_plan', self.app.health.engineering_evidence(case['id']))
        shared_table = 'scenario,action,notes\na,scan,single scan'
        notes_only = self.create('', investigation_notes=shared_table)
        self.assertNotIn('scenario_plan', notes_only)
        notes_view = latest(self.app.store.path(notes_only['id']) / 'journal')['owner_view']
        self.assertEqual(notes_view['supplied_data'], shared_table)

    def test_stateless_pipeline_has_no_proposed_storage_or_identity_dependency(self):
        source = HEADER + '\nframe.1,Two raw frames,Combine RGB channels,Display the composite image'
        first = self.create(source)
        second = self.create(source.replace('Display the composite image', 'Display a colour histogram'))
        self.assertNotEqual(first['source_revision'], second['source_revision'])
        self.assertNotIn('Transactional state', first['architecture']['mermaid'])
        self.assertNotIn('Identity check', first['architecture']['mermaid'])
        self.assertEqual(second['scenario_plan']['checks'][0]['expected'], 'Display a colour histogram')
        self.assertNotIn('Display the composite image', json.dumps(second['scenario_plan']))


if __name__ == '__main__':
    unittest.main()
