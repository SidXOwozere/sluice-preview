"""Focused checks of the local gates around the independent Codex review."""
import difflib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from p52.owner_experience import request_workflow, work_queue


BASE = 'def label_code(value):\n    if value == "A":\n        return 1\n    return 0\n'
EDIT = 'def label_code(value):\n    return int(value == "A")\n'
FILES = {'labels.py': BASE}


def diff(path, after):
    return ''.join(difflib.unified_diff(
        BASE.splitlines(keepends=True), after.splitlines(keepends=True), 'a/'+path, 'b/'+path))


class CodexComparison(unittest.TestCase):
    def test_review_scope_binds_saved_baseline_without_inventing_coverage(self):
        task = dict(id='A3', title='Reduce branching', files=['labels.py'], why='Measured hotspot',
                    acceptance='Keep output stable.', verify='Run the original tests.', code_review=True)
        meta = {'id': 'fixture', 'format_version': 'standalone-alpha/1'}
        view = {'source': 'original', 'request_workflow': True, 'measured': {'engineering_sha256': 'measurement'}}
        state = {'request': 'Simplify the implementation.', 'owner_view': view}
        view['design_approval'] = {'scope': request_workflow.binding(meta, state)}
        model = {'mode': 'existing', 'source_revision': 'original', 'decision_dashboard': {'tasks': [task]},
                 'local_check': {'available': True, 'result': None}}
        suite = {'command': ['python3', '-m', 'unittest'], 'test_files': ['tests/test_labels.py']}
        health = SimpleNamespace(project_for=lambda _: {'root': '/fixture'}, trusted_tests={'/fixture'},
                                 ai_advice_enabled=True, store=SimpleNamespace(path=lambda _: Path('.')),
                                 measurement=lambda *_: {'local_plan': {'suite': suite}})
        with patch.object(work_queue.engineering_agent, 'available', return_value=True):
            self.assertEqual(work_queue.proposals(health, meta, state, model), [])
            view['local_receipt'] = 'receipt'
            native = dict(status='passed', counts={'passed': 1}, isolation='macOS deny-default sandbox-exec',
                          version='3.14.10', suite_sha256='suite', test_ids_sha256='tests', at_utc='then')
            baseline = dict(native=native, outcomes=[dict(name='test_label', status='passed', location='tests/test_labels.py:7',
                                                          interfaces=[], diagnostic='private output')])
            model['local_check']['result'] = native
            with patch.object(work_queue.local_verification, 'retained', return_value=baseline):
                offer, = work_queue.proposals(health, meta, state, model)
            scoped = offer['scope']['original_baseline']
            self.assertEqual(scoped['receipt_sha256'], 'receipt')
            self.assertEqual(scoped['version'], '3.14.10')
            self.assertEqual(scoped['counts'], {'passed': 1})
            self.assertEqual(scoped['observed_tests'], [{'name': 'test_label', 'status': 'passed',
                                                        'location': 'tests/test_labels.py:7', 'interfaces': []}])

    def test_review_receives_two_independent_proposals_and_local_measurements(self):
        def propose(folder, job, scope, context, *, role, patch_allowed):
            self.assertTrue(patch_allowed)
            if role == 'challenge':
                self.assertEqual([item['role'] for item in context['candidates']], list(work_queue.APPROACHES))
                self.assertEqual(context['files'], FILES)
                self.assertEqual(context['candidates'][0]['measurements']['candidate']['peak'], 0)
                self.assertIn('existing Python implementation file', context['candidates'][1]['objection'])
                return 'review', {'choice': 'minimal-change'}
            self.assertEqual(context, FILES)
            name = 'labels.py' if role == 'minimal-change' else 'outside.py'
            return role, {'patch': diff(name, EDIT)}

        with patch.object(work_queue, 'codex_proposal', side_effect=propose):
            result = work_queue.contest(Path('.'), {}, {}, FILES, True)
        self.assertEqual(result['choice'], 'minimal-change')
        self.assertEqual(result['contest']['challenge']['receipt'], 'review')

    def test_failed_session_cannot_select_or_create_an_offer(self):
        def propose(folder, job, scope, context, *, role, patch_allowed):
            self.assertFalse(patch_allowed)
            self.assertNotEqual(role, 'challenge')
            if role == 'minimal-change':
                raise ValueError('Runner unavailable')
            return role, {'patch': ''}

        with patch.object(work_queue, 'codex_proposal', side_effect=propose):
            result = work_queue.contest(Path('.'), {}, {}, FILES, False)
        self.assertNotIn('choice', result)
        self.assertIsNone(result['contest']['challenge'])
        self.assertEqual(result['contest']['drafts'][0]['error'], 'Runner unavailable')

    def test_rejects_moved_branches_and_changed_consented_digest(self):
        moved = 'def label_code(value):\n    return helper(value)\n\n' + BASE.replace('label_code','helper')
        with self.assertRaisesRegex(ValueError, 'does not lower the peak'):
            work_queue.patch_counts(FILES, diff('labels.py', moved))
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory).resolve(strict=True)
            (folder/'inputs').mkdir()
            selected = dict(offer={'patch_sha256': 'approved'})
            pin = work_queue.record(folder, 'contest', {'result': {'implementation': selected}})
            job = {'permission': {'scope': {'proposal': pin, 'patch_sha256': 'different'}}}
            with patch.object(work_queue.agent_patch, 'execute') as execute:
                with self.assertRaisesRegex(ValueError, 'differs from the reviewed proposal'):
                    work_queue.verify_candidate(folder, job, folder, selected)
                execute.assert_not_called()


class TaskReviewBinding(unittest.TestCase):
    def test_signed_review_survives_queue_rotation_and_new_proposal_requires_review(self):
        meta = {'id': 'fixture'}
        task = {'id': 'A3', 'title': 'Review branch complexity', 'code_review': True}
        model = {'decision_dashboard': {'tasks': [task]}}
        view = {'source': 'original', 'request_workflow': True, 'measured': {'engineering_sha256': 'measurement'}}
        state = {'request': 'Review this application.', 'owner_view': view}
        self.assertEqual(request_workflow.task_reviews(meta, state, model), {})
        view['design_approval'] = {'scope': request_workflow.binding(meta, state)}
        job = dict(kind='code-contest', status='needs-review', result={'choice': 'hold'}, receipt='old-proposal',
                   permission={'scope': dict(task='A3', case='fixture', commit='original',
                                              measurement='measurement', phase='developer')})
        view['work_batches'] = [{'jobs': [job]}]
        first = request_workflow.task_reviews(meta, state, model)['A3']
        self.assertEqual(first['scope']['proposal'], 'old-proposal')
        recorded = {'scope': first['scope'], 'decision': 'defer'}
        view['task_review_decisions'] = {'A3': recorded}
        view['work_batches'] = []
        still_valid = request_workflow.task_reviews(meta, state, model)['A3']
        self.assertEqual(still_valid['decision'], recorded)
        view['work_batches'] = [{'jobs': [dict(job, receipt='new-proposal')]}]
        reopened = request_workflow.task_reviews(meta, state, model)['A3']
        self.assertEqual(reopened['scope']['proposal'], 'new-proposal')
        self.assertIsNone(reopened['decision'])
        self.assertNotEqual(reopened['scope_digest'], first['scope_digest'])

    def test_short_decision_keeps_evidence_and_gates_only_its_candidate(self):
        meta = {'id': 'fixture', 'format_version': 'standalone-alpha/1'}
        task = {'id': 'A2', 'title': 'Review dependencies', 'advisory_review': True,
                'acceptance': 'Record impact.', 'verify': 'Rerun the tests.'}
        model = {'mode': 'existing', 'source_revision': 'original', 'decision_dashboard': {'tasks': [task]},
                 'dependency_details': [{'title': 'Demo', 'detail': 'Locked', 'advisories': []}]}
        view = {'source': 'original', 'request_workflow': True, 'measured': {'engineering_sha256': 'measurement'}}
        state = {'request': 'Review this application.', 'owner_view': view}
        view['design_approval'] = {'scope': request_workflow.binding(meta, state)}
        pin, other_pin = 'a' * 64, 'b' * 64
        proposal_scope = dict(case='fixture', commit='original', measurement='measurement', phase='developer',
                              task='A2', design=request_workflow.digest(view['design_approval']))
        job = dict(id='contested', kind='code-contest', status='needs-review', result={'choice': 'patch'}, receipt=pin,
                   permission={'scope': proposal_scope})
        view['work_batches'] = [{'jobs': [job]}]
        selected = dict(scope=proposal_scope, offer=dict(patch_sha256='patch', paths=[], command=[]), patch='')
        view['candidate_offers'] = {pin: selected, other_pin: selected}
        health = SimpleNamespace(active_work={}, active_agents=set(), project=lambda *_: model, get=lambda _: state,
                                 project_for=lambda _: {'root': '/fixture'},
                                 trusted_tests={'/fixture'}, ai_advice_enabled=True)
        review = request_workflow.task_reviews(meta, state, model)['A2']
        data = dict(revision='reviewed', task='A2', scope_digest=review['scope_digest'], decision='decline',
                    prompt_override=' Evaluate compatibility first. ')

        def save(_directory, before, action, **changes):
            self.assertEqual(action, 'record-task-decision')
            before['owner_view'].update(changes)

        with (patch('p52.owner_experience.service.append_state', side_effect=save),
              patch.object(work_queue, 'retained') as retained,
              patch.object(work_queue.engineering_agent, 'available', return_value=True)):
            with self.assertRaisesRegex(ValueError, 'proposal changed'):
                request_workflow.record_task_decision(health, meta, Path('.'), state, dict(data, scope_digest='stale'))
            retained.assert_not_called()
            request_workflow.record_task_decision(health, meta, Path('.'), state, data)
            retained.assert_called_once_with(Path('.'), 'contest', pin)
            record = view['task_review_decisions']['A2']
            self.assertEqual(record['who'], 'Local operator')
            self.assertEqual(record['scope'], review['scope'])
            self.assertEqual(record['prompt_override'], 'Evaluate compatibility first.')
            self.assertEqual(view['work_batches'], [{'jobs': [job]}])
            offers = work_queue.proposals(health, meta, state, model)
            self.assertEqual([o['scope']['proposal'] for o in offers if o['kind']=='verify-candidate'], [other_pin])
            self.assertEqual(next(o for o in offers if o['kind']=='dependency-review')['default_prompt'],
                             'Evaluate compatibility first.')
            request_workflow.record_task_decision(health, meta, Path('.'), state, dict(data, decision='accept'))
            offers = work_queue.proposals(health, meta, state, model)
            self.assertEqual([o['scope']['proposal'] for o in offers if o['kind']=='verify-candidate'], [pin, other_pin])


if __name__ == '__main__':
    unittest.main()
