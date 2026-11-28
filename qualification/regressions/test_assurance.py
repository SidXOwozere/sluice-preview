"""Required assurance gates and the G3 result oracle."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'app'))
from p52.owner_experience import assurance, verification_strength


class AssuranceTests(unittest.TestCase):
    def test_open_required_gate_holds_existing_pilot_eligibility(self):
        state = {'request':'Adopt this service.', 'owner_view':{'mode':'existing','source':'pin'}}
        model = {'health':{'pilot_eligible':True,'recommendation':'GO for a controlled pilot','rationale':'Native suite passed.'},
                 'decision_dashboard':{'areas':[],'reason':'Native suite passed.','recommendation':'GO for a controlled pilot'}}
        coverage = assurance.project({'purpose':'adopt'},state,model)
        self.assertEqual([gate['id'] for gate in coverage['gates']],['G'+str(n) for n in range(8)])
        self.assertEqual(coverage['gates'][5]['status'],'not applicable')
        self.assertIn('G3',coverage['open'])
        assurance.apply(model,coverage)
        self.assertEqual(model['health']['recommendation'],'HOLD controlled pilot')
        self.assertFalse(model['health']['pilot_eligible'])

    def test_design_requires_only_intent_and_architecture(self):
        state = {'request':'Design an external catalogue.', 'owner_view':{'mode':'greenfield'}}
        coverage = assurance.project({'purpose':'design'},state,{})
        self.assertEqual(coverage['open'],['G0','G1'])
        self.assertEqual(coverage['required'],2)

    def test_verification_strength_requires_same_tests_and_assertion_failure(self):
        passing = dict(status='passed',test_ids_sha256='same',
                       counts=dict(total=2,passed=2,failed=0,errors=0,skipped=0),outcomes=[])
        restored = dict(status='failed',test_ids_sha256='same',
                        counts=dict(total=2,passed=1,failed=1,errors=0,skipped=0),
                        outcomes=[dict(status='failed',name='test_replay',diagnostic='4 != 7')])

        def grade(candidate, baseline=passing):
            return verification_strength.paired_result(dict(checks=[dict(baseline=baseline,candidate=candidate)],receipt='retained'))

        self.assertEqual(grade(restored)['status'],'passed')
        self.assertEqual(grade(passing)['status'],'failed')
        self.assertEqual(grade(dict(restored,test_ids_sha256='different'))['status'],'blocked')
        error = deepcopy(restored)
        error['counts'].update(errors=1)
        self.assertEqual(grade(error)['status'],'blocked')
        self.assertEqual(grade(restored,restored)['status'],'failed')

    def test_static_boundary_rejects_reverse_import_and_partial_coverage(self):
        graph = dict(modules={'src/main.js':{},'tests/main.test.js':{}}, coverage={'code_files':2},
                     edges=[['tests/main.test.js','src/main.js',1]])
        evidence = dict(structure=graph, coverage={})
        self.assertEqual(assurance.boundary_check(evidence,{'revision':'exact'})['status'],'passed')
        graph['edges'].append(['src/main.js','tests/main.test.js',5])
        self.assertEqual(assurance.boundary_check(evidence,{})['violations'],
                         [dict(path='src/main.js',target='tests/main.test.js',line=5)])
        graph['edges'].pop()
        graph['coverage']['code_files'] = 3
        self.assertEqual(assurance.boundary_check(evidence,{})['status'],'blocked')

    def test_handoff_only_allows_an_addition_to_a_selected_test(self):
        scope = dict(files=['tests/unit.test.cjs'])
        proposal = dict(test_file='tests/unit.test.cjs',addition='\n// New regression\n')
        self.assertEqual(verification_strength.test_addition(proposal,scope)['test_file'],proposal['test_file'])
        self.assertIsNone(verification_strength.test_addition(dict(test_file='',addition=''),scope))
        with self.assertRaises(ValueError):
            verification_strength.test_addition(dict(proposal,test_file='calculator.cjs'),scope)
        with self.assertRaises(ValueError):
            verification_strength.test_addition(dict(proposal,addition='no line boundary'),scope)

    def test_g3_retest_preserves_every_original_passing_test(self):
        def reading(*tests):
            return dict(counts=dict(total=len(tests)),outcomes=[dict(name=name,status=status) for name,status in tests])

        original = ('original test','passed')
        new = ('regression','passed')
        before = dict(checks=[dict(baseline=reading(original),candidate=reading(original))])
        compared = dict(checks=[dict(baseline=reading(original,new),candidate=reading(original,('regression','failed')))])
        self.assertEqual(verification_strength.grade_test_addition(before,compared)['status'],'passed')
        compared['checks'][0]['candidate'] = reading(('original test','failed'),new)
        self.assertEqual(verification_strength.grade_test_addition(before,compared)['status'],'blocked')
        compared['checks'][0]['candidate'] = reading(('regression','failed'))
        self.assertEqual(verification_strength.grade_test_addition(before,compared)['status'],'blocked')

    def test_exception_requires_another_reviewer_and_cannot_pass_a_gate(self):
        meta = {'id':'case','purpose':'adopt'}
        view = dict(mode='existing',source='pin',measured={})
        state = dict(request='Adopt service',owner_view=view)
        scope = None
        expires = (datetime.now(timezone.utc).date() + timedelta(days=1)).isoformat()
        pending = assurance.exception_record(dict(operation='request',name='Owner',expires=expires,
            reason='Temporary access gap',safeguard='Keep the pilot paused'),None,scope,'G3')
        with self.assertRaisesRegex(ValueError,'different reviewer'):
            assurance.exception_record(dict(operation='approve',name='OWNER'),pending,scope,'G3')
        approved = assurance.exception_record(dict(operation='approve',name='Architect'),pending,scope,'G3')
        view['assurance_exceptions'] = {'G3':approved}
        coverage = assurance.project(meta,state,{})
        self.assertEqual(coverage['gates'][3]['exception']['status'],'approved')
        self.assertIn('G3', coverage['open'])
        self.assertTrue(coverage['hold'])
        revoked = assurance.exception_record(dict(operation='revoke'),approved,scope,'G3')
        self.assertEqual(revoked['status'],'revoked')

    def test_deployment_review_requires_artifact_deployment_and_rollback_evidence(self):
        checks = [dict(assurance_check=kind,status='passed') for kind in assurance.OPERATOR_CHECKS['G5']]
        self.assertEqual(assurance.operator_checks({'checks':checks},'G5'),checks)
        self.assertEqual(assurance.operator_checks({'checks':checks[:-1]},'G5'),[])
        self.assertEqual(assurance.operator_checks({'checks':checks+[checks[-1]]},'G5'),[])


if __name__ == '__main__':
    unittest.main()
