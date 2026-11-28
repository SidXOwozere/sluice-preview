"""Case-bound local unittest execution, independent of the hosted investigator."""
from contextlib import nullcontext
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'app'))
from p4.contracts import digest
from p4.workflow import latest, receipts
from p52 import sources
from p52.owner_experience import agent_patch, engineering_agent, local_verification, native_sandbox
from p52.owner_experience.transport.server import Application


class LocalVerificationTests(unittest.TestCase):
    run_nested_sandbox = False

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='aa-qualification-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.project = self.root/'temperature'
        (self.project/'tests').mkdir(parents=True)
        (self.project/'convert.py').write_text('def scaled(value):\n    return value * 2\n')
        (self.project/'tests/test_convert.py').write_text(
            'import unittest\nfrom convert import scaled\nclass Scale(unittest.TestCase):\n'
            '    def test_zero(self):\n        self.assertEqual(scaled(0), 0)\n'
            '    def test_negative_input(self):\n        self.assertEqual(scaled(-2), 0)\n')
        self.api = self.open(trusted=True)

    def open(self, trusted):
        if hasattr(self,'app'):
            self.app.close()
        app = Application(self.root/'cases',[self.project],trusted_tests=[self.project] if trusted else [])
        self.app = app
        self.addCleanup(app.close)
        return app.health

    def create(self):
        with patch.object(engineering_agent, 'collect') as hosted:
            case = self.api.create(dict(project='temperature',objective='Check how the scale handles negative input.',
                                        assessment_type='functional', investigate=True))
            hosted.assert_not_called()
        self.assertIsNone(case['local_check']['result'])
        return case

    @staticmethod
    def approval(case):
        return dict(revision=case['revision'],scope_digest=case['local_check']['scope_digest'],approved=True)

    def runner_fixture(self, *, skipped=False):
        """Use the real nested sandbox only when the suite is launched from the host."""
        if self.run_nested_sandbox:
            return nullcontext()
        status = "skipped 'no device'" if skipped else 'FAIL'
        output = (
            f'test_negative_input (test_convert.Scale.test_negative_input) ... {status}\n'
            'test_zero (test_convert.Scale.test_zero) ... ok\n'
        )
        if not skipped:
            output += (
                '\n' + '=' * 70 + '\n'
                'FAIL: test_negative_input (test_convert.Scale.test_negative_input)\n'
                + '-' * 70 + '\n'
                'Traceback (most recent call last):\n'
                '  File "{test_file}", line 7, in test_negative_input\n'
                '    self.assertEqual(scaled(-2), 0)\n'
                'AssertionError: -4 != 0\n'
            )
        output += '\n' + '-' * 70 + '\nRan 2 tests in 0.001s\n\n'
        output += 'OK (skipped=1)\n' if skipped else 'FAILED (failures=1)\n'

        def observed_process(work, command, *, capture_output=False, **_limits):
            if not capture_output:
                return dict(exit_code=0, termination=None, output=sys.version.split()[0])
            test_file = work/'source/tests/test_convert.py'
            self.assertEqual(test_file.read_bytes(), (self.project/'tests/test_convert.py').read_bytes())
            captured = output.format(test_file=test_file)
            return dict(command=command, exit_code=0 if skipped else 1, termination=None,
                        output=captured, output_sha256=agent_patch.hash_bytes(captured.encode()),
                        _captured_output=captured)

        return patch.object(agent_patch, 'run', side_effect=observed_process)

    def test_scope_trust_and_source_checks_precede_execution(self):
        case = self.create()
        ident = case['id']
        approved = self.approval(case)
        journal = self.api.store.path(ident)/'journal'
        baseline = list(receipts(journal))
        with patch.object(agent_patch,'run_suite') as runner:
            for altered in [dict(revision='old'),dict(scope_digest='other'),dict(approved=False),dict(extra=True)]:
                with self.assertRaises(ValueError):
                    self.api.action(ident,'run-local',{**approved, **altered})
            untrusted = self.open(trusted=False)
            self.assertFalse(untrusted.get(ident)['local_check']['available'])
            with self.assertRaisesRegex(ValueError,'operator-trusted'):
                untrusted.action(ident,'run-local',approved)
            self.api = self.open(trusted=True)
            (self.project/'convert.py').write_text('def scaled(value):\n    return 0\n')
            with self.assertRaisesRegex(ValueError,'source changed'):
                self.api.action(ident,'run-local',approved)
            runner.assert_not_called()
        self.assertEqual(list(receipts(journal)),baseline)

    def test_results_reopen_and_nested_receipt_integrity(self):
        case = self.create()
        folder = self.api.store.path(case['id'])
        before = (self.project/'convert.py').read_bytes()
        with self.runner_fixture():
            report = self.api.action(case['id'],'run-local',self.approval(case))
        result = report['local_check']['result']
        self.assertEqual(result['status'],'failed',result['summary'])
        task = next(task for task in report['decision_dashboard']['tasks'] if task['id'] == 'LOCAL')
        self.assertEqual(task['status'],'Failed')
        self.assertEqual(result['counts'],dict(total=2, passed=1, failed=1, errors=0, skipped=0))
        fail = result['outcomes'][0]
        self.assertEqual(fail['name'],'test_convert.Scale.test_negative_input')
        self.assertIn('-4 != 0',fail['diagnostic'])
        self.assertEqual(fail['trace'][-1],dict(path='tests/test_convert.py',line=7))
        self.assertEqual(fail['interfaces'],[dict(path='convert.py',line=1,symbol='scaled')])
        self.assertIn('negative input',report['decision_dashboard']['recommendation'])
        self.assertFalse(report['local_check']['available'])
        names = [r['action'] for r in receipts(folder/'journal')]
        self.assertEqual(names[-2:],['authorise-local-verification','local-verification-result'])
        reopened = self.open(trusted=False)
        self.assertEqual(reopened.get(case['id'])['local_check']['result'],result)
        exported = reopened.engineering_evidence(case['id'])
        self.assertEqual(digest(exported['local_execution']),exported['local_receipt_sha256'])
        self.assertFalse(exported['agent_permission'])
        state = latest(folder/'journal')['owner_view']
        self.assertNotIn('authorisation',state)
        self.assertNotIn('native_permission',state)
        self.assertEqual((self.project/'convert.py').read_bytes(),before)
        with self.assertRaises(ValueError):
            reopened.action(case['id'],'run-local',self.approval(report))
        (folder/result['receipt']).write_text('{}')
        with self.assertRaisesRegex(ValueError,'differs'):
            reopened.engineering_evidence(case['id'])

    def test_python_result_cannot_fill_an_npm_unit_gate(self):
        baseline = dict(status='passed',checks=[dict(id='unit',status='passed',passed=20)])
        local = dict(native=dict(status='failed',summary='one error',counts=dict(total=1,passed=0,errors=1,failed=0)))
        merged = local_verification.health_native(dict(scope={'package.json':'pin'}),baseline,local)
        self.assertEqual(merged['checks'][0],baseline['checks'][0])
        self.assertEqual([c['id'] for c in merged['checks']],['unit','python-original'])
        self.assertEqual(merged['checks'][1]['errors'],1)
        self.assertEqual(len(baseline['checks']),1)
        self.assertIs(local_verification.health_native(dict(scope={}),baseline,local),baseline)

    def test_nested_discovery_does_not_require_packages_above_its_root(self):
        body = b'import unittest\nclass Example(unittest.TestCase):\n    def test_check(self): pass\n'
        modules = {'qa/unit/test_first.py': body, 'qa/unit/test_second.py': body}
        selected = agent_patch._suite(modules)
        self.assertEqual(selected['command'][-3], 'qa/unit')
        self.assertEqual(selected['test_files'], sorted(modules))
        with self.assertRaises(ValueError):
            agent_patch._suite({**modules, 'elsewhere/test_third.py': body})

    def test_search_only_traversal_keeps_no_follow_checks(self):
        link = self.root/'linked'
        link.symlink_to(self.project, target_is_directory=True)
        with self.assertRaises(OSError):
            sources.directory_fd(link, ('tests',))
        with self.assertRaises(OSError):
            native_sandbox.read_regular(link/'tests/test_convert.py', 4096)
        fd = sources.directory_fd(self.project, ('tests',))
        try:
            self.assertEqual(os.listdir(fd), ['test_convert.py'])
        finally:
            os.close(fd)

    def test_missing_source_and_historical_reopen_hide_execution(self):
        case = self.create()
        ident = case['id']
        self.project.rename(self.project.with_name('moved'))
        self.assertFalse(self.api.get(ident)['local_check']['available'])
        self.project.with_name('moved').rename(self.project)
        self.api.store.update(ident, format_version='previous')
        old = self.api.get(ident)
        self.assertTrue(old['read_only'])
        self.assertFalse(old['local_check']['available'])
        with self.assertRaisesRegex(ValueError,'read-only'):
            self.api.action(ident,'run-local',self.approval(old))

    def test_unsupported_or_skipped_tests_leave_a_coverage_gap(self):
        path = self.project/'tests/test_convert.py'
        original = path.read_text()
        path.write_text('def test_external():\n    assert 1\n')
        unsupported = self.api.create(dict(project='temperature',objective='Check the temperature scale.'))
        self.assertFalse(unsupported.get('local_check'))
        self.assertIn('local_limit',self.api.engineering_evidence(unsupported['id'])['measurement'])
        path.write_text(original.replace('    def test_negative_input', "    @unittest.skip('no device')\n    def test_negative_input"))
        case = self.create()
        with self.runner_fixture(skipped=True):
            result = self.api.action(case['id'],'run-local',self.approval(case))
        self.assertEqual(result['local_check']['result']['status'],'incomplete')
        self.assertEqual(result['local_check']['result']['counts']['skipped'],1)
        self.assertIn('skipped',result['decision_dashboard']['reason'])


if __name__ == '__main__':
    if '--native-sandbox' in sys.argv:
        sys.argv.remove('--native-sandbox')
        LocalVerificationTests.run_nested_sandbox = True
    unittest.main()
