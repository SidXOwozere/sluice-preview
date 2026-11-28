"""Only a reconciled, empty npm inventory can skip the advisory scanner."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'app'))
from p52.owner_experience import checks, offline_osv


def inputs(manifest, lock, name='package-lock.json'):
    return {'package.json': json.dumps(manifest), name: json.dumps(lock)}


class EmptyNpmInventory(unittest.TestCase):
    def test_empty_npm_locks_need_no_scanner_or_snapshot(self):
        for name in ('package-lock.json', 'npm-shrinkwrap.json'):
            for version in (2, 3):
                with self.subTest(name=name, version=version):
                    files = inputs({'name': 'sample'}, {'lockfileVersion': version, 'packages': {'': {}}}, name)
                    receipt = checks.receipt('OSV-Scanner', 'revision', files, [], [])
                    with patch.dict(offline_osv.os.environ, {offline_osv.CONFIG_ENV: '/nonexistent-profile'}), \
                            patch.object(offline_osv, 'execute') as execute:
                        result, message = offline_osv.scan(files, receipt, None)
                    execute.assert_not_called()
                    self.assertEqual(result['status'], 'not applicable')
                    self.assertTrue(result['empty_dependency_inventory'])
                    self.assertIn('No dependencies to scan', message)
                    self.assertEqual(receipt['command'], [])
                    row = receipt['configuration']['coverage'][0]
                    self.assertEqual((row['status'], row['packages_scanned']), ('no dependencies', 0))
                    self.assertEqual(row['sha256'], receipt['scope'][name])

    def test_empty_extraction_does_not_prove_empty_dependencies(self):
        clean = {'lockfileVersion': 3, 'packages': {'': {}}}
        cases = [
            inputs({'devDependencies': {'fixture': '1.0.0'}}, clean),
            inputs({'workspaces': ['packages/*']}, clean),
            inputs({'packageManager': 'pnpm@10.0.0'}, clean),
            inputs({}, dict(clean, packages={'': {}, 'node_modules/fixture': {'link': True}})),
            inputs({}, dict(clean, packages={'': {}, 'node_modules/fixture': {}})),
            inputs({}, dict(clean, packages={})),
            inputs({}, dict(clean, dependencies={'fixture': {}})),
            {'package-lock.json': json.dumps(clean)},
        ]
        for files in cases:
            with self.subTest(files=files):
                receipt = checks.receipt('OSV-Scanner', 'revision', files, [], [])
                with patch.dict(offline_osv.os.environ, {offline_osv.CONFIG_ENV: '/nonexistent-profile'}), \
                        patch.object(offline_osv, 'execute') as execute:
                    result, _ = offline_osv.scan(files, receipt, None)
                execute.assert_called_once()
                self.assertFalse(result.get('empty_dependency_inventory'))

    def test_empty_root_does_not_cover_another_manifest_or_skip_a_scannable_lock(self):
        files = inputs({}, {'lockfileVersion': 3, 'packages': {'': {}}})
        _, dependencies = checks.dependency_files(
            {**files, 'requirements.txt': 'fixture==1.0.0\n'}, 'revision')
        self.assertFalse(dependencies['advisories'].get('empty_dependency_inventory'))
        files['other/package.json'] = json.dumps({'dependencies': {'fixture': '1.0.0'}})
        receipt = checks.receipt('OSV-Scanner', 'revision', files, [], [])
        result, _ = offline_osv.scan(files, receipt, None)
        self.assertFalse(result.get('empty_dependency_inventory'))
        files['other/package-lock.json'] = json.dumps({'lockfileVersion': 3, 'packages': {
            '': {'dependencies': {'fixture': '1.0.0'}},
            'node_modules/fixture': {'version': '1.0.0'},
        }})
        receipt = checks.receipt('OSV-Scanner', 'revision', files, [], [])
        with patch.dict(offline_osv.os.environ, {offline_osv.CONFIG_ENV: '/nonexistent-profile'}), \
                patch.object(offline_osv, 'execute') as execute:
            offline_osv.scan(files, receipt, None)
        self.assertEqual(execute.call_args.args[4], ['other/package-lock.json'])
