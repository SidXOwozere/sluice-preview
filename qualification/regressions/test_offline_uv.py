"""Exercise uv advisory inventory scope without resolving or running the project."""
from pathlib import Path
import hashlib
import json
import sys
import tempfile
import tomllib
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'app'))
from p52.owner_experience import offline_osv, review_guidance


MANIFEST = '''
[project]
name = "sample"
dependencies = ["Runtime_Pkg >= 1"]
[project.optional-dependencies]
feature = ["extra-pkg"]
[dependency-groups]
tests = ["test-pkg"]
'''
LOCK = '''
version = 1
[[package]]
name = "sample"
version = "1.0"
source = { editable = "." }
dependencies = [{ name = "runtime-pkg", version = "2.0" }]
[package.optional-dependencies]
feature = [{ name = "extra-pkg" }]
[package.dev-dependencies]
tests = [{ name = "test-pkg" }]
[[package]]
name = "Runtime_Pkg"
version = "2.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "child-pkg", marker = "sys_platform == 'win32'" }]
[[package]]
name = "runtime-pkg"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "extra-pkg"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "child-pkg" }]
[[package]]
name = "child-pkg"
version = "1.0"
source = { registry = "https://pypi.org/simple/" }
[[package]]
name = "test-pkg"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "test-child" }]
[[package]]
name = "test-child"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "private-pkg"
version = "1.0"
source = { registry = "https://example.invalid/simple" }
'''


class UvAdvisories(unittest.TestCase):
    def test_inventory_distinguishes_runtime_optional_development_and_unclassified(self):
        self.assertEqual(offline_osv.LOCKS.get('uv.lock'), 'PyPI')
        pairs, detail = offline_osv.inventory(tomllib.loads(LOCK), tomllib.loads(MANIFEST), 'PyPI')
        self.assertEqual(dict(pairs), {
            ('runtime-pkg', '2.0'): {'runtime'}, ('runtime-pkg', '1.0'): {'unknown'},
            ('extra-pkg', '1.0'): {'optional'}, ('child-pkg', '1.0'): {'runtime', 'optional'},
            ('test-pkg', '1.0'): {'development'}, ('test-child', '1.0'): {'development'},
        })
        self.assertEqual(detail['outside_pypi_package_entries'], 1)
        self.assertEqual(detail['runtime_unresolved_edges'], 0)

    def test_a_missing_or_mismatched_manifest_keeps_roles_unknown(self):
        for manifest in (None, tomllib.loads(MANIFEST.replace('Runtime_Pkg', 'different-pkg'))):
            with self.subTest(manifest=manifest):
                pairs, _ = offline_osv.inventory(tomllib.loads(LOCK), manifest, 'PyPI')
                self.assertEqual(len(pairs), 6)
                self.assertTrue(all(roles == {'unknown'} for roles in pairs.values()))

    def test_ambiguous_runtime_edges_do_not_establish_development_only_scope(self):
        lock = LOCK.replace(', version = "2.0"', '')
        pairs, detail = offline_osv.inventory(tomllib.loads(lock), tomllib.loads(MANIFEST), 'PyPI')
        self.assertEqual(pairs['test-pkg', '1.0'], {'unknown'})
        self.assertEqual(pairs['runtime-pkg', '1.0'], {'unknown'})
        self.assertEqual(detail['runtime_unresolved_edges'], 1)

    def test_reported_match_keeps_optional_scope_and_partial_lock_coverage(self):
        path = '/work/locks/0/uv.lock'
        row = dict(project='root project', ecosystem='PyPI', outside_pypi_package_entries=1)
        coverage = {'uv.lock': row}
        pairs = {('extra-pkg', '1.0'): {'optional'}}
        scanner = dict(results=[dict(source={'path': path, 'type': 'lockfile'}, packages=[
            dict(package=dict(ecosystem='PyPI', name='Extra.Pkg', version='1.0'),
                 vulnerabilities=[{'id': 'TEST-001'}])])])
        findings, loaded = offline_osv.read_results(scanner, {path: ('uv.lock', pairs)}, coverage, Path('/work/db'),
            'Loaded PyPI local db from /work/db/osv-scalibr/PyPI/all.zip', 1)
        self.assertEqual(loaded, {'PyPI'})
        self.assertEqual(findings[0]['dependency_group'], 'optional')
        self.assertEqual(row['status'], 'partial')

    def test_review_uses_the_recorded_uv_coverage(self):
        model = dict(health=True, decision_dashboard=dict(tasks=[], findings=[], architecture_readings=[]),
                     details=dict(developer=[]))
        setup = dict(test_tools=[], lock='uv.lock', runtime_count=None, description='')
        coverage = [dict(path='uv.lock', status='completed', packages_scanned=6)]
        review_guidance.apply(model, setup, coverage)
        self.assertIn('6 locked PyPI', model['details']['developer'][0]['detail'])

    def test_inventory_receipt_preserves_npm_identity_and_marks_unsupported_components(self):
        component = dict(purl='pkg:npm/%40example/client@1.2.3', version='1.2.3',
                         properties=[{'name': 'release:classification', 'value': 'browser-source-map'}])
        inventory = dict(bomFormat='CycloneDX', components=[component, dict(purl='pkg:generic/runtime@1')])
        pairs, outside, staged = offline_osv.cyclonedx_inventory(inventory)
        self.assertEqual(pairs, {('@example/client', '1.2.3'): {'runtime'}})
        self.assertEqual(outside, 1)
        self.assertEqual(json.loads(staged)['components'][0]['purl'], component['purl'])
        path = '/work/locks/inventory.cdx.json'
        row = dict(project='release inventory', ecosystem='npm', kind='sbom', unsupported_components=outside)
        scanner = dict(results=[dict(source={'path': path, 'type': 'sbom'}, packages=[
            dict(package=dict(ecosystem='npm', name='@example/client', version='1.2.3'))])])
        findings, loaded = offline_osv.read_results(scanner, {path: ('inventory.cdx.json', pairs)},
            {'inventory.cdx.json': row}, Path('/work/db'),
            'Loaded npm local db from /work/db/osv-scalibr/npm/all.zip', 0)
        self.assertEqual((findings, loaded, row['status'], row['packages_scanned']), ([], {'npm'}, 'partial', 1))
        scanner['results'][0]['packages'][0]['package']['version'] = '1.2.4'
        with self.assertRaisesRegex(ValueError, 'absent from its staged input'):
            offline_osv.read_results(scanner, {path: ('inventory.cdx.json', pairs)},
                {'inventory.cdx.json': row}, Path('/work/db'),
                'Loaded npm local db from /work/db/osv-scalibr/npm/all.zip', 0)

    def test_archived_pnpm_inventory_keeps_build_scope_and_unresolved_entries(self):
        source = 'release/dependency-evidence/upstream-pnpm-lock.yaml'
        self.assertEqual(offline_osv.input_kind(source), 'pnpm')
        pairs, unresolved = offline_osv.pnpm_inventory(
            ['@example/a@1.2.3', 'first@2.0.0', 'private@git+example'], archival=True)
        self.assertEqual(pairs, {('@example/a', '1.2.3'): {'upstream build'}, ('first', '2.0.0'): {'upstream build'}})
        self.assertEqual(unresolved, 1)

    def test_git_artifact_query_requires_a_matching_binary_upstream_and_response(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            binary = root/'actual'
            query = root/'result.json'
            binary.write_bytes(b'release artifact')
            pin = hashlib.sha256(binary.read_bytes()).hexdigest()
            upstream = 'https://github.com/example/runtime'
            commit = 'a'*40
            fixed = 'c'*40
            backport = root/'backport.py'
            backport.write_text('# verified release fixture\n')
            query.write_text(json.dumps({'vulns': [{'id': 'TEST-01',
                'affected': [{'ranges': [{'repo': upstream, 'type': 'GIT', 'events': [{'fixed': fixed}]}]}]}]}))
            item = dict(kind='git-release', name='example', version='1.2.3', sha256=pin,
                        upstream_commit=commit, upstream=upstream,
                        backports=[dict(advisory='TEST-01', fixed_commit=fixed,
                                        sha256=hashlib.sha256(backport.read_bytes()).hexdigest())])
            record = dict(kind='git-release', path=str(binary), upstream_commit=commit, upstream=upstream,
                          query=str(query), query_date='2020-01-01',
                          query_sha256=hashlib.sha256(query.read_bytes()).hexdigest(),
                          backports={'TEST-01': dict(path=str(backport), fixed_commit=fixed)})
            profile = dict(artifacts={pin: record})
            row = dict(path='fixture.artifact-audit.json', project='release inventory')
            staged, hits = offline_osv.stage_artifact(item, row, profile, root/'match')
            self.assertIsNone(staged)
            self.assertEqual(row['packages_scanned'], 1)
            self.assertEqual(hits[0]['id'], 'TEST-01')
            self.assertEqual(hits[0]['verified_backport']['fixed_commit'], fixed)
            with self.assertRaisesRegex(ValueError, 'not bound'):
                offline_osv.stage_artifact(dict(item, upstream_commit='b'*40), row, profile, root/'wrong')
            backport.write_text('# changed bytes\n')
            with self.assertRaisesRegex(ValueError, 'differs'):
                offline_osv.stage_artifact(item, row, profile, root/'wrong-backport')
            binary.write_bytes(b'different binary')
            with self.assertRaisesRegex(ValueError, 'differs'):
                offline_osv.stage_artifact(item, row, profile, root/'tampered')


if __name__ == '__main__':
    unittest.main()
