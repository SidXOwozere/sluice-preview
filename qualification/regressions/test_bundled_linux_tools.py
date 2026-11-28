"""Check which installed files can enter a disposable scanner workspace."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'app'))
from p52.owner_experience import bundled_tools, checks, offline_osv


class BundledLinuxTools(unittest.TestCase):
    def test_wsl_dep_audit_reports_its_gate_before_opening_the_bundle(self):
        files = {'package-lock.json': json.dumps({'lockfileVersion':3,'packages':{
            '': {'dependencies':{'sample':'1.0.0'}},
            'node_modules/sample': {'version':'1.0.0'},
        }})}
        receipt = checks.receipt('OSV-Scanner', 'revision', files, [], [])
        with patch.object(offline_osv, 'wsl_execution_blocked', return_value=True), \
                patch.object(offline_osv, 'execute') as execute:
            result, detail = offline_osv.scan(files, receipt, None)
        execute.assert_not_called()
        self.assertEqual(result['status'], 'blocked')
        self.assertIn('pending isolation qualification', detail)

    def test_stages_only_the_requested_scanner_and_its_libraries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'scanners'
            work = Path(tmp) / 'work'
            files = {
                'bin/semgrep': b'launcher',
                'semgrep/launch.py': b'engine launch',
                'semgrep/semgrep-core': b'engine',
                'semgrep/libs/libexample.so.1': b'library',
                'bin/gitleaks': b'independent scanner',
                'db/osv-scalibr/npm/all.zip': b'offline database',
            }
            manifest = {}
            for name, contents in files.items():
                source = root / name
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_bytes(contents)
                manifest[name] = {'sha256': hashlib.sha256(contents).hexdigest(),
                                  'executable': name in ('bin/semgrep', 'semgrep/semgrep-core')}
            (root / 'PACK.json').write_text(json.dumps(manifest))
            with patch.object(bundled_tools, 'ROOT', root):
                command = Path(bundled_tools.stage_linux_scanner('semgrep', work))
            staged = work / bundled_tools.LINUX_SCANNER_ROOT
            self.assertEqual(command, staged / 'bin/semgrep')
            self.assertEqual({p.relative_to(staged).as_posix() for p in staged.rglob('*') if p.is_file()},
                             set(files) - {'bin/gitleaks', 'db/osv-scalibr/npm/all.zip'})
            self.assertEqual(command.stat().st_mode & 0o777, 0o500)
            self.assertEqual((staged / 'semgrep/libs/libexample.so.1').stat().st_mode & 0o777, 0o400)

    def test_changed_bundled_executable_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'scanners'
            (root / 'bin').mkdir(parents=True)
            (root / 'bin/gitleaks').write_bytes(b'changed scanner')
            (root / 'PACK.json').write_text(json.dumps({
                'bin/gitleaks': {'sha256': hashlib.sha256(b'approved scanner').hexdigest(), 'executable': True}
            }))
            with patch.object(bundled_tools, 'ROOT', root), self.assertRaises(ValueError):
                bundled_tools.stage_linux_scanner('gitleaks', Path(tmp) / 'work')
