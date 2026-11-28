"""Exercise the real Bubblewrap boundary as a non-root Linux user."""
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
from p4 import reproduce
from p52.owner_experience import native_sandbox
from p52.owner_experience.native_verification import workspace


class LinuxIsolationTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(sys.platform, 'linux', 'Run this qualification on a Linux host.')
        temporary = tempfile.TemporaryDirectory(prefix='aa-linux-boundary-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.work = workspace(self.root, 'allowed', {'source.txt': b'disposable'})

    def test_source_access_and_host_loopback_boundaries(self):
        outside = self.root / 'outside.txt'
        outside.write_text('original')
        script = """
from pathlib import Path
import socket, sys

assert Path('source.txt').read_text() == 'disposable'
Path('source.txt').write_text('changed disposable copy')
try:
    with socket.create_connection(('127.0.0.1', int(sys.argv[3])), timeout=1):
        raise AssertionError('host loopback was reachable')
except OSError:
    pass
"""
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            command = native_sandbox.linux_control(outside)
            command[5] += script
            result = native_sandbox.run(self.work, [*command, str(listener.getsockname()[1])], timeout=5)
        self.assertEqual(result['exit_code'], 0, result['output'])
        self.assertIsNone(result['termination'])
        self.assertEqual(outside.read_text(), 'original')
        self.assertEqual((self.work / 'source/source.txt').read_text(), 'changed disposable copy')

    def test_no_fallback_when_bubblewrap_is_missing(self):
        with patch('p4.reproduce.shutil.which', return_value=None):
            with self.assertRaisesRegex(RuntimeError, 'require system Bubblewrap'):
                native_sandbox.run(self.work, [sys.executable, '--version'])

    def test_wsl_qualification_is_required_before_execution(self):
        with patch.dict('os.environ', {'WSL_DISTRO_NAME': 'Debian'}):
            with self.assertRaisesRegex(RuntimeError, 'pending isolation qualification'):
                native_sandbox.run(self.work, [sys.executable, '--version'])

    def test_trial_probe_in_the_real_linux_namespace(self):
        reproduce._probe_wsl_boundary()

    def test_environment_hint_cannot_qualify_wsl2(self):
        with patch.dict('os.environ', {'WSL_DISTRO_NAME': 'Debian'}):
            with patch.object(reproduce.os, 'uname') as uname:
                uname.return_value.release = '6.12.0-debian'
                with self.assertRaisesRegex(ValueError, 'standard Microsoft WSL 2 kernel'):
                    reproduce.qualify_wsl([self.root])
                self.assertTrue(reproduce.wsl_execution_blocked())

    def test_host_http_relay_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'HTTP fixture relays are unavailable'):
            native_sandbox.run(self.work, [sys.executable, '--version'], port=41000)


if __name__ == '__main__':
    unittest.main()
