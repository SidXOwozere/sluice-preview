"""OS-confined runner for verified commands in disposable source copies."""
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import selectors
from shutil import which
import signal
import stat
import subprocess
import sys
import tempfile
import time

from p4.reproduce import LINUX_SYSTEM_PATH, bubblewrap_command
from p52 import sources

SAFE_PATH = LINUX_SYSTEM_PATH if sys.platform == 'linux' else '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin'
SANDBOX = '/usr/bin/sandbox-exec'
READ = ['/System', '/usr/bin', '/usr/lib', '/usr/libexec', '/usr/sbin', '/usr/share', '/bin', '/sbin',
        '/Library/Apple', '/opt/homebrew/Cellar', '/opt/homebrew/opt', '/opt/homebrew/bin',
        '/opt/homebrew/lib/node_modules/npm', '/private/var/db/timezone', '/dev/fd']
LITERALS = ['/', '/dev/null', '/dev/urandom', '/dev/random', '/dev/zero', '/private/etc/hosts',
            '/private/etc/protocols', '/private/etc/localtime', '/opt/homebrew/etc/openssl@3/openssl.cnf']
MAX_OUTPUT = 8 * 1024**2

LINUX_CONTROL = """import os, socket, sys
for mode in ('rb', 'r+b'):
    try:
        with open(sys.argv[1], mode):
            sys.exit(1)
    except (PermissionError, FileNotFoundError):
        pass
if os.readlink('/proc/self/ns/net') == sys.argv[2]:
    sys.exit(2)
if {name for _, name in socket.if_nameindex()} - {'lo'}:
    sys.exit(3)
print(sys.version.split()[0])
"""


def isolation():
    return 'Linux bubblewrap' if sys.platform == 'linux' else 'macOS deny-default sandbox-exec'


def linux_control(sentinel):
    return [sys.executable, '-I', '-S', '-B', '-c', LINUX_CONTROL,
            str(sentinel), os.readlink('/proc/self/ns/net')]


@lru_cache(maxsize=1)
def linux_available():
    try:
        with tempfile.TemporaryDirectory(prefix='aa-isolation-') as tmp:
            root = Path(tmp).resolve()
            sentinel = root / 'outside'
            sentinel.write_text('outside the disposable process')
            work = root / 'control'
            for part in ('source', 'home', 'tmp'):
                (work / part).mkdir(parents=True)
            result = run(work, linux_control(sentinel), timeout=5)
            return not result['termination'] and result['exit_code'] == 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return False


def available():
    if sys.platform == 'linux':
        return linux_available()
    return sys.platform == 'darwin' and Path(SANDBOX).is_file()


def toolchain():
    """Trusted installed tools only. Do not use the selected repository or user startup config."""
    node = which('node', path=SAFE_PATH)
    npm = which('npm', path=SAFE_PATH)
    linux = sys.platform == 'linux'
    runtime = dict(system=platform.system(), arch=platform.machine(),
                   sandbox=which('bwrap', path=SAFE_PATH) if linux else SANDBOX,
                   node=node, npm=npm, node_version=None, npm_version=None, available=False)
    if not (node and npm and available()):
        return runtime
    try:
        runtime['node_version'] = subprocess.check_output([node, '--version'], cwd='/', timeout=5,
            env={'PATH': SAFE_PATH, 'HOME':'/nonexistent'}, text=True).strip().lstrip('v')
        runtime['npm_version'] = json.loads((Path(npm).resolve().parents[1] / 'package.json').read_bytes())['version']
        if linux:
            runtime.update(sandbox_probe_exit=0, available=True)
            return runtime
        probe = subprocess.run([SANDBOX,'-p',profile(Path('/nonexistent')), '/usr/bin/true'],cwd='/',
            env={'PATH':SAFE_PATH,'HOME':'/nonexistent'},stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
        runtime['sandbox_probe_exit'] = probe.returncode
        runtime['available'] = probe.returncode == 0
        if probe.returncode:
            runtime['reason'] = 'The host refused a neutral process under the deny-default OS profile.'
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        pass
    return runtime


def match_engines(runtime, ranges):
    if not ranges:
        return True
    # Distributions may package semver separately instead of under npm/node_modules.
    semver = (Path(runtime['npm']).resolve().parents[1] / 'node_modules' / 'semver')
    if runtime['system'] == 'Linux' and not semver.is_dir():
        semver = 'semver'
    script = """const semver = require(process.argv[1]);
    const pairs = JSON.parse(process.argv[2]); process.exit(pairs.every(([v,r]) =>
      typeof r === 'string' && semver.satisfies(v, r)) ? 0 : 1);"""
    code = subprocess.run([runtime['node'], '-e', script, str(semver), json.dumps(ranges)], cwd='/',
                          env={'PATH':SAFE_PATH, 'HOME':'/nonexistent'}, timeout=5,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
    return code == 0


def profile(work, tool_files=(), port=None, *, python=False):
    def predicates(kind, paths):
        return ' '.join(f'({kind} {json.dumps(str(p))})' for p in paths)
    readable, literals = READ, LITERALS + list(tool_files)
    if python:
        from p4.reproduce import python_runtime_paths
        runtime_files, runtime_dirs = python_runtime_paths()
        readable = READ + runtime_dirs
        literals += runtime_files
    return f"""(version 1)
(deny default)
(allow process-fork process-exec sysctl-read file-read-metadata)
(allow signal (target same-sandbox))
(allow mach-lookup (global-name "com.apple.system.logger"))
(allow file-read* {predicates('subpath', readable + [work])} {predicates('literal', literals)})
(allow file-write* (subpath {json.dumps(str(work))}) (literal "/dev/null") (literal "/dev/urandom"))
(deny network*)
""" + (f'(allow network-outbound (remote tcp "localhost:{int(port)}"))\n'
       f'(allow network-inbound (local tcp "localhost:{int(port)}"))\n' if port else '')


def open_parent(path):
    """Traverse parent directories with descriptor-relative no-follow opens."""
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError('Expected an absolute disposable path.')
    return sources.directory_fd(path.parent)


def read_regular(path, limit):
    parent = open_parent(path)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise ValueError('A native check produced an unsupported file type or size.')
        content = stream.read(limit + 1)
        if len(content) > limit:
            raise ValueError('A native check exceeded its output budget.')
        return content


def hash_bytes(data):
    return hashlib.sha256(data).hexdigest()


def run(work, command, *, timeout=240, tool_files=(), extra_env=None, port=None, fds=(), capture_output=False):
    """Always run through the OS profile. Keep bounded, hashed combined output and process status."""
    if sys.platform == 'linux':
        if port is not None or fds:
            raise ValueError('Host HTTP fixture relays are unavailable inside Linux private network namespaces.')
        readonly = tuple(Path(p) for p in tool_files)
        argv = bubblewrap_command(command, work / 'source', work, readonly=readonly)
        policy = json.dumps(argv[:argv.index('--chdir') + 2])
    elif sys.platform == 'darwin' and Path(SANDBOX).is_file():
        policy = profile(work, tool_files, port, python=Path(command[0]).resolve() == Path(sys.executable).resolve())
        argv = [SANDBOX, '-p', policy, *command]
    else:
        raise ValueError('This host has no verified native execution adapter.')
    env = dict(PATH=SAFE_PATH, HOME=str(work / 'home'), TMPDIR=str(work / 'tmp'), CI='1', HUSKY='0',
               LANG='C.UTF-8' if sys.platform == 'linux' else 'en_US.UTF-8',
               LC_ALL='C.UTF-8' if sys.platform == 'linux' else 'en_US.UTF-8',
               GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null',
               GIT_TERMINAL_PROMPT='0', GIT_CONFIG_COUNT='2', GIT_CONFIG_KEY_0='core.hooksPath',
               GIT_CONFIG_VALUE_0='/dev/null', GIT_CONFIG_KEY_1='protocol.allow', GIT_CONFIG_VALUE_1='never',
               npm_config_ignore_scripts='true', npm_config_offline='true', npm_config_audit='false',
               npm_config_fund='false', npm_config_update_notifier='false', npm_config_userconfig='/dev/null',
               npm_config_globalconfig=str(work / 'home/empty-npmrc'), npm_config_cache=str(work / 'cache'),
               npm_config_registry='https://registry.npmjs.org', NO_PROXY='localhost,127.0.0.1,::1')
    env.update(extra_env or {})
    start = time.monotonic()
    process = subprocess.Popen(argv, cwd=work / 'source', env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
        start_new_session=True, pass_fds=fds)
    output = bytearray()
    termination = None
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while time.monotonic() - start < timeout:
                if not selector.select(.25):
                    continue
                data = os.read(process.stdout.fileno(), 65536)
                if not data:
                    break
                output.extend(data)
                if len(output) > MAX_OUTPUT:
                    termination = 'output limit'
                    break
            else:
                termination = 'timeout'
            if termination is None:
                try:
                    process.wait(timeout=max(.01, timeout - (time.monotonic() - start)))
                except subprocess.TimeoutExpired:
                    termination = 'timeout'
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=5)
        process.stdout.close()
    preview = bytes(output[-6000:]).decode('utf-8', 'replace').replace(str(work), '<disposable>')
    preview = re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', preview)
    result = dict(command=list(map(str, command)), exit_code=process.returncode, termination=termination,
                duration_seconds=round(time.monotonic() - start, 3), policy_sha256=hash_bytes(policy.encode()),
                output_sha256=hash_bytes(output), output_bytes=len(output), output=preview)
    if capture_output:
        result['_captured_output'] = output.decode('utf-8', 'replace')
    return result
