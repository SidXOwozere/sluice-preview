"""Bind agent-proposed Python edits to admitted bytes and compare the unchanged unittest suite."""
import configparser
from fnmatch import fnmatchcase
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import sys
import tempfile
from uuid import uuid4

from p52 import sources
from p52.store import atomic, now
from . import fixes
from .native_source import MAX_SOURCE, MAX_FILE, MAX_FILES, clean_name
from .native_sandbox import LINUX_CONTROL, hash_bytes, isolation, linux_control, read_regular, run
from .native_verification import workspace


MAX_PATCH = 128 * 1024
_HUNK = re.compile(rb'@@ -(\d{1,8})(?:,(\d{1,8}))? \+(\d{1,8})(?:,(\d{1,8}))? @@[^\n]*\n')
_NO_NEWLINE = b'\\ No newline at end of file\n'
_CONTROL = """import socket, sys
try:
    open(sys.argv[1], 'rb')
except PermissionError:
    pass
else:
    sys.exit(1)
try:
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
except PermissionError:
    pass
else:
    sys.exit(2)
print(sys.version.split()[0])
"""
_LAUNCHER = """import os, resource, sys
for limit, maximum in [(resource.RLIMIT_CPU, 8), (resource.RLIMIT_FSIZE, 131072),
                       (resource.RLIMIT_NOFILE, 64), (resource.RLIMIT_NPROC, 1)]:
    hard = resource.getrlimit(limit)[1]
    bound = maximum if hard == resource.RLIM_INFINITY else min(hard, maximum)
    resource.setrlimit(limit, (bound, bound))
os.execv(sys.executable, [sys.executable, *sys.argv[1:]])
"""


def _digest(value):
    return hash_bytes(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode())


def _snapshot(source_dir):
    root = Path(source_dir)
    if root.is_symlink() or not root.is_dir():
        raise ValueError('The admitted source directory is unavailable or linked.')
    root = root.resolve(strict=True)
    files, folded = {}, set()
    total = 0

    def failed(error):
        raise error

    for directory, dirs, names in os.walk(root, onerror=failed, followlinks=False):
        base = Path(directory)
        for name in [*dirs, *names]:
            path = base / name
            rel = path.relative_to(root).as_posix()
            if not clean_name(rel) or rel.casefold() in folded or path.is_symlink():
                raise ValueError('The admitted snapshot contains a restricted, linked or ambiguous path.')
            folded.add(rel.casefold())
            if len(folded) > MAX_FILES * 2:
                raise ValueError('The snapshot exceeds the entry limit.')
        for name in names:
            path = base / name
            body = read_regular(path, min(MAX_FILE, MAX_SOURCE - total))
            total += len(body)
            files[path.relative_to(root).as_posix()] = body
            if len(files) > MAX_FILES:
                raise ValueError('The snapshot exceeds the file limit.')
    return files


def _pins(files):
    return {name: hash_bytes(value) for name, value in files.items()}


def _tox_discovery(files):
    if 'tox.ini' not in files:
        return None
    config = configparser.ConfigParser(interpolation=None)
    try:
        config.read_string(files['tox.ini'].decode('utf-8'))
    except configparser.Error as exc:
        raise ValueError('The tox configuration could not be read.') from exc
    command = config.get('testenv', 'commands', fallback='').strip()
    if not command:
        return None
    args = shlex.split(command)
    if ('\n' in command or len(args) != 6 or args[0] not in ('python', 'python3')
            or args[1:5] != ['-m', 'unittest', 'discover', '-p']
            or args[5] == '*.py' or len(args[5]) > 80
            or not re.fullmatch(r'[A-Za-z0-9_]*\*[A-Za-z0-9_]*\.py', args[5])
            or any(config.get('testenv', k, fallback='').strip() for k in ('commands_pre', 'commands_post', 'changedir'))):
        raise ValueError('The configured test command is outside the supported literal unittest discovery scope.')
    return args[5]


def _suite(files):
    """Select one complete supported Python unittest layout from admitted file evidence."""
    documented = _tox_discovery(files)
    pattern = documented or 'test*.py'
    tests = sorted(n for n in files if fnmatchcase(PurePosixPath(n).name, pattern))
    if not tests:
        raise ValueError('No supported original Python unittest suite was located.')
    start = 'tests' if not documented and all(t.startswith('tests/') for t in tests) else '.'
    if not documented and start == '.':
        common = PurePosixPath(os.path.commonpath(tests))
        if len(tests) == 1:
            common = common.parent
        # A discovery directory need not be a Python package. Preserve root
        # discovery when package markers already make that layout importable.
        for directory in reversed([common, *common.parents]):
            if str(directory) != '.' and (directory/'__init__.py').as_posix() not in files:
                start = directory.as_posix()
    if not documented and any(n not in tests and n.endswith('.py') and sources.test_source(n)
                              and fixes._unittest_file(files[n]) for n in files):
        raise ValueError('The selected default discovery pattern omits another original unittest module.')
    for name in tests:
        path = PurePosixPath(name)
        if (not path.stem.isidentifier() or (not documented and not fixes._unittest_file(files[name])) or
                any((d/'__init__.py').as_posix() not in files for d in path.parents
                    if str(d) != start and d.is_relative_to(start))):
            raise ValueError('The admitted tests do not form one supported unittest discovery suite.')
    for name in files:
        top = name.removeprefix('src/').split('/')[0].removesuffix('.py')
        if top in sys.stdlib_module_names | {'sitecustomize', 'usercustomize'}:
            raise ValueError('A source module shadows the standard-library runner.')
    command = ['python3', '-B', '-S', '-m', 'unittest', 'discover', '-v', '-s', start, '-p', pattern]
    return dict(command=command, suite_sha256=_digest(_pins({n: files[n] for n in tests})),
                test_files=tests, pythonpath='src' if any(n.startswith('src/') and n.endswith('.py') for n in files) else None,
                **({'discovery_source': 'tox.ini [testenv] commands'} if documented else {}))


def _hunk(lines, index, original, consumed, result):
    match = _HUNK.fullmatch(lines[index])
    if not match:
        raise ValueError('Invalid unified hunk.')
    old, old_count, new, new_count = (int(v) if v is not None else 1 for v in match.groups())
    offset = old - bool(old_count)
    if not consumed <= offset <= len(original):
        raise ValueError('Incorrect original hunk location.')
    result.extend(original[consumed:offset])
    if len(result) != new - bool(new_count):
        raise ValueError('Incorrect candidate hunk location.')
    consumed = offset
    index += 1
    while old_count or new_count:
        if index >= len(lines) or lines[index][:1] not in (b' ', b'-', b'+'):
            raise ValueError('Incomplete unified hunk.')
        op, content = lines[index][:1], lines[index][1:]
        index += 1
        if index < len(lines) and lines[index] == _NO_NEWLINE:
            content = content.removesuffix(b'\n')
            index += 1
        if op in (b' ', b'-'):
            if old_count < 1 or consumed >= len(original) or original[consumed] != content:
                raise ValueError('The patch context differs from the admitted file.')
            consumed += 1
            old_count -= 1
        if op in (b' ', b'+'):
            if new_count < 1:
                raise ValueError('Incorrect candidate hunk length.')
            result.append(content)
            new_count -= 1
    return index, consumed


def _apply(files, raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_PATCH or b'\0' in raw or not raw.endswith(b'\n'):
        raise ValueError('Expected a bounded text unified diff.')
    raw.decode('utf-8')
    # Split only on LF. Other characters, including CR, can be significant in file bytes.
    lines = [line+b'\n' for line in raw[:-1].split(b'\n')]
    updates = {}
    i = 0
    while i < len(lines):
        git_header = None
        if lines[i].startswith(b'diff --git '):
            git_header = lines[i]
            i += 1
            if i < len(lines) and re.fullmatch(rb'index [a-f0-9]{4,64}\.\.[a-f0-9]{4,64}(?: 100(?:644|755))?\n', lines[i]):
                i += 1
        if i+2 >= len(lines) or not lines[i].startswith(b'--- a/') or not lines[i+1].startswith(b'+++ b/'):
            raise ValueError('Expected a change to an existing file.')
        name = lines[i][6:-1].decode()
        path = PurePosixPath(name)
        if (name not in files or name in updates or not clean_name(name) or path.suffix != '.py'
                or sources.test_source(name) or path.name.startswith('test')
                or path.name in ('conftest.py', 'setup.py', 'noxfile.py')
                or lines[i+1][6:-1] != name.encode()
                or git_header and git_header != f'diff --git a/{name} b/{name}\n'.encode()):
            raise ValueError('Only an existing Python implementation file can be changed.')
        i += 2
        body = files[name]
        body.decode('utf-8')
        original = body.split(b'\n')
        original = [line+b'\n' for line in original[:-1]] + ([original[-1]] if original[-1] else [])
        result, consumed = [], 0
        if not lines[i].startswith(b'@@ '):
            raise ValueError('Missing unified hunk.')
        while i < len(lines) and lines[i].startswith(b'@@ '):
            i, consumed = _hunk(lines, i, original, consumed, result)
        updated = b''.join([*result, *original[consumed:]])
        if updated == body or len(updated) > MAX_FILE or len(updates) >= 12:
            raise ValueError('The candidate edit is empty or exceeds its bounds.')
        updates[name] = updated
    return updates


def _offer(files, raw, binding, patch_path):
    suite = _suite(files)
    updates = _apply(files, raw)
    if set(updates).intersection(suite['test_files']):
        raise ValueError('The original discovery modules cannot be patched.')
    if suite.get('discovery_source'):
        packages = {PurePosixPath(n).parent for n in suite['test_files'] if '/' in n}
        if any(packages.intersection(PurePosixPath(n).parents) for n in updates):
            raise ValueError('The configured test package and its helper files must stay unchanged.')
    paths = sorted(updates)
    scope = dict(binding_sha256=_digest(binding), source_sha256=_digest(_pins(files)),
                 patch_sha256=hash_bytes(raw), candidate_sha256=_digest(_pins({**files, **updates})),
                 runner_sha256=_digest([LINUX_CONTROL if sys.platform == 'linux' else _CONTROL, _LAUNCHER]), **suite)
    return dict(id='agent-python-patch', title='Verify the proposed Python change',
                summary=f'Apply the exact edit to {len(paths)} implementation file(s) on a disposable copy and repeat the original unittest suite.',
                path=paths[0], paths=paths, patch=patch_path, scope_digest=_digest(scope), **scope), updates


def propose(folder, source_dir, patch_bytes, binding):
    """Retain a scoped offer without executing repository code."""
    name = 'agent-proposal-' + uuid4().hex
    try:
        offer, _ = _offer(_snapshot(source_dir), patch_bytes, binding, name+'/change.diff')
    except (ValueError, OSError, TypeError, RecursionError):
        return None
    stage = Path(folder) / name
    stage.mkdir(mode=0o700)
    (stage/'change.diff').write_bytes(patch_bytes)
    atomic(stage/'offer.json', offer)
    return offer


def _reading(files, binding, suite=None):
    return dict(id='original-suite', label='Original Python unittest suite', status='blocked',
                summary='The original suite could not run.', exit_code=None, tests=None,
                counts=dict.fromkeys(('total', 'passed', 'failed', 'errors', 'skipped')), output='',
                output_sha256=None, isolation=isolation(), at_utc=now(),
                binding_sha256=_digest(binding), source_sha256=_digest(_pins(files)), **(suite or {}))


def _observe(reading, runner, source_root=None):
    output = runner.pop('_captured_output')
    reading.update(runner)
    if runner['termination']:
        reading['summary'] = 'The original suite exceeded its ' + runner['termination'] + '.'
        return
    matches = list(re.finditer(r'^Ran (\d+) tests? in [\d.]+s\n\n(OK|FAILED)(?: \(([^()\n]+)\))?$', output, re.M))
    if len(matches) != 1 or runner['exit_code'] not in (0, 1, 5):
        reading['summary'] = 'The runner did not produce one complete recognised unittest result.'
        return
    count, status, details = matches[0].groups()
    total = int(count)
    values = {}
    for pair in details.split(', ') if details else ():
        field = re.fullmatch(r'(errors|failures|skipped|expected failures|unexpected successes)=(\d+)', pair)
        if not field or field[1] in values:
            return
        values[field[1]] = int(field[2])
    if (status == 'FAILED') != (runner['exit_code'] == 1) or (not total) != (runner['exit_code'] == 5):
        reading['summary'] = 'The process exit and unittest summary disagree.'
        return
    failed, errors, skipped = (values.get(k, 0) for k in ('failures', 'errors', 'skipped'))
    # Class setup/teardown and subtest errors can increase error totals without
    # increasing testsRun. Count the verbose per-test outcomes independently.
    methods = re.findall(r"^(test\w*) \(([\w.]+)\)(?:\n[^\n]*)? \.\.\. (ok|FAIL|ERROR|skipped [^\n]+)$",
                         output[:matches[0].start()], re.M)
    rows = [(path if path.endswith('.' + method) else path + '.' + method, outcome)
            for method, path, outcome in methods]
    outcomes = [s for _, s in rows]
    if (len(rows) != total or len({name for name, _ in rows}) != total
            or outcomes.count('FAIL') != failed or outcomes.count('ERROR') != errors
            or sum(s.startswith('skipped ') for s in outcomes) != skipped
            or ('FAILED' == status) != bool(failed or errors)
            or 'expected failures' in values or 'unexpected successes' in values):
        reading['summary'] = 'The native per-test outcomes and unittest totals do not give comparable individual test counts.'
        return
    diagnostics, locations = {}, {}
    for block in re.split(r'^={70}\n', output[:matches[0].start()], flags=re.M)[1:]:
        header = re.match(r'(?:FAIL|ERROR): (test\w*) \(([\w.]+)\)', block)
        if header:
            method, path = header.groups()
            name = path if path.endswith('.' + method) else path + '.' + method
            lines = [s for s in block.splitlines() if s.strip() and s.strip() != '-' * 70]
            diagnostics[name] = lines[-1][:400]
            if source_root:
                locations[name] = [dict(path=path[len(str(source_root))+1:], line=int(line))
                                   for path, line in re.findall(r'^  File "([^"\n]+)", line ([0-9]{1,7}),', block, re.M)
                                   if path.startswith(str(source_root)+'/')][-6:]
    labels = dict(ok='passed', FAIL='failed', ERROR='error')
    # Keep an individually attributable, bounded preview. Counts and ID digest cover the entire suite.
    ordered = sorted(rows, key=lambda row: row[1] not in ('FAIL', 'ERROR'))
    reading.update(outcomes=[dict(name=n, status=labels.get(s,'skipped'), diagnostic=diagnostics.get(n,''), trace=locations.get(n,[]))
                             for n,s in ordered[:80]],
                   tests=total, test_ids_sha256=_digest(sorted(name for name, _ in rows)),
                   counts=dict(total=total, passed=outcomes.count('ok'),
                                            failed=failed, errors=errors, skipped=skipped),
                   status='failed' if status == 'FAILED' else 'incomplete' if not total or skipped else 'passed',
                   summary=f'{total} tests ran with {failed} failures, {errors} errors and {skipped} skipped.')


def _run(files, binding, suite):
    reading = _reading(files, binding, suite)
    try:
        python = sys.executable
        with tempfile.TemporaryDirectory(prefix='aa-agent-unittest-') as tmp:
            stage = Path(tmp).resolve()
            sentinel = stage/'control-only'
            sentinel.write_bytes(os.urandom(16))
            control_dir = workspace(stage, 'control', {})
            probe = (linux_control(sentinel) if sys.platform == 'linux' else
                     [python, '-I', '-B', '-S', '-c', _CONTROL, str(sentinel)])
            control = run(control_dir, probe, timeout=8)
            reading['control'] = control
            if control['exit_code'] != 0 or control['termination']:
                raise ValueError('The OS confinement control could not verify denied file and network access.')
            reading['version'] = control['output'].strip()
            work = workspace(stage, 'suite', files)
            command = [python, *suite['command'][1:]]
            command_env = {'PYTHONPATH': suite['pythonpath']} if suite['pythonpath'] else {}
            executed = run(work, [python, '-I', '-S', '-B', '-c', _LAUNCHER, *command[1:]], timeout=25,
                           extra_env=command_env, capture_output=True)
            executed['executor_command'] = executed.pop('command')
            executed['command'] = command
            _observe(reading, executed, work/'source')
            if any(read_regular(work/'source'/name, MAX_FILE) != files[name] for name in suite['test_files']):
                raise ValueError('The disposable process changed the original test files.')
    except (OSError, ValueError, RuntimeError) as exc:
        reading.pop('outcomes', None)
        reading.pop('test_ids_sha256', None)
        reading.update(status='blocked', summary=str(exc)[:600], tests=None,
                       counts=dict.fromkeys(reading['counts']))
    return reading


def _retain(folder, result):
    name = 'agent-check-' + uuid4().hex
    stage = Path(folder) / name
    stage.mkdir(mode=0o700)
    result['receipt'] = name+'/receipt.json'
    atomic(stage/'receipt.json', result)
    return result


def run_suite(folder, source_dir, binding):
    """After source execution is authorised, retain one measurement of the admitted original suite."""
    files = {}
    try:
        files = _snapshot(source_dir)
        suite = _suite(files)
        reading = _run(files, binding, suite)
    except (OSError, ValueError, RuntimeError) as exc:
        reading = _reading(files, binding)
        reading['summary'] = str(exc)[:600]
    return _retain(folder, dict(reading, checks=[reading]))


def execute(folder, source_dir, offer, binding):
    """Revalidate a caller-approved offer, then run the original suite against two fresh copies."""
    folder = Path(folder).resolve(strict=True)
    relative = offer.get('patch') if isinstance(offer, dict) else None
    if not isinstance(relative, str) or not re.fullmatch(r'agent-proposal-[a-f0-9]{32}/change\.diff', relative):
        raise ValueError('Select a retained agent proposal.')
    raw = read_regular(folder/relative, MAX_PATCH)
    files = _snapshot(source_dir)
    current, updates = _offer(files, raw, binding, relative)
    retained = json.loads(read_regular((folder/relative).with_name('offer.json'), MAX_PATCH*4))
    if offer != current or retained != current:
        raise ValueError('The approved proposal differs from the current source, patch or request.')
    suite = _suite(files)
    old = _run(files, binding, suite)
    new = _run({**files, **updates}, binding, suite)
    if 'blocked' in (old['status'], new['status']):
        status, summary = 'blocked', 'The isolated original-suite comparison could not complete. ' + (
            old if old['status']=='blocked' else new)['summary']
    elif new['status'] == 'failed':
        status, summary = 'failed', 'The original suite failed on the proposed change.'
    elif (old['status'] == 'failed' and new['status'] == 'passed'
          and old['test_ids_sha256'] == new['test_ids_sha256'] and old['counts']['skipped'] == 0):
        status, summary = 'verified', 'The original suite failed on the baseline and passed on the isolated candidate.'
    elif old['status'] == new['status'] == 'passed' and old['test_ids_sha256'] == new['test_ids_sha256']:
        status, summary = 'passed', 'The same original suite passed on both copies. It showed no failing baseline behaviour.'
    else:
        status, summary = 'incomplete', 'The two original-suite runs did not establish a complete comparable result.'
    return _retain(folder, dict(status=status, summary=summary, at_utc=now(), approved=current,
           proposal_id=current['id'], patch=relative, patch_sha256=current['patch_sha256'],
           binding_sha256=current['binding_sha256'], scope_digest=current['scope_digest'],
           checks=[dict(id='original-suite', label=old['label'], baseline=old, candidate=new)]))
