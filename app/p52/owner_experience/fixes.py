"""Evidence-bound candidate edits, compared on disposable P4 copies."""
import ast
from datetime import datetime, timezone
import difflib
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import platform
import shutil
from subprocess import DEVNULL, PIPE, Popen, TimeoutExpired
import sys
from uuid import uuid4

from p52.sources import permitted
from p4.reproduce import run_gate


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _pins(files):
    return {path: _sha(body) for path, body in sorted(files.items())}


def proposal(files, objective=""):
    return _documentation_offer(files, objective)


def _unittest_file(body):
    """Recognise concrete discoverable TestCase methods without importing source."""
    try:
        nodes = ast.parse(body).body
    except (SyntaxError, ValueError, RecursionError):
        return False
    modules = {a.asname or a.name for node in nodes if isinstance(node, ast.Import)
               for a in node.names if a.name == "unittest"}
    bases = {a.asname or a.name for node in nodes if isinstance(node, ast.ImportFrom)
             and node.module == "unittest" for a in node.names if a.name == "TestCase"}
    found = False
    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test"):
            return False  # Function-style tests need another runner.
        if isinstance(node, ast.ClassDef):
            methods = [m for m in node.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))
                       and m.name.startswith("test")]
            if methods:
                if not any((isinstance(b, ast.Name) and b.id in bases)
                           or (isinstance(b, ast.Attribute) and b.attr == "TestCase" and isinstance(b.value, ast.Name)
                               and b.value.id in modules) for b in node.bases):
                    return False
                found = True
    return found


_RUNNER_MENTION = re.compile(
    r"\b(?:pytest|unittest|nox|tox|nosetests)\b|\b(?:make|just|npm|yarn|pnpm|hatch run) (?:test|check)"
    r"|\b(?:test|check)\.(?:sh|py)\b|\[[^\]]*(?:test|check)[^\]]*\]\(", re.I)
_LOCAL_GUIDE_NEED = re.compile(
    r"\b(?:onboard(?:ing)?|new contributors?|new developers?|developer setup|local verification)\b"
    r"|\b(?:document\w*|explain|run(?:ning)?|repeat(?:able)?)\b[^.!?\n]{0,55}\b(?:unit tests?|local tests?|test command|test suite|local checks?)\b"
    r"|\b(?:tests?|checks?|verification)\b[^.!?\n]{0,30}\b(?:locally|instructions?|documentation)\b", re.I)
_DECLINED_GUIDE = re.compile(
    r"\b(?:do not|don['’]t|never|avoid|exclude)\b[^.!?\n]{0,65}\b(?:onboarding|readme|guide|documentation|instructions?|test command)\b", re.I)
_TEST_ARGV = ["-B", "-m", "unittest", "discover", "-s", "tests"]


def _guide(command):
    where = "in a POSIX shell from the repository root" if command.startswith("PYTHONPATH") else "from the repository root"
    return f"## Run the unit tests\n\nRun the included Python tests {where}.\n\n```sh\n{command}\n```\n"


def _add_guide(readme, command):
    newline = "\r\n" if "\r\n" in readme else "\n"
    return readme + newline * (1 if readme.endswith("\n") else 2) + _guide(command).replace("\n", newline)


PUBLIC_GUIDE = 'document-python-public-interface'
PUBLIC_INPUTS = ('README.md', '__init__.py')


def public_guide_offer(files, objective):
    """Only describe explicit names and bindings in an admitted root package."""
    if (_DECLINED_GUIDE.search(objective) or
            not re.search(r'\b(?:extend|extending|extension|onboarding|public (?:api|interface))\b', objective, re.I)):
        return None
    readme = files.get('README.md', '')
    if not readme.strip() or not files.get('__init__.py') or '## Public package interface' in readme:
        return None
    try:
        tree = ast.parse(files['__init__.py'])
        body = tree.body
    except (ValueError, SyntaxError, RecursionError):
        return None
    bindings, declared, imported = {}, [], {}
    for node in body:
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                imported[alias.asname or alias.name] = ('.' * node.level + (node.module or ''), alias.name)
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name == '__all__':
                declared.append(node.value)
            bindings[name] = node.value
    if (len(declared) != 1 or not isinstance(declared[0], (ast.List, ast.Tuple))
            or sum(isinstance(n, ast.Name) and n.id == '__all__' for n in ast.walk(tree)) != 1):
        return None
    exports = []
    for item in declared[0].elts:
        if not isinstance(item, ast.Constant) or not isinstance(item.value, str) or not re.fullmatch(r'[A-Za-z]\w{0,79}', item.value):
            return None
        if item.value not in bindings:
            return None
        exports.append(item.value)
    if not 1 <= len(exports) <= 24 or len(set(exports)) != len(exports):
        return None
    missing = [n for n in exports if not re.search(r'(?<!\w)' + re.escape(n) + r'(?!\w)', readme)]
    if not missing:
        return None
    lines = []
    for name in exports:
        value = bindings[name]
        label = 'Declared in the package initializer.'
        if isinstance(value, ast.Dict):
            links = [imported[v.id] for k, v in zip(value.keys, value.values)
                     if k is None and isinstance(v, ast.Name) and v.id in imported]
            label = 'Mapping declared in the package initializer.'
            if links:
                label = 'Mapping that includes ' + ', '.join(f'`{symbol}` from `{module}`' for module, symbol in links) + '.'
        lines.append(f'- `{name}` — {label}')
    guide = ('## Public package interface\n\nThe [package initializer](__init__.py) lists these names in '
             '`__all__`. Check these bindings when extending the package.\n\n' + '\n'.join(lines) + '\n')
    scoped = {name: files[name] for name in PUBLIC_INPUTS}
    return dict(id=PUBLIC_GUIDE, path='README.md', question=None, objective=objective,
                title='Document the package extension interface', exports=exports, missing=missing, guide=guide,
                rationale=f'{len(missing)} of {len(exports)} declared public names are missing from the README.',
                expected='Verify the README entries against the pinned initializer on both copies.',
                sources=list(PUBLIC_INPUTS), before_sha256=_sha(readme), after_sha256=_sha(_append_public_guide(readme, guide)),
                scope_sha256=_sha(json.dumps(_pins(scoped), sort_keys=True)))


def _append_public_guide(readme, guide):
    newline = '\r\n' if '\r\n' in readme else '\n'
    return readme + newline * (1 if readme.endswith('\n') else 2) + guide.replace('\n', newline)


def _public_checks(offer):
    # Both stages run only product-owned Python. The two project files are data.
    start = """import ast
from pathlib import Path
import unittest
root = Path(__file__).resolve().parents[1] / 'source'
"""
    declarations = start + f"""
class PackageTest(unittest.TestCase):
    def test_pinned_declaration(self):
        nodes = ast.parse((root / '__init__.py').read_text(encoding='utf-8')).body
        declared = [ast.literal_eval(n.value) for n in nodes if isinstance(n, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == '__all__' for t in n.targets)]
        self.assertEqual([list(value) for value in declared], [{offer['exports']!r}])
"""
    guide = start + f"""
class GuideTest(unittest.TestCase):
    def test_public_interface_guide(self):
        content = (root / 'README.md').read_text(encoding='utf-8')
        self.assertIn({offer['guide']!r}, content)
"""
    return [('public_declarations', 'Pinned public declaration matches the guide scope', declarations),
            ('public_guide', 'README documents the declared interface', guide)]


def _documentation_offer(files, objective):
    if not isinstance(objective, str) or _DECLINED_GUIDE.search(objective):
        return None
    general = re.search(r"\bwhat (?:should|can|could) (?:we|i|the team) improve\b", objective, re.I)
    if not (general or _LOCAL_GUIDE_NEED.search(objective)):
        return None
    readme = files.get("README.md", "")
    if not readme.strip() or _RUNNER_MENTION.search(readme):
        return None
    if any(not permitted(p) or "\\" in p or "\x00" in p or PurePosixPath(p).as_posix() != p for p in files):
        return None
    names = {p.casefold() for p in files}
    if (len(names) != len(files) or sum(len(body.encode("utf-8")) for body in files.values()) > 2 * 1024 * 1024
            or any(any(str(parent).casefold() in names for parent in PurePosixPath(p).parents) for p in files)):
        return None
    tests = sorted(p for p in files if p.startswith("tests/") and PurePosixPath(p).match("test*.py"))
    if not tests or any(len(PurePosixPath(p).parts) != 2 or not _unittest_file(files[p]) for p in tests):
        return None
    # The command must resolve unittest and Python's own startup modules from the interpreter.
    for p in files:
        relative = p.removeprefix("src/")
        if relative.split("/")[0].removesuffix(".py") in sys.stdlib_module_names | {"sitecustomize", "usercustomize"}:
            return None
    src_layout = any(p.startswith("src/") and p.endswith(".py") for p in files)
    command = ("PYTHONPATH=src " if src_layout else "") + "python " + " ".join(_TEST_ARGV)
    return {
        "id": "document-unittest-command", "question": None, "keep_label": None, "objective": objective,
        "title": "Document a local command for the included Python unit tests",
        "change_label": "Document how to run the local tests", "path": "README.md", "command": command,
        "rationale": (f"The selected source contains {len(tests)} Python unit test file(s). "
                      "The root README has no recognised local test command."),
        "expected": "The README shows the command and the same included unit tests pass on both copies.",
        "before_sha256": _sha(readme), "after_sha256": _sha(_add_guide(readme, command)),
        "scope_sha256": _sha(json.dumps(_pins(files), sort_keys=True, separators=(",", ":"))),
        "sources": ["README.md", *tests],
    }


def _documentation_checks(command):
    root = '''import os
from pathlib import Path

source = Path(__file__).resolve().parents[1] / "source"
'''
    documentation = root + f'''
import unittest

class ReadmeCheck(unittest.TestCase):
    def test_command_is_documented(self):
        content = (source / "README.md").read_text(encoding="utf-8")
        self.assertIn({command!r}, content.splitlines())
'''
    # Replace the disposable P4 worker with the interpreter invocation shown in
    # the README. Its actual exit code, test count and output reach run_gate.
    suite = root + '''
import resource
import sys

for limit, maximum in [(resource.RLIMIT_CPU, 8), (resource.RLIMIT_FSIZE, 131072),
                       (resource.RLIMIT_NOFILE, 64), (resource.RLIMIT_NPROC, 1)]:
    hard = resource.getrlimit(limit)[1]
    bound = maximum if hard == resource.RLIM_INFINITY else min(hard, maximum)
    resource.setrlimit(limit, (bound, bound))
os.chdir(source)
env = dict(os.environ, PYTHONNOUSERSITE="1")
'''
    if command.startswith("PYTHONPATH=src "):
        suite += 'env["PYTHONPATH"] = "src"\n'
    suite += f"os.execve(sys.executable, [sys.executable, *{_TEST_ARGV!r}], env)\n"
    return [("documentation", "README includes the proposed command", documentation),
            ("suite", "Run the documented command on the included Python tests", suite)]


def _write_tree(folder, files):
    for name, content in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode("utf-8"))


def _git(cwd, *args):
    """Only operate on the fresh case repository with target configuration excluded."""
    exe = shutil.which('git', path='/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin')
    if not exe:
        raise ValueError('Isolated improvements require a local Git executable.')
    env = {'PATH':'/usr/bin:/bin', 'HOME':'/nonexistent', 'GIT_CONFIG_NOSYSTEM':'1',
           'GIT_CONFIG_GLOBAL':'/dev/null', 'GIT_ATTR_NOSYSTEM':'1', 'GIT_TERMINAL_PROMPT':'0',
           'GIT_CEILING_DIRECTORIES':str(cwd.parent), 'LC_ALL':'C'}
    command = [exe, '-c', 'protocol.allow=never', '-c', 'core.hooksPath=/dev/null',
               '-c', 'core.fsmonitor=false', '-c', 'core.autocrlf=false', '-c', 'commit.gpgsign=false',
               '-c', 'user.name=Assessment', '-c', 'user.email=assessment@localhost', *args]
    with Popen(command, cwd=cwd, env=env, stdin=DEVNULL, stdout=PIPE, stderr=PIPE) as process:
        try:
            output, error = process.communicate(timeout=15)
        except TimeoutExpired:
            process.kill()
            process.communicate()
            raise ValueError('Private Git worktree preparation timed out.') from None
        if process.returncode:
            raise ValueError('Private Git worktree preparation failed: ' + error.decode('utf-8','replace')[:300])
    return output.decode().strip()


def _read_tree(folder, expected):
    """Check the materialised bytes that actually supply the isolated verifier."""
    contents = {path: (folder/path).read_bytes().decode('utf-8') for path in expected}
    if _pins(contents) != _pins(expected):
        raise ValueError('The private worktree differs from the approved source.')
    return contents


def _run(gate, files):
    try:
        return run_gate(gate, files)
    except OSError as error:
        return {**gate, "status": "blocked", "tests": 0, "output": f"Isolated check unavailable: {error}"}


def _guide_outcome(checks):
    documentation, suite = checks
    if any(row[side]["status"] == "blocked" for row in checks for side in ("baseline", "candidate")):
        return "blocked", "Isolation blocked a check. The proposed README instruction is unverified."
    if documentation["baseline"]["status"] != "failed" or documentation["candidate"]["status"] != "passed":
        return "failed", "The README comparison did not confirm that the proposed command was introduced."
    if (suite["baseline"]["status"] == suite["candidate"]["status"] == "passed"
            and suite["candidate"]["tests"] == suite["baseline"]["tests"] > 0):
        count = suite["candidate"]["tests"]
        return "verified", (f"The candidate README now gives the local test command. "
                            f"It ran {count} passing test{'s' if count != 1 else ''} on each copy.")
    return "failed", "The candidate README contains the command. Its two runs did not establish matching passing tests."


def planned_checks(offer):
    if offer['id'] == PUBLIC_GUIDE:
        scripts = _public_checks(offer)
    else:
        scripts = _documentation_checks(offer['command'])
    for key, label, body in scripts:
        name = f'test_owner_{key}.py'
        command = ['python','-I','-B','-m','unittest','discover','-s','tests','-p',name]
        yield key, label, name, command, body


def verify(folder, files, proposal, *, source_revision=None):
    """Bind an approved offer to fresh admitted bytes and retain the two runs in the case."""
    if not isinstance(proposal, dict):
        raise ValueError("Select an available isolated change.")
    public = proposal.get('id') == PUBLIC_GUIDE
    baseline = {name: files[name] for name in PUBLIC_INPUTS} if public else dict(files)
    offered = (public_guide_offer(baseline, proposal.get("objective", "")) if public
               else _documentation_offer(baseline, proposal.get("objective", "")))
    if offered is None or offered != proposal:
        raise ValueError("The approved change does not match the current source and objective.")
    path = offered["path"]
    if public:
        replacement = _append_public_guide(baseline[path], offered['guide'])
    else:
        replacement = _add_guide(baseline[path], offered["command"])
    candidate = {**baseline, path: replacement}
    folder = Path(folder).resolve(strict=True)
    name = "isolated-check-" + uuid4().hex
    stage = folder / name
    stage.mkdir(mode=0o700)
    origin = stage / 'baseline'
    isolated = stage / 'candidate'
    _write_tree(origin, baseline)
    _git(origin, 'init', '--quiet', '--template=')
    _git(origin, 'add', '--force', '--', '.')
    _git(origin, 'commit', '--quiet', '-m', 'Admitted baseline')
    base_commit = _git(origin, 'rev-parse', 'HEAD')
    _git(origin, 'worktree', 'add', '--quiet', '--detach', str(isolated), base_commit)
    if _git(isolated, 'rev-parse', 'HEAD') != base_commit or _git(isolated, 'rev-parse', '--show-toplevel') != str(isolated):
        raise ValueError('Could not bind the isolated worktree to its baseline commit.')
    (isolated / path).write_bytes(replacement.encode('utf-8'))
    baseline = _read_tree(origin, baseline)
    candidate = _read_tree(isolated, candidate)
    diff = difflib.unified_diff(baseline[path].splitlines(keepends=True),
                                candidate[path].splitlines(keepends=True), "a/" + path, "b/" + path)
    # Git needs the marker to apply a patch if the old README has no final newline.
    patch = "".join(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n" for line in diff)
    (stage / "change.diff").write_bytes(patch.encode("utf-8"))
    prefix = "source/"
    old_copy = {prefix + p: body for p, body in baseline.items()}
    new_copy = {prefix + p: body for p, body in candidate.items()}
    checks = []
    for identifier, label, script, command, adapter in planned_checks(offered):
        harness = {"tests/" + script: adapter}
        _write_tree(stage / "harness", harness)
        gate = {"id": identifier, "scope": "isolated",
                "command": command}
        checks.append({
            "id": identifier, "label": label, "harness": f"{name}/harness/tests/{script}",
            "baseline": _run(gate, {**old_copy, **harness}),
            "candidate": _run(gate, {**new_copy, **harness}),
        })
    for check in checks:
        for side, contents in [('baseline',baseline), ('candidate',candidate)]:
            reading = check[side]
            reading.update(tool='CPython unittest', version=platform.python_version(),
                           executable=sys.executable, source_sha256=_sha(json.dumps(_pins(contents), sort_keys=True)),
                           revision=source_revision or base_commit, baseline_commit=base_commit,
                           harness_sha256=hashlib.sha256((folder/check['harness']).read_bytes()).hexdigest(),
                           output_sha256=_sha(reading['output']), exit_status=reading.get('exit_code'),
                           output_scope='P4 retained combined output, up to 65536 bytes.')
    if public:
        declaration, guide = checks
        states = [c[side]['status'] for c in checks for side in ('baseline', 'candidate')]
        if 'blocked' in states:
            status, summary = 'blocked', 'The isolated comparison could not complete.'
        elif (states == ['passed', 'passed', 'failed', 'passed']
              and all(c[s]['tests'] == 1 for c in checks for s in ('baseline', 'candidate'))
              and 'AssertionError' in guide['baseline']['output']):
            status = 'verified'
            summary = (f"The isolated README documents all {len(offered['exports'])} public names. "
                       f"{len(offered['missing'])} were missing in the original. The pinned declaration passed on both copies.")
        else:
            status, summary = 'failed', 'The comparison did not verify the proposed documentation change.'
    else:
        status, summary = _guide_outcome(checks)
    result = {
        "status": status, "summary": summary, "checks": checks, "proposal_id": offered["id"],
        "source_revision": source_revision, "private_baseline_commit": base_commit, "git_version": _git(origin, "--version"),
        "candidate_kind": "detached Git worktree of admitted baseline",
        "at_utc": datetime.now(timezone.utc).isoformat(), "source_sha256": _pins(baseline), "approved": offered,
        "candidate_sha256": _pins(candidate), "baseline": name + "/baseline",
        "candidate": name + "/candidate", "patch": name + "/change.diff", "receipt": name + "/receipt.json",
    }
    (stage / "receipt.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result
