"""Source-level facts on the exact admitted text. Repository code and configuration are inert."""
import ast
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path, PurePosixPath
import platform
import posixpath
import re
import shutil
import subprocess
import tempfile
import time

from . import analysis

HERE = Path(__file__).resolve().parent
SUFFIXES = {'.py': 'Python', '.php': 'PHP', '.js': 'JavaScript', '.jsx': 'JavaScript',
            '.mjs': 'JavaScript', '.cjs': 'JavaScript', '.ts': 'TypeScript', '.tsx': 'TypeScript',
            '.mts': 'TypeScript', '.cts': 'TypeScript'}
TS_LIBRARIES = [Path('/Applications/Visual Studio Code.app/Contents/Resources/app/extensions/node_modules/typescript/lib/typescript.js'),
                Path('/opt/homebrew/lib/node_modules/typescript/lib/typescript.js'),
                Path('/usr/local/lib/node_modules/typescript/lib/typescript.js'),
                Path('/usr/share/nodejs/typescript/lib/typescript.js')]
FIELDS = ('symbols', 'imports', 'calls', 'interfaces', 'tests', 'flows', 'diagnostics')
CONFIG = 'Direct syntax only. Decision sites count if/loop/catch/case and inline conditionals where supported; nested callables are separate.'
JS_EXTENSIONS = ('.ts', '.tsx', '.js', '.jsx', '.mts', '.cts', '.mjs', '.cjs')
MARKERS = {'pyproject.toml': 'Python project configuration', 'setup.py': 'Python setup script',
           'package.json': 'Node package manifest', 'composer.json': 'Composer manifest',
           'tsconfig.json': 'TypeScript configuration', 'Makefile': 'Make',
           'webpack.config.js': 'webpack configuration', 'vite.config.ts': 'Vite configuration'}


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _bytes(record):
    return json.dumps(record, sort_keys=True, separators=(',', ':')).encode()


def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        origin = _name(node.value)
        return origin + '.' + node.attr if origin else ''
    return ''


class _Python(ast.NodeVisitor):
    def __init__(self):
        self.data = {field: [] for field in FIELDS}
        self.stack = []
        self.parameters = set()

    def definition(self, node):
        name = '.'.join([s['name'].rsplit('.', 1)[-1] for s in self.stack] + [node.name])
        kind = 'class' if isinstance(node, ast.ClassDef) else 'function'
        if kind == 'function' and self.stack and self.stack[-1]['kind'] == 'class':
            kind = 'method'
        symbol = dict(name=name, line=node.lineno, kind=kind)
        self.data['symbols'].append(symbol)
        outer = self.parameters
        if kind != 'class':
            symbol['decisions'] = 0
            args = node.args
            self.parameters = {arg.arg for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
            if len(node.body) >= 4:
                body = [ast.dump(stmt, include_attributes=False) for stmt in node.body]
                symbol['body_sha256'] = _sha(_bytes(body))
            if node.name.startswith('test_'):
                self.data['tests'].append(dict(name=name, line=node.lineno, kind='test function candidate'))
        else:
            self.parameters = set()
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Call):
                func = _name(decorator.func)
                if (func.rsplit('.', 1)[-1] in {'get', 'post', 'put', 'patch', 'delete', 'route'}
                        and decorator.args and isinstance(decorator.args[0], ast.Constant)
                        and isinstance(decorator.args[0].value, str) and decorator.args[0].value.startswith('/')):
                    route = decorator.args[0].value
                    detail = dict(route=route) if re.fullmatch(r'/[A-Za-z0-9/_.:{}<>-]{0,180}', route) else {}
                    self.data['interfaces'].append(dict(kind='route decorator candidate', name=func, line=decorator.lineno, **detail))
        self.stack.append(symbol)
        for statement in node.body:
            self.visit(statement)
        self.stack.pop()
        self.parameters = outer

    visit_FunctionDef = visit_AsyncFunctionDef = visit_ClassDef = definition

    def generic_visit(self, node):
        decision = isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.match_case, ast.IfExp))
        if decision and self.stack and 'decisions' in self.stack[-1]:
            self.stack[-1]['decisions'] += 1
        super().generic_visit(node)

    def visit_Import(self, node):
        for alias in node.names:
            self.data['imports'].append(dict(name=alias.name, line=node.lineno, kind='import'))

    def visit_ImportFrom(self, node):
        self.data['imports'].append(dict(name='.' * node.level + (node.module or ''), line=node.lineno,
                                         kind='from', members=[alias.name for alias in node.names]))

    def visit_Call(self, node):
        name = _name(node.func)
        if name:
            caller = self.stack[-1]['name'] if self.stack else '<module>'
            self.data['calls'].append(dict(name=name, line=node.lineno, caller=caller))
            for arg in node.args:
                if isinstance(arg, ast.Name) and arg.id in self.parameters:
                    self.data['flows'].append(dict(from_parameter=arg.id, to=name, caller=caller, line=node.lineno))
            if name in {'sqlite3.connect', 'psycopg.connect', 'psycopg2.connect', 'sqlalchemy.create_engine',
                        'requests.get', 'requests.post', 'urllib.request.urlopen', 'httpx.get'}:
                self.data['interfaces'].append(dict(kind='database or HTTP client candidate', name=name, line=node.lineno))
        self.generic_visit(node)

    def visit_Return(self, node):
        if isinstance(node.value, ast.Name) and node.value.id in self.parameters:
            self.data['flows'].append(dict(from_parameter=node.value.id, to='return', caller=self.stack[-1]['name'], line=node.lineno))
        self.generic_visit(node)


def _python(files):
    modules = {}
    for path, value in files.items():
        parser = _Python()
        try:
            tree = ast.parse(value, path, mode='exec')
            parser.visit(tree)
            if PurePosixPath(path).name == '__init__.py':
                # A package can export any attribute from executable initialization.
                parser.data['inert_initializer'] = all(
                    isinstance(stmt, ast.Pass) or
                    (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
                     and isinstance(stmt.value.value, str))
                    for stmt in tree.body)
            modules[path] = parser.data
        except SyntaxError as error:
            parser = _Python()
            parser.data['diagnostics'].append(dict(line=error.lineno, reason='Python SyntaxError'))
            modules[path] = parser.data
        except (ValueError, MemoryError, RecursionError) as error:
            modules[path] = dict(unavailable=type(error).__name__)
    return modules


def _external(files, args, timeout=30):
    if not args:
        return {}, None, None, 'Parser unavailable in the trusted tool locations.'
    with tempfile.TemporaryDirectory() as scratch, tempfile.TemporaryFile() as stream:
        try:
            # Only the trusted helper and compiler receive text. All machine/project startup options are dropped.
            result = subprocess.run(args, input=_bytes(files), cwd=scratch, stdout=stream, stderr=subprocess.DEVNULL,
                                    env={'PATH': '/usr/bin:/bin', 'HOME': scratch, 'TMPDIR': scratch, 'LC_ALL': 'C'},
                                    timeout=timeout, check=False)
            if result.returncode:
                return {}, None, result.returncode, 'The parser exited before returning results.'
            if stream.tell() > 32 * 1024 * 1024:
                return {}, None, result.returncode, 'Parser output exceeded the 32 MiB admission budget.'
            stream.seek(0)
            record = json.load(stream)
            if set(record['modules']) != set(files):
                return {}, record['version'], result.returncode, 'Parser output omitted input paths.'
            return record['modules'], record['version'], result.returncode, ''
        except (OSError, UnicodeError, ValueError, KeyError, subprocess.TimeoutExpired, RecursionError) as error:
            return {}, None, None, type(error).__name__


def _external_batches(selected, command):
    """A large parser response can fail independently of the other files."""
    batches, chunk, size = [], {}, 0
    for path, source in selected.items():
        length = len(source.encode())
        if chunk and (size + length > 768 * 1024 or len(chunk) >= 100):
            batches.append(chunk)
            chunk, size = {}, 0
        chunk[path] = source
        size += length
    if chunk:
        batches.append(chunk)
    rows, versions, receipts = {}, set(), []
    deadline = time.monotonic() + 90
    for batch in batches:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            result, version, status, reason = {}, None, None, 'Parser wall-time budget exhausted.'
        else:
            result, version, status, reason = _external(batch, command, min(30, remaining))
        rows.update(result)
        if version:
            versions.add(version)
        receipts.append(dict(paths=list(batch),exit_status=status,reason=reason,output_sha256=_sha(_bytes(result))))
    errors = sorted({r['reason'] for r in receipts if r['reason']})
    exit_status = next((r['exit_status'] for r in receipts if r['exit_status'] != 0), 0)
    return rows, ', '.join(sorted(versions)) or None, exit_status, ' '.join(errors), receipts


def _tool(name):
    # Exclude relative PATH entries and repository-supplied launchers.
    return shutil.which(name, path='/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin')


def _local_targets(path, entry, files, classes, parsed):
    file = PurePosixPath(path)
    name, kind = entry['name'], entry['kind']
    if file.suffix == '.py':
        name = name.lstrip('.')
        levels = len(entry['name']) - len(name)
        if levels > len(file.parents):
            return []
        package = file.parent
        while package.parts and str(package / '__init__.py') in files:
            package = package.parent
        roots = [file.parents[levels - 1]] if levels else [package]
        # An installed src-layout package can be reached from tests outside its own package.
        if not levels:
            marker = next((p for p in file.parents if str(p/'pyproject.toml') in files or str(p/'setup.py') in files), PurePosixPath('.'))
            roots.extend([marker, marker/'src'])
        def resolve(module):
            possibilities = set()
            for root in roots:
                stem = root.joinpath(*module.split('.')) if module else root
                possibilities.update(x for x in (str(stem)+'.py', str(stem/'__init__.py')) if x in files)
            return possibilities.pop() if len(possibilities) == 1 else None
        target = resolve(name) if name or levels else None
        if target not in parsed:
            return []
        targets = [target]
        if kind == 'from' and parsed[target].get('inert_initializer'):
            # Member imports first look up attributes on this specific package.
            # Only an inert package gives source evidence for the child fallback.
            for member in entry['members']:
                if member == '*' or member.startswith('__'):
                    continue
                child = PurePosixPath(target).parent / member
                choices = [p for p in (str(child)+'.py', str(child/'__init__.py')) if p in files]
                if len(choices) == 1 and choices[0] in parsed:
                    targets.append(choices[0])
        return targets
    if kind == '__DIR__ include' and name.startswith('/'):
        target = posixpath.normpath(posixpath.join(str(file.parent), name[1:]))
        return [target] if target in files else []
    if kind in {'namespace use', 'class reference'}:
        matches = classes.get(name.strip('\\').lower(), ())
        return list(matches) if len(matches) == 1 else []
    if file.suffix in JS_EXTENSIONS and name.startswith(('./', '../')):
        base = posixpath.normpath(posixpath.join(str(file.parent), name))
        if base in files:
            return [base]
        stem, ext = posixpath.splitext(base)
        if ext in ('.js', '.mjs', '.cjs'):
            candidates = [stem + e for e in {'.js': ('.ts','.tsx'), '.mjs': ('.mts',), '.cjs': ('.cts',)}[ext]]
        elif ext:
            candidates = []
        else:
            candidates = [p+e for p in (base, base+'/index') for e in JS_EXTENSIONS]
        choices = [p for p in candidates if p in files]
        return choices if len(choices) == 1 else []
    return []


def measure(files, revision):
    """Return result rows plus reproducible receipts for supported, admitted source."""
    languages = {p: SUFFIXES[PurePosixPath(p).suffix.lower()] for p in files if PurePosixPath(p).suffix.lower() in SUFFIXES}
    modules, receipts = {}, []
    php, node = _tool('php'), _tool('node')
    ts = next((location for location in TS_LIBRARIES if location.is_file()), None)
    php_args = [php, '-n', '-d', 'memory_limit=256M', str(HERE/'structure_php.php')] if php else []
    ts_args = [node, '--max-old-space-size=256', str(HERE/'structure_ts.cjs'), str(ts)] if node and ts else []
    for tool, accepted, command in [
        ('Python ast', {'Python'}, ['p52.owner_experience.structure._python', '(pinned UTF-8 text mapping)']),
        ('PHP tokenizer', {'PHP'}, php_args),
        ('TypeScript compiler API', {'TypeScript', 'JavaScript'}, ts_args)
    ]:
        selected = {p: files[p] for p in sorted(languages) if languages[p] in accepted}
        if not selected:
            continue
        batches = []
        if tool == 'Python ast':
            rows, version, exit_status, reason = _python(selected), platform.python_version(), None, ''
        else:
            rows, version, exit_status, reason, batches = _external_batches(selected, command)
        paths = {p: _sha(text.encode()) for p, text in selected.items()}
        diagnostics = sum(len(row.get('diagnostics', [])) for row in rows.values())
        unavailable = [p for p in selected if p not in rows or 'unavailable' in rows[p]]
        for path in selected:
            modules[path] = dict(language=languages[path], **rows.get(path, {'unavailable': reason}))
        receipt = dict(tool=tool, version=version, revision=revision, scope=paths,
                       invocation_kind='PYTHON_API' if tool == 'Python ast' else 'LOCAL_PROCESS',
                       configuration=dict(rule=CONFIG, implementation=_sha(Path(__file__).read_bytes())),
                       command=command, exit_status=exit_status,
                       status='unavailable' if len(unavailable)==len(selected) else 'partial' if unavailable else 'diagnostics' if diagnostics else 'completed',
                       parsed_files=len(selected)-len(unavailable)-sum(bool(r.get('diagnostics')) for r in rows.values()),
                       unavailable_paths=unavailable, diagnostics=diagnostics, output_sha256=_sha(_bytes(rows)),
                       limitations=[reason] if reason else [])
        receipt['limitations'].append('Static syntax only. Calls and data-flow mentions do not prove dispatch, reachability or a runtime effect. Dynamic imports and source outside the admitted scope remain unresolved.')
        if command and tool != 'Python ast':
            helper = HERE / ('structure_php.php' if tool == 'PHP tokenizer' else 'structure_ts.cjs')
            receipt['configuration'].update(helper_sha256=_sha(helper.read_bytes()), stdin='JSON object of selected paths to UTF-8 text',
                                            timeout_seconds=30, total_timeout_seconds=90, batches=batches)
            if tool == 'TypeScript compiler API':
                receipt['configuration']['compiler_sha256'] = _sha(ts.read_bytes())
        receipts.append(receipt)
    edges, test_links, findings, hotspots, frameworks = set(), set(), [], [], set()
    duplicate_bodies, classes = defaultdict(list), defaultdict(set)
    parsed = {path: row for path, row in modules.items() if 'unavailable' not in row and not row.get('diagnostics')}
    for path, data in parsed.items():
        for sym in data.get('symbols', []):
            if data['language'] == 'PHP' and sym['kind'] in {'class','interface','trait','enum'}:
                classes[sym['name'].lower()].add(path)
    known = {'fastapi':'FastAPI','flask':'Flask','django':'Django','react':'React','express':'Express',
             'vue':'Vue','next':'Next.js','@angular/core':'Angular','pytest':'pytest','unittest':'unittest'}
    for path, data in modules.items():
        for diag in data.get('diagnostics', []):
            findings.append(dict(path=path, line=diag['line'], title='Source contains a syntax diagnostic',
                consequence=f"The installed {data['language']} parser could not read this module ({diag['reason']}).",
                recommendation='Check this location against the supported language version and correct the syntax if confirmed.',
                acceptance='Parse the same pinned scope with the intended language version and retain the diagnostic comparison.'))
        if path not in parsed:
            continue
        for sym in data.get('symbols', []):
            if sym.get('decisions', 0) >= 10:
                hotspots.append(dict(path=path, **{k:sym[k] for k in ('name','line','decisions')}))
            if sym.get('body_sha256'):
                duplicate_bodies[sym['body_sha256']].append(dict(path=path, name=sym['name'], line=sym['line']))
        for entry in data.get('imports', []):
            name = entry['name']
            framework = known.get(name.split('.')[0]) if data['language']=='Python' else known.get(name)
            if framework:
                frameworks.add((framework, path, entry['line']))
            for target in _local_targets(path, entry, files, classes, parsed):
                if target != path and target in parsed:
                    edge = (path, target, entry['line'])
                    edges.add(edge)
                    if data.get('tests'):
                        test_links.add(edge)
        for interface in data.get('interfaces', []):
            if interface['kind'].startswith('WordPress'):
                frameworks.add(('WordPress',path,interface['line']))
    hotspots.sort(key=lambda item: (-item['decisions'], item['path'], item['line']))
    for spot in hotspots:
        findings.append(dict(path=spot['path'], line=spot['line'], callable=spot['name'], title=f"Review the branches in {spot['name']}",
            consequence=f"{spot['decisions']} explicit decision sites make it important to check which paths a change affects.",
            recommendation='Keep the implementation while identifying untested business rules at this location.',
            acceptance='Run a focused regression for each affected business rule on the baseline and proposed change.'))
    repeats = [group for group in duplicate_bodies.values() if len(group) > 1]
    incoming, outgoing = defaultdict(set), defaultdict(set)
    for source, target, _ in edges:
        incoming[target].add(source)
        outgoing[source].add(target)
    code = {p: s for p,s in files.items() if PurePosixPath(p).suffix.lower() in analysis.CODE}
    coverage = dict(code_files=len(code), physical_lines=sum(len(s.splitlines()) for s in code.values()),
                    unsupported=[p for p in sorted(code) if p not in languages],
                    test_candidates=[p for p in sorted(code) if analysis.sources.test_source(p)])
    return dict(receipts=receipts, modules=modules, coverage=coverage, edges=[list(e) for e in sorted(edges)], findings=findings,
                languages=dict(Counter(languages.values())), test_links=[list(e) for e in sorted(test_links)],
                frameworks=[dict(name=n,path=p,line=line) for n,p,line in sorted(frameworks)],
                build_systems=[dict(path=p,name=MARKERS[PurePosixPath(p).name]) for p in sorted(files) if PurePosixPath(p).name in MARKERS],
                coupling={p: dict(incoming=len(incoming[p]),outgoing=len(outgoing[p])) for p in modules},
                hotspots=hotspots, duplicate_python_bodies=repeats)
