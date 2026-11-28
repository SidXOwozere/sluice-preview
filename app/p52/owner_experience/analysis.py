"""Local projections of admitted source. All operating outcomes come from test receipts."""
import ast
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import tomllib

from p4.product_views import diagram

from p52 import sources
from . import python_adapter as adapter


CODE = {'.py', '.cjs', '.mjs', '.cts', '.mts', '.js', '.ts', '.jsx', '.tsx', '.cs', '.java', '.rs', '.rb', '.go', '.php', '.sql', '.sh'}
MAX_READ = None  # Optional diagnostic budget for callers requesting a preview.
MAX_BYTES = 2 * 1024 * 1024
MAX_NPM_LOCK_BYTES = sources.MAX_PACKAGE_BYTES


def row(title, detail):
    return {'title': title, 'detail': detail}


def inventory(root, *, commit=None):
    sources.direct_path(str(root),[root])
    if (root / '.git').exists() or (root / '.git').is_symlink():
        return sources.repository_inventory(root, commit=commit)
    if commit is not None:
        raise ValueError('Commit assessment requires a standalone Git repository.')
    return sources.folder_inventory(root)


def committed_blob_limit(path):
    return sources.source_byte_limit(path)


def pinned_bytes(root, entry, name, remaining):
    blob = entry['files'][name]
    if entry.get('commit'):
        size = int(sources.git(root, 'cat-file', '-s', blob))
        limit = min(committed_blob_limit(name), remaining)
        if size > limit:
            return None
        return sources.git(root, 'cat-file', 'blob', blob, limit=limit)
    data = sources.local_bytes(root, name, committed_blob_limit(name))
    if data is None or hashlib.sha256(data).hexdigest() != blob:
        raise ValueError('The selected folder changed. Start a fresh analysis.')
    return data if len(data) <= remaining else None


def committed_text(root, entry, paths, omissions=None):
    """Read pinned objects in two bounded Git calls. Never materialise a checkout."""
    import io
    import tempfile
    objects = dict.fromkeys(entry['files'][path] for path in paths)
    def batch(option, hashes, limit):
        with tempfile.TemporaryFile() as request:
            request.writelines((oid + '\n').encode('ascii') for oid in hashes)
            request.seek(0)
            return sources.git(root, 'cat-file', option, input_stream=request, limit=limit)
    sizes = {}
    for line in batch('--batch-check', objects, max(1024, len(objects) * 110)).splitlines():
        oid, kind, length = line.decode('ascii').split()
        if kind != 'blob' or oid not in objects:
            raise ValueError('A pinned source blob is unavailable.')
        sizes[oid] = int(length)
    chosen, total = {}, 0
    for path in paths:
        oid = entry['files'][path]
        size = sizes[oid]
        if size <= committed_blob_limit(path) and total + size <= sources.MAX_FOLDER_BYTES:
            chosen[path] = oid
            total += size
        elif omissions is not None:
            omissions[path] = 'per-file byte limit' if size > committed_blob_limit(path) else 'aggregate byte limit'
    hashes = dict.fromkeys(chosen.values())
    stream = io.BytesIO(batch('--batch', hashes, total + 110 * len(hashes)))
    blobs = {}
    for expected in hashes:
        oid, kind, size = stream.readline().decode('ascii').split()
        if oid != expected or kind != 'blob' or int(size) != sizes[oid]:
            raise ValueError('Git returned a different blob from the inventory.')
        blobs[oid] = stream.read(int(size))
        if stream.read(1) != b'\n':
            raise ValueError('Incomplete Git blob.')
    return {path: blobs[oid] for path, oid in chosen.items()}


def read_scope(root, entry, prefix, objective=""):
    eligible = [name for name in sorted(entry['files']) if not prefix or name.startswith(prefix)
                or name == 'README.md']
    # Prioritise likely tests and follow their imports before spending the rest
    # of the existing read budget. All paths must already be in the inventory.
    terms = set(re.findall(r'[a-z]{3,}', objective.lower())) - {'the','does','should','return','when','with','from'}
    def priority(name):
        hits = sum(term in name.lower() for term in terms)
        config = PurePosixPath(name).name in {'pyproject.toml', 'setup.cfg', 'setup.py'}
        return (not config, not test_file(name), -hits, name)
    if MAX_READ is None:
        pending = sorted(eligible, key=sources.admission_priority)
    else:
        pending = sorted(eligible, key=priority) if objective else list(eligible)
    reasons = {}
    committed = committed_text(root, entry, pending, reasons) if entry.get('commit') and MAX_READ is None else None
    attempted = []
    files, omissions, used = {}, [], 0
    if MAX_READ is None:
        pending.reverse()
    while pending and (MAX_READ is None or len(attempted) < MAX_READ):
        name = pending.pop() if MAX_READ is None else pending.pop(0)
        attempted.append(name)
        data = (committed.get(name) if committed is not None else
                pinned_bytes(root, entry, name, sources.MAX_FOLDER_BYTES - used))
        if data is not None:
            used += len(data)
        if data is None or b'\0' in data:
            omissions.append(name)
            reasons.setdefault(name, 'binary data' if data is not None else 'file or aggregate byte limit')
            continue
        try:
            files[name] = data.decode('utf-8')
        except UnicodeDecodeError:
            omissions.append(name)
            reasons[name] = 'invalid UTF-8'
            continue
        if MAX_READ is not None and objective and test_file(name) and name.endswith('.py'):
            try:
                tree = ast.parse(files[name])
                modules = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
                modules.update(a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names)
                tails = tuple('/'+m.replace('.', '/')+ending for m in modules for ending in ('.py','/__init__.py'))
                followed = [p for p in pending if ('/'+p).endswith(tails)]
                if followed:
                    taken = set(followed)
                    pending = followed + [p for p in pending if p not in taken]
            except (SyntaxError, ValueError, RecursionError):
                pass
        if MAX_READ is not None and objective and name.endswith('.py'):
            # Package markers affect the runner's native module and test IDs.
            markers = [str(parent / '__init__.py') for parent in PurePosixPath(name).parents]
            pending = [p for p in pending if p in markers] + [p for p in pending if p not in markers]
    coverage = dict(eligible=len(eligible), inspected=len(files), omitted=omissions,
                    outside_budget=len(pending), excluded=entry['excluded'],
                    omission_reasons=reasons, bytes_read=used,
                    byte_limits=dict(ordinary_file=sources.MAX_BLOB, committed_npm_lockfile=MAX_NPM_LOCK_BYTES,
                                     package_manifest_or_lock=sources.MAX_PACKAGE_BYTES, test_source=sources.MAX_TEST_BYTES,
                                     total=sources.MAX_FOLDER_BYTES),
                    outside_scope=len(entry['files']) - len(eligible), capped=entry.get('capped', False), attempted=attempted, deferred=pending)
    return files, coverage


def test_file(name):
    path = PurePosixPath(name)
    return (path.suffix in CODE and (path.name in {'test.py', 'tests.py'} or path.name.startswith('test_') or path.stem.endswith(('_test','Test','Tests','.test','.spec'))))


def branches(node, depth=0):
    here = depth + isinstance(node, (ast.If, ast.For, ast.While, ast.Try, ast.With))
    return max([here, *(branches(child, here) for child in ast.iter_child_nodes(node))])


def python_facts(files, name, revision, is_git, receipts=None):
    py = {path: value for path, value in files.items() if path.endswith('.py')}
    if is_git and py:
        target = adapter.Target(name, revision)
        inputs = [adapter.Source(p, v.encode()) for p, v in py.items()]
        budget = adapter.Budget(len(inputs), max(1, sum(len(f.content) for f in inputs)))
        measured = adapter.scan_python(inputs, target, budget=budget, selection_complete=True)
        syntax = adapter.normalize(measured, expected_target=target)['observations']
        if receipts is not None:
            invocation = measured.execution
            receipts.append(dict(tool=invocation['tool_id'],version=invocation['tool_version'],revision=revision,
                scope={r['path']:r['sha256'] for r in syntax},configuration=invocation['configuration'],
                command=invocation['callable'],exit_status=invocation['exit_status'],status='completed',
                observations=syntax,output_sha256=invocation['raw_sha256'],
                limitations=['Source parser diagnostics for the admitted Git blobs. No target execution.']))
    else:
        syntax = []
    package_roots = {PurePosixPath(p).parent for p in files if PurePosixPath(p).name == 'pyproject.toml'}
    imports, nested, sensitive = [], [], []
    for path, value in py.items():
        try:
            tree = ast.parse(value, filename=path)
        except (SyntaxError, ValueError, RecursionError) as error:
            if not is_git:
                syntax.append({'path': path, 'parse_status': 'syntax_error' if isinstance(error, SyntaxError) else 'not_established'})
            continue
        if not is_git:
            syntax.append({'path':path, 'parse_status':'parse_ok'})
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                try:
                    depth = branches(node)
                except RecursionError:
                    continue
                if depth >= 4:
                    nested.append((depth, path, node.name, node.lineno))
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ('eval','exec'):
                sensitive.append((path, node.lineno, node.func.id))
            if isinstance(node, ast.ImportFrom):
                modules = [node.module] if node.module else [alias.name for alias in node.names]
            elif isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            else:
                continue
            importer = PurePosixPath(path)
            level = getattr(node,'level',0)
            if level:
                if level >= len(importer.parts):
                    continue
                roots = [importer.parents[level-1]]
            else:
                nearest = next((parent for parent in importer.parents if parent in package_roots),PurePosixPath('.'))
                roots = [nearest, nearest/'src']
            for module in modules:
                candidates = []
                for source_root in roots:
                    prefix = source_root.joinpath(*module.split('.'))
                    for candidate in (str(prefix)+'.py',str(prefix/'__init__.py')):
                        if candidate in py:
                            candidates.append(candidate)
                if len(candidates)==1 and candidates[0]!=path:
                    imports.append((path,candidates[0],node.lineno))
    return syntax, sorted(nested, reverse=True), sensitive, imports


def js_edges(files):
    edges = []
    for path,text in files.items():
        if PurePosixPath(path).suffix not in {'.js','.jsx','.ts','.tsx'}:
            continue
        import posixpath
        for match in re.finditer(r"""(?m)^\s*(?:import\s+(?:[^;\n]*?\sfrom\s+)?|(?:const|let)\s+[^;\n=]+\s*=\s*require\(\s*)["'](\.[^'"\n]+)["']""", text):
            base = posixpath.normpath(posixpath.join(posixpath.dirname(path), match[1]))
            matches = [p for p in files if p == base or p.rsplit('.',1)[0] in (base, base + '/index')]
            if len(matches) == 1 and matches[0] != path:
                edges.append((path,matches[0],1+text.count('\n',0,match.start())))
    return edges


def architecture(edges, aliases=None):
    selected, nodes = [], []
    for start, end, line in sorted(set(edges), key=lambda e: (len(e[0]), e)):
        if (start,end) in selected or len(set(nodes+[start,end])) > 4:
            continue
        selected.append((start,end))
        nodes = list(dict.fromkeys(nodes+[start,end]))
        if len(selected) == 3:
            break
    if not nodes:
        return dict(caption='No local import relationship could be established in the files read.', mermaid='', svg='')
    labels = {p:(aliases or {}).get(p, PurePosixPath(p).name) for p in nodes}
    ids = {p:'n'+str(i) for i,p in enumerate(nodes)}
    components = [{'id':ids[p], 'name':labels[p]} for p in nodes]
    links = [{'from':ids[a],'to':ids[b],'label':'references'} for a,b in selected]
    # Only simple text labels enter the Mermaid grammar, even for unusual tracked filenames.
    mermaid = ['flowchart LR'] + ['  '+ids[p]+'["'+re.sub(r'[^a-zA-Z0-9._ /-]', '_', labels[p])+'"]' for p in nodes]
    mermaid += ['  '+ids[a]+' --> '+ids[b] for a,b in selected]
    return dict(caption='Arrows follow imports between the selected files.', mermaid='\n'.join(mermaid),
                svg=diagram(dict(components=components,edges=links)))


def dependencies(files):
    reports = []
    for name,text in files.items():
        base = PurePosixPath(name).name.lower()
        try:
            if base == 'pyproject.toml':
                project = tomllib.loads(text)
                picked = project.get('project',{}).get('dependencies',[])
            elif base == 'package.json':
                picked = list(json.loads(text).get('dependencies',{}))
            elif base == 'requirements.txt':
                picked = [s.strip() for s in text.splitlines() if s.strip() and not s.lstrip().startswith(('#','-'))]
            else:
                continue
            if not isinstance(picked,list) or not all(isinstance(p,str) for p in picked):
                raise ValueError()
            # Show package names only. Dependency URLs and credential values never enter a report.
            names = [m[0] for p in picked if (m := re.match(r'[@\w./-]+', p)) and '://' not in p and '@ ' not in p]
            reports.append(row(name, f'{len(picked)} dependency entries. '+', '.join(names[:8])))
        except (ValueError, TypeError, AttributeError, RecursionError):
            reports.append(row(name, 'The dependency manifest could not be interpreted.'))
    return reports


def analyse(files, coverage, name, revision, is_git, offer):
    code = [p for p in files if PurePosixPath(p).suffix in CODE]
    tests = [p for p in code if test_file(p)]
    docs = [p for p in files if PurePosixPath(p).name.lower().startswith('readme.')]
    syntax_receipts = []
    syntax, nested, sensitive, edges = python_facts(files, name, revision, is_git, syntax_receipts)
    edges += js_edges(files)
    parsed = sum(r['parse_status'] == 'parse_ok' for r in syntax)
    manifests = dependencies(files)
    stats = [dict(label='Code files',value=len(code)),dict(label='Source lines',value=sum(len(files[p].splitlines()) for p in code)),
             dict(label='Test files',value=len(tests)),dict(label='Files read',value=f"{len(files)} / {coverage['eligible']}")]
    def indicator(label, value, detail):
        return dict(label=label,value=value,detail=detail)
    indicators = [
        indicator('Code quality', ('Syntax checked' if parsed == len(syntax) else 'Check failures') if syntax else 'Unknown',
                  f'{parsed} of {len(syntax)} Python files parsed.' if syntax else 'No supported syntax check for this selection.'),
        indicator('Security','Review needed' if sensitive else 'Unknown',f'{len(sensitive)} direct code-evaluation calls in parsed Python.' if sensitive
                  else 'No vulnerability assessment of installed dependencies or runtime.'),
        indicator('Maintainability','Deep nesting' if nested else 'Unknown',f'{nested[0][0]} nested control blocks in {nested[0][2]}.' if nested else 'No measured debt estimate.'),
        indicator('Testing','Unverified' if tests else 'Unknown',f'{len(tests)} test files identified. Execution pending.' if tests else 'No recognised test file in the files read.'),
        indicator('Documentation','Readme found' if docs else 'Unknown',f'{len(docs)} project guides in the files read.' if docs else 'No README in the files read.')]
    problems, plan, design = [], [], []
    def problem(title, consequence):
        problems.append(dict(title=title,consequence=consequence))
    if syntax and parsed != len(syntax):
        problem('Some Python files could not be parsed','Automated checks cannot establish that these files will load.')
    if sensitive:
        problem('Code is evaluated at runtime','A developer needs to check where the evaluated input comes from.')
    if nested:
        depth,path,method,line = nested[0]
        problem('Several rules share one decision tree', f'A change to {method} can affect a neighbouring rule. It contains {depth} nested control blocks.')
        plan.append(row('Protect the branching rules before refactoring',f'Cover boundary cases in {PurePosixPath(path).name} before simplifying {method}.'))
    if not tests and code:
        problem('No test files were identified','The files read provide no repeatable check for a change in behaviour.')
        plan.append(row('Capture the expected behaviour','Add one test for the most important user outcome and run it against the baseline.'))
    if not docs and code:
        problem('No project guide was found','A new maintainer has no README in this selection to explain setup or checks.')
        plan.append(row('Document the local verification steps','Confirm the entry point and add a reproducible local check.'))
    if not plan:
        plan.append(row('Verify the main user workflow','Exercise the stated objective in isolation with a concrete input and expected output.'))
    for a,b,line in edges:
        design.append(row(f'{a} → {b}',f'Import at line {line} in {a}.'))
    developer = manifests + [row('Identified test files', ', '.join(tests) or 'None in the selected files.')]
    developer += [row('Maintainability',f'{method} in {p}, line {line}, contains {d} nested control blocks.') for d,p,method,line in nested[:6]]
    developer += [row('Security observation',f'Direct {call} call in {p} at line {line}. Input trust remains unverified.') for p,line,call in sensitive[:6]]
    audit = [row('Source revision',revision),row('Statistics','Physical lines in recognised code files include comments, blank lines and tests.'),
             row('Evidence coverage', f"{len(files)} of {coverage['eligible']} eligible files read. {coverage['outside_scope']} other permitted files outside scope. "
                 f"{coverage['excluded']} repository entries excluded by the source reader. Inventory cap reached: {coverage['capped']}."),
             row('Dependencies', 'Manifest declarations only. Installed versions and vulnerability advisories were not verified.')]
    if coverage['omitted'] or coverage['outside_budget']:
        audit.append(row('Read limits',f"{len(coverage['omitted'])} unreadable or over size limits. {coverage['outside_budget']} beyond the file limit."))
    audit += [row(p,hashlib.sha256(value.encode()).hexdigest()) for p,value in files.items()]
    return dict(stats=stats,indicators=indicators,problems=problems[:3],plan=plan,architecture=architecture(edges),
                details=dict(architect=design or [row('Relationships','No local imports resolved in the selected files.')],
                             developer=developer,audit=audit),syntax=syntax,syntax_receipts=syntax_receipts)
