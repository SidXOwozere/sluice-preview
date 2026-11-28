"""Offline checks over authorised UTF-8 source. Target configuration is never loaded."""
import hashlib
import io
import json
from pathlib import Path
import platform
import shutil
import sys
import tabnanny
import tempfile
import tokenize
import tomllib

from p4.reproduce import WSL_EXECUTION_LIMIT, bubblewrap_command, wsl_execution_blocked
from . import analysis, bundled_tools, native_sandbox, offline_osv, package_inventory

from . import capture

REGISTRY = Path(__file__).with_name('policy')
SAST = {'.py', '.js', '.ts', '.jsx', '.tsx', '.cjs', '.mjs', '.cts', '.mts', '.php'}
MANIFEST = {'pyproject.toml', 'requirements.txt', 'poetry.lock', 'uv.lock', 'package.json',
            'package-lock.json', 'npm-shrinkwrap.json', 'composer.json', 'composer.lock'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    return sha(json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode())


def finding(title, consequence, path, line, recommendation, acceptance):
    return dict(title=title, consequence=consequence, path=path, line=line,
                recommendation=recommendation, acceptance=acceptance)


def receipt(tool, revision, files, command, limitations):
    return dict(tool=tool, version=None, revision=revision,
                scope={p: sha(s.encode()) for p, s in sorted(files.items())},
                command=command, configuration={}, status='not run', exit_status=None,
                observations=[], output_sha256=None, limitations=list(limitations))


def isolated_capture(command, work, env, seconds, prefix, *, ca_certificates=False):
    if sys.platform == 'linux':
        staged = work/bundled_tools.LINUX_SCANNER_ROOT
        command = bubblewrap_command(command, work, work, ca_certificates=ca_certificates,
                                     readonly=(staged,) if staged.is_dir() else ())
    return capture.capture(command, work, env, seconds, prefix)


def scanner_ready(rec):
    if sys.platform == 'linux' and not native_sandbox.available():
        rec.update(status='blocked')
        rec['limitations'].append(WSL_EXECUTION_LIMIT if wsl_execution_blocked() else
                                  'The Linux isolation preflight did not pass. Use --doctor to check Bubblewrap.')
        return False
    return True


def scanner_entrypoint(exe, work, rec):
    if sys.platform != 'linux' or Path(exe).parent != bundled_tools.ROOT/'bin':
        return exe
    try:
        return bundled_tools.stage_linux_scanner(Path(exe).name,work)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        rec['status'] = 'error'
        rec['limitations'].append(f'The bundled scanner could not be staged or verified ({type(exc).__name__}).')
        return None


def run(rec, command, work, env, name):
    prefix = work / name
    observed = isolated_capture(command, work, env, 45, prefix, ca_certificates=rec['tool']=='Semgrep')
    rec.update(command=command, exit_status=observed['exit_status'],
               output_sha256=observed['stdout_sha256'], process=observed)
    if observed['termination']:
        rec['limitations'].append('Execution stopped: ' + observed['termination'])
    return prefix.with_suffix('.stdout').read_bytes()


def checked_document(raw, rec):
    if rec['process']['termination']:
        raise ValueError('Tool did not finish inside the capture limits.')
    try:
        return json.loads(raw)
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError('Scanner produced no usable JSON result.') from None


def staged_path(path, files):
    p = Path(path)
    if p.is_absolute() or p.parts[:1] != ('subject',) or '..' in p.parts:
        raise ValueError('Unbound scanner path.')
    original = p.relative_to('subject').as_posix()
    if original not in files:
        raise ValueError('Scanner referenced a file outside the submitted scope.')
    return original


def semgrep(files, revision, work, env):
    selected = {p: s for p, s in files.items() if Path(p).suffix.lower() in SAST}
    rec = receipt('Semgrep', revision, selected, [], ['Direct evaluation syntax only. Reachability and input trust require review.'])
    findings = []
    exe = shutil.which('semgrep', path=env['PATH'])
    if not selected or not exe:
        rec['limitations'].append('No applicable source.' if not selected else 'Semgrep executable unavailable.')
        return rec, findings
    if not scanner_ready(rec):
        return rec, findings
    bundled = Path(exe).parent == bundled_tools.ROOT/'bin'
    exe = scanner_entrypoint(exe,work,rec)
    if not exe:
        return rec, findings
    recipe = json.loads((REGISTRY / 'semgrep-offline-recipe.json').read_bytes())
    rule = REGISTRY / 'semgrep-direct-eval.yml'
    php_rule = Path(__file__).with_name('php-evaluation.yml')
    if sha(rule.read_bytes()) != recipe['rules_sha256']:
        rec['limitations'].append('The packaged rule differs from the approved recipe.')
        return rec, findings
    argv = recipe['argv_template'][:-1]
    argv[0], argv[argv.index('--config') + 1] = exe, str(rule)
    rules = [rule]
    if bundled:
        argv.extend(['--experimental','--x-no-python-schema-validation'])
    if any(Path(p).suffix.lower() == '.php' for p in selected):
        argv.extend(['--config', str(php_rule)])
        rules.append(php_rule)
    # The tree contains only admitted files. A directory argument avoids OS argv limits.
    argv.append('subject')
    rec['configuration'] = {'rules': {str(r): sha(r.read_bytes()) for r in rules},
                            'recipe_sha256': sha((REGISTRY / 'semgrep-offline-recipe.json').read_bytes())}
    if sys.platform == 'linux':
        paths = {}
        for rule_path in rules:
            staged = work / rule_path.name
            staged.write_bytes(rule_path.read_bytes())
            paths[str(rule_path)] = str(staged)
        argv = [paths.get(arg, arg) for arg in argv]
    # Semgrep otherwise skips test directories using its built-in ignore list.
    ignore = work / 'subject/.semgrepignore'
    ignore.touch(exist_ok=False)
    rec['configuration']['semgrepignore'] = 'empty, created by the assessor'
    try:
        raw = run(rec, argv, work, env, 'semgrep-scan')
    finally:
        ignore.unlink()
    try:
        doc = checked_document(raw, rec)
        rec['version'] = doc['version']
        scanned = [staged_path(p, files) for p in doc['paths']['scanned']]
        scanned = sorted(p for p in scanned if p in selected)
        rec['configuration']['files_scanned'] = scanned
        rec['configuration']['files_unscanned'] = sorted(set(selected) - set(scanned))
        rec['configuration']['parser_errors'] = [{'type': e.get('type'), 'code': e.get('code')}
                                                 for e in doc['errors']]
        mapping = {'subject/' + p: {'path': p, 'sha256': rec['scope'][p], 'size_bytes': len(s.encode())}
                   for p, s in selected.items()}
        contents = {p: s.encode() for p, s in selected.items()}
        observations = capture.semgrep_observations(doc, mapping, contents)
        for row in observations:
            name, line = row['source']['path'], row['span']['start']['line']
            rec['observations'].append(dict(rule=row['rule_id'], path=name, line=line, span=row['span']))
            findings.append(finding('Source evaluates an expression', 'If user-controlled data reaches this call, application behaviour may change.',
                name, line, 'Trace the input to this call and replace dynamic evaluation if external data reaches it.',
                'An independent review records the origin of the input and a test covers the intended operation.'))
            if row['rule_id'].endswith('python.direct-eval-call'):
                raw_source = contents[name]
                start, end = row['span']['start'], row['span']['end']
                def byte_column(offset):
                    return offset - (raw_source.rfind(b'\n', 0, offset) + 1)
                findings[-1]['eval_span'] = [byte_column(start['offset']), end['line'], byte_column(end['offset'])]
        incomplete = (doc['errors'] or doc.get('skipped_rules') or rec['configuration']['files_unscanned']
                      or doc['paths'].get('skipped'))
        if rec['exit_status'] != 0:
            rec['status'] = 'error'
        else:
            rec['status'] = 'partial' if incomplete else 'completed'
        if incomplete:
            rec['limitations'].append('Some submitted files or rules were skipped or returned parser errors.')
    except (ValueError, UnicodeError, KeyError, TypeError, AttributeError) as exc:
        rec.update(status='error', observations=[])
        rec['limitations'].append(f'Could not validate bound scanner output ({type(exc).__name__}).')
        findings = []
    return rec, findings


def secrets(files, revision, work, env):
    rec = receipt('Gitleaks', revision, files, [], [
        'Embedded rules over admitted file contents. Ignored rule paths, excluded files and Git history remain outside the result.',
        'A pattern match needs review. Secret values and matched lines are withheld.'])
    exe = shutil.which('gitleaks', path=env['PATH'])
    findings = []
    if not files or not exe:
        rec['limitations'].append('No source supplied.' if not files else 'Gitleaks executable unavailable.')
        return rec, findings
    if not scanner_ready(rec):
        return rec, findings
    exe = scanner_entrypoint(exe,work,rec)
    if not exe:
        return rec, findings
    probe = isolated_capture([exe, 'version'], work, env, 8, work / 'gitleaks-version')
    rec['version_probe'] = probe
    if probe['exit_status'] == 0:
        rec['version'] = (work / 'gitleaks-version.stdout').read_text().strip()
    config = work / 'gitleaks.toml'
    config.write_text('[extend]\nuseDefault = true\n')
    ignore = work / 'empty.ignore'
    ignore.touch()
    argv = [exe, 'dir', '--config', str(config), '--gitleaks-ignore-path', str(ignore), '--ignore-gitleaks-allow',
            '--no-banner', '--no-color', '--redact=100', '--report-format=json', '--report-path=-',
            '--exit-code=10', '--timeout=40', 'subject']
    rec['configuration'] = {'config_text': config.read_text(), 'ignore_file': 'empty', 'redaction_percent': 100}
    raw = run(rec, argv, work, env, 'gitleaks-scan')
    try:
        result = checked_document(raw, rec)
        if not isinstance(result, list) or rec['exit_status'] != (10 if result else 0):
            raise ValueError('Scan output and exit status disagree.')
        for item in result:
            path = staged_path(item['File'], files)
            line = item['StartLine']
            if type(line) is not int or not 1 <= line <= len(files[path].splitlines()):
                raise ValueError('Unbound secret detection location.')
            rec['observations'].append(dict(rule=item['RuleID'], path=path, line=line))
            findings.append(finding('Possible embedded credential', 'A credential kept in source could grant access beyond this application.',
                path, line, 'Verify whether this is an active credential and arrange removal and rotation if confirmed.',
                'A reviewer documents the classification and the same rule is rerun on the approved change.'))
        rec['status'] = 'completed'
    except (ValueError, KeyError, TypeError, AttributeError):
        rec.update(status='error', observations=[])
        rec['limitations'].append('Secret scan output could not be bound to the selected inputs.')
        findings = []
    return rec, findings


def indentation(files, revision):
    selected = {p: s for p, s in files.items() if p.endswith('.py')}
    rec = receipt('CPython tabnanny', revision, selected,
                  ['tabnanny.process_tokens(tokenize.generate_tokens(StringIO(text).readline))'],
                  ['Examines ambiguous Python indentation only.'])
    rec.update(version=platform.python_version(), configuration={'input': 'admitted UTF-8 text'})
    rows, findings = [], []
    for path, body in selected.items():
        try:
            tabnanny.process_tokens(tokenize.generate_tokens(io.StringIO(body).readline))
        except tabnanny.NannyNag as exc:
            rows.append(dict(path=path, line=exc.get_lineno(), result='ambiguous indentation'))
            findings.append(finding('Ambiguous indentation', 'Different tab widths can change how a maintainer reads this block.',
                path, exc.get_lineno(), 'Use consistent leading whitespace in the affected block.',
                'The same tabnanny check and the relevant existing tests pass on the approved change.'))
            findings[-1]['whole_line'] = True
        except (IndentationError, SyntaxError, tokenize.TokenError, ValueError, RecursionError) as exc:
            rows.append(dict(path=path, line=getattr(exc, 'lineno', None), result='tokenizer error'))
    rec.update(observations=rows, output_sha256=digest(rows),
               status=('partial' if any(r['result']=='tokenizer error' for r in rows) else 'completed') if selected else 'not applicable')
    return rec, findings


def dependency_files(files, revision):
    selected = {p: s for p, s in files.items() if Path(p).name in MANIFEST}
    rec = receipt('Dependency manifest inspection', revision, selected, ['checks.dependency_files(files, revision)'],
                  ['Counts direct runtime declarations or literal lock entries. Installed versions and vulnerability advisories are unverified.'])
    rec.update(version=sha(Path(__file__).read_bytes()), configuration={'formats': sorted(MANIFEST)})
    projects = package_inventory.discover(files)
    rows = []
    for path, src in selected.items():
        base = Path(path).name
        try:
            if base.endswith('.toml') or base in {'uv.lock', 'poetry.lock'}:
                doc = tomllib.loads(src)
                if base == 'pyproject.toml':
                    entries = doc.get('project', {}).get('dependencies', [])
                    if 'dependencies' in doc.get('project', {}).get('dynamic', []):
                        raise ValueError('dynamic dependency data')
                else:
                    entries = doc['package']
            elif base == 'requirements.txt':
                entries = [s for s in src.splitlines() if s.strip() and not s.lstrip().startswith('#')]
                if any(s.lstrip().startswith('-') or s.rstrip().endswith('\\') for s in entries):
                    raise ValueError('requires additional pip inputs')
            else:
                doc = json.loads(src)
                if base == 'composer.lock':
                    entries = doc['packages'] + doc.get('packages-dev', [])
                elif base in {'package-lock.json', 'npm-shrinkwrap.json'}:
                    if 'packages' not in doc:
                        raise ValueError('legacy npm lock format')
                    entries = [k for k in doc['packages'] if k]
                else:
                    entries = doc.get('require' if base == 'composer.json' else 'dependencies', {})
            if not isinstance(entries, (dict, list)):
                raise ValueError('invalid manifest field type')
            rows.append(dict(path=path, entries=len(entries), status='counted'))
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            rows.append(dict(path=path, entries=None, status='unresolved manifest'))
    rec.update(observations=rows, output_sha256=digest(rows),
               status=('partial' if any(r['entries'] is None for r in rows) else 'completed') if rows else 'not applicable')
    osv_inputs = {p: s for p, s in files.items() if offline_osv.input_kind(p) or Path(p).name in
                  package_inventory.MANAGERS.keys() | {'pnpm-workspace.yaml'}}
    osv = receipt('OSV-Scanner', revision, osv_inputs, [], [])
    advisories, advisory_summary = offline_osv.scan(osv_inputs, osv, capture)
    counted = [r['entries'] for r in rows if r['entries'] is not None]
    known = sum(counted)
    return [rec, osv], dict(value=f'{known} manifest entries' if counted else ('Unresolved manifests' if rows else 'No manifest inspected'),
        detail=f'{len(rows)} recognised manifest or lock file(s). {advisory_summary}', manifests=rows, projects=projects,
        lockfiles=[dict(path=p, manager=package_inventory.LOCK_MANAGERS[Path(p).name],
                        advisory_supported=Path(p).name in offline_osv.LOCKS)
                   for p in sorted(files) if Path(p).name in package_inventory.LOCK_MANAGERS],
        advisories=advisories, advisory_summary=advisory_summary)


def composer_lock(files, revision, work, env):
    pairs = sorted(p for p in files if Path(p).name == 'composer.json'
                   and str(Path(p).with_name('composer.lock')) in files)
    scope = {p: files[p] for m in pairs for p in (m, str(Path(m).with_name('composer.lock')))}
    rec = receipt('Composer lock freshness', revision, scope, [], [
        'Only compares Composer’s canonical manifest content hash with the corresponding lock.'])
    findings = []
    if not pairs:
        rec['status'] = 'not applicable'
        return rec, findings
    php, composer = (shutil.which(tool, path=env['PATH']) for tool in ('php', 'composer'))
    if not php or not composer:
        rec['limitations'].append('Installed PHP and the Composer PHAR are required.')
        return rec, findings
    if not scanner_ready(rec):
        return rec, findings
    program = Path(__file__).with_name('composer-lock.php')
    inputs = ['subject/' + p for p in pairs]
    (work / 'manifest-paths.json').write_text(json.dumps(inputs))
    rec['configuration'] = {'php_script_sha256': sha(program.read_bytes()), 'input_manifest_paths': inputs,
                            'composer_phar_sha256': sha(Path(composer).read_bytes())}
    if sys.platform == 'linux':
        staged = work / program.name
        staged.write_bytes(program.read_bytes())
        program = staged
    argv = [php, '-n', str(program), composer, 'manifest-paths.json']
    try:
        doc = checked_document(run(rec, argv, work, env, 'composer-freshness'), rec)
        rec['version'] = doc['version']
        for row in doc['observations']:
            path = staged_path(row['path'], scope)
            status = row['status']
            if path not in pairs or status not in {'current', 'stale', 'unverified'}:
                raise ValueError('Unbound manifest result')
            rec['observations'].append(dict(path=path, lock=str(Path(path).with_name('composer.lock')), status=status))
            if status == 'stale':
                findings.append(finding('Composer lock is out of date',
                    'The recorded dependency set may differ from the application’s declared requirements.', path, 1,
                    'Review the manifest changes and refresh the lock in an approved isolated copy.',
                    'Composer reports a matching content hash and existing tests pass with the candidate lock.'))
        if sorted(r['path'] for r in rec['observations']) != pairs or rec['exit_status'] != 0:
            raise ValueError('Incomplete Composer result')
        rec['status'] = 'partial' if any(r['status'] == 'unverified' for r in rec['observations']) else 'completed'
    except (ValueError, KeyError, TypeError, AttributeError):
        rec.update(status='error', observations=[])
        rec['limitations'].append('Could not validate output from the installed Composer PHAR.')
        findings = []
    return rec, findings


def measure(files, revision, dependency_inputs=None):
    """Execute trusted offline checks on exactly the file mapping supplied by the case."""
    with tempfile.TemporaryDirectory(prefix='owner-checks-') as tmp:
        work = Path(tmp).resolve()
        subject = work / 'subject'
        subject.mkdir()
        for path, body in files.items():
            if not analysis.sources.permitted(path):
                raise ValueError('Scanner input outside the admitted source policy.')
            target = subject / path
            target.parent.mkdir(exist_ok=True, parents=True)
            target.write_bytes(body.encode())
        env = capture.environment(work)
        sast, risks = semgrep(files, revision, work, env)
        leaks, credentials = secrets(files, revision, work, env)
        freshness, lock_findings = composer_lock(files, revision, work, env)
    lint, quality = indentation(files, revision)
    manifests, dependencies = dependency_files({**files, **(dependency_inputs or {})}, revision)
    matches = len(risks) + len(credentials)
    details = f"Semgrep: {sast['status']}. Gitleaks: {leaks['status']}. Runtime security remains unverified."
    return dict(receipts=[sast, leaks, lint, freshness, *manifests], findings=credentials + risks + lock_findings + quality,
        security=dict(value=f'{matches} signal(s) for review' if matches else
                      'Scoped checks' if any(r['status'] in {'partial', 'completed'} for r in [sast, leaks]) else 'Unknown', detail=details),
        dependencies=dependencies, quality=dict(value=f"{len(quality)} indentation finding(s)" if lint['status']=='completed' else lint['status'],
        detail=f"CPython tabnanny examined {len(lint['scope'])} selected Python file(s)."))
