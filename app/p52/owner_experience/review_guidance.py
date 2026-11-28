"""Purpose and evidence-backed handoff for the existing assessment workflow."""

from pathlib import PurePosixPath
import re
import tomllib


PURPOSES = {
    'adopt': ('Evaluate software for adoption', 'application-health',
              'Decide whether to start a controlled pilot.'),
    'govern': ('Review health and release readiness', 'application-health',
               'Review measured changes against the release criteria.'),
    'verify': ('Verify a requirement or fix', 'functional',
               'Compare the required behaviour with a recorded result.'),
    'extend': ('Plan an extension', 'functional',
               'Decide what to reuse and what needs a proof of concept.'),
    'design': ('Design a new application', 'functional',
               'Agree the first usable slice and how to verify it.'),
}


def python_setup(text, paths):
    """Read literal configuration as evidence. The result never grants execution."""
    try:
        manifest = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError):
        return None
    project = manifest.get('project')
    if not isinstance(project, dict):
        return None
    description = project.get('description')
    python = project.get('requires-python')
    dependencies = project.get('dependencies', [])
    dynamic = project.get('dynamic', [])
    setup = dict(path='pyproject.toml',
                 description=description.strip()[:300] if isinstance(description, str) else '',
                 python=python[:80] if isinstance(python, str) else '',
                 runtime_count=len(dependencies) if isinstance(dependencies, list) and
                 isinstance(dynamic, list) and 'dependencies' not in dynamic else None)
    tool = manifest.get('tool')
    groups = manifest.get('dependency-groups')
    tools = tool if isinstance(tool, dict) else {}
    test_requirements = []
    if isinstance(groups, dict):
        for group in ('test', 'tests'):
            items = groups.get(group)
            if isinstance(items, list):
                test_requirements.extend(m.group(0) for item in items[:30] if isinstance(item, str)
                                         and (m := re.match(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}', item)))
    native = []
    if 'tox' in tools:
        native.append('tox')
    if 'pytest' in tools or 'pytest' in test_requirements:
        native.append('pytest')
    tox = tools.get('tox')
    environments = tox.get('env_list', []) if isinstance(tox, dict) else []
    tox_base = tox.get('env_run_base') if isinstance(tox, dict) else None
    example = next((item for item in environments if isinstance(item, str) and
                    re.fullmatch(r'py3\.(?:\d{1,2})', item)), None) if isinstance(environments, list) else None
    setup.update(test_tools=native, test_requirements=sorted(set(test_requirements)),
                 tox_example=['tox','-e',example] if example and 'pytest' in native else None,
                 locked_tox=isinstance(tox_base, dict) and tox_base.get('runner') == 'uv-venv-lock-runner'
                 and tox_base.get('use_frozen_constraints') is True and 'uv.lock' in paths,
                 lock='uv.lock' if 'uv.lock' in paths else None,
                 retained_test_files=sorted(p for p in paths if 'tests' in PurePosixPath(p).parts
                                            and PurePosixPath(p).name.startswith('test_') and p.endswith('.py'))[:5])
    return setup


def uv_scope(manifest_text, lock_text):
    """Compare the declared Python package to its root lock entry. Never resolve or install."""
    manifest, lock = tomllib.loads(manifest_text), tomllib.loads(lock_text)
    project = manifest.get('project')
    if not isinstance(project, dict) or not isinstance(project.get('name'), str) or lock.get('version') != 1:
        raise ValueError('A named Python project and an admitted uv lock with format version 1 are required.')

    def normalise(value):
        return re.sub(r'[-_.]+','-',value.lower())

    def declared(items):
        if not isinstance(items, list):
            raise ValueError('A declared dependency list is invalid.')
        names = []
        for item in items:
            match = re.match(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}',item) if isinstance(item, str) else None
            if not match:
                raise ValueError('A declared dependency name could not be read.')
            names.append(normalise(match.group()))
        return sorted(set(names))

    def locked(items):
        if not isinstance(items, list):
            raise ValueError('A locked dependency list is invalid.')
        names = []
        for item in items:
            name = item.get('name') if isinstance(item, dict) else None
            if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}',name):
                raise ValueError('A locked dependency name could not be read.')
            names.append(normalise(name))
        return sorted(set(names))

    packages = lock.get('package')
    name = normalise(project['name'])
    if not isinstance(packages, list) or len(packages)>10000:
        raise ValueError('The uv lock package list exceeds the supported scope.')
    roots = [p for p in packages if isinstance(p, dict) and p.get('name') == name and
             p.get('source') in ({'editable':'.'},{'virtual':'.'})]
    if len(roots)!=1:
        raise ValueError('The lock lacks a unique root entry for this project.')
    root = roots[0]
    dynamic = project.get('dynamic', [])
    runtime = declared(project.get('dependencies', [])) if isinstance(dynamic, list) and 'dependencies' not in dynamic else None
    groups = root.get('dev-dependencies', {})
    extras = root.get('optional-dependencies', {})
    if not isinstance(groups, dict) or not isinstance(extras, dict) or len(groups)+len(extras)>128:
        raise ValueError('The uv lock dependency group scope is unsupported.')
    if any(not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}', label) for label in (*groups, *extras)):
        raise ValueError('A uv lock group name is outside the supported format.')
    build = manifest.get('build-system', {})
    if not isinstance(build, dict):
        raise ValueError('The build-system declaration is invalid.')
    return dict(runtime_declared=runtime, runtime_locked=locked(root.get('dependencies', [])),
                extras={k:locked(v) for k,v in sorted(extras.items())},
                groups={k:locked(v) for k,v in sorted(groups.items())},
                build_declared=declared(build.get('requires', [])), lock_entries=len(packages))


def apply(model, setup, advisory_coverage=()):
    if not setup or not model.get('health') or not model.get('decision_dashboard'):
        return
    board = model['decision_dashboard']
    rows = []
    tools = setup['test_tools']
    unsupported_tests = 'pytest' in tools and not model.get('local_check')
    if tools:
        tests = ' / '.join(tools) + ' declared in pyproject.toml'
        if setup['test_requirements']:
            tests += ' with ' + ', '.join(setup['test_requirements'])
        if setup['python']:
            tests += ' · Python ' + setup['python']
        if setup.get('locked_tox'):
            tests += ' · tox-uv with frozen constraints'
        rows.append(dict(title='Declared test setup', detail=tests + '.'))
    if unsupported_tests:
        blocker = 'This installation cannot run the declared pytest setup. A developer can run the project’s configured suite in an authorised isolated workspace.'
        rows.append(dict(title='Test execution coverage', detail=blocker))
        task = next((t for t in board['tasks'] if t['title'] == 'Verify the original application tests' and not t.get('action')), None)
        if task:
            task.update(title='Run the declared Python test suite', executor='Developer',
                        why=rows[0]['detail'], files=[setup['path'], *([setup['lock']] if setup['lock'] else []),
                                                    *setup['retained_test_files']],
                        blocker=blocker,
                        acceptance='Record the command, revision, Python environment and passed, failed and skipped outcomes. Required checks must pass before pilot review.',
                        verify='Use the test configuration in pyproject.toml. Retain the complete baseline. After a fix, rerun the affected check and the same full suite.',
                        effort='Review the declared environment and run the baseline.')
            if setup.get('tox_example'):
                task['verify'] = ('Start with the declared tox environment below in the project’s documented toolchain. '
                                  'Retain the baseline. After a fix, rerun the affected check and the same full suite.')
                task['commands'] = [' '.join(setup['tox_example'])]
        for finding in board['findings']:
            if finding['title'] == 'Native test outcomes':
                finding['detail'] = 'The project declares pytest. This installation did not execute it, so the outcomes are unknown.'
    if setup['lock']:
        lock = next((row for row in advisory_coverage if row['path'] == setup['lock']), {})
        scanned = lock.get('packages_scanned') or 0
        status = lock.get('status')
        detail = (f"{scanned} locked PyPI package versions were checked against the pinned offline snapshot."
                  if scanned else 'The assessment has no verified advisory result for the admitted uv.lock.')
        if scanned and status != 'completed':
            detail += ' The uv lock coverage is partial.'
        rows.append(dict(title='Dependency coverage', detail=detail))
        task = next((t for t in board['tasks'] if t['title'] == 'Establish dependency advisory coverage'), None)
        if task and status != 'completed':
            task.update(executor='Security reviewer', why=rows[-1]['detail'], blocker=rows[-1]['detail'], scope_check=True,
                        files=[setup['path'], setup['lock']],
                        verify='Check the scan receipt, snapshot pin and unmatched package sources. Separate runtime, optional and development groups before reviewing the intended distribution.',
                        acceptance='Record the audited versions, dependency scope, advisory data date and any unresolved findings.')
        for finding in board['findings']:
            if finding['title'] == 'Locked dependency findings' and not scanned and 'unknown' in finding['detail'].lower():
                finding['detail'] = rows[-1]['detail']
    if setup['runtime_count'] is not None:
        count = setup['runtime_count']
        rows.append(dict(title='Declared runtime dependencies', detail=f'{count} in pyproject.toml. Build and test requirements are separate.'))
    if setup['description']:
        board['architecture_readings'].insert(0, dict(title='Declared package purpose', detail=setup['description'] + ' · pyproject.toml'))
    model['details']['developer'][:0] = rows
