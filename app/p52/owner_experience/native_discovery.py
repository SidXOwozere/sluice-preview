"""Build the approval scope from the current admitted source, registry lock and local toolchain."""
import fnmatch
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shlex
import subprocess

from .native_source import config_blobs, tree
from .native_registry import REGISTRY, locked_content
from .native_sandbox import hash_bytes, match_engines, toolchain

INSTALL = ['npm', 'ci', '--offline', '--ignore-scripts', '--no-audit', '--no-fund']
LIMITS = ['Committed regular Git blobs or admitted folder bytes enter private source copies. Restricted paths and credential material are excluded.',
          'Project processes have an empty home, lifecycle hooks disabled, and no external network.',
          'Browser, deployment, live-service and explicit security-reproduction suites are outside this approval.',
          'A fixture check may use one launcher-owned ephemeral HTTP listener after its OS controls pass.']
OUTSIDE = re.compile(r'(?i)(?:^|[/_.-])(?:e2e|integration|browser|smoke|system|live|external|security|fuzz)(?:[/_.-]|$)')
REPRO = re.compile(r'CVE-\d|GHSA-|proof.of.concept|attack(?:er| vector)|malicious|exploit|'
                   r'prototype.?pollut|request.smuggl|\bssrf\b|denial.of.service|directory.traversal|'
                   r'path.traversal|credential.leak|header.injection|zip.bomb', re.I)
SERVER = re.compile(r'\b(?:create|start|listen)\w*Server\b|\.listen\s*\(|\b(?:start|create)Server\b', re.I)
DANGEROUS_SCRIPT = re.compile(r'(?:\bnpm\s+(?:publish|login)|\bgit\s+(?:push|commit)|\bdeploy\b|\bdocker\b)', re.I)
JS = re.compile(r'\.[cm]?[jt]sx?$', re.I)
UNITNAME = re.compile(r'(?:^|[./_-])(?:test|spec)(?:[._-][^/]*)?\.[cm]?[jt]sx?$|\.(?:test|spec)\.[cm]?[jt]sx?$')
CI_PATH = re.compile(r'(^\.github/workflows/.*\.ya?ml$|^\.gitlab-ci\.yml$|^azure-pipelines\.yml$)')
RUN_SCRIPT = re.compile(r'\bnpm\s+(?:run(?:-script)?\s+)([\w:@.-]+)')


def read_json(files, name):
    value = json.loads(files[name])
    if not isinstance(value, dict):
        raise ValueError(f'{name} must contain a JSON object.')
    return value


def check(id_, name, command, summary, status='available'):
    return dict(id=id_, name=name, command=command, summary=summary, status=status)


def find_unit(scripts, ci_names):
    options = []
    for label, script in scripts.items():
        if not re.fullmatch(r'[\w:-]+', label) or 'test' not in label or OUTSIDE.search(label.replace(':', '/')):
            continue
        try:
            words = shlex.split(script)
        except ValueError:
            continue
        project = None
        patterns = []
        if words[:2] == ['vitest', 'run'] or words == ['vitest']:
            rest = words[2:]
            if len(rest) == 2 and rest[0] == '--project' and re.fullmatch(r'[\w-]+', rest[1]):
                project = rest[1]
            elif rest:
                continue
            runner = 'vitest'
        elif words[:2] == ['node', '--test']:
            patterns = words[2:]
            if any(p.startswith('-') or not re.fullmatch(r'[\w./*?-]+', p) for p in patterns):
                continue
            runner = 'node'
        elif words and words[0] in {'mocha', 'jest', 'tap', 'ava'}:
            runner = words[0]
            rest = [w for w in words[1:] if w not in {'--recursive','--runInBand','--serial'}]
            if any(w.startswith('-') or not re.fullmatch(r'[\w./*?-]+',w) for w in rest):
                continue
            patterns = rest
        else:
            continue
        options.append((('unit' not in label.lower(), label not in ci_names, label != 'test', label),
                        dict(label=label, runner=runner, project=project, patterns=patterns)))
    return min(options, key=lambda x: x[0])[1] if options else None


def classify_tests(files, paths, config, nested):
    selected, fixtures, excluded = [], [], []
    declarations = 0
    for path in sorted(paths):
        code = files.get(path, '')
        in_test_dir = re.search(r'(?:^|/)(?:tests?|spec)/',path)
        test_api = re.search(r'''['"](?:node:test|tap|ava|vitest|@jest/globals|mocha)['"]|\b(?:it|test|describe)\s*\(''',code)
        if not JS.search(path) or not (UNITNAME.search(path) or in_test_dir and test_api and
                config and config['runner'] not in ('jest','vitest')):
            continue
        declarations += len(re.findall(r'\b(?:it|test)(?:\.(?:skip|only|todo))?\s*\(', code))
        reason = None
        if not code:
            reason = 'Test content outside admitted text budget'
        elif any(path.startswith(d + '/') for d in nested):
            reason = 'Separate package boundary'
        elif OUTSIDE.search(path):
            reason = 'Browser, service, smoke, or separate integration scope'
        elif REPRO.search(path + '\n' + code):
            reason = 'Suite contains an explicit security scenario'
        elif not config:
            reason = 'No supported native unit runner selected'
        elif config['patterns'] and not any(fnmatch.fnmatch(path, p.removeprefix('./')) or fnmatch.fnmatch(path,p.removeprefix('./').replace('**/','')) or path.startswith(p.removeprefix('./').rstrip('/') + '/') for p in config['patterns']):
            reason = 'Outside the declared test script path patterns'
        elif config['runner'] == 'node' and not re.search(r'''['"](?:node:)?test['"]|\bnode:test\b''', code):
            reason = 'Node test API not identified'
        elif re.search(r'\b(?:localhost|127\.0\.0\.1):[1-9]\d+|\.listen\(\s*[1-9]\d+|'
                       r'\b(?:child_process|cluster)\b|docker-compose|testcontainers|'
                       r'process\.env\.(?:DATABASE_URL|REDIS_URL|AWS_ACCESS_KEY_ID)', code):
            reason = 'Requires a fixed endpoint, separate process, or external fixture'
        if reason:
            excluded.append(dict(path=path, reason=reason))
        elif SERVER.search(code):
            if config['runner'] not in ('node','vitest'):
                excluded.append(dict(path=path,reason='This runner has no reviewed socket fixture adapter.'))
            else:
                fixtures.append(path)
        else:
            selected.append(path)
    return dict(selected=selected, fixtures=fixtures, excluded=excluded, declaration_candidates=declarations,
                discovered_files=len(selected) + len(fixtures) + len(excluded), runner=config)


def classify_boundaries(files, prefix):
    result = []
    for path in sorted(files):
        base = PurePosixPath(path).name
        if base not in ('package.json', 'pyproject.toml', 'Cargo.toml','composer.json','go.mod','pom.xml',
                        'Gemfile','requirements.txt') and not base.endswith(('.csproj', '.sln')):
            continue
        manager, scripts, workspaces = base, [], []
        if base == 'package.json':
            try:
                manifest = read_json(files, path)
                manager = manifest.get('packageManager') or 'Node package'
                scripts = sorted(manifest.get('scripts', {}))
                workspaces = manifest.get('workspaces', [])
            except (ValueError, TypeError):
                manager = 'Invalid package manifest'
        result.append(dict(path=path, manager=manager, scripts=scripts, workspaces=workspaces,
                           scope='selected root' if path == prefix + 'package.json' else 'separate boundary'))
    return result


def preflight(root, entry, files, prefix=''):
    """Read-only discovery. Returned scope_digest binds the source, plan, runtime and adapter revision."""
    prefix = prefix.rstrip('/') + '/' if prefix else ''
    paths = [p[len(prefix):] for p in entry.get('files', {}) if p.startswith(prefix)]
    local = {p[len(prefix):]: s for p, s in files.items() if p.startswith(prefix)}
    runtime = toolchain()
    plan = dict(schema=1, available=False, status='unsupported', reason='', revision=entry.get('commit') or entry.get('snapshot'),
                lock_sha256=None, registry=REGISTRY, runtime=runtime, checks=[], tests={}, boundaries=classify_boundaries(files,prefix),
                limitations=list(LIMITS), project=str(Path(root).resolve()), prefix=prefix, ci=[], outputs=[],
                adapter_sha256=hash_bytes(b''.join(p.read_bytes() for p in sorted(Path(__file__).parent.glob('native_*'))
                                                   if p.suffix in ('.py', '.cjs') and p.is_file() and not p.name.startswith('test'))))
    try:
        if 'package.json' not in local:
            raise ValueError('No admitted npm package manifest at the selected root.')
        plan['status'] = 'blocked'
        manifest = read_json(local, 'package.json')
        scripts = manifest.get('scripts', {})
        if not isinstance(scripts, dict) or not all(isinstance(k, str) and isinstance(v,str) for k,v in scripts.items()):
            raise ValueError('Invalid package script declarations.')
        ci = {p:s for p,s in local.items() if CI_PATH.match(p)}
        ci_names = {label for data in ci.values() for label in RUN_SCRIPT.findall(data)}
        plan['ci'] = [dict(path=p, scripts=sorted(set(RUN_SCRIPT.findall(s)) & scripts.keys()),
                           node_versions=sorted(set(re.findall(r'node-version:\s*([^#\n]+)', s)))) for p,s in ci.items()]
        markers = [n for n in ('package-lock.json', 'npm-shrinkwrap.json') if n in local]
        config = find_unit(scripts, ci_names)
        if config and config['runner']=='mocha' and ('mocha' in manifest or
                any(PurePosixPath(p).name.startswith('.mocharc') for p in local)):
            config = None  # A Mocha config can silently add other files to the run.
        nested = {str(PurePosixPath(p).parent) for p in paths if p.endswith('/package.json')}
        plan['tests'] = classify_tests(local, paths, config, nested)
        if runtime['system'] == 'Linux':
            plan['limitations'][-1] = 'HTTP fixture tests that need the host relay are blocked on Linux. Offline checks use a private network namespace.'
        plan['checks'].append(check('install','Exact-lock offline install',INSTALL,
                                    'Verify each registry tarball by SHA-512 and install into two separate workspaces.'))
        for id_, name in [('lint','Repository lint'), ('build','Two clean builds')]:
            labels = sorted((k for k in scripts if re.fullmatch(id_ + r'(?:[:_-](?:lib|js|prod|production|package))?', k)),
                            key=lambda x: (x not in ci_names, x != id_, x))
            label = labels[0] if labels else None
            if label and not DANGEROUS_SCRIPT.search(scripts[label]):
                plan['checks'].append(check(id_, name, ['npm','run',label], scripts[label]))
            else:
                plan['checks'].append(check(id_, name, [], 'No applicable local package script.', 'missing'))
        if config:
            command = shlex.split(scripts[config['label']])
            plan['checks'].append(check('unit','Native Node unit tests',command,
                f"Selected from package.json script {config['label']}. Only explicitly selected test paths run."))
        else:
            plan['checks'].append(check('unit','Native Node unit tests',[], 'No supported literal Node, Vitest, Jest, Mocha, TAP or AVA unit script.', 'missing'))
        blobs, plan['execution_source'] = tree(Path(root),entry,prefix)
        configs = config_blobs(root,blobs,plan['execution_source'],local)
        plan['package_configuration'] = {name:hash_bytes(content) for name,content in configs.items()}
        if not markers or len(markers) != 1:
            raise ValueError('One admitted npm v2/v3 lock is required at the selected root.')
        manager = manifest.get('packageManager', 'npm')
        if not isinstance(manager,str) or manager.split('@')[0] != 'npm' or (set(local) & {'yarn.lock','pnpm-lock.yaml','bun.lock','bun.lockb'}):
            raise ValueError('The declared package manager or competing lock is outside this npm adapter.')
        if manifest.get('workspaces'):
            raise ValueError('Workspace dependency resolution requires a workspace-aware execution adapter.')
        plan['lock_name'] = lockname = markers[0]
        plan['lock_sha256'] = hash_bytes(local[lockname].encode())
        content = locked_content(read_json(local, lockname), manifest)
        plan['unique_tarballs'] = len(content)
        declared = [*manifest.get('files', []), manifest.get('main', ''), manifest.get('module', '')]
        plan['outputs'] = sorted({p.removeprefix('./').split('/')[0] for p in declared if isinstance(p,str)
                                  and p.removeprefix('./').split('/')[0] in ('dist','build','out','esm','cjs')})
        if not runtime['available']:
            raise ValueError(runtime.get('reason') or 'An isolated Node/npm toolchain is unavailable. Check Node, npm and OS isolation with --doctor.')
        ranges = [(runtime[k+'_version'], v) for k,v in manifest.get('engines', {}).items() if k in ('npm','node')]
        for name in ('.nvmrc','.node-version'):
            if name in configs:
                pin = configs[name].decode().strip()
                ranges.append((runtime['node_version'],pin))
        if '@' in manager:
            ranges.append((runtime['npm_version'], manager.split('@',1)[1].split('+')[0]))
        ci_versions = []
        for text in ci.values():
            for block in re.split(r'^  [\w-]+:\s*$', text, flags=re.M):
                if RUN_SCRIPT.search(block) and (set(RUN_SCRIPT.findall(block)) & {'lint','build', config['label'] if config else ''}):
                    ci_versions.extend(re.findall(r'''^\s*node-version:\s*['"]?(\d+(?:\.[\dx*]+)*)['"]?\s*$''',block,re.M))
        if ci_versions:
            ranges.append((runtime['node_version'], ' || '.join(sorted(set(ci_versions)))))
        plan['runtime_requirements'] = ranges
        if not match_engines(runtime, ranges):
            raise ValueError('The installed runtime does not satisfy the declared package manager, engines or CI Node range.')
        plan.update(available=True, status='available', reason='Exact-lock install and the listed local checks are available for approval.')
    except (KeyError, TypeError, AttributeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        plan['reason'] = str(exc) or 'Unsupported native configuration.'
        for row in plan['checks']:
            if row['status'] == 'available':
                row.update(status='blocked', summary=row['summary']+' '+plan['reason'])
    plan['scope_digest'] = hash_bytes(json.dumps(plan, sort_keys=True, separators=(',', ':')).encode())
    return plan
