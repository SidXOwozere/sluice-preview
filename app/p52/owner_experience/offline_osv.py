"""Compare admitted locked versions to operator-pinned offline OSV snapshots."""
from collections import Counter, defaultdict
from datetime import date, datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import tempfile
import tomllib
from urllib.parse import quote, unquote

from p4.reproduce import WSL_EXECUTION_LIMIT, confined_command, wsl_execution_blocked

CONFIG_ENV = 'AIOPS_OSV_CONFIG'
LOCKS = {'package-lock.json': 'npm', 'npm-shrinkwrap.json': 'npm', 'pnpm-lock.yaml': 'npm',
         'composer.lock': 'Packagist', 'uv.lock': 'PyPI'}
MANIFESTS = {'npm': 'package.json', 'Packagist': 'composer.json', 'PyPI': 'pyproject.toml'}
SCANNER_LOCKS = {'npm': 'package-lock.json', 'Packagist': 'composer.lock', 'PyPI': 'uv.lock'}
OTHER_LOCKS = {'poetry.lock', 'Pipfile.lock', 'yarn.lock',
               'bun.lock', 'Cargo.lock', 'Gemfile.lock', 'go.sum'}
PYPI_INDEX = 'https://pypi.org/simple'
PYPI_NAME = r'[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?'
UV_ROLES = ('runtime', 'optional', 'development')
EXPOSURE = ('Advisories match recorded dependency identities. Artifact checks use verified bytes or their pinned upstream '
            'release. Application reachability and deployed exposure need separate evidence.')
VERIFIED_INPUT = ('completed', 'no dependencies')

ARTIFACT_TYPES = {'go-binary': 'Go', 'pypi-artifact': 'PyPI', 'git-release': 'Git'}
PNPM_SUFFIX = '-pnpm-lock.yaml'
PNPM_READER = """require 'yaml'
require 'json'
data = YAML.safe_load(File.read(ARGV.fetch(0)))
abort 'Expected a pnpm version 9 packages map' unless data['lockfileVersion'].to_s == '9.0' && data['packages'].is_a?(Hash)
puts JSON.generate(data['packages'].map do |key, value|
  resolution = value['resolution'] if value.is_a?(Hash)
  key if resolution.is_a?(Hash) && resolution.keys == ['integrity'] && resolution['integrity'].is_a?(String)
end)
"""


def input_kind(path):
    name = Path(path).name
    if name == 'pnpm-lock.yaml' or name.endswith(PNPM_SUFFIX):
        return 'pnpm'
    if name.endswith('.artifact-audit.json'):
        return 'artifact'
    if name.endswith('.cdx.json'):
        return 'sbom'
    return 'lockfile' if name in LOCKS.keys() | OTHER_LOCKS else None


def pnpm_inventory(keys, *, archival):
    if not isinstance(keys, list) or not keys or len(keys) > 16000:
        raise ValueError('The pnpm package inventory is empty or outside the budget.')
    pairs, unresolved = {}, 0
    for key in keys:
        match = re.fullmatch(r'((?:@[a-z0-9._-]+/)?[a-z0-9._-]+)@(\d[0-9A-Za-z.+-]{0,127})', key, re.I) if isinstance(key, str) else None
        if not match:
            unresolved += 1
            continue
        pairs[match.groups()] = {'upstream build'} if archival else {'unknown'}
    return pairs, unresolved


def cyclonedx_inventory(doc):
    """Keep only supported npm identities. Strip relationships and external references from scanner input."""
    components = doc['components']
    if doc['bomFormat'] != 'CycloneDX' or not isinstance(components, list) or len(components) > 6000:
        raise ValueError('Unsupported CycloneDX inventory.')
    admitted, roles, outside = [], defaultdict(set), 0
    groups = {'browser-source-map': 'runtime', 'shipped-asset': 'runtime',
              'upstream-type-declaration': 'development'}
    for component in components:
        purl = component.get('purl', '')
        match = re.fullmatch(r'pkg:npm/([^?\#@]+)@([0-9A-Za-z.+-]{1,128})', purl)
        if not match or component.get('components'):
            outside += 1
            continue
        name, version = unquote(match[1]), match[2]
        if (not re.fullmatch(r'(?:@[a-z0-9._-]+/)?[a-z0-9._-]+', name)
                or component.get('version') != version):
            outside += 1
            continue
        tags = {p['value'] for p in component.get('properties', []) if p['name'] == 'release:classification'}
        group = groups.get(next(iter(tags)), 'unknown') if len(tags) == 1 else 'unknown'
        if (name, version) not in roles:
            canonical = 'pkg:npm/' + quote(name, safe='/') + '@' + version
            admitted.append(dict(type='library', name=name, version=version, purl=canonical))
        roles[name, version].add(group)
    clean = dict(bomFormat='CycloneDX', specVersion='1.5', version=1, components=admitted)
    return roles, outside, json.dumps(clean, sort_keys=True).encode()


def project_role(path):
    parts = {p.lower() for p in PurePosixPath(path).parts[:-1]}
    if not parts:
        return 'root project'
    if parts.intersection({'test', 'tests', 'fixtures', '__tests__'}):
        return 'test project'
    if parts.intersection({'docs', 'documentation'}):
        return 'documentation project'
    return 'nested project'


def copy_pinned(source, dest, expected, *, limit=None):
    if not source.is_absolute() or not re.fullmatch(r'[a-f0-9]{64}', expected):
        raise ValueError('The operator configuration needs an absolute path and a SHA-256 pin.')
    dest.parent.mkdir(parents=True, exist_ok=True)
    if limit is None:
        with source.open('rb') as incoming, dest.open('xb') as out:
            shutil.copyfileobj(incoming, out)
    else:
        fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as incoming, dest.open('xb') as out:
            info = os.fstat(incoming.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                raise ValueError('The pinned advisory input must be a regular file within its size budget.')
            shutil.copyfileobj(incoming, out)
            if out.tell() > limit:
                raise ValueError('The pinned advisory input exceeds its size budget.')
    with dest.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != expected:
            raise ValueError('An OSV executable or database digest differs from its operator pin.')


def snapshot_date(value):
    day = date.fromisoformat(value)
    if day.isoformat() != value or day > datetime.now(timezone.utc).date():
        raise ValueError('Each advisory snapshot requires a past or current ISO date.')
    return day.isoformat()


def configure(path, ecosystems, work, *, data=None):
    if not Path(path).is_absolute():
        raise ValueError('The operator configuration path must be absolute.')
    data = Path(path).read_bytes() if data is None else data
    config = json.loads(data)
    exe = work / 'tool/osv-scanner'
    copy_pinned(Path(config['executable']), exe, config['executable_sha256'])
    exe.chmod(0o500)
    version = config['version']
    if not re.fullmatch(r'2\.\d+\.\d+', version):
        raise ValueError('An approved OSV v2 release version is required.')
    dates = {}
    for eco in sorted(ecosystems & config['snapshots'].keys()):
        pin = config['snapshots'][eco]
        day = snapshot_date(pin['date'])
        rel = Path('osv-scalibr') / eco / 'all.zip'
        copy_pinned(Path(config['database']) / rel, work / 'db' / rel, pin['sha256'])
        dates[eco] = {'date': day, 'sha256': pin['sha256']}
    return exe, dict(operator_configuration_sha256=hashlib.sha256(data).hexdigest(),
                     executable=config['executable'], executable_sha256=config['executable_sha256'],
                     version=version, database=config['database'], snapshots=dates)


def resolve_graph(packages, declared):
    """Map declarations to npm's nested or hoisted lock paths. Unresolved edges stay visible."""
    def resolve(parent, name):
        parts = PurePosixPath(parent).parts
        for i in range(len(parts), -1, -1):
            if i and parts[i - 1] == 'node_modules':
                continue
            path = '/'.join((*parts[:i], 'node_modules', name))
            if path in packages:
                return path
        return None

    reached, missing = set(), set()
    pending = [('', name) for name in declared]
    while pending:
        parent, name = pending.pop()
        path = resolve(parent, name)
        if path is None:
            missing.add((parent, name))
            continue
        if path in reached:
            continue
        reached.add(path)
        entry = packages[path]
        if entry.get('link'):
            target = entry.get('resolved')
            if target not in packages:
                missing.add((path, 'workspace link'))
                continue
            path, entry = target, packages[target]
            if path in reached:
                continue
            reached.add(path)
        for field in ('dependencies', 'optionalDependencies', 'peerDependencies'):
            pending.extend((path, child) for child in entry.get(field, {}))
    return reached, missing


def pypi_name(name):
    if not isinstance(name, str) or not re.fullmatch(PYPI_NAME, name):
        raise ValueError('Invalid PyPI package name in dependency evidence.')
    return re.sub(r'[-_.]+', '-', name.lower())


def uv_edges(edges):
    if not isinstance(edges, list) or not all(isinstance(edge, dict) for edge in edges):
        raise ValueError('Invalid dependency edges in uv lock.')
    return edges


def uv_groups(groups):
    if not isinstance(groups, dict):
        raise ValueError('Invalid dependency groups in uv evidence.')
    return {pypi_name(name): edges for name, edges in groups.items()}


def uv_declared_names(requirements):
    if not isinstance(requirements, list):
        raise ValueError('Invalid dependency declarations in Python manifest.')
    names = set()
    for requirement in requirements:
        match = re.match(r'\s*(' + PYPI_NAME + r')(?=\s|[\[;@<>=!~(]|$)', requirement) if isinstance(requirement, str) else None
        if not match:
            raise ValueError('Unsupported dependency declaration in Python manifest.')
        names.add(pypi_name(match[1]))
    return names


def uv_root_scopes(manifest, root):
    """Bind scope names to sibling declarations, without re-resolving requirements."""
    project = manifest['project']
    dynamic = project.get('dynamic', [])
    if (pypi_name(project['name']) != pypi_name(root['name']) or not isinstance(dynamic, list)
            or set(dynamic).intersection({'dependencies', 'optional-dependencies'})):
        raise ValueError('The Python manifest does not establish static uv root scope.')
    deps = uv_edges(root.get('dependencies', []))
    extras = uv_groups(root.get('optional-dependencies', {}))
    groups = uv_groups(root.get('dev-dependencies', {}))
    declared_extras = uv_groups(project.get('optional-dependencies', {}))
    declared_groups = uv_groups(manifest.get('dependency-groups', {}))
    legacy_dev = manifest.get('tool', {}).get('uv', {}).get('dev-dependencies', [])
    if legacy_dev:
        declared_groups['dev'] = declared_groups.get('dev', []) + legacy_dev

    group_cache = {}

    def group_names(name, ancestors):
        if name in ancestors:
            raise ValueError('A Python dependency group includes itself.')
        if name in group_cache:
            return group_cache[name]
        items = declared_groups[name]
        if not isinstance(items, list):
            raise ValueError('Invalid Python dependency group.')
        declared = uv_declared_names([item for item in items if isinstance(item, str)])
        for include in (item for item in items if not isinstance(item, str)):
            if not isinstance(include, dict) or set(include) != {'include-group'}:
                raise ValueError('Invalid Python dependency group inclusion.')
            declared.update(group_names(pypi_name(include['include-group']), ancestors | {name}))
        group_cache[name] = declared
        return declared

    def locked_names(edges):
        return {pypi_name(edge['name']) for edge in uv_edges(edges)}

    if (uv_declared_names(project.get('dependencies', [])) != locked_names(deps)
            or {name: uv_declared_names(items) for name, items in declared_extras.items()}
            != {name: locked_names(items) for name, items in extras.items()}
            or {name: group_names(name, set()) for name in declared_groups}
            != {name: locked_names(items) for name, items in groups.items()}):
        raise ValueError('Python declaration names and uv root scope differ.')
    return {'runtime': deps, 'optional': [edge for items in extras.values() for edge in items],
            'development': [edge for items in groups.values() for edge in items]}


def trace_uv(packages, by_name, edges):
    reached, expanded = set(), set()
    unresolved = 0
    pending = list(edges)
    while pending:
        edge = pending.pop()
        matches = [index for index in by_name[pypi_name(edge['name'])]
                   if all(key not in edge or edge[key] == packages[index].get(key) for key in ('version', 'source'))]
        if len(matches) != 1:
            unresolved += 1
            continue
        index = matches[0]
        package = packages[index]
        if index not in reached:
            reached.add(index)
            pending.extend(uv_edges(package.get('dependencies', [])))
        extras = edge.get('extra', [])
        if not isinstance(extras, list):
            raise ValueError('Invalid extra selection in uv lock.')
        for name in map(pypi_name, extras):
            if (index, name) in expanded:
                continue
            expanded.add((index, name))
            optional = uv_groups(package.get('optional-dependencies', {}))
            if name not in optional:
                unresolved += 1
            else:
                pending.extend(uv_edges(optional[name]))
    return reached, unresolved


def uv_inventory(lock, manifest):
    packages = lock.get('package', [])
    if type(lock.get('version')) is not int or lock['version'] != 1 or not isinstance(packages, list):
        raise ValueError('The uv lock format is unsupported.')
    by_name, pairs = defaultdict(list), defaultdict(set)
    roots, public, outside = [], {}, 0
    for index, package in enumerate(packages):
        name, version, source = pypi_name(package['name']), package.get('version'), package['source']
        if not isinstance(source, dict) or len(source) != 1 or not all(isinstance(v, str) for v in source.values()):
            raise ValueError('An uv lock package has an invalid source.')
        by_name[name].append(index)
        if source in ({'editable': '.'}, {'virtual': '.'}, {'directory': '.'}):
            roots.append(package)
        elif source in ({'registry': PYPI_INDEX}, {'registry': PYPI_INDEX + '/'}):
            if not isinstance(version, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.!+_-]{0,255}', version):
                raise ValueError('An uv lock package lacks a usable version.')
            public[index] = name, version
        else:
            outside += 1
    if len(roots) > 1:
        raise ValueError('The uv lock has multiple local root entries.')

    try:
        scopes = uv_root_scopes(manifest, roots[0]) if manifest is not None and roots else None
    except (TypeError, ValueError, KeyError, AttributeError, RecursionError):
        scopes = None
    try:
        traced = {role: trace_uv(packages, by_name, edges) for role, edges in scopes.items()} if scopes else {}
    except (TypeError, ValueError, KeyError, AttributeError):
        traced = {}
    for index, pair in public.items():
        roles = {role for role, (reached, _) in traced.items() if index in reached}
        for priority, role in enumerate(UV_ROLES):
            if role in roles and any(traced[earlier][1] for earlier in UV_ROLES[:priority]):
                roles.remove(role)
        pairs[pair].update(roles or {'unknown'})
    basis = ('Sibling manifest dependency names aligned with the uv root lock. Scope traces include all '
             'locked marker branches and do not verify lock freshness or an installed environment.' if traced else
             'A matching static sibling manifest and uv root scope could not be established. Roles are unknown.')
    return pairs, dict(classification_basis=basis, outside_pypi_package_entries=outside,
                       runtime_unresolved_edges=traced['runtime'][1] if traced else None,
                       runtime_package_versions=sum('runtime' in roles for roles in pairs.values()))


def inventory(lock, manifest, eco):
    """Bind version identities to the lock and scope them within their own project."""
    if eco == 'PyPI':
        return uv_inventory(lock, manifest)
    pairs = defaultdict(set)
    if eco == 'Packagist':
        for field, role in [('packages', 'runtime'), ('packages-dev', 'development')]:
            for entry in lock.get(field, []):
                pairs[entry['name'], entry['version']].add(role)
        return pairs, {'classification_basis': 'Composer lock package groups'}
    if 'packages' not in lock and lock.get('lockfileVersion') == 1:
        pending = [lock['dependencies']]
        while pending:
            entries = pending.pop()
            for name, record in entries.items():
                pairs[name, record['version']].add('unknown')
                pending.append(record.get('dependencies', {}))
        return pairs, {'classification_basis': 'Legacy lock inventory. Dependency roles are unknown.'}
    packages = lock['packages']
    root = packages.get('', {})
    groups = ('dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies')
    aligned = (isinstance(manifest, dict) and
               all(isinstance(o.get(k, {}), dict) for k in groups for o in (manifest, root)) and
               all(manifest.get(k, {}) == root.get(k, {}) for k in groups))
    runtime, development, unresolved = set(), set(), set()
    if aligned:
        runtime_names = {name for field in groups[:-1] for name in manifest.get(field, {})}
        runtime, unresolved = resolve_graph(packages, runtime_names)
        development, _ = resolve_graph(packages, manifest.get('devDependencies', {}))
    for path, record in packages.items():
        if not path or 'node_modules' not in PurePosixPath(path).parts or record.get('link') or not record.get('version'):
            continue
        name = record.get('name') or path.rsplit('node_modules/', 1)[1]
        role = ('runtime' if path in runtime else
                'development' if not unresolved and path in development else 'unknown')
        pairs[name, record['version']].add(role)
    return pairs, dict(classification_basis='Sibling manifest declarations traced through the lock' if aligned else
                       'Manifest missing or dependency declarations differ from the lock. Roles are unknown.',
                       runtime_unresolved_edges=len(unresolved), runtime_package_versions=sum('runtime' in roles for roles in pairs.values()))


def command_for(argv, root, work):
    cmd, isolation = confined_command([str(v) for v in argv], root, work)
    if isolation == 'macOS sandbox-exec':
        if cmd[:2] != ['/usr/bin/sandbox-exec', '-p'] or '(deny network*)' not in cmd[2]:
            raise RuntimeError('The macOS scanner profile must deny network access.')
        # SCALIBR opens each path component while walking the supplied directory.
        parents = {str(p) for p in work.parents} | {'/System/Volumes/Data'}
        literals = ' '.join('(literal ' + json.dumps(p) + ')' for p in sorted(parents))
        cmd[2] = cmd[2].replace('(literal "/")', literals, 1)
        readonly = ' '.join('(subpath ' + json.dumps(str(work / name)) + ')' for name in ('tool', 'db', 'locks'))
        cmd[2] += '(deny file-write* ' + readonly + ')'
    elif isolation == 'Linux bubblewrap':
        if '--unshare-all' not in cmd or '--share-net' in cmd:
            raise RuntimeError('The Linux scanner profile requires an isolated network namespace.')
        where = cmd.index('--chdir')
        for name in ('tool', 'db', 'locks'):
            target = str(work / name)
            cmd[where:where] = ['--ro-bind', target, target]
    else:
        raise RuntimeError('OSV requires an OS-enforced offline scanner profile.')
    return cmd, isolation


def read_results(doc, staged, coverage, snapshots, stderr, exit_status):
    observed, matched_eco, seen = [], set(), set()
    for item in doc['results']:
        source = item['source']
        path = source['path']
        if path not in staged or path in seen:
            raise ValueError('OSV returned an unbound or duplicate source.')
        seen.add(path)
        original, expected = staged[path]
        row = coverage[original]
        if source['type'] != row.get('source_type', row.get('kind', 'lockfile')):
            raise ValueError('OSV returned a source of the wrong kind.')
        eco = row['ecosystem']
        pairs, recorded = set(), set()
        for entry in item['packages']:
            package = entry['package']
            if package['ecosystem'] != eco:
                raise ValueError('OSV returned a package from a different ecosystem.')
            if eco != 'PyPI' and 'source=LOCAL' in package.get('purl', '') and not entry.get('vulnerabilities'):
                continue
            name = pypi_name(package['name']) if eco == 'PyPI' else package['name']
            pair = (name, package['version'])
            if pair not in expected:
                raise ValueError('OSV returned a package version absent from its staged input.')
            pairs.add(pair)
            roles = expected[pair]
            group = ('runtime' if 'runtime' in roles else 'unknown' if 'unknown' in roles else
                     'optional' if 'optional' in roles else next(iter(roles)) if len(roles) == 1 else 'unknown')
            for v in entry.get('vulnerabilities', []):
                vid = v['id']
                if not isinstance(vid, str) or not vid:
                    raise ValueError('OSV returned an invalid advisory identity.')
                if (pair, vid) in recorded:
                    continue
                recorded.add((pair, vid))
                observed.append(dict(path=original, ecosystem=eco, project=row['project'], dependency_group=group,
                                     package=pair[0], version=pair[1], id=vid,
                                     severity=v.get('database_specific', {}).get('severity') or 'UNKNOWN'))
        db_loaded = ('Loaded ' + eco + ' local db from ' + str(snapshots / 'osv-scalibr' / eco / 'all.zip')) in stderr.splitlines()
        if pairs and not db_loaded:
            raise ValueError('OSV did not acknowledge the pinned database for the packages returned.')
        if db_loaded:
            matched_eco.add(eco)
        missing = set(expected) - pairs
        partial = missing or not pairs or row.get('outside_pypi_package_entries') or row.get('unsupported_components')
        row.update(status='partial' if partial else 'completed', packages_scanned=len(pairs),
                   missing_package_versions=len(missing), runtime_scanned=sum('runtime' in expected[p] for p in pairs))
    if exit_status != int(bool(observed)):
        raise ValueError('OSV exit status disagrees with the bound advisory results.')
    return sorted(observed, key=lambda v: (v['path'], v['package'], v['version'], v['id'])), matched_eco


def run_scan(capture, exe, directory, work, env, label, *, go_binaries=False):
    argv = [exe, 'scan', 'source', '--recursive', '--no-ignore', '--offline', '--all-packages',
            '--all-vulns', '--format', 'json']
    if go_binaries:
        argv += ['--x-plugins', 'go/binary']
    argv.append(directory)
    cmd, _ = command_for(argv, directory, work)
    prefix = work / label
    process = capture.capture(cmd, directory, env, 120, prefix, cap=32 * 1024 * 1024)
    return process, prefix


def validate_capture(result, staged, coverage, work):
    process, prefix = result
    if process['termination'] or process['exit_status'] not in (0, 1):
        raise ValueError('The isolated scanner failed or exceeded a capture limit.')
    return read_results(json.loads(prefix.with_suffix('.stdout').read_bytes()), staged, coverage,
                        work / 'db', prefix.with_suffix('.stderr').read_text(), process['exit_status'])


def artifact_description(raw):
    item = json.loads(raw)
    if (item.get('kind') not in ARTIFACT_TYPES or
            not re.fullmatch(r'[a-z0-9][a-z0-9_.-]{0,79}', item['name']) or
            not re.fullmatch(r'[0-9][0-9A-Za-z.+-]{0,79}', item['version']) or
            not re.fullmatch(r'[a-f0-9]{64}', item['sha256'])):
        raise ValueError('Invalid release artifact identity.')
    return item


def empty_npm_lock(raw_lock, raw_manifest):
    """Prove an empty modern npm lock from its root and sibling manifest."""
    try:
        lock = json.loads(raw_lock)
        manifest = json.loads(raw_manifest)
    except (ValueError, TypeError, RecursionError):
        return False
    if not isinstance(lock, dict) or not isinstance(manifest, dict):
        return False
    version, packages = lock.get('lockfileVersion'), lock.get('packages')
    if (type(version) is not int or version not in (2, 3) or not isinstance(packages, dict)
            or packages.keys() != {''} or lock.get('dependencies', {}) != {}):
        return False
    root = packages['']
    manager = manifest.get('packageManager', 'npm@')
    groups = ('dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies')
    lists = ('workspaces', 'bundleDependencies', 'bundledDependencies')
    return (isinstance(root, dict)
            and isinstance(manager, str) and manager.startswith('npm@')
            and all(record.get(key, {}) == {} for record in (root, manifest) for key in groups)
            and all(record.get(key, []) == [] for record in (root, manifest) for key in lists))


def scan(files, rec, capture):
    coverage, artifacts = {}, {}
    for p in sorted(files):
        kind = input_kind(p)
        if not kind:
            continue
        project, eco = project_role(p), LOCKS.get(Path(p).name)
        if kind in ('sbom', 'artifact'):
            project = 'release inventory'
        if kind == 'sbom':
            eco = 'npm'
        if kind == 'pnpm':
            eco = 'npm'
            if Path(p).name.endswith(PNPM_SUFFIX):
                project = 'upstream build lock'
        row = dict(path=p, project=project, ecosystem=eco, kind='lockfile' if kind == 'pnpm' else kind,
                   status='not run' if eco else 'unsupported', packages_scanned=None)
        if kind == 'artifact':
            try:
                item = artifact_description(files[p])
                row.update(ecosystem=ARTIFACT_TYPES[item['kind']], status='not run', asset=item['name'],
                           asset_version=item['version'], asset_sha256=item['sha256'], artifact_kind=item['kind'])
                artifacts[p] = item
            except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
                row.update(status='unresolved artifact inventory')
        elif kind == 'lockfile' and eco == 'npm':
            manifest = str(PurePosixPath(p).with_name('package.json'))
            if empty_npm_lock(files[p], files.get(manifest)):
                row.update(status='no dependencies', packages_scanned=0,
                           expected_package_versions=0, manifest=manifest, sha256=rec['scope'][p])
        coverage[p] = row
    rec['configuration']['coverage'] = list(coverage.values())
    empty = {row['manifest'] for row in coverage.values() if row['status'] == 'no dependencies'}
    manifests = files.keys() - coverage.keys()
    candidates = [p for p, row in coverage.items() if row['ecosystem'] and row['status'] != 'no dependencies']
    config_path = os.environ.get(CONFIG_ENV)
    if empty and manifests == empty and all(row['status'] == 'no dependencies' for row in coverage.values()):
        rec['status'] = 'not applicable'
        rec['configuration']['empty_dependency_inventory'] = True
        rec['limitations'].append('The admitted npm manifests and locks contain no package versions to audit.')
    elif not candidates:
        rec['status'] = 'not applicable' if not coverage else 'not run'
        rec['limitations'].append('Some dependency inputs remain unverified.' if empty else
                                  'No supported lock, CycloneDX inventory or release artifact evidence was available.')
    elif wsl_execution_blocked():
        rec['status'] = 'blocked'
        rec['limitations'].append(WSL_EXECUTION_LIMIT)
    elif not config_path:
        rec['limitations'].append(f'An operator must configure the pinned scanner and dated database via {CONFIG_ENV}.')
    else:
        execute(files, rec, capture, coverage, candidates, config_path, artifacts)
    rec['limitations'].append(EXPOSURE)
    return summarise(rec)


def uv_scanner_input(pairs):
    """Give the uv extractor only verified public registry identities."""
    rows = ['version = 1']
    for name, version in sorted(pairs):
        rows.extend(('', '[[package]]', f'name = {json.dumps(name)}', f'version = {json.dumps(version)}',
                     f'source = {{ registry = {json.dumps(PYPI_INDEX)} }}'))
    return ('\n'.join(rows) + '\n').encode()


def stage_artifact(item, row, profile, target):
    asset = profile.get('artifacts', {}).get(item['sha256'])
    if not asset or asset.get('kind') != item['kind']:
        row['status'] = 'artifact unavailable'
        return None
    path = target / 'binary'
    copy_pinned(Path(asset['path']), path, item['sha256'], limit=256 * 1024**2)
    if item['kind'] == 'git-release':
        commit = item['upstream_commit']
        if (commit != asset['upstream_commit'] or item['upstream'] != asset['upstream']
                or not re.fullmatch(r'[a-f0-9]{40}', commit)):
            raise ValueError('The operator query is not bound to the admitted upstream artifact.')
        query_path = target / 'query.json'
        copy_pinned(Path(asset['query']), query_path, asset['query_sha256'], limit=2 * 1024**2)
        data = json.loads(query_path.read_bytes())
        if not isinstance(data, dict) or data.keys() - {'vulns'} or not isinstance(data.get('vulns', []), list):
            raise ValueError('The pinned OSV Git query result is incomplete or invalid.')
        hits = []
        for v in data.get('vulns', []):
            if not any(r.get('type') == 'GIT' and r.get('repo', '').rstrip('/').removesuffix('.git') == item['upstream']
                       for a in v.get('affected', []) for r in a.get('ranges', [])):
                raise ValueError('A pinned advisory does not identify the recorded upstream repository.')
            hits.append(dict(path=row['path'], project=row['project'], ecosystem='Git', dependency_group='runtime',
                             package=item['name'], version=item['version'], id=v['id'],
                             severity=v.get('database_specific', {}).get('severity') or 'UNKNOWN'))
        backports = item.get('backports', [])
        verified = []
        if not isinstance(backports, list) or len(backports) > 16:
            raise ValueError('Invalid artifact backport inventory.')
        for index, backport in enumerate(backports):
            advisory = backport['advisory']
            fixed = backport['fixed_commit']
            proof = asset.get('backports', {}).get(advisory)
            fixes = {event['fixed'] for v in data['vulns'] if v['id'] == advisory
                     for a in v['affected'] for r in a.get('ranges', []) if r.get('type') == 'GIT'
                     and r.get('repo', '').rstrip('/').removesuffix('.git') == item['upstream']
                     for event in r['events'] if 'fixed' in event}
            if (not proof or proof['fixed_commit'] != fixed or not re.fullmatch(r'[a-f0-9]{40}', fixed)
                    or fixed not in fixes):
                raise ValueError('An installed backport could not be matched to its declared advisory and fix.')
            staged = target / ('backport-' + str(index))
            copy_pinned(Path(proof['path']), staged, backport['sha256'], limit=2 * 1024**2)
            staged.unlink()
            verified.append(dict(advisory=advisory, fixed_commit=fixed, sha256=backport['sha256']))
        for hit in hits:
            proof = next((b for b in verified if b['advisory'] == hit['id']), None)
            if proof:
                hit['verified_backport'] = proof
        row.update(status='completed', packages_scanned=1, runtime_scanned=1, upstream_commit=commit,
                   query_sha256=asset['query_sha256'], query_date=snapshot_date(asset['query_date']),
                   basis='Operator-pinned OSV response for the exact upstream Git commit. Local build patches and native libraries are outside this match.')
        if verified:
            row['verified_backports'] = verified
            row['basis'] += ' Installed backport bytes verified for ' + ', '.join(b['advisory'] for b in verified) + '.'
        path.unlink()
        return None, hits
    if item['kind'] == 'pypi-artifact':
        if asset['package'] != item['package'] or asset['version'] != item['version']:
            raise ValueError('The operator wheel identity differs from the artifact inventory.')
        pairs = {(pypi_name(item['package']), item['version']): {'runtime'}}
        path.unlink()
        path = target / 'uv.lock'
        path.write_bytes(uv_scanner_input(pairs))
        row.update(source_type='lockfile', basis='Published wheel identity for the extracted native binary. Embedded libraries are outside this match.')
    else:
        entries = item['modules']
        if not isinstance(entries, list) or not 1 <= len(entries) <= 4000:
            raise ValueError('Invalid embedded Go module inventory.')
        pairs = {(m['name'], m['version']): {'runtime'} for m in entries}
        if len(pairs) != len(entries) or any(not name or not version for name, version in pairs):
            raise ValueError('Incomplete embedded Go module identities.')
        path.chmod(0o400 | 0o100)  # The Go extractor requires the executable bit and reads build metadata.
        unknown = sum(version == '(devel)' for _, version in pairs)
        row.update(unsupported_components=unknown, basis='Go build information in the exact shipped binary. Development identities are unresolved.')
    row.update(expected_package_versions=len(pairs), staged_input=str(path.relative_to(target.parent)))
    return (str(path), (row['path'], pairs)), []


def read_pnpm(capture, path, work, env, row):
    ruby = Path('/usr/bin/ruby')
    if not ruby.is_file():
        raise ValueError('A system Ruby YAML reader is unavailable for pnpm lock reconciliation.')
    cmd, _ = command_for([ruby, '--disable-gems', '-e', PNPM_READER, '--', path], path.parent, work)
    prefix = work / ('pnpm-inventory-' + path.parent.name)
    reading = capture.capture(cmd, path.parent, env, 12, prefix)
    row['parser'] = reading
    if reading['termination'] or reading['exit_status'] != 0:
        raise ValueError('The independent pnpm lock inventory could not be parsed.')
    pairs, unresolved = pnpm_inventory(json.loads(prefix.with_suffix('.stdout').read_bytes()),
                                       archival=row['project'] == 'upstream build lock')
    row.update(unsupported_components=unresolved, classification_basis='Archived upstream build lock'
               if row['project']=='upstream build lock' else
               'Lock inventory; deployment and dependency groups are unverified.')
    return pairs


def execute(files, rec, capture, coverage, candidates, config_path, artifacts):
    # Stage lock bytes and digest-verified operator artifacts. The scanner has no network access.
    with tempfile.TemporaryDirectory(prefix='owner-offline-osv-') as tmp:
        work = Path(tmp).resolve()
        active = False
        try:
            config_data = Path(config_path).read_bytes()
            profile = json.loads(config_data)
            exe, config = configure(config_path, {coverage[p]['ecosystem'] for p in candidates} - {'Git'}, work,
                                    data=config_data)
            rec['configuration'].update(config)
            root = work / 'locks'
            root.mkdir()
            env = capture.environment(work)
            env['OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY'] = str(work / 'db')
            staged, external = {}, []
            for index, p in enumerate(candidates):
                row = coverage[p]
                eco = row['ecosystem']
                if eco != 'Git' and eco not in config['snapshots']:
                    row.update(status='snapshot unavailable')
                    continue
                raw = files[p].encode()
                row['sha256'] = hashlib.sha256(raw).hexdigest()
                target = root / str(index)
                target.mkdir()
                if p in artifacts:
                    try:
                        result = stage_artifact(artifacts[p], row, profile, target)
                    except (OSError, KeyError, ValueError, TypeError, AttributeError, RecursionError):
                        row['status'] = 'artifact evidence unverified'
                        shutil.rmtree(target)
                        continue
                    if result:
                        binding, found = result
                        if binding:
                            staged[binding[0]] = binding[1]
                        external.extend(found)
                    continue
                if input_kind(p) == 'pnpm':
                    dest = target / 'pnpm-lock.yaml'
                    dest.write_bytes(raw)
                    try:
                        pairs = read_pnpm(capture, dest, work, env, row)
                    except (ValueError, OSError, TypeError, RecursionError):
                        row['status'] = 'unresolved lock'
                        dest.unlink()
                        continue
                    row.update(expected_package_versions=len(pairs), staged_input=str(dest.relative_to(root)))
                    staged[str(dest)] = p, pairs
                    continue
                if row.get('kind') == 'sbom':
                    try:
                        pairs, outside, raw = cyclonedx_inventory(json.loads(raw))
                    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
                        row.update(status='unresolved inventory')
                        continue
                    counts = Counter(group for roles in pairs.values() for group in roles)
                    row.update(unsupported_components=outside, declared_package_versions_by_role=dict(counts),
                               classification_basis='Roles reported by the submitted inventory.',
                               staged_format='Public npm package identities from the submitted CycloneDX inventory',
                               staged_sha256=hashlib.sha256(raw).hexdigest())
                    filename = 'inventory.cdx.json'
                else:
                    parse = tomllib.loads if eco == 'PyPI' else json.loads
                    manifest_path = str(PurePosixPath(p).with_name(MANIFESTS[eco]))
                    try:
                        manifest = parse(files[manifest_path]) if manifest_path in files else None
                    except (TypeError, ValueError, RecursionError):
                        manifest = None
                    try:
                        pairs, detail = inventory(parse(files[p]), manifest, eco)
                    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
                        row.update(status='unresolved lock')
                        continue
                    row.update(detail, manifest=manifest_path if manifest_path in files else None)
                    filename = SCANNER_LOCKS[eco]
                    if eco == 'PyPI':
                        raw = uv_scanner_input(pairs)
                        row.update(staged_sha256=hashlib.sha256(raw).hexdigest(),
                                   staged_format='Public PyPI package identities from the admitted uv lock')
                row.update(expected_package_versions=len(pairs))
                if (eco == 'PyPI' or row.get('kind') == 'sbom') and not pairs:
                    row.update(status='no auditable packages')
                    continue
                dest = target / filename
                row.update(staged_input=str(dest.relative_to(root)))
                dest.write_bytes(raw)
                staged[str(dest)] = p, pairs
            missing_snapshots = sorted({row['ecosystem'] for row in coverage.values() if row['status'] == 'snapshot unavailable'})
            if missing_snapshots:
                rec['limitations'].append('The operator profile has no pinned snapshot for ' + ', '.join(missing_snapshots) + '.')
            if any(row.get('outside_pypi_package_entries') for row in coverage.values()):
                rec['limitations'].append('The PyPI snapshot covers public PyPI entries. Other registries, Git, local files and '
                                          'workspace packages cannot be matched to this snapshot.')
            if not staged and any(row['status']=='completed' for row in coverage.values()):
                rec['observations'] = external
                rec['status'] = 'completed' if all(row['status'] in VERIFIED_INPUT for row in coverage.values()) else 'partial'
                return
            if not staged:
                rec['limitations'].append('No supported input yielded a usable package inventory.')
                return
            probe, isolation = command_for([exe, '--version'], root, work)
            rec['configuration']['isolation'] = isolation
            active = True
            version = capture.capture(probe, root, env, 15, work / 'version')
            rec['version_probe'] = version
            if version['exit_status'] != 0 or version['termination'] or (
                    'osv-scanner version: ' + config['version']) not in (work / 'version.stdout').read_text().splitlines():
                raise ValueError('The isolated scanner version probe failed or differed from the operator pin.')
            rec['version'] = config['version']
            go = any(coverage[path]['ecosystem'] == 'Go' for path, _ in staged.values())
            result = run_scan(capture, exe, root, work, env, 'scan', go_binaries=go)
            process = result[0]
            rec.update(command=process['argv'], process=process, exit_status=process['exit_status'],
                       output_sha256=process['stdout_sha256'])
            observations, loaded = validate_capture(result, staged, coverage, work)
            # A successful batch can omit inputs after an individual extractor error.
            # Reconcile incomplete sources without discarding other validated locks.
            repeats = []
            rec['configuration']['per_lock_rechecks'] = repeats
            for path, binding in staged.items():
                original = binding[0]
                row = coverage[original]
                if (row['status'] == 'completed' or len(staged) == 1 or
                        (row['status'] == 'partial' and row.get('missing_package_versions') == 0)):
                    continue
                result = run_scan(capture, exe, Path(path).parent, work, env, 'recheck-' + str(len(repeats)),
                                  go_binaries=row['ecosystem']=='Go')
                repeats.append(dict(path=original, process=result[0]))
                if result[0]['termination'] or result[0]['exit_status'] not in (0, 1):
                    coverage[original]['status'] = 'partial' if coverage[original]['packages_scanned'] is not None else 'extractor failed'
                    continue
                found, extra = validate_capture(result, {path: binding}, coverage, work)
                observations = [r for r in observations if r['path'] != original] + found
                loaded.update(extra)
            rec['observations'] = observations + external
            rec['configuration']['loaded_ecosystems'] = sorted(loaded)
            rec['status'] = 'completed' if all(v['status'] in VERIFIED_INPUT for v in coverage.values()) else 'partial'
            if rec['status'] == 'partial':
                rec['limitations'].append('Some dependency inputs or package versions lack validated scanner coverage.')
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, AttributeError, RecursionError) as exc:
            rec['status'] = 'error' if active else 'not run'
            if active:
                for row in coverage.values():
                    if row['status'] in ('completed', 'partial'):
                        row.update(status='unverified', packages_scanned=None, runtime_scanned=None)
            detail = str(exc) if type(exc) is ValueError else type(exc).__name__
            rec['limitations'].append('Could not verify offline dependency evidence. ' + detail)


def summarise(rec):
    config = rec['configuration']
    coverage = config['coverage']
    scanned = [r for r in coverage if r['packages_scanned']]
    ok = rec['status'] in ('completed', 'partial') and bool(scanned)
    observed = rec['observations']
    scopes = Counter((r['project'] + ' / ' + r['dependency_group']) for r in observed)
    unresolved = Counter(r['project'] + ' / ' + r['dependency_group']
                         for r in observed if not r.get('verified_backport'))
    def inventory_count(rows):
        return sum(r.get('kind') == 'sbom' for r in rows)
    summary = dict(status=rec['status'], selected_locks=len(coverage)-inventory_count(coverage),
                   scanned_locks=sum(r.get('kind', 'lockfile') == 'lockfile' for r in scanned),
                   selected_sboms=inventory_count(coverage), scanned_sboms=inventory_count(scanned),
                   selected_artifacts=sum(r.get('kind') == 'artifact' for r in coverage),
                   scanned_artifacts=sum(r.get('kind') == 'artifact' for r in scanned),
                   unique_advisories=len({r['id'] for r in observed}) if ok else None,
                   matches=len(observed) if ok else None, matches_by_scope=dict(sorted(scopes.items())),
                   unresolved_matches_by_scope=dict(sorted(unresolved.items())),
                   snapshot_dates={eco: pin['date'] for eco, pin in config.get('snapshots', {}).items()},
                   exposure=EXPOSURE)
    summary['selected_locks'] -= summary['selected_artifacts']
    empty_locks = sum(row['status'] == 'no dependencies' for row in coverage)
    if config.get('empty_dependency_inventory'):
        summary['empty_dependency_inventory'] = True
        message = 'No dependencies to scan. The admitted npm lockfiles and manifests record zero package versions.'
    elif ok:
        message = (f"{summary['unique_advisories']} distinct advisory IDs in {summary['matches']} package-version "
                   f"match(es) across {len(scanned)} of {len(coverage)-empty_locks} dependency input(s) requiring a scan.")
        if empty_locks:
            message += f" {empty_locks} verified empty npm lockfile(s) needed no scan."
        if summary['scanned_sboms']:
            identities = sum(r['packages_scanned'] for r in scanned if r.get('kind') == 'sbom')
            message += f" The {summary['scanned_sboms']} scanned SBOM(s) contain {identities} checked package-version entries."
        if summary['scanned_artifacts']:
            message += f" {summary['scanned_artifacts']} installed artifacts were checked by digest."
        backports = len(observed) - sum(unresolved.values())
        if backports:
            message += f" Installed upstream backports were verified for {backports} reported match(es)."
        if queries := sorted({r['query_date'] for r in scanned if r.get('query_date')}):
            message += ' Public Git advisory query dates ' + ', '.join(queries) + '.'
        if scopes:
            message += ' ' + ', '.join(f'{scope} ({n})' for scope, n in sorted(scopes.items())) + '.'
        for row in scanned:
            if (row['project'] == 'root project' and row['status'] == 'completed'
                    and row.get('runtime_unresolved_edges') == 0
                    and (row.get('runtime_scanned', 0) or row['ecosystem'] == 'PyPI')):
                count = sum(r['path'] == row['path'] and r['dependency_group'] == 'runtime' for r in observed)
                message += (f" The {row['runtime_scanned']} locked versions traced from runtime declarations in "
                            f"{row['manifest']} yielded {count} match(es).")
        dates = ', '.join(f'{e} {d}' for e, d in summary['snapshot_dates'].items())
        message += ' Snapshot dates ' + dates + '.'
        if rec['status'] == 'partial':
            message += ' Coverage is partial.'
    else:
        message = 'Dependency advisory exposure is unknown. ' + rec['limitations'][0]
    return summary, message
