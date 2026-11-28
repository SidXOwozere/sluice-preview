"""Revision-bound verification. Call preflight, record approval, then execute with its scope_digest."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
import uuid

from .native_discovery import INSTALL, preflight
from .native_source import materialize
from .native_results import COUNTS, empty_observation, json_observation, redacted, tap_observation
from .native_fixture import assigned, owned_endpoints
from .native_registry import locked_content, retrieve
from .native_sandbox import hash_bytes, linux_control, open_parent, read_regular, run

FIXTURE = Path(__file__).with_name('native_fixture.cjs').resolve()
CONTROL = """const fs = require('node:fs'), net = require('node:net');
try { fs.readFileSync(process.argv[1]); process.exit(1); }
catch(e) { if (e.code !== 'EPERM' && e.code !== 'EACCES') process.exit(2); }
const s = net.createServer(); s.on('error', e => { if (e.code !== 'EPERM' && e.code !== 'EACCES') process.exitCode = 3 });
s.listen(0, '127.0.0.1', () => { s.close(); process.exitCode = 4 });"""
# For Vitest, preserve the repository's plugins, project definition and setup files.
CONFIG = """import original from CONFIG_PATH;
const selected = PROJECT_NAME;
function attach(t) {
  const setup = t.setupFiles || [];
  return { ...t, pool:'threads', maxWorkers:1, fileParallelism:false,
    setupFiles:[...(Array.isArray(setup) ? setup : [setup]), process.env.AA_FIXTURE_SETUP] };
}
if (!original || typeof original !== 'object') throw Error('Unsupported dynamic Vitest configuration');
const test = original.test || {};
if (selected && (!Array.isArray(test.projects) || !test.projects.some(p => p.test?.name === selected)))
  throw Error('Selected Vitest project configuration unavailable');
export default { ...original, test: selected
  ? { ...test, projects: test.projects.filter(p => p.test?.name === selected).map(p => ({...p, test:attach(p.test)})) }
  : attach(test) };
"""


def receipt(id_, name, status, summary, command=(), exit_code=None, **details):
    return dict(id=id_, name=name, status=status, summary=summary, command=list(command), exit_code=exit_code, **details)


def workspace(stage, name, source, cache=None, executable=()):
    work = stage / name
    for part in ('source', 'tmp', 'home'):
        (work/part).mkdir(parents=True, mode=0o700)
    for relative, data in source.items():
        path = work / 'source' / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        if relative in executable:
            path.chmod(0o755)
    if cache is not None:
        shutil.copytree(cache, work / 'cache')
    return work


def snapshot(work, outputs):
    """Hash ordinary generated files without following target-created links or opening devices."""
    source = work / 'source'
    if source != source.resolve():
        raise ValueError('The disposable source root changed.')
    result = {}
    total = 0
    for directory, dirs, names in os.walk(source, followlinks=False):
        parent = Path(directory)
        if parent.resolve() != parent:
            raise ValueError('Linked build outputs are outside the comparison.')
        if parent == source and outputs:
            dirs[:] = [d for d in dirs if d in outputs]
            names = []
        dirs[:] = [d for d in dirs if not d.startswith('.') and d != 'node_modules']
        if any((parent/d).is_symlink() for d in dirs):
            raise ValueError('A build output directory is a link.')
        for name in names:
            if name.startswith('.'):
                continue
            path = parent / name
            data = read_regular(path, 32 * 1024**2)
            total += len(data)
            if len(result) >= 10000 or total > 256 * 1024**2:
                raise ValueError('Build output exceeds the comparison budget.')
            result[str(path.relative_to(source))] = (hash_bytes(data), path.stat().st_mtime_ns)
    return result


def invoke(id_, name, work, args, lockname, lockpin, **kwargs):
    record = run(work, args, **kwargs)
    intact = hash_bytes(read_regular(work / 'source' / lockname, 4 * 1024**2)) == lockpin
    success = record['exit_code'] == 0 and not record['termination'] and intact
    summary = ('Command completed.' if success else 'Command failed or exceeded its execution limit.')
    if not intact:
        summary = 'The command changed the approved lockfile in the disposable workspace.'
    return receipt(id_, name, 'passed' if success else 'failed', summary, lock_unchanged=intact, **record)


def unit_command(plan, paths, work, fixture_config=None):
    config = plan['tests']['runner']
    args = [plan['runtime']['node']]
    if config['runner'] == 'node':
        args += ['--test', '--test-reporter=tap']
        if fixture_config:
            args += ['--test-isolation=none', '--require', str(FIXTURE)]
        return args + ['./'+p for p in paths], None
    runner = config['runner']
    binary = work / 'source/node_modules/.bin' / runner
    try:
        resolved = binary.resolve(strict=True)
    except OSError as exc:
        raise ValueError('The declared native test runner is absent from the offline install.') from exc
    if not resolved.is_relative_to(work / 'source/node_modules'):
        raise ValueError('The test runner resolves outside the disposable install.')
    args += [str(resolved.relative_to(work/'source'))]
    report = work/'tmp'/('native-report-'+uuid.uuid4().hex+'.json')
    if runner=='vitest':
        args += ['run', '--pool=threads', '--maxWorkers=1', '--no-file-parallelism']
        if fixture_config:
            args += ['--config',str(fixture_config)]
        if config['project']:
            args += ['--project',config['project']]
        args += ['--reporter=json','--outputFile='+str(report)]
    elif runner=='jest':
        args += ['--runInBand','--json','--outputFile='+str(report),'--runTestsByPath']
    elif runner=='mocha':
        args += ['--no-config','--no-package','--reporter=json','--reporter-option','output='+str(report)]
    elif runner=='ava':
        args += ['--tap','--serial']
        report = None
    elif runner=='tap':
        args += ['--reporter=tap']
        report = None
    return args+['./'+p for p in paths], report


def test_group(plan, work, paths, fixture_config=None, **options):
    args, report = unit_command(plan, paths, work, fixture_config)
    result = invoke('unit-group','Native unit test group',work,args,plan['lock_name'],plan['lock_sha256'],capture_output=report is None,**options)
    result.update(paths=list(paths),**empty_observation())
    result['output']=redacted(result['output'],work,6000) if report else result['output']
    try:
        if report:
            try:
                raw = read_regular(report, 16 * 1024**2)
            except FileNotFoundError:
                raw = b''
            if raw:
                result['runner_report_sha256']=hash_bytes(raw)
                result.update(json_observation(json.loads(raw),plan['tests']['runner']['runner'],work))
        else:
            result.update(tap_observation(result.pop('_captured_output',result['output']),work,paths))
            result['output']=redacted(result['output'],work,6000)
    except (ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
        result['report_error']='Native report unreadable or malformed ('+type(exc).__name__+').'
    if result.get('termination'):
        result.update(status='partial',summary='Native invocation interrupted by '+result['termination']+'.')
    elif result['collected_files'] is not None and set(result['collected_files'])!=set(paths):
        result.update(status='failed' if result['status']=='failed' else 'partial',
                      summary='The native runner collected a different set of files than selected.')
    elif result['status']=='passed' and (not result['counts_available'] or not result['passed'] or result['failed']):
        result.update(status='partial',summary='No complete passing native test count was established.')
    return result


def summarize_tests(id_, name, groups, planned, problem=None):
    attempted={p for g in groups for p in g['paths']}
    collected={p for g in groups for p in g['collected_files'] or []}
    executed={p for g in groups for p in g['executed_paths'] or []}
    uncounted=sorted({p for g in groups if not g['counts_available'] for p in g['paths']})
    interrupted=sorted({p for g in groups if g.get('termination')=='timeout' for p in g['paths']})
    partial=sorted({p for g in groups if g['status']=='partial' for p in g['paths']})
    unattempted=sorted(set(planned)-attempted)
    totals={}
    for field in COUNTS:
        values=[g[field] for g in groups if g[field] is not None]
        totals[field]=sum(values) if values else None
    if totals['failed'] or any(g['status']=='failed' for g in groups):
        status='failed'
    elif not groups:
        status='blocked'
    elif problem or unattempted or partial or uncounted:
        status='partial'
    else:
        status='passed'
    message='Reported counts: '+', '.join(f'{value} {key}' if value is not None else f'{key} unknown'
                                            for key,value in totals.items())+'.'
    def mention(label, paths):
        if not paths:
            return ''
        names=', '.join(paths[:5])
        if len(paths)>5:
            names+=f' and {len(paths)-5} more'
        return f' {len(paths)} {label}: {names}.'
    message+=mention('file(s) without runner totals',uncounted)+mention('timed out',interrupted)
    message+=mention('with other partial results',sorted(set(partial)-set(interrupted)))+mention('never attempted',unattempted)
    if problem:
        message+=' '+problem
    collected_known=all(g['collected_files'] is not None for g in groups)
    executed_known=all(g['executed_paths'] is not None for g in groups)
    if any(g['failures'] for g in groups):
        first=next(f for g in groups for f in g['failures'])
        message+=' First failure: '+(first['test'] or 'unnamed test')+'. '+first['description']
    return receipt(id_,name,status,message,groups[0]['command'] if len(groups)==1 else ['native unit runner'],
                   next((g['exit_code'] for g in groups if g['exit_code']), 0 if groups else None),
                   **totals,groups=groups,planned_files=len(planned),attempted_files=len(attempted),attempted_paths=sorted(attempted),
                   collected_files=len(collected) if collected_known else None,collected_paths=sorted(collected),
                   executed_files=len(executed) if executed_known else None,executed_paths=sorted(executed),
                   uncounted_paths=uncounted,timed_out_paths=interrupted,partial_paths=partial,unattempted_paths=unattempted,
                   counts_complete=bool(groups) and not (uncounted or unattempted or partial) and
                       all(all(g[k] is not None for k in COUNTS) for g in groups))


def fixtures(plan, work, original):
    if sys.platform == 'linux':
        return receipt('fixtures', 'Isolated HTTP fixture tests', 'blocked',
                       'Linux has no qualified HTTP fixture relay. Offline checks keep a private network namespace.')
    import resource
    paths = plan['tests']['fixtures']
    groups, proof, error = [], None, None
    config = True
    try:
        if plan['tests']['runner']['runner']=='vitest':
            original_config = next((p for p in sorted((work/'source').glob('vitest.config.*'))
                                    if p.suffix in ('.js','.mjs','.cjs','.ts','.mts','.cts')), None)
            if not original_config:
                raise ValueError('A supported Vitest project configuration is required to attach the fixture setup.')
            # Use a unique generated name inside the isolated copy for ordinary package resolution.
            config = work/'source'/('aa-fixture-'+uuid.uuid4().hex+'.mjs')
            parent=open_parent(config)
            try:
                fd=os.open(config.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=parent)
                with os.fdopen(fd,'w') as f:
                    f.write(CONFIG.replace('CONFIG_PATH',json.dumps('./'+original_config.name))
                            .replace('PROJECT_NAME',json.dumps(plan['tests']['runner']['project'])))
            finally:
                os.close(parent)
        with assigned(work, plan['runtime']['node'], original) as (active, guard, proof):
            deadline = time.monotonic() + 480
            for path in paths:
                if time.monotonic() >= deadline:
                    raise ValueError('Fixture suite time budget exhausted.')
                before = owned_endpoints(active,guard)
                with ExitStack() as stack:
                    # Each activation closes its inherited copy; the parent retains the endpoint.
                    copies = []
                    for _ in range(min(96, max(1, resource.getrlimit(resource.RLIMIT_NOFILE)[0]//4))):
                        fd = os.dup(active.fileno())
                        copies.append(fd)
                        stack.callback(os.close,fd)
                    group = test_group(plan,work,[path],config,tool_files=(FIXTURE,),port=active.getsockname()[1],
                        fds=tuple(copies),extra_env=dict(AA_FIXTURE_SETUP=str(FIXTURE),
                            AA_FIXTURE_MAIN='1' if config is True else '0',AA_FIXTURE_FDS=','.join(map(str,copies))),
                        timeout=min(60,max(1,int(deadline-time.monotonic()))))
                    groups.append(group)
                if before != owned_endpoints(active,guard):
                    raise ValueError('Fixture endpoint ownership changed.')
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        error = str(exc)
    result = summarize_tests('fixtures','Isolated HTTP fixture tests',groups,paths,error)
    result['fixture_control'] = proof
    return result


def execute(root, entry, files, approved_scope, prefix=''):
    """Return self-contained observations. The service must journal human approval first."""
    plan = preflight(root, entry, files, prefix)
    if not plan['available'] or approved_scope != plan['scope_digest']:
        raise ValueError('A current, matching native verification scope must be approved first.')
    checks = []
    result = dict(schema=1, revision=plan['revision'], scope_digest=approved_scope, lock_sha256=plan['lock_sha256'],
                  runtime=plan['runtime'], checks=checks, limitations=list(plan['limitations']))
    specs = {r['id']:r for r in plan['checks']}
    expected = [('retrieval','SHA-512 registry retrieval'),('install-1','First offline install'),('build-1','First clean build'),
                ('install-2','Second offline install'),('build-2','Second clean build'),('reproducibility','Build output comparison'),
                ('lint','Repository lint'),('unit','Native Node unit tests')]
    if plan['tests']['fixtures']:
        expected.append(('fixtures','Isolated HTTP fixture tests'))
    outputs, works = {}, {}
    problem = ''
    try:
        source, executable, excluded = materialize(root,entry,plan,files)
        if hash_bytes(source[plan['lock_name']])!=plan['lock_sha256']:
            raise ValueError('Source lock differs from the approved scope.')
        result['source_file_count']=len(source)
        result['source_inventory']=plan['execution_source']
        result['source_exclusions']=excluded
        result['source_omitted_count']=plan['execution_source']['excluded_count']+len(excluded)
        with tempfile.TemporaryDirectory(prefix='aa-native-') as temp:
            stage = Path(temp).resolve()
            sentinel = stage/'parent-only'
            sentinel.write_bytes(os.urandom(16))
            probe = workspace(stage,'control',{})
            argv = linux_control(sentinel) if sys.platform == 'linux' else [plan['runtime']['node'],'-e',CONTROL,str(sentinel)]
            control = run(probe,argv,timeout=10)
            checks.append(receipt('confinement','OS confinement control','passed' if control['exit_code']==0 and
                                  not control['termination'] else 'blocked',
                                  'Source access and network isolation control.',**control))
            if checks[-1]['status']!='passed':
                raise ValueError('OS confinement control failed before any registry or project operation.')
            cache = stage / 'verified'
            cache.mkdir()
            urls = locked_content(json.loads(source[plan['lock_name']]),json.loads(source['package.json']))
            verified = retrieve(urls,cache)
            checks.append(receipt('retrieval','SHA-512 registry retrieval','passed',
                f"{verified['verified']} distinct lockfile tarballs passed SHA-512 verification, {verified['downloaded']} downloaded.",
                ['verify SHA-512 registry tarballs'], 0, **verified))
            for index in (1, 2):
                work = workspace(stage,'pass-'+str(index),source,cache,executable)
                context = (plan['lock_name'],plan['lock_sha256'])
                installed = invoke('install-'+str(index),'Offline install '+str(index),work,
                                   [plan['runtime']['npm'],*INSTALL[1:]],*context)
                checks.append(installed)
                if installed['status']!='passed':
                    continue
                works[index] = work
                if specs['build']['status']=='available':
                    before = snapshot(work,plan['outputs'])
                    built = invoke('build-'+str(index),'Clean build '+str(index),work,
                                   [plan['runtime']['npm'],*specs['build']['command'][1:]],*context)
                    checks.append(built)
                    if built['status']=='passed':
                        after = snapshot(work,plan['outputs'])
                        changed = {p:v[0] for p,v in after.items() if before.get(p)!=v}
                        outputs[index] = ({p:v[0] for p,v in after.items()} if changed and plan['outputs'] else changed)
                        built['output_files'] = len(outputs[index])
            if len(outputs)==2 and all(outputs.values()):
                first, second = outputs[1], outputs[2]
                diff = sorted(p for p in first.keys() | second.keys() if first.get(p)!=second.get(p))
                checks.append(receipt('reproducibility','Build output comparison','failed' if diff else 'passed',
                    f'{len(first)} generated files in pass one, {len(second)} in pass two, {len(diff)} differ.',
                    ['compare generated paths and SHA-256 digests'],1 if diff else 0,
                    first=first, second=second, different=diff))
            if works:
                work=works[min(works)]
                if specs['lint']['status']=='available':
                    checks.append(invoke('lint','Repository lint',work,[plan['runtime']['npm'],*specs['lint']['command'][1:]],
                                         plan['lock_name'],plan['lock_sha256']))
                selected = plan['tests']['selected']
                if selected:
                    group = test_group(plan,work,selected)
                    checks.append(summarize_tests('unit','Offline native Node unit tests',[group],selected))
                if plan['tests']['fixtures']:
                    checks.append(fixtures(plan,work,sentinel))
    except (OSError, KeyError, TypeError, ValueError, RuntimeError) as exc:
        problem = str(exc)[:600]
    done = {r['id'] for r in checks}
    for id_,name in expected:
        if id_ not in done:
            spec = specs.get(id_.split('-')[0], {})
            reason = problem or ('The repository has no applicable script.' if spec.get('status')=='missing' else
                'No eligible offline tests.' if id_=='unit' and not plan['tests']['selected'] else
                'Both builds must produce independently measured files.' if id_=='reproducibility' else 'A prerequisite was unavailable.')
            checks.append(receipt(id_,name,'missing' if spec.get('status')=='missing' else 'blocked',reason,spec.get('command',[])))
    states = [r['status'] for r in checks]
    result['status'] = ('failed' if 'failed' in states else 'partial' if any(s!='passed' for s in states) and
                        any(r['id'].startswith('install-') and r['status']=='passed' for r in checks)
                        else 'blocked' if any(s!='passed' for s in states) else 'passed')
    result['summary'] = ', '.join(f'{states.count(s)} {s}' for s in dict.fromkeys(states))+'.'
    if plan['tests']['excluded']:
        result['limitations'].append(f"{len(plan['tests']['excluded'])} discovered test files outside this execution selection; reasons are retained in the approved scope.")
    return result


def strength_suite(plan, work):
    """Run built-in Node tests individually and bind the comparison to named assertions."""
    records, outcomes = [], []
    complete = True
    deadline = time.monotonic() + 90
    for path in plan['tests']['selected']:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            complete = False
            break
        command, _ = unit_command(plan, [path], work)
        result = invoke('unit','Original Node tests',work,command,plan['lock_name'],plan['lock_sha256'],
                        timeout=min(20,remaining),capture_output=True)
        output = result.pop('_captured_output')
        records.append(result)
        blocks = re.split(r'^(?=(?:not )?ok \d+ - )',output,flags=re.M)[1:]
        reported = re.findall(r'^# tests (\d+)\s*$',output,re.M)
        if (result['termination'] or not result['lock_unchanged'] or result['exit_code'] not in (0,1)
                or len(reported)!=1 or not blocks or int(reported[0])!=len(blocks)):
            complete = False
            continue
        for block in blocks:
            headline,*_ = block.splitlines()
            match = re.fullmatch(r'(ok|not ok) \d+ - (.+)', headline)
            if not match or re.search(r' # (SKIP|TODO)\b',headline,re.I):
                complete = False
                continue
            name = path+' · '+redacted(match[2],work,220)
            assertion = bool(re.search(r"^\s+code: ['\"]?ERR_ASSERTION['\"]?\s*$",block,re.M))
            status = 'passed' if match[1]=='ok' else 'failed' if assertion else 'error'
            outcomes.append(dict(name=name,status=status,diagnostic=redacted(block,work) if status!='passed' else ''))
        if bool(result['exit_code']) != any(o['status']!='passed' for o in outcomes if o['name'].startswith(path+' · ')):
            complete = False
    names = sorted(o['name'] for o in outcomes)
    counts = dict(total=len(outcomes),passed=sum(o['status']=='passed' for o in outcomes),
                  failed=sum(o['status']=='failed' for o in outcomes),errors=sum(o['status']=='error' for o in outcomes),skipped=0)
    status = ('blocked' if not complete or len(set(names))!=len(names) or not names else
              'failed' if counts['failed'] or counts['errors'] else 'passed')
    return dict(status=status,counts=counts,outcomes=outcomes,records=records,
                test_ids_sha256=hash_bytes(json.dumps(names).encode()) if status!='blocked' else None)


def strength_pair(plan, source, executable, path, restored):
    with tempfile.TemporaryDirectory(prefix='aa-node-strength-') as temp:
        stage = Path(temp).resolve()
        sentinel = stage/'parent-only'
        sentinel.write_bytes(os.urandom(16))
        control_dir = workspace(stage,'control',{})
        argv = linux_control(sentinel) if sys.platform=='linux' else [plan['runtime']['node'],'-e',CONTROL,str(sentinel)]
        control = run(control_dir,argv,timeout=10)
        if control['exit_code'] != 0 or control['termination']:
            raise ValueError('The OS isolation control did not pass.')
        lock = plan['lock_name']
        if hash_bytes(source[lock])!=plan['lock_sha256']:
            raise ValueError('The lock differs from the approved scope.')
        cache = stage/'verified'
        cache.mkdir()
        retrieved = retrieve(locked_content(json.loads(source[lock]),json.loads(source['package.json'])),cache)
        pairs = []
        for name, contents in [('baseline',source),('restored',{**source,path:restored})]:
            work = workspace(stage,name,contents,cache,executable)
            installation = invoke('install','Exact lock offline install',work,[plan['runtime']['npm'],*INSTALL[1:]],
                                  lock,plan['lock_sha256'])
            result = (strength_suite(plan,work) if installation['status']=='passed' else
                      dict(status='blocked',counts=dict.fromkeys(('total','passed','failed','errors','skipped')),
                           outcomes=[],test_ids_sha256=None))
            if installation['status']=='passed' and any(
                    read_regular(work/'source'/test,len(contents[test]))!=contents[test]
                    for test in plan['tests']['selected']):
                raise ValueError('The isolated process changed a selected test file.')
            pairs.append(dict(result,installation=installation))
        return dict(control=control,retrieval=retrieved,checks=[dict(baseline=pairs[0],candidate=pairs[1])])
