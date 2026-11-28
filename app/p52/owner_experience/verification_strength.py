"""Challenge a pinned suite by restoring one implementation file."""
import json
from pathlib import Path
import re
from uuid import uuid4

from p4.contracts import digest
from p52 import sources
from p52.store import atomic
from . import agent_patch, analysis, local_verification, native_discovery, native_sandbox, native_source, native_verification

MAX_TEST_ADDITION = 6000


def paired_result(comparison):
    check, = comparison['checks']
    baseline, restored = check['baseline'], check['candidate']
    same = bool(baseline.get('test_ids_sha256') and baseline['test_ids_sha256']==restored.get('test_ids_sha256'))
    failed = [r for r in restored.get('outcomes',[]) if r['status']=='failed']
    if baseline['status']=='failed':
        status, summary = 'failed', 'The current revision failed the selected tests.'
    elif baseline['status']!='passed' or restored['status'] not in ('failed','passed') or not same:
        status, summary = 'blocked', 'The same test suite did not complete on both copies.'
    elif restored['status']=='passed':
        status, summary = 'failed', 'The suite passed on both copies. It did not reject the restored implementation.'
    elif restored['counts']['errors'] or restored['counts']['skipped'] or not failed:
        status, summary = 'blocked', 'The restored run did not establish a clean assertion failure in the same test suite.'
    else:
        status, summary = 'passed', 'The unchanged test suite passed on the assessed revision and rejected the restored implementation.'
    return dict(status=status,summary=summary,failed_tests=failed,
                current=baseline['counts'],restored=restored['counts'],
                receipt=comparison['receipt'])


def available(health, meta, state, evidence):
    project = health.project_for(meta)
    return bool(project and project['root'] in health.trusted_tests and
                (evidence.get('local_plan') or (not project['prefix'] and node_supported(evidence.get('preflight') or {}))) and
                native_sandbox.available() and 'committed source' in state['owner_view']['scope'])


def node_supported(plan):
    tests = plan.get('tests') or {}
    return ((tests.get('runner') or {}).get('runner')=='node' and
            1<=len(tests.get('selected') or [])<=16 and not tests.get('fixtures'))


def node_inputs(project, entry, state, evidence):
    root = project['root']
    files, _ = analysis.read_scope(root,entry,project['prefix'],state['request'])
    if {name:native_sandbox.hash_bytes(body.encode()) for name,body in files.items()}!=evidence['scope']:
        raise ValueError('The native source no longer matches the assessed scope.')
    plan = native_discovery.preflight(root,entry,files,project['prefix'])
    if not node_supported(plan) or not plan['available']:
        raise ValueError(plan['reason'] if not plan['available'] else 'G3 supports up to 16 offline built-in Node test files.')
    return plan, files


def restored_content(root, previous, path):
    index, _ = native_source.tree(root,{'commit':previous},'')
    if path not in index:
        raise ValueError('The earlier revision does not contain a regular implementation file at this path.')
    oid,size,_ = index[path]
    raw = sources.git(root,'cat-file','blob',oid,limit=max(1,size))
    if len(raw)!=size or native_source.KEY_MATERIAL.search(raw):
        raise ValueError('The historical file is outside the allowed source scope.')
    return raw


def prepare(folder, project, entry, state, evidence, case, *, previous=None, path=None):
    commit = entry.get('commit')
    if not commit:
        raise ValueError('The strength check requires a pinned Git commit.')
    root = project['root']
    python = bool(evidence.get('local_plan'))
    suffixes = {'.py'} if python else {'.js','.mjs','.cjs'}
    def implementation(name):
        return (name in evidence['scope'] and Path(name).suffix in suffixes and
                not sources.test_source(name) and not Path(name).name.startswith('test'))

    args = ('diff','--no-ext-diff','--no-textconv','--no-renames')
    if previous is not None or path is not None:
        if (not isinstance(previous, str) or not sources.COMMIT_SHA.fullmatch(previous) or previous == commit
                or not isinstance(path, str) or not implementation(path)):
            raise ValueError('Select an exact earlier commit and one admitted implementation file.')
        try:
            resolved = sources.git(root, 'rev-parse', '--verify', previous+'^{commit}', limit=256).decode('ascii').strip()
        except sources.GitCommandError as exc:
            raise ValueError('Could not find that commit in this checkout. Enter a local ancestor commit or clear both fields to use the first parent.') from exc
        if resolved != previous:
            raise ValueError('Use the exact SHA of the earlier commit.')
        try:
            ancestor = sources.git(root, 'merge-base', commit, previous, limit=256).decode('ascii').strip()
        except sources.GitCommandError as exc:
            raise ValueError('Could not establish shared history in this checkout. Enter an ancestor commit or clear both fields to use the first parent.') from exc
        if ancestor != previous:
            raise ValueError('The restoration commit must be an ancestor of the assessed commit.')
    else:
        try:
            previous = sources.git(root,'rev-parse','--verify',commit+'^1^{commit}',limit=256).decode('ascii').strip()
        except sources.GitCommandError as exc:
            raise ValueError('The commit has no available first parent.') from exc
        if not sources.COMMIT_SHA.fullmatch(previous):
            raise ValueError('The commit has no available first parent.')
        touched = sources.git(root,*args,'--name-only','-z',commit,previous,limit=16000).decode('utf-8').split('\0')
        paths = [name for name in touched if implementation(name)]
        if len(paths)!=1:
            raise ValueError('The first parent must differ in one admitted implementation file. Choose an earlier commit and file to challenge a historical defect.')
        path = paths[0]
    if not python:
        plan, files = node_inputs(project,entry,state,evidence)
        old = restored_content(root,previous,path)
        if old==files[path].encode():
            raise ValueError('The earlier file is identical to the assessed implementation.')
        binding = dict(case=case,revision=commit,measurement=digest(evidence),previous=previous,path=path)
        offer = dict(binding=binding,native_plan=plan['scope_digest'],test_files=plan['tests']['selected'],
                     command=['node','--test',*plan['tests']['selected']],patch_sha256=native_sandbox.hash_bytes(old),
                     tarballs=plan['unique_tarballs'])
        return dict(binding=binding,offer=offer,scope_digest=digest(offer),runner='node')
    patch = sources.git(root,*args,commit,previous,'--',':(literal)'+path,limit=agent_patch.MAX_PATCH)
    binding = dict(local_verification.binding(case,state,evidence),operation='g3-strength',previous=previous,path=path)
    with local_verification.snapshot(project,entry,state,evidence) as (source,_):
        offer = agent_patch.propose(folder,source,patch,binding)
    if not offer or offer['paths']!=[path]:
        raise ValueError('The exact historical change could not be staged without touching the test suite.')
    return dict(binding=binding,offer=offer,scope_digest=digest(offer))


def execute(folder, project, entry, state, evidence, case, scope):
    binding = scope['binding']
    if scope.get('runner')=='node':
        fresh = prepare(folder,project,entry,state,evidence,case,previous=binding['previous'],path=binding['path'])
        if fresh!=scope:
            raise ValueError('The approved G3 source or Node toolchain has changed.')
        plan,files = node_inputs(project,entry,state,evidence)
        source,executable,_ = native_source.materialize(project['root'],entry,plan,files)
        old = restored_content(project['root'],binding['previous'],binding['path'])
        if native_sandbox.hash_bytes(old)!=scope['offer']['patch_sha256'] or binding['path'] not in source:
            raise ValueError('The approved restoration bytes changed.')
        relative = 'node-strength-'+uuid4().hex+'/receipt.json'
        comparison = native_verification.strength_pair(plan,source,executable,binding['path'],old)
        (folder/relative).parent.mkdir(mode=0o700)
        comparison.update(receipt=relative,approved=scope['offer'])
        atomic(folder/relative,comparison)
        return dict(comparison_sha256=digest(comparison),scope_digest=scope['scope_digest'],**paired_result(comparison))
    current = local_verification.binding(case,state,evidence)
    expected = dict(current,operation='g3-strength',previous=binding['previous'],path=binding['path'])
    if binding!=expected or scope['scope_digest']!=digest(scope['offer']):
        raise ValueError('The approved G3 scope differs from the current assessment.')
    with local_verification.snapshot(project,entry,state,evidence) as (source,_):
        comparison = agent_patch.execute(folder,source,scope['offer'],binding)
    result = paired_result(comparison)
    return dict(comparison_sha256=digest(comparison),scope_digest=scope['scope_digest'],**result)


def retained(folder, saved, scope, revision):
    if not saved:
        return None
    pin = saved['receipt']
    prefix = 'node-strength-' if scope and scope.get('runner')=='node' else 'agent-check-'
    if (not scope or scope['binding']['revision']!=revision or saved['scope_digest']!=scope['scope_digest'] or
            not isinstance(pin,str) or not pin.startswith(prefix) or not pin.endswith('/receipt.json') or pin.count('/')!=1):
        raise ValueError('The G3 receipt is outside the assessed scope.')
    comparison = json.loads(native_sandbox.read_regular(folder/pin,4*1024**2))
    if digest(comparison)!=saved['comparison_sha256'] or comparison['approved']!=scope['offer']:
        raise ValueError('The G3 execution receipt changed.')
    return comparison


def handoff_scope(view):
    scope, result = view.get('g3_scope'), view.get('g3_result')
    if (not scope or not result or result['status'] != 'failed' or result.get('test_candidate') or
            result['scope_digest'] != scope['scope_digest']):
        return None
    # Preserve a failing baseline. This handoff addresses tests that passed on both copies.
    for counts in (result['current'], result['restored']):
        if not counts['total'] or counts['passed'] != counts['total']:
            return None
    return dict(comparison=result['comparison_sha256'], restore=scope['binding']['previous'],
                path=scope['binding']['path'], restore_sha256=scope['offer']['patch_sha256'],
                files=scope['offer']['test_files'], suite=scope['offer']['command'],
                tarballs=scope['offer'].get('tarballs'))


def handoff_context(folder, project, entry, state, evidence, approved):
    view = state['owner_view']
    binding = handoff_scope(view)
    if not binding or any(approved.get(key) != value for key, value in binding.items()):
        raise ValueError('The failed G3 comparison changed. Review its current receipt.')
    scope, saved = view['g3_scope'], view['g3_result']
    comparison = retained(folder, saved, scope, view['source'])
    rows = {}
    for name, reading in comparison['checks'][0].items():
        if name not in ('baseline', 'candidate'):
            continue
        rows[name] = {key:reading[key] for key in ('status','counts','outcomes','test_ids_sha256')}
        rows[name]['runs'] = [{key:run[key] for key in ('command','exit_code','termination','output_sha256') if key in run}
                              for run in reading.get('records', [reading])]
    files, _ = analysis.read_scope(project['root'],entry,project['prefix'],state['request'])
    names = [binding['path'], *binding['files']]
    if any(name not in files or native_sandbox.hash_bytes(files[name].encode()) != evidence['scope'].get(name)
           for name in names):
        raise ValueError('A G3 handoff file is outside the measured source.')
    old = restored_content(project['root'], binding['restore'], binding['path'])
    if scope.get('runner') == 'node' and native_sandbox.hash_bytes(old) != binding['restore_sha256']:
        raise ValueError('The historical implementation differs from the approved restoration.')
    return dict(observation=saved['summary'], receipts=rows, restore_source=old.decode(),
                assessed_files={name:files[name] for name in names})


def test_addition(proposal, scope):
    name, addition = proposal['test_file'], proposal['addition']
    if (not isinstance(name,str) or not isinstance(addition,str) or len(addition.encode()) > MAX_TEST_ADDITION
            or '\0' in addition or (not name and addition) or (name and (name not in scope['files']
            or not addition.strip() or not addition.startswith('\n') or not addition.endswith('\n')))):
        raise ValueError('Return a bounded addition to one selected test file, or leave both fields empty.')
    if name:
        return dict(test_file=name, addition=addition, addition_sha256=native_sandbox.hash_bytes(addition.encode()))
    return None


def retest(folder, project, entry, state, evidence, case, permission, proposal):
    view = state['owner_view']
    approved = permission['scope']
    original = handoff_scope(view)
    candidate = test_addition(proposal, approved)
    if (not original or any(approved.get(key) != value for key,value in original.items()) or not candidate
            or any(approved.get(key) != value for key,value in candidate.items())):
        raise ValueError('The exact approved test addition or prior G3 comparison has changed.')
    scope = view['g3_scope']
    prior = retained(folder,view['g3_result'],scope,view['source'])
    name, addition = candidate['test_file'], candidate['addition'].encode()
    path = original['path']
    if scope.get('runner') == 'node':
        fresh = prepare(folder,project,entry,state,evidence,case,previous=original['restore'],path=path)
        if fresh != scope:
            raise ValueError('The approved G3 source or native runner has changed.')
        plan,files = node_inputs(project,entry,state,evidence)
        source,executable,_ = native_source.materialize(project['root'],entry,plan,files)
        old = restored_content(project['root'],original['restore'],path)
        if name not in source or path not in source or native_sandbox.hash_bytes(old) != original['restore_sha256']:
            raise ValueError('The native source no longer contains the approved test and restoration.')
        source[name] += addition
        comparison = native_verification.strength_pair(plan,source,executable,path,old)
        prefix = 'node-strength-'
    else:
        with local_verification.snapshot(project,entry,state,evidence) as (_,source):
            offer = scope['offer']
            relative = offer['patch']
            if not re.fullmatch(r'agent-proposal-[a-f0-9]{32}/change\.diff',relative):
                raise ValueError('The historical patch is outside the approved scope.')
            patch = native_sandbox.read_regular(folder/relative,agent_patch.MAX_PATCH)
            current, restored = agent_patch._offer(source,patch,scope['binding'],relative)
            if current != offer or name not in current['test_files'] or set(restored) != {path}:
                raise ValueError('The historical patch or selected test no longer matches the approval.')
            source[name] += addition
            suite = agent_patch._suite(source)
            if suite['test_files'] != original['files'] or suite['command'] != original['suite']:
                raise ValueError('The test addition changed the selected suite or command.')
            comparison = dict(checks=[dict(baseline=agent_patch._run(source,permission,suite),
                candidate=agent_patch._run({**source,**restored},permission,suite))])
        prefix = 'agent-check-'
    relative = prefix+uuid4().hex+'/receipt.json'
    comparison.update(receipt=relative, approved=scope['offer'], test_approval=permission, previous=view['g3_result'])
    result = paired_result(comparison)
    if result['status'] == 'passed':
        result.update(grade_test_addition(prior,comparison))
    (folder/relative).parent.mkdir(mode=0o700)
    atomic(folder/relative,comparison)
    return dict(result, comparison_sha256=digest(comparison), scope_digest=scope['scope_digest'],
                test_candidate=candidate)


def grade_test_addition(prior, comparison):
    previous, = prior['checks']
    latest, = comparison['checks']
    original = {row['name'] for row in previous['baseline']['outcomes']}
    if (len(original) != previous['baseline']['counts']['total'] or
            any(len(run['outcomes']) != run['counts']['total'] for run in latest.values()) or
            any(row['status'] != 'passed' for run in latest.values() for row in run['outcomes'] if row['name'] in original) or
            any(not original.issubset({test['name'] for test in run['outcomes']}) for run in latest.values())):
        return dict(status='blocked',summary='The retest did not establish that all previously passing tests were retained.')
    return dict(status='passed',summary='The staged test passed on the assessed implementation and failed a named assertion on the restored copy. Apply the verified test and assess that commit before using it for release readiness.')
