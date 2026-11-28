"""Challenge a pinned suite by restoring one implementation file."""
import json
from pathlib import Path
from uuid import uuid4

from p4.contracts import digest
from p52 import sources
from p52.store import atomic
from . import agent_patch, analysis, local_verification, native_discovery, native_sandbox, native_source, native_verification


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
