"""Local unittest and supplied-fixture evidence bound to an explicit case approval."""
import ast
from contextlib import contextmanager
import json
from pathlib import Path, PurePosixPath
import re
import sys
import tempfile

from p4.contracts import digest
from p52 import sources
from p52.store import atomic
from . import agent_patch, analysis, engineering_agent, media_evidence, native_sandbox, native_source

LIMITATION = ('This checks the admitted Python unittest examples on a disposable copy. '
              'Other languages, external systems, deployment conditions and untested requirements need separate evidence.')


def plan(project, entry, files, coverage):
    """Discover commands and object IDs without running source or reading a media stream."""
    if project['prefix'] or not any(p.endswith('.py') and ('tox.ini' in files or
            sources.test_source(p) or Path(p).name.startswith('test')) for p in files):
        return None
    try:
        suite = agent_patch._suite({p: s.encode() for p, s in files.items()})
        if (coverage['capped'] or coverage['omitted'] or coverage['outside_budget'] or
                set(entry['files']) != files.keys()):
            return None
        assets = {}
        if entry.get('commit'):
            tree, _ = native_source.tree(project['root'], entry, '')
            for name, (oid, size, _) in sorted(tree.items()):
                if (name not in files and Path(name).suffix.lower() in engineering_agent.ASSETS
                        and sources.permitted(name + '.txt')):
                    if size > media_evidence.MAX_BYTES:
                        return None
                    assets[name] = dict(oid=oid, bytes=size)
        if sum(a['bytes'] for a in assets.values()) + coverage['bytes_read'] > engineering_agent.LIMIT:
            return None
        # Validate the names and all parent directories before materialising on case-insensitive volumes.
        paths = {}
        for name in [*files, *assets]:
            if not native_source.clean_name(name):
                return None
            for path in [PurePosixPath(name), *PurePosixPath(name).parents]:
                key = str(path).casefold()
                if key in paths and paths[key] != str(path):
                    return None
                paths[key] = str(path)
        if len(files) + len(assets) > native_source.MAX_FILES or len(paths) > native_source.MAX_FILES * 2:
            return None
        media = [p for p in assets if Path(p).suffix.lower() in media_evidence.SUPPORTED_SUFFIXES][:4]
        fixtures = sorted(set(assets) | {p for p in files if 'fixtures' in PurePosixPath(p).parts})
        runner = {m.__name__: native_sandbox.hash_bytes(Path(m.__file__).read_bytes())
                  for m in (agent_patch, native_sandbox, media_evidence)}
        return dict(suite=suite, assets=assets, media=media, fixtures=fixtures, runner=runner)
    except (ValueError, OSError, RecursionError, UnicodeError):
        return None


def binding(ident, state, evidence):
    view = state['owner_view']
    return dict(operation='run-local', case=ident, revision=view['source'], objective=digest(state['request']),
                supplied_data=digest(view.get('supplied_data','')), measurement=digest(evidence),
                inventory=view['measured']['search']['inventory'], plan=digest(evidence['local_plan']))


@contextmanager
def snapshot(project, entry, state, evidence):
    approved = evidence['local_plan']
    files, coverage = analysis.read_scope(project['root'], entry, project['prefix'], state['request'])
    if plan(project, entry, files, coverage) != approved or agent_patch._pins(
            {p: v.encode() for p,v in files.items()}) != evidence['scope']:
        raise ValueError('The admitted source, runner or fixture scope differs from the displayed approval.')
    blobs = {p: s.encode() for p,s in files.items()}
    for name, item in approved['assets'].items():
        blobs[name] = sources.git(project['root'], 'cat-file', 'blob', item['oid'], limit=max(1,item['bytes']))
        if len(blobs[name]) != item['bytes']:
            raise ValueError('A fixture differs from its pinned Git object.')
    with tempfile.TemporaryDirectory(prefix='aa-local-snapshot-') as temp:
        source = Path(temp).resolve()
        for name, raw in blobs.items():
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        yield source, blobs


def execute(folder, project, entry, state, evidence, permission):
    approved = evidence['local_plan']
    with snapshot(project, entry, state, evidence) as (source, blobs):
        native = agent_patch.run_suite(folder, source, permission)
    files = {name: blobs[name].decode() for name in evidence['scope']}
    if (native['source_sha256'] != agent_patch._digest(agent_patch._pins(blobs)) or
            native['binding_sha256'] != agent_patch._digest(permission)):
        raise ValueError('The suite receipt differs from the approved snapshot.')
    media = {name: media_evidence.inspect_media(name, blobs[name])[1] for name in approved['media']}
    outcomes = describe_tests(files, approved['suite'], native.get('outcomes', []), state['request'])
    unmatched = [s.strip() for s in re.split(r'(?<=[.!?;])\s+|\n+',state['request'])
                 if s.strip() and not any(o['requirement'] == s.strip()[:550] for o in outcomes)]
    record = dict(unmatched_request=unmatched, permission=permission, source_sha256=native['source_sha256'], native=native,
                  media=media, outcomes=outcomes)
    pin = digest(record)
    atomic(folder/'inputs'/('local-'+pin+'.json'), record)
    return pin


def retained(folder, state, evidence):
    view = state['owner_view']
    pin = view.get('local_receipt')
    if not pin:
        return None
    if not isinstance(pin,str) or not re.fullmatch(r'[a-f0-9]{64}',pin):
        raise ValueError('Invalid local verification receipt.')
    record = json.loads(native_sandbox.read_regular(folder/'inputs'/('local-'+pin+'.json'), 16 * 1024**2))
    permission = view.get('local_permission')
    if (not permission or digest(record) != pin or record['permission'] != permission or
            permission['binding'] != binding(folder.name, state, evidence) or
            permission['scope_digest'] != digest(permission['binding'])):
        raise ValueError('Local verification differs from its authorised case and measurement.')
    native = record['native']
    if (not re.fullmatch(r'agent-check-[a-f0-9]{32}/receipt\.json', native['receipt']) or
            json.loads(native_sandbox.read_regular(folder/native['receipt'], 16 * 1024**2)) != native or
            native['binding_sha256'] != agent_patch._digest(permission) or
            native['source_sha256'] != record['source_sha256']):
        raise ValueError('The isolated suite receipt differs from the approved execution.')
    return record


def words(text):
    return {p.lower().rstrip('s') for p in re.findall(r'[a-zA-Z]{3,}', text)} - {
        'and','are','for','the','thi','that','with','test','check','should','must','self','assert','our','use'}


def describe_tests(files, suite, outcomes, objective):
    """Link the runner's IDs to pinned test declarations and locally imported public interfaces."""
    declarations = {}
    targets = {item['name'].rsplit('.',2)[0] for item in outcomes}
    modules = {}
    for name in suite['test_files']:
        module = str(PurePosixPath(name).relative_to(suite['command'][-3]).with_suffix('')).replace('/', '.')
        if module not in targets or len(files[name]) > sources.MAX_BLOB:
            continue
        try:
            tree = ast.parse(files[name])
        except (ValueError, SyntaxError, RecursionError):
            continue
        imports = {}
        for item in tree.body:
            if isinstance(item, ast.ImportFrom) and item.module:
                base = item.module.replace('.', '/')
                path = next((p for prefix in ('', 'src/') for suffix in ('.py','/__init__.py')
                             if (p := prefix + base + suffix) in files), None)
                if path:
                    imports.update({n.asname or n.name: (path, n.name) for n in item.names})
        for cls in [n for n in tree.body if isinstance(n, ast.ClassDef)]:
            for method in [n for n in cls.body if isinstance(n, (ast.FunctionDef,ast.AsyncFunctionDef))]:
                declarations[f'{module}.{cls.name}.{method.name}'] = (name, method, imports)
    clauses = [s.strip() for s in re.split(r'(?<=[.!?;])\s+|\n+', objective) if s.strip()]
    out = []
    for original in outcomes:
        item = dict(original, location='', assertions=[], interfaces=[], requirement='')
        item['trace'] = [frame for frame in original.get('trace',[]) if frame['path'] in files]
        found = declarations.get(item['name'])
        if found:
            name, method, imports = found
            item['location'] = f'{name}:{method.lineno}'
            lines = files[name].splitlines()
            for call in ast.walk(method):
                if isinstance(call,ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr.startswith('assert'):
                    excerpt = ' '.join(s.strip()[:280] for s in lines[call.lineno-1:min(call.end_lineno,call.lineno+2)])
                    item['assertions'].append(excerpt[:280])
                    if len(item['assertions']) == 5:
                        break
            identifiers = {n.id for n in ast.walk(method) if isinstance(n,ast.Name)}
            for identifier in sorted(identifiers.intersection(imports))[:6]:
                path, symbol = imports[identifier]
                if path not in modules and len(modules) < 40 and len(files[path]) <= sources.MAX_BLOB:
                    try:
                        modules[path] = {node.name:node.lineno for node in ast.parse(files[path]).body
                                         if isinstance(node,(ast.ClassDef,ast.FunctionDef,ast.AsyncFunctionDef))}
                    except (ValueError, SyntaxError, RecursionError):
                        modules[path] = {}
                if symbol in modules.get(path,{}):
                    item['interfaces'].append(dict(path=path, symbol=symbol, line=modules[path][symbol]))
            terms = words(method.name.replace('_',' ')) | words(' '.join(a for a in item['assertions']))
            names = words(method.name.replace('_',' '))
            linked = [(len(names & words(s)), len(terms & words(s)) / max(1,len(words(s))), s) for s in clauses]
            if linked:
                hits, _, text = max(linked,key=lambda row: (row[0],row[1]))
                if hits >= 2:
                    item['requirement'] = text[:550]
        out.append(item)
    return out


def media_rows(record):
    rows = []
    for path, reading in record['media'].items():
        values = reading.get('measurements', {})
        if not values:
            detail = reading.get('reason', reading['status'])
        else:
            facts = [f"{values['decoded_thumbnail_frames']} decoded frames at {values['width']}×{values['height']}"]
            if 'average_fps_numerator' in values:
                facts.append(f"{values['average_fps_numerator']}/{values['average_fps_denominator']} fps")
            if 'adjacent_timestamps_checked' in values:
                facts.append(f"{values['adjacent_timestamps_checked']} adjacent timestamp intervals, "
                             f"{values['minimum_interval_us']}–{values['maximum_interval_us']} µs")
            facts.append('estimated cut indices ' + str(values['estimated_cut_frame_indices_zero_based']))
            if 'largest_change_frame_index_zero_based' in values:
                facts.append(f"largest change at frame {values['largest_change_frame_index_zero_based']} "
                             f"({values['largest_mean_rgb_change_percent']}%, cut threshold {values['mean_rgb_change_threshold_percent']}%)")
            detail = ', '.join(facts) + '. Measurements cover the input clip.'
        rows.append(analysis.row(path, detail))
    return rows


def example_name(item):
    return item['name'].rsplit('.',1)[-1].removeprefix('test_').replace('_',' ')


def health_native(evidence, native, local):
    """A Python observation can add a failing gate, but cannot satisfy an npm unit or build gate."""
    if not local or evidence.get('preflight',{}).get('prefix','')+'package.json' not in evidence['scope']:
        return native
    observed = local['native']
    result = dict(native or {}, checks=list((native or {}).get('checks',[])))
    result['checks'].append(dict(id='python-original',name='Original Python unittest suite',
                                 status=observed['status'],summary=observed['summary'],**observed['counts']))
    return result


def project(model, state, evidence, trusted, record, *, in_progress=False):
    view = state['owner_view']
    plan = evidence['local_plan']
    suite = plan['suite']
    isolated = trusted and native_sandbox.available()
    available = isolated and record is None and not in_progress
    detail = ('Run the displayed Python unittest discovery command on an isolated copy of the pinned source.'
              + (' Inspect the listed input media with the installed offline decoder.' if plan['media'] else ''))
    limitation = LIMITATION
    if plan['fixtures']:
        limitation += ' Only listed fixtures enter the local copy.'
    elif not evidence['coverage'].get('outside_scope') and 'folder snapshot' in view['scope']:
        limitation += ' The folder snapshot contains admitted UTF-8 source. Additional fixture formats require pinned Git objects.'
    if len(plan['media']) < sum(Path(p).suffix.lower() in media_evidence.SUPPORTED_SUFFIXES for p in plan['fixtures']):
        limitation += ' Media inspection is bounded to these inputs: ' + ', '.join(plan['media']) + '.'
    if not trusted:
        limitation += ' Execution requires an operator-trusted project root.'
    elif not isolated:
        limitation += (' The sandbox preflight did not pass. Check Bubblewrap and Linux user namespaces with --doctor.'
                       if sys.platform == 'linux' else ' The required macOS sandbox is unavailable.')
    check = dict(title='Run the original Python tests locally', detail=detail, available=available, limitation=limitation,
                 scope_digest=digest(binding(model['id'],state,evidence)), command=suite['command'],
                 test_files=suite['test_files'], fixtures=plan['fixtures'], result=None)
    model['local_check'] = check
    dashboard = model['decision_dashboard']
    extension = dashboard.get('extension_plan')
    if not record:
        status = 'In Progress' if in_progress else 'Needs Approval' if available else 'Blocked'
        blocker = 'Requires approval for this exact local scope.' if available else limitation
        if in_progress:
            check['detail'] = blocker = 'The approved isolated check is running.'
        elif view.get('local_permission') and available:
            check['detail'] = blocker = 'The previous approval has no completed receipt. Review the scope to retry.'
        task = dict(id='LOCAL', title=check['title'], why=detail, files=suite['test_files'] + plan['fixtures'],
                    acceptance='Each recognised test has a recorded outcome and a case-bound suite receipt.',
                    verify='Review the command, source and supplied fixtures before approving execution.',
                    status=status, executor='Owner', depends=[],
                    blocker=blocker,
                    effort='One bounded local run.', action='run-local' if available else None)
        dashboard['tasks'].insert(0,task)
        if not (model.get('native_available') or model.get('approval') or model.get('guide_approval')):
            dashboard['next_id'] = 'LOCAL'
        return
    native = record['native']
    outcomes = record['outcomes']
    media = media_rows(record)
    counts = native['counts']
    summary = (f"{counts['total']} Python tests · {counts['passed']} passed, {counts['failed']} failed, "
               f"{counts['errors']} errors, {counts['skipped']} skipped." if counts['total'] is not None else native['summary'])
    check['result'] = dict(status=native['status'], summary=summary, counts=counts,
                           outcomes=outcomes, media=media, unmatched_request=record['unmatched_request'], receipt=native['receipt'], receipt_sha256=view['local_receipt'])
    failures = [o for o in outcomes if o['status'] in ('failed','error')]
    passed = [o for o in outcomes if o['status']=='passed']
    facts = [analysis.row(example_name(o).capitalize() + ' · ' + o['status'],
                          ' '.join(v for v in [o['location'], o['diagnostic']] if v)) for o in failures[:2]]
    if passed:
        facts.append(analysis.row('Passed in the original suite', ', '.join(example_name(o) for o in passed[:6]) + '.'))
    if media:
        facts.append(analysis.row('Supplied input · ' + media[0]['title'], media[0]['detail']))
    facts.append(analysis.row('Python baseline · ' + native['status'], summary))
    if extension:
        facts.insert(0,analysis.row('Proposed extension awaits a candidate','The original tests exercise the current utility. '
                                    'End-to-end output and target hardware acceptance require a candidate run.'))
    dashboard['findings'] = (facts + dashboard['findings'])[:3]
    details = model['details']
    tested_conditions = ', '.join(example_name(o) + ' (' + o['status'] + ')' for o in outcomes[:6])
    dashboard['tasks'].append(dict(id='LOCAL',title='Review the original Python test baseline',why=summary+' '+tested_conditions,
        acceptance=limitation, verify=' '.join(r['detail'] for r in media) or 'Check the named outcomes and source assertions in Engineering.',
        files=suite['test_files']+plan['fixtures'], status='Failed' if failures else 'Verified' if native['status']=='passed' else 'Blocked',
        depends=[], action=None, blocker='The findings apply to the admitted source revision.', executor='Developer',effort='Review the retained receipt.'))
    if extension:
        pending = ('The existing suite covers the original utility. Output from the proposed extension and '
                   'runtime on the requested hardware remain unverified.')
        dashboard['tasks'][-1]['acceptance'] = pending
        dashboard['architecture_readings'].insert(0,analysis.row('Extension acceptance',pending))
    details['audit'][:0] = [analysis.row('Local execution approval',check['scope_digest']),
                            analysis.row('Local execution record',view['local_receipt']),
                            analysis.row('Isolated unittest receipt',native['receipt'] + ' · ' + native['source_sha256'])]
    interfaces = { (t['path'], t['line'], t['symbol']) for o in outcomes for t in o['interfaces'] }
    boundary = ', '.join(f'{symbol} at {path}:{line}' for path,line,symbol in sorted(interfaces)[:6])
    if boundary:
        linked = analysis.row('Interfaces used by the original tests',boundary)
        details['architect'].insert(0,linked)
        dashboard['architecture_readings'] = [linked, *[r for r in dashboard['architecture_readings']
            if r['title'] not in ('Current responsibility','Design decision','Weakness','Strength')]]
    evidence_reading = analysis.row('Baseline evidence',summary + ' ' + tested_conditions + '. ' + limitation)
    dashboard['architecture_readings'].insert(0,evidence_reading)
    dashboard['architecture_readings'].extend(media)
    details['architect'].append(evidence_reading)
    if failures:
        first = failures[0]
        suggestion = ('Inspect ' + (', '.join(t['symbol'] + ' in ' + t['path'] for t in first['interfaces']) or first['name']) +
                      ' against the failing assertion. Limit a proposed change to the cause of that mismatch.')
        title = 'Fix the failing example · ' + example_name(first)
        traces = ' → '.join(f"{f['path']}:{f['line']}" for f in first['trace'])
        why = first['diagnostic'] + ' · ' + (traces or first['location'])
        verify = 'Rerun ' + first['name'] + ' and repeat the unchanged original suite on an isolated candidate.'
        recommendation = 'Hold the pilot pending a fix for ' + example_name(first)
        dashboard.update(recommendation=recommendation, reason=summary + ' ' + why + '. ' + suggestion)
        dashboard['architecture_readings'].insert(0,analysis.row('Scope of the proposed investigation',suggestion))
        details['architect'].insert(0,analysis.row('Scope of the proposed investigation',suggestion))
        details['developer'].insert(0,analysis.row(title,suggestion + ' ' + verify))
        dashboard['tasks'].insert(0,dict(id='LOCAL-FIX',title=title,why=summary+' '+why,acceptance='The failing example passes and the other named cases retain their results.',
            verify=verify,files=list(dict.fromkeys([x['path'] for x in first['interfaces']] + suite['test_files'])),
            status='Ready',depends=[],blocker=suggestion,executor='Developer',effort='Review the bounded fix against the original suite.',action=None))
        dashboard.update(next_id='LOCAL-FIX', strategy=suggestion)
        dashboard['tasks'] = [t for t in dashboard['tasks'] if t['id'] != 'T1']
        model['status'] = 'Hold for an observed test failure'
        if 'assessment' in model:
            model['assessment'].update(decision='Needs fixing', fitness=analysis.row(recommendation,why))
            model['requirement_next_step'] = analysis.row(title,verify)
    elif native['status'] in ('blocked','incomplete'):
        dashboard['reason'] = summary + ' Review the blocker or skipped cases in the receipt before relying on the Python baseline.'
        if not model.get('native_available'):
            dashboard['next_id'] = 'LOCAL'
    elif extension:
        extension['current_capability'] = summary + (' Exercised ' + boundary + '.' if boundary and passed else '')
        dashboard['reason'] = extension['current_capability'] + ' ' + extension['feasibility']
    elif native['status'] == 'passed' and not model.get('health'):
        dashboard['reason'] = native['summary'] + ' Check the remaining business requirements against an observable example.'
    for area in dashboard['areas']:
        if failures and area['name'] in ('Release readiness','Reliability'):
            area.update(state='failed',color='Red',reason=native['summary']+' '+why,improve=verify)
        elif area['name']=='Business fitness' and failures:
            area.update(state='blocked',color='Amber',reason='A failing original test prevents a pilot recommendation. '+why+
                        '. Business acceptance beyond individual test assertions remains open.',improve=verify)
        elif area['name']=='Reliability' and area['state'] not in ('failed','passed'):
            area.update(state='blocked' if native['status']=='blocked' else 'partial',color='Amber',
                        reason=native['summary']+' '+limitation)
