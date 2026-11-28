"""Owner-facing adoption review assembled from the case's bound engineering evidence."""
import hashlib
from pathlib import Path, PurePosixPath

from .analysis import row
from .component_graph import component_map, source_role
from .package_inventory import entry_kind

POLICY_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def location(record):
    return record['path'] + (f":{record['line']}" if record.get('line') else '')

def suite_summary(check):
    """Use only reported totals. A timed-out file can have unknown totals."""
    totals = [f"{check[k]:,} {k}" for k in ('passed','failed','errors','skipped') if isinstance(check.get(k),int)]
    text = ', '.join(totals) if totals else 'Test outcomes are unknown'
    if not totals and check.get('status') in ('failed','blocked'):
        text = 'Check ' + check['status'] + '. ' + text
    timed_out = len(check.get('timed_out_paths',[]))
    if timed_out:
        text += f". {timed_out} file{'s' if timed_out != 1 else ''} timed out"
    if check.get('counts_complete') is False:
        text += '. Totals are incomplete'
    return text + '.'


def native_fitness(plan, checks, projects, graph):
    """Decide whether the named checks support a scoped source pilot."""
    root = plan.get('prefix','')+'package.json'
    package = next((p for p in projects if p['path']==root),{})
    specs = {c['id']:c for c in plan.get('checks',[])}
    build_missing = specs.get('build',{}).get('status')=='missing'
    scripts = package.get('scripts',[])
    declared_build = any(s=='build' or s.startswith(('build:','build-','build_')) or
                         s in {'prepare','prepack','prepublish','prepublishOnly'} for s in scripts)
    direct_js = any(entry_kind(e) in {'package entry','executable'} and e['path'].endswith(('.js','.cjs','.mjs'))
                    and e['path'] in graph['modules'] and not graph['modules'][e['path']].get('diagnostics')
                    and 'unavailable' not in graph['modules'][e['path']] for e in package.get('entrypoints',[]))
    source_only = build_missing and direct_js and not declared_build and not plan.get('outputs')
    required = ['retrieval','install-1','install-2']
    if not source_only:
        required.extend(['build-1','build-2','reproducibility'])
    if specs.get('lint',{}).get('status') != 'missing':
        required.append('lint')
    test_plan = plan.get('tests',{})
    suites = []
    if test_plan.get('selected') or checks.get('unit',{}).get('passed'):
        suites.append('unit')
    if test_plan.get('fixtures') or 'fixtures' in checks:
        suites.append('fixtures')
    required.extend(suites)
    incomplete = [key for key in required if checks.get(key,{}).get('status')!='passed'
                  or (key in suites and checks[key].get('counts_complete') is False)]
    counted = sum((checks.get(key,{}).get('passed') or 0) for key in suites)
    failed = sum((checks.get(key,{}).get('failed') or 0) for key in suites)
    return bool(suites and counted and not failed and not incomplete), source_only, incomplete


def project(evidence, coverage, native=None, *, integrated=False, original_suite=None):
    graph, tooling = evidence['structure'], evidence['checks']
    docs = evidence['documentation']['observations']
    deps = tooling['dependencies']
    projects = deps.get('projects', [])
    architecture = component_map(graph, projects)
    checks, strengths, limits, actions = [], [], [], []

    syntax = graph['receipts']
    parsed = sum(r['parsed_files'] for r in syntax)
    submitted = sum(len(r['scope']) for r in syntax)
    diagnostics = sum(r.get('diagnostics',0) for r in syntax)
    code = graph.get('coverage', {})
    unsupported = len(code.get('unsupported', []))
    code_files = code.get('code_files',submitted)
    checks.append(row('Source and syntax', f"{coverage['inspected']} of {coverage['eligible']} eligible files read. "
                      f"{code_files} code files, {code.get('physical_lines',0):,} physical lines including tests, blanks and comments. "
                      f"{parsed} of {submitted} parser inputs passed. {diagnostics} diagnostics. {unsupported} code files have no syntax adapter."))
    if syntax:
        checks.append(row('Parser results', ' · '.join(f"{r['tool']} {r.get('version') or ''} ({r['parsed_files']}/{len(r['scope'])} parsed)"
                                                     for r in syntax)))
    if parsed:
        strengths.append(row('Source that parsed successfully', ', '.join(f'{k} ({v})' for k,v in graph['languages'].items()) +
                             f'. Trusted parsers accepted {parsed} admitted files.'))
    if diagnostics:
        failure = next((f for f in graph['findings'] if 'syntax diagnostic' in f['title']), None)
        actions.append(row('Resolve parser diagnostics', f'{diagnostics} diagnostics require triage.' +
                           (f" Start at {location(failure)} and compare the intended language version." if failure else '')))
    if unsupported or submitted > parsed:
        limits.append(row('Source coverage', f'{code_files - parsed} code files lack a successful parse.'))
    if coverage.get('omitted') or coverage.get('outside_budget') or coverage.get('capped') or coverage.get('excluded'):
        limits.append(row('Inventory boundary', f"{coverage.get('excluded',0)} entries excluded at intake. "
                          f"{len(coverage.get('omitted',[]))} files omitted during reading and {coverage.get('outside_budget',0)} deferred. "
                          + ('The inventory cap was reached. ' if coverage.get('capped') else '') +
                          'Audit retains the selected file hashes and admission limits.'))

    links = len({(a,b) for a,b,_ in graph['edges']})
    counts = dict(code_files=code_files, parsed_files=parsed, parser_inputs=submitted, diagnostics=diagnostics,
                  physical_lines=code.get('physical_lines'), local_links=links, components=len(architecture['components']),
                  findings=len(evidence['findings']), hotspots=len(graph['hotspots']))
    displayed = architecture['displayed']
    source_path = next((e for e in displayed if e['kind'] == 'source reference'), None)
    example = (f" {source_path['source']} references {source_path['target']} at {location(source_path['examples'][0])}."
               if source_path else '')
    architecture_detail = f"{links} resolved local file relationships and {len(architecture['relationships'])} component relationships." + example
    public = [e for p in projects if p['project']=='root project' for e in p['entrypoints']
              if entry_kind(e) in {'package entry','executable'} and e['path'] in graph['modules']]
    if public:
        public_names = list(dict.fromkeys(e['path'] for e in public))
        architecture_detail += ' Declared entry files include ' + ', '.join(public_names[:3]) + '.'
    interfaces = sorted({i['kind'] for p,m in graph['modules'].items() if source_role(p)=='source'
                         for i in m.get('interfaces',[])})
    if interfaces:
        architecture_detail += ' Source interfaces include ' + ', '.join(interfaces[:3]) + '.'
    checks.append(row('Architecture', architecture_detail))

    spots = graph['hotspots']
    application_spots = [s for s in spots if source_role(s['path']) == 'source']
    top = next(iter(application_spots or spots), None)
    hotspot_detail = f"{len(spots)} functions reached the threshold of 10 explicit decision sites."
    if top:
        hotspot_detail += f" {top['name']} has {top['decisions']} at {location(top)}."
    checks.append(row('Complexity', hotspot_detail))

    advisories = deps['advisories']
    empty_dependencies = advisories.get('empty_dependency_inventory') and not any(
        coverage.get(key) for key in ('omitted', 'outside_budget', 'capped'))
    known_advisories = advisories.get('unique_advisories') is not None or empty_dependencies
    checks.append(row('Dependency advisory evidence', deps['advisory_summary']))
    managers = sorted({manager for p in projects for manager in p['managers']})
    locks = deps.get('lockfiles',[])
    manifests = [p for p in projects if p['path'].endswith('package.json') or p['path'].endswith('composer.json')]
    root_manifests = [p for p in manifests if p['project']=='root project']
    declarations = [f"{p['path']} declares {len(p['runtime'])} runtime, {len(p['development'])} development, "
                    f"{len(p['peer'])} peer and {len(p['optional'])} optional entries" for p in root_manifests]
    workspace_count = sum(bool(p['workspace_patterns'] or p.get('workspace_configuration')) for p in projects)
    checks.append(row('Package boundaries', f"{len(projects)} package manifests or project markers. {len(locks)} lockfiles. "
                      + (f"Manager evidence: {', '.join(managers)}. " if managers else '')
                      + f'{workspace_count} workspace declarations. ' + '. '.join(declarations)))
    unsupported_locks = [v['path'] for v in locks if not v['advisory_supported']]
    if unsupported_locks:
        limits.append(row('Unsupported advisory formats', ', '.join(unsupported_locks[:4]) +
                          f'. {len(unsupported_locks)} locks have no advisory adapter.'))
    receipts = {r['tool']:r for r in tooling['receipts']}
    signals = []
    missing_scans = []
    for name in ('Semgrep','Gitleaks'):
        receipt = receipts.get(name)
        if not receipt:
            missing_scans.append(name+' (no receipt)')
            continue
        available = receipt['status'] in {'completed','partial'}
        observations = receipt.get('observations',[]) if available else []
        signals.extend(observations)
        size = len(receipt.get('configuration',{}).get('files_scanned',[])) if name=='Semgrep' else len(receipt['scope'])
        msg = (f'{len(observations)} matches. ' if available else '') + (f'{size} files acknowledged by Semgrep. ' if name=='Semgrep'
               else f'{size} files submitted. ')
        checks.append(row(name + ' · ' + receipt['status'], msg + receipt['limitations'][0]))
        if receipt['status'] != 'completed':
            missing_scans.append(name+' ('+receipt['status']+')')

    guides, procedures, references = docs['guides'], docs['procedures'], docs['references']
    confirmed = [v for v in procedures if v['declared'] is True]
    stale = [v for v in procedures if v['declared'] is False]
    broken = [v for v in references if v['exists'] is False]
    present = sum(v['exists'] is True for v in references)
    script_refs = sum(bool(p.get('script')) for p in procedures)
    link_status = f'{present}/{len(references)} local destinations confirmed.' if references else 'No local link destinations were checked.'
    script_status = (f'{len(confirmed)} of {script_refs} documented script references match a declaration.'
                     if script_refs else 'No explicit script references were discovered.')
    documentation_detail = f'{len(guides)} guides. {link_status} {script_status} {len(procedures)} package-manager invocations found.'
    checks.append(row('Documentation',documentation_detail))
    if confirmed:
        guide = confirmed[0]
        strengths.append(row('Documented script declaration', f"{guide['command']} at {location(guide)} matches {guide['manifest']}."))
    if broken or stale:
        issue = (broken or stale)[0]
        actions.append(row('Correct the contributor instructions', f'{len(broken)} missing local destinations and {len(stale)} undeclared scripts. Start at {location(issue)}.'))
    if procedures:
        limits.append(row('Documentation checks', 'A guide can name an existing command whose invocation still fails. '
                          'Native receipts establish outcomes only for their exact selected commands and inputs.'))
    test_files = [p for p,m in graph['modules'].items() if m.get('tests')]
    selected = evidence.get('preflight',{}).get('tests',{})
    counts.update(test_declaration_files=len(test_files), test_candidates=len(code.get('test_candidates',[])),
                  guides=len(guides), confirmed_scripts=len(confirmed), manifests=len(projects),locks=len(locks),
                  advisory_ids=advisories.get('unique_advisories'))
    no_npm = integrated and not any(p['path']==evidence.get('preflight',{}).get('prefix','')+'package.json' for p in projects)
    if no_npm and original_suite and not native:
        reading = dict(id='unit', name='Original native suite', status=original_suite['status'],
                       summary=original_suite['summary'], command=original_suite.get('command',[]),
                       exit_code=original_suite.get('exit_code'), **original_suite['counts'])
        native=dict(status=reading['status'],summary=reading['summary'],checks=[reading])
    native_checks = {c['id']:c for c in (native or {}).get('checks',[])}
    approved_root = evidence.get('preflight',{}).get('prefix','') + 'package.json'
    invocations = set()
    for rec in native_checks.values():
        command = rec.get('command') or []
        if command and rec.get('status')=='passed' and rec.get('exit_code') == 0 and PurePosixPath(command[0]).name=='npm':
            invocations.add(' '.join(['npm',*command[1:]]))
    verified = [p for p in procedures if p.get('manifest')==approved_root and p.get('status') != 'package scope unknown'
                and p['command'] in invocations]
    counts['verified_documented_commands'] = len({p['command'] for p in verified})
    if verified:
        examples = {}
        for p in verified:
            examples.setdefault(p['command'],location(p))
        checks.append(row('Documented commands executed successfully', ' · '.join(f'{cmd} ({path})' for cmd,path in sorted(examples.items())[:5])))
    unit = native_checks.get('unit',{})
    fixtures = native_checks.get('fixtures',{})
    passed = unit.get('passed')
    failed = unit.get('failed')
    skipped = unit.get('skipped')
    counts.update(unit_passed=passed, unit_failed=failed, unit_skipped=skipped)
    test_detail = f"{len(test_files)} files contain static test declarations. "
    if all(isinstance(selected.get(k), list) for k in ('selected', 'fixtures', 'excluded')):
        test_detail += (
            f"{len(selected['selected'])} candidate files identified for offline units, "
            f"{len(selected['fixtures'])} for isolated fixtures and {len(selected['excluded'])} "
            "outside the native selection. "
        )
    else:
        test_detail += 'The initial preflight did not record a native test selection. '
    test_detail += (f"Unit receipt: {unit['status']}. {unit.get('summary') or 'Test counts unavailable.'}"
                    if unit.get('status') else 'No unit-test execution receipt.')
    if fixtures:
        test_detail += f" Fixture check: {fixtures['status']}. {fixtures.get('summary','')}"
    checks.append(row('Test evidence',test_detail))

    preflight = evidence.get('preflight',{})
    native_pass, source_only, incomplete = native_fitness(preflight,native_checks,projects,graph)
    incident = next((c for c in native_checks.values() if c.get('status') in {'failed','error'}
                     or c['id'] in ('unit','fixtures') and (c.get('failed') or 0)>0), None)
    root_npm = next((p for p in root_manifests if p['path']==approved_root),None)
    root_npm_locks = {str(PurePosixPath(approved_root).with_name(name)) for name in ('package-lock.json','npm-shrinkwrap.json')}
    missing_npm_lock = root_npm is not None and not any(lock['path'] in root_npm_locks for lock in locks)
    blocked_checks = [native_checks[key] for key in incomplete if native_checks.get(key,{}).get('status')=='blocked']
    blocked = bool(blocked_checks or (not no_npm and preflight.get('status') in ('blocked','unsupported')) or (native or {}).get('status')=='blocked')
    blockers = []
    if missing_npm_lock:
        blockers.append('No supported root npm lockfile was admitted.')
    if blocked_checks:
        blockers.extend(c['name']+' was blocked. '+c['summary'] for c in blocked_checks[:2])
    elif blocked:
        reason = (native or {}).get('summary') or preflight.get('reason')
        if reason:
            blockers.append(reason)
    native_action = None
    if incident:
        name = incident['name']
        subject = name[:1].lower()+name[1:] if name[:2].istitle() else name
        native_action = row('Investigate ' + subject,
                            'Inspect the diagnostics in Engineering. Rerun the affected check under the approved controls before proposing source changes.')
    elif blocked:
        native_action = row('Resolve the native verification prerequisites',
                            'Provide an exact lock and a compatible installation configuration in a disposable workspace.' if missing_npm_lock else
                            'Resolve the recorded preflight or execution blocker, then rerun the applicable checks under isolation.')
    elif no_npm:
        native_action=row('Verify the target operating conditions' if unit else 'Verify the original application tests',
                          'The local test receipt covers only the admitted suite. Verify the intended deployment separately.' if unit else
                          'Run the applicable native checks on the pinned source in an authorised workspace.')
        incomplete=[]
    elif not native_pass:
        actions.insert(0, dict(title='Verify the selected install, build and tests', kind='native-verification',
                               detail=('Incomplete gates: ' + ', '.join(incomplete) + '. ' if native and incomplete else '') +
                               ((native or {}).get('summary') or preflight.get('reason') or 'Obtain an isolated baseline for the assessed revision.')))
    else:
        if source_only:
            strengths.append(row('Direct JavaScript entry and native tests', 'The package points directly to parsed JavaScript. No build or preparation script was declared.'))
        else:
            strengths.append(row('Repeat build and native tests', native_checks['reproducibility']['summary'] +
                                 f' The selected unit run recorded {passed} passes.'))
    if source_only:
        checks.append(row('Build applicability','The declared entry includes admitted JavaScript and the root has no declared build or packaging hook. A source pilot can exercise that entry directly. Distribution reproducibility remains unverified.'))
    if missing_scans:
        actions.append(row('Complete the outstanding source scans', ', '.join(missing_scans)+'. Inspect the coverage gaps in Audit.'))
        limits.append(row('Source scanner coverage', ', '.join(missing_scans)+'. Security signals from this selection may be incomplete.'))
    if signals:
        actions.insert(0,row('Triage the source scan matches', f'{len(signals)} rule matches. Review the first location at {location(signals[0])}.'))
    matches = advisories.get('matches') or 0
    scope = advisories.get('unresolved_matches_by_scope', advisories.get('matches_by_scope', {}))
    runtime_matches = sum(n for k,n in scope.items() if k in ('root project / runtime', 'release inventory / runtime'))
    uncertain_matches = sum(n for k,n in scope.items() if k.endswith(' / unknown') or k.startswith('nested project /'))
    optional_matches = sum(n for k,n in scope.items() if k.endswith(' / optional'))
    counts.update(root_runtime_advisory_occurrences=runtime_matches if known_advisories else None,
                  nested_or_unclassified_advisory_occurrences=uncertain_matches if known_advisories else None)
    root_names = {str(PurePosixPath(approved_root).with_name(v)) for v in ('package-lock.json','npm-shrinkwrap.json','composer.lock','uv.lock')}
    root_lock = any(v['path'] in root_names
                    and v.get('status') in ('completed', 'no dependencies')
                    for v in receipts.get('OSV-Scanner',{}).get('configuration',{}).get('coverage',[]))
    if not known_advisories:
        actions.insert(0,row('Establish dependency advisory coverage',
                             'Run the approved advisory scanner on the resolved versions once a supported lockfile is available.'
                             if missing_npm_lock else deps['advisory_summary']))
    elif scope:
        severity = {'CRITICAL':0,'HIGH':1,'MODERATE':2,'MEDIUM':2,'LOW':3}
        unresolved = [v for v in receipts.get('OSV-Scanner',{}).get('observations',[]) if not v.get('verified_backport')]
        critical = sorted(unresolved,key=lambda v: (
            v['project'] not in ('root project', 'release inventory') or v['dependency_group']!='runtime',
            severity.get(str(v.get('severity','')).upper(),4), v['path'], v['package'],v['id']))
        if runtime_matches or uncertain_matches:
            title = 'Review vulnerability advisories for runtime or unclassified dependencies'
        elif optional_matches:
            title = 'Review vulnerability advisories in optional dependencies'
        elif scope and all(key.endswith(' / upstream build') for key in scope):
            title = 'Review vulnerability advisories in the upstream build lock'
        else:
            title = 'Review vulnerability advisories in development dependencies'
        actions.insert(0,dict(row(title, 'Vulnerability advisories matched recorded package versions. ' +
                             ', '.join(f'{k} ({n})' for k,n in scope.items()) +
                             (f". Start with {critical[0]['package']} {critical[0]['version']} ({critical[0]['id']}) in {critical[0]['path']}" if critical else '')+
                             '. Check how the matched dependencies are used before proposing an upgrade.'),
                             kind='dependency-advisories'))
    if known_advisories and not empty_dependencies and (advisories['status']!='completed' or not root_lock):
        limits.append(row('Advisory coverage', 'The root lock or another required dependency input lacks complete scanner coverage.'))
    if spots:
        actions.append(dict(row('Protect the most complex source path',
                                f"Exercise the branches in {top['name']} at {location(top)} before changing that implementation."),
                            kind='complexity'))
    if not actions and not native_action:
        actions.append(dict(kind='consumer-verification',title='Verify the consuming application',
                            detail='Exercise the selected use cases with the consuming application and its resolved dependencies.'))
    limits.append(row('Deployment evidence', 'Consumer dependency resolution, production configuration, runtime reachability and the published artifact require separate evidence.'))
    if native:
        limits.append(row('Native execution scope', test_detail))
    if native_action:
        actions.insert(0,native_action)
    # These are the existing scoped-pilot requirements. Partial measurements cannot satisfy one.
    criteria = []
    def criterion(name, requirement, status, evidence_detail):
        criteria.append(dict(name=name, requirement=requirement, status=status, detail=evidence_detail))

    if incident:
        native_state, native_reason = 'failed', ' '.join(filter(None, (
            incident['name'] + ' failed.', incident.get('summary'))))
    elif blocked:
        native_state, native_reason = 'blocked', ' '.join(blockers)
    elif no_npm and original_suite:
        native_state, native_reason = 'unknown', original_suite['summary']+' Wider build and platform evidence is incomplete.'
    elif native_pass:
        native_state, native_reason = 'passed', 'Applicable selected native checks passed.'
    else:
        native_state, native_reason = 'unknown', 'A passing native baseline has yet to be established.'
        if native and incomplete:
            native_reason += ' Outstanding checks include ' + ', '.join(incomplete) + '.'
    criterion('Native verification','Required installs, applicable builds, lint and selected native tests pass.',
              native_state,native_reason)
    coverage_pass = known_advisories and root_lock and advisories['status']=='completed'
    coverage_status = ('not applicable' if empty_dependencies else 'passed' if coverage_pass else
                       'blocked' if missing_npm_lock else 'unknown')
    criterion('Dependency audit coverage','The root lock and every admitted dependency input have complete advisory coverage.',
              coverage_status, deps['advisory_summary'] if empty_dependencies else
              'Locked advisory coverage is complete.' if coverage_pass else
              ('A supported root lockfile is required for the dependency audit.' if missing_npm_lock else
               'Locked-dependency advisory coverage is incomplete. '+deps['advisory_summary']))
    role_status = ('unknown' if not known_advisories else 'failed' if runtime_matches or uncertain_matches else
                   'passed' if matches else 'not applicable')
    role_detail = (f'{runtime_matches} root or release runtime and {uncertain_matches} nested or unclassified advisory occurrences need disposition.'
                   if role_status=='failed' else 'No dependency advisory result is available.' if not known_advisories else
                   'No unresolved matches require root runtime, release runtime or unclassified dependency triage.')
    criterion('Dependency match disposition','Review observed root runtime, nested or unclassified matches.',role_status,role_detail)
    criterion('Source findings','Resolve parser diagnostics and source scan matches in the admitted inputs.',
              'failed' if diagnostics or signals else 'unknown' if not parsed else 'passed',
              f'{diagnostics} parser diagnostics and {len(signals)} source scan matches in measured inputs.' if parsed or diagnostics or signals
              else 'No successful source parse was recorded.')
    criterion('Source scan coverage','Semgrep and Gitleaks complete their admitted scopes.',
              'unknown' if missing_scans else 'passed',
              'Incomplete source scans: '+', '.join(missing_scans)+'.' if missing_scans else 'Both scanners completed.')
    ready = all(c['status'] in ('passed','not applicable') for c in criteria)
    if ready:
        rationale = ('The selected native checks passed for a package with a direct JavaScript entry. ' if source_only else
                     'The selected native checks passed and independent builds matched. ') + (
            'Locked-version advisory matches occurred in optional or supporting dependencies. ' if optional_matches else
            'Locked-version advisory matches occurred in development or supporting projects. ' if matches else '') + 'Verify the actual consumer before production use.'
    else:
        explained = set()
        if not known_advisories:
            explained.add('Dependency match disposition')
        if missing_npm_lock and native_state=='blocked':
            explained.add('Dependency audit coverage')
        rationale = ' '.join(c['detail'] for c in criteria if c['status'] not in ('passed','not applicable')
                             and c['name'] not in explained)
    native_observations = []
    if all(native_checks.get(k,{}).get('status')=='passed' for k in ('build-1','build-2')):
        comparison = native_checks.get('reproducibility')
        detail = ('Output comparison '+comparison['status']+'. '+comparison['summary'] if comparison else
                  'No output comparison receipt is available.')
        native_observations.append(row('Two clean builds passed',detail))
    if unit:
        native_observations.append(row(unit.get('name','Offline native unit tests'),suite_summary(unit)))
    if fixtures:
        native_observations.append(row(fixtures.get('name','Isolated fixture tests'),suite_summary(fixtures)))
    if not native_observations:
        detail = 'No native test execution receipt. Outcomes are unknown.'
        if blocked and not native:
            detail = 'Native execution was blocked. The tests were not run and their outcomes are unknown.'
        native_observations.append(row('Native test outcomes',test_detail if native else detail))
    observations = native_observations + [row('Dependency advisory findings',deps['advisory_summary'])]
    if not strengths and present:
        strengths.append(row('Reachable guide destinations', f'{present} local references resolve in the pinned revision.'))
    readiness = 'GO for a controlled pilot' if ready else 'HOLD controlled pilot'
    return dict(pilot_eligible=ready,recommendation=readiness,criteria=criteria,policy_sha256=POLICY_SHA256,
                rationale=rationale,observations=observations,engineering_actions=actions[:4],
                strengths=strengths,limitations=limits,counts=counts,architecture=architecture,checks=checks)
