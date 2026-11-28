"""Project measured engineering facts onto the existing owner and specialist views."""
import re

from . import extension_planning
from .analysis import architecture, row
from .behaviour import finding_site, has_operand_proof
from .component_graph import component_map


def decision_dashboard(model, evidence, view, context, guide, active):
    """Describe existing measurements and real local actions without assigning scores."""
    graph = evidence['structure']
    coverage = graph['coverage']
    observations = evidence['documentation']['observations']
    deps = evidence['checks']['dependencies']
    health = model.get('health', {})
    criteria = {c['name']: c for c in health.get('criteria', [])}
    result = view.get('result') or {}
    guide_result = result if guide and result.get('approved') == guide else {}
    diagnostic_count = sum(r.get('diagnostics', 0) for r in graph['receipts'])
    parsed = sum(r['parsed_files'] for r in graph['receipts'])
    files = coverage['code_files']
    edges = graph['edges']
    hotspots = graph['hotspots']
    tests = coverage.get('test_candidates', [])
    areas, tasks = [], []
    colors = {'failed':'Red', 'partial':'Amber', 'blocked':'Amber', 'unknown':'Grey',
              'not applicable':'Grey', 'passed':'Green'}

    def indicator(name, state, rule, why, improve, **extra):
        areas.append(dict(name=name, state=state, color=colors[state], criterion=rule,
                          reason=why, improve=improve, **extra))

    assessment = model.get('assessment', {})
    native = criteria.get('Native verification', {})
    fitness = assessment.get('decision', '')
    fit_status = 'passed' if fitness == 'Works in the tested conditions' else 'failed' if fitness == 'Needs fixing' else 'unknown'
    extend = extension_planning.extension_requested(model['objective'])
    if health:
        fit_status = 'passed' if health['pilot_eligible'] else 'blocked'
    fit_reason = health.get('rationale') or assessment.get('fitness', {}).get('detail') or 'No observed acceptance result.'
    if fit_status == 'unknown':
        fit_reason = 'No recorded end-to-end check establishes the requested outcome on the intended platform.'
    indicator('Business fitness', fit_status, 'The stated objective has an observed acceptance result, or the specified pilot criteria pass.',
              fit_reason, 'Verify one representative example against the agreed outcome.')
    scans = {r['tool']:r for r in evidence['checks']['receipts'] if r['tool'] in ('Semgrep','Gitleaks')}
    tools = ['Semgrep','Gitleaks']
    scan_complete = all(scans.get(n,{}).get('status') == 'completed' for n in tools)
    matches = sum(len(r.get('observations',[])) for r in scans.values())
    scan_state = 'partial' if matches else 'passed' if scan_complete else 'partial' if any(r.get('output_sha256') for r in scans.values()) else 'unknown'
    indicator('Security', scan_state, 'Both scoped source scans complete with no unresolved signals.',
              ', '.join(n + ' ' + scans.get(n,{}).get('status','unknown') for n in tools) +
              f'. {matches} recorded signals. Runtime exposure is unverified.',
              'Triage reported signals and incomplete scans. Verify runtime controls separately.')
    lint = next((r for r in evidence['checks']['receipts'] if r['tool']=='CPython tabnanny'),{})
    python_paths = {p for p in evidence['scope'] if p.endswith('.py')}
    lint_complete = not python_paths or (lint.get('status')=='completed' and set(lint.get('scope',{}))==python_paths)
    quality_findings = [o for o in lint.get('observations',[]) if o.get('result')=='ambiguous indentation']
    syntax_ok = files > 0 and parsed == files
    quality = 'failed' if diagnostic_count or quality_findings else 'passed' if syntax_ok and lint_complete else 'partial' if parsed else 'unknown'
    indicator('Code quality',quality,'The admitted source parses and its measured syntax and indentation checks have no findings.',
              f'{parsed} of {files} code files parsed. {diagnostic_count} parser diagnostics. '+
              (f'{len(quality_findings)} recorded indentation findings.' if lint_complete else 'Python indentation coverage is incomplete.'),
              'Resolve diagnostics and repeat parsing on affected files. Behaviour is assessed under Reliability.')
    pairs = len({(a,b) for a,b,line in edges})
    arch_state = 'passed' if pairs and syntax_ok else 'partial' if pairs else 'unknown'
    indicator('Architecture',arch_state,'Local component relationships can be traced to parsed source.',
              f'{pairs} local import relationships across {files} code files. Dynamic and deployed relationships are unverified.',
              'Check the proposed integration boundary against a representative workflow.')
    top = hotspots[0] if hotspots else {}
    hot_text = (f"{top['name']} has {top['decisions']} decision sites at {top['path']}:{top['line']}."
                if top else 'No hotspot reached the analyser threshold in the parsed source.')
    indicator('Technical debt','partial' if hotspots else 'passed' if syntax_ok else 'unknown',
              'Check parsed functions for the existing threshold of ten explicit decision sites.',
              f'{len(hotspots)} measured hotspots. '+hot_text, 'Cover affected branches before changing the implementation.')
    doc_findings = evidence['documentation'].get('findings',[])
    guides = observations['guides']
    refs, procedures = observations['references'], observations['procedures']
    verified_procedures = health.get('counts',{}).get('verified_documented_commands',0)
    docs_state = 'failed' if doc_findings else 'partial' if guides else 'unknown'
    doc_reason = f'{len(guides)} guides, {len(doc_findings)} recorded documentation findings. {verified_procedures} documented commands verified by execution.'
    docs_rule = 'Check local links, declared procedures and the applicable extension guide.'
    extra = {}
    if guide:
        total, missing = len(guide['exports']), len(guide['missing'])
        doc_reason = f'Original README covers {total-missing} of {total} public package names.'
        docs_rule = 'The extension guide documents every literal public export and its source. Other guide claims have separate coverage.'
        if guide_result.get('status') == 'verified':
            extra = dict(baseline=colors[docs_state], comparison=f'Original {total-missing}/{total} · isolated README {total}/{total}')
            doc_reason += f' The isolated guide covers {total}/{total}, verified against the pinned initializer.'
            if not doc_findings:
                docs_state = 'passed'
    elif not doc_findings and guides and (verified_procedures or refs) and all(r.get('exists') is True for r in refs) and all(p.get('declared') is True for p in procedures):
        docs_state = 'passed'
    indicator('Documentation',docs_state,docs_rule,doc_reason,
              'Review the verified guide for inclusion.' if extra else 'Verify the missing instructions against the pinned source.',**extra)
    ad = deps.get('advisories',{})
    dep_state = 'not applicable' if not deps.get('manifests') and not deps.get('lockfiles') and not evidence['coverage'].get('omitted') else 'unknown'
    if ad.get('unique_advisories') is not None:
        dep_state = 'partial' if ad['unique_advisories'] or ad.get('status') != 'completed' else 'passed'
    audit_status = criteria.get('Dependency audit coverage',{}).get('status')
    if audit_status in ('blocked', 'not applicable'):
        dep_state = audit_status
    elif dep_state == 'passed' and audit_status != 'passed':
        dep_state = 'partial'
    indicator('Dependencies',dep_state,'Applicable dependency versions have advisory coverage and matches have been reviewed.',
              deps.get('advisory_summary') or deps.get('detail','Locked version exposure is unknown.'),
              'Reassess if dependencies are added.' if audit_status == 'not applicable' else
              'Audit the resolved runtime versions and distinguish development and supporting projects.')
    reliability = native.get('status') or ('passed' if fit_status=='passed' and view.get('behaviour_result') else 'failed' if fit_status=='failed' else 'unknown')
    native_reason = native.get('detail') or (fit_reason if view.get('behaviour_result') else
                      f'{len(tests)} test files discovered in scope. No application test outcome is established.')
    indicator('Reliability',reliability,'Applicable application checks execute successfully in the target conditions.',
              native_reason,'Run a representative acceptance case and retain failures, timeouts and platform details.')
    ready = 'failed' if reliability=='failed' or fit_status=='failed' else 'blocked'
    if health.get('pilot_eligible') or (fit_status=='passed' and reliability=='passed'):
        ready = 'partial'
    indicator('Release readiness',ready,'Release requires acceptance evidence in the intended environment and a release decision.',
              'The controlled pilot has supporting evidence. Release approval is pending.' if ready=='partial' else
              'The requested outcome still needs verification or investigation before release.',
              'Provide the missing verification and take the candidate to release review.')

    def task(key,title,why,paths,accept,verify,status='Blocked',block='Requires a maintainer; no implementation adapter is available.',
             after=(),effort=None,action=None,**extra):
        tasks.append(dict(id=key,title=title,why=why,files=list(dict.fromkeys(paths)),acceptance=accept,verify=verify,
                          status=status,blocker=block,depends=list(after),effort=effort or 'Estimate after the verification scope is known.',
                          action=action,**extra))

    local_files = [p for p in graph['modules'] if p.endswith('__init__.py')][:1]
    investigate_extension = extend and not health
    pilot = investigate_extension and fit_status == 'unknown' and not model.get('question')
    example = view.get('pilot_example')
    local_plan = evidence.get('local_plan', {})
    planning_context = dict(context, local_plan=bool(local_plan), fixtures=local_plan.get('fixtures', []), media=local_plan.get('media', []))
    planning = extension_planning.investigate(model['objective'],graph,planning_context,example) if investigate_extension else None
    if health:
        owner_title = health['recommendation']
        owner_reason = health['rationale']
        for i,item in enumerate(health['engineering_actions']):
            if item.get('kind') == 'native-verification' and (model.get('native_available') or model.get('native_summary')):
                continue
            named = [p for p in evidence['scope'] if p in item['detail']]
            if item.get('kind') == 'dependency-advisories':
                task('A'+str(i+1),item['title'],item['detail'],named,
                     'Record the affected dependency and scope, the closest compatible fixed version or the reason to defer, and any code changes or tests a fix would require.',
                     'Use the linked OSV records in Architect. Check whether each affected package is used in builds, tests or the shipped application. Validate the proposed version against the declared constraints.',
                     block='A security reviewer must assess exposure and recommend a remediation before a change can be approved.',
                     executor='Security reviewer',advisory_review=True)
            elif item.get('kind')=='consumer-verification':
                task('A'+str(i+1),item['title'],item['detail'],named,
                     'The agreed integration scenario returns the expected result in the actual consumer.',
                     'Assess the consuming application and bind its test receipt to the consumer revision and dependency lock.',
                     block='Needs a consuming application. This follow-up does not block the scoped adoption pilot.',
                     consumer_verification=True)
            else:
                task('A'+str(i+1),item['title'],item['detail'],named,
                     'Retain the command, assessed commit and observed result for this check.',
                     item['detail'],**({'code_review':True} if item.get('kind')=='complexity' else {}))
        readmes = [path for path in guides if path.rsplit('/',1)[-1].casefold().startswith('readme.')]
        if readmes and not verified_procedures:
            task('DOC-VERIFY','Verify the README instructions',
                 'The assessment inspected documentation for static checks. No documented command has a verified execution result.',
                 readmes,'Record the guide and line, command or example, expected result, actual result, exit code and environment. Mark skipped or blocked steps and explain why.',
                 'Read the listed guides at the assessed commit. Identify representative setup and usage examples. '
                 'Review each step first, then follow approved instructions as written in a disposable checkout. '
                 'Compare the observed output with what the guide promises. Record any point where the instructions stop working.',
                 status='Ready',block='A developer reviews the selected instructions and approves any execution or dependency retrieval.',
                 executor='Developer',handoff=True)
    elif pilot:
        target = planning['target']
        owner_title = f'Proceed to a bounded proof of concept on {target}'
        owner_reason = (f"Current fitness: {fit_reason} "
                        f"Extension feasibility: {planning['feasibility']}")
    else:
        owner_title = {'passed':'Retain for the tested use','failed':'Hold and investigate the failing behaviour',
                       'unknown':'Hold the requested extension for a proof of concept' if extend else 'Verify the requested behaviour before relying on it'}[fit_status]
        owner_reason = fit_reason
        if fit_status == 'unknown':
            task('T1','Verify one representative example on the intended platform',fit_reason,local_files,
                 'Compare the observed result with the expected outcome.',
                 'Run a representative input and retain the actual output and environment.',
                 block='The application has no matching executable acceptance check for this request.')
        elif fit_status == 'failed':
            task('T1','Reproduce the measured failure',fit_reason,local_files,'The same failing input is reproduced and retained.',
                 'Repeat the pinned case under the original conditions.')
        else:
            task('T1','Retain the passing example',fit_reason,local_files,'Keep the passing example attached to this revision.',
                 'Consult the existing measured result.',status='Verified',block='The receipt covers the tested conditions.')
    if planning:
        tasks.extend(planning['tasks'])
    existing = model.get('approval') or model.get('verification')
    if guide:
        comparison_status = {'verified':'Verified','failed':'Failed','blocked':'Blocked','partial':'Blocked','unverified':'Blocked'}
        status = 'In Progress' if active else comparison_status.get(guide_result.get('status'))
        if not status:
            status = 'Needs Approval' if model.get('guide_approval') else 'Blocked'
        if view.get('error') and not active and not guide_result:
            status = 'Failed'
        task('DOC',guide['title'],guide['rationale'],guide['sources'],guide['expected'],
             'Compare the README against __all__ and verify the same declaration on baseline and isolated candidate.',
             status,guide_result.get('summary') or ('Local Git and an enforced isolated runner are required.' if status=='Blocked' else
                  'Owner approves this README-only change in a disposable worktree.'),effort='One README edit and two checks on each copy.',
             action='guide' if model.get('guide_approval') else None)
    elif native_summary := model.get('native_summary'):
        status = {'passed':'Verified', 'failed':'Failed'}.get(native_summary['status'], 'Blocked')
        lock = model['preflight'].get('lock_name')
        task('EXEC','Review the selected native checks',native_summary['summary'],[lock] if lock else [],
             'Retain a receipt for every applicable check.', 'Review each check in Evidence.',
             status,'This result applies to the approved source and toolchain.')
    elif existing or model.get('native_available') or (view.get('offer') and result):
        status = 'Verified' if result.get('status')=='verified' else 'Failed' if result.get('status')=='failed' else 'Blocked' if result else 'Ready' if model.get('authorised') else 'Needs Approval'
        offer = view.get('offer') or {}
        native_plan = model.get('preflight') or {}
        task('EXEC',offer.get('title') or 'Run the selected native checks',offer.get('expected') or native_plan.get('reason') or 'Verify the pinned case.',
             offer.get('sources') or [p for p in [offer.get('path'),native_plan.get('lock_name'),(model.get('verification') or {}).get('path')] if p],
             'Retain a receipt for every applicable check.', 'Run the scoped checks from the approval panel.',
             status, result.get('summary') or 'Use the displayed execution scope.',action=None if result else 'existing')
    if not health:
        for i,f in enumerate(evidence['findings'][:8]):
            task('F'+str(i+1),f['title'],f['consequence'],[f['path']+(f":{f['line']}" if f.get('line') else '')],
                 f['acceptance'],f['recommendation']+' '+f['acceptance'])
    if not tasks:
        task('REVIEW','Review the pilot evidence',owner_reason,[], 'Confirm intended consumer and platform.', 'Review the recorded decision.')
    supported = next((t for t in tasks if t['action'] and t['action']!='reference'),None)
    if model.get('approval') or model.get('verification') or model.get('native_available'):
        primary = supported or tasks[0]
    elif pilot:
        primary = next(t for t in tasks if t['id']==planning['next_id'])
    else:
        primary = tasks[0]
    findings = (health.get('observations',[]) if health else
                [row('Current capability', context.get('purpose') or f'{files} admitted code files with {pairs} local relationships.'),
                 row('Verification gap' if reliability!='passed' else 'Verification',native_reason),
                 row('Change risk',hot_text)])
    if health and len(findings)>3:
        # Keep failures and dependency scope visible alongside successful work.
        findings = [row('Builds and offline tests',' '.join(v['title']+'. '+v['detail'] for v in findings[:2])),*findings[2:]]
    if health and len(findings)<3:
        findings = [*findings,row('Measured source',f'{parsed} of {files} code files parsed. {pairs} resolved local relationships.'),*health['limitations']][:3]
    arch = health.get('architecture') or component_map(graph,deps.get('projects',[]))
    model['architecture'] = arch
    boundary = ', '.join(local_files) or (arch['displayed'][0]['source'] if arch.get('displayed') else 'the documented entry point')
    strategy = 'Retain the current implementation and prototype the extension separately' if extend else 'Retain the implementation while verifying the measured risks'
    if pilot:
        model['pilot_example'] = view.get('pilot_example')
        model['can_record_example'] = not bool(planning_context['fixtures'])
    interface = ', '.join(guide['exports']) if guide else boundary
    model['decision_dashboard'] = dict(areas=areas,tasks=tasks,next_id=primary['id'], recommendation=owner_title,
        reason=owner_reason,findings=findings[:3],strategy=strategy,
        architecture_readings=[row('Current responsibility',context.get('purpose') or arch['caption']),
                        row('Strength',f'{pairs} traceable source relationships. Start the integration review at {boundary}.'),
                        row('Weakness',hot_text+' '+native_reason),
                        row('Design decision',f'Keep the existing interface at {interface} stable. Compare one isolated change with the pinned baseline.'),
                        row('Alternative and trade-off','An in-place refactor shares existing code but changes more behaviour at once. '
                            'A separate prototype adds integration work and preserves the baseline for comparison.'),
                        row('Replacement','Reconsider replacement only if the measured pilot cannot meet the objective. No replacement comparison has been verified.')])
    if planning:
        planning.update(source_revision=evidence['revision'],measurement_sha256=model['engineering_sha256'])
        dashboard = model['decision_dashboard']
        dashboard['extension_plan'] = planning
        rows = dashboard['architecture_readings']
        rows.extend(planning['options'])
        rows.extend(row(item['role'],f"{item['symbol']} at {item['path']}:{item['line']}.")
                    for item in planning['reuse'])
        for constraint in planning['constraints']:
            rows.append(row('Required target',constraint))
        host = planning['host']
        if host:
            rows.append(row('Assessment machine', f"{host['system']} {host['version']} {host['arch']}. "
                            "The intended machine and its model runtime require separate verification."))
        if host.get('media'):
            rows.append(row('Isolated media preflight',host['media']['detail']))
        model['details']['audit'].insert(0,row('Extension investigation',planning['evidence_scope']+
            ' Read-only planning projection on '+model['source_revision']+'.'))
        for reading in host.get('media',{}).get('receipts',[]):
            model['details']['audit'].append(row('Isolated media preflight · '+reading['command'][0],
                f"Exit {reading['exit_code']}. Output SHA-256 {reading['output_sha256']}."))



def requirement_links(objective, structure, search, findings, scope=None, checked=None, revision=None):
    ignored = {'does', 'what', 'this', 'application', 'software', 'should', 'return',
               'will', 'with', 'need', 'have', 'would', 'that', 'secure', 'improve', 'for', 'the',
               'and', 'are', 'can', 'our', 'how', 'from', 'into', 'about', 'well', 'fit', 'customer'}
    def tokens(text):
        words = set(re.findall('[a-z]{3,}', re.sub(r'([a-z])([A-Z])', r'\1 \2', text).lower())) - ignored
        return {re.sub(r'(ing|ed|es|s|e)$', '', word) if len(word)>4 else word for word in words}
    terms = tokens(objective)
    locations = []
    for path, module in structure['modules'].items():
        for symbol in module.get('symbols', []):
            matches = terms & tokens(symbol['name'])
            if matches:
                locations.append(dict(path=path, line=symbol['line'], symbol=symbol['name'],
                                      matched_terms=sorted(matches)))
    locations.sort(key=lambda s: (-len(s['matched_terms']), s['path'], s['line']))
    selected = search['candidates']
    constraints = []
    observation = None
    # A dependency edge or staged file is a lead. Only the selected invocation
    # can supply a finding site, and only on the same measured source bytes.
    if len(selected) == 1 and checked and scope and revision:
        witness = selected[0]
        inputs = checked.get('execution_inputs', {})
        pins = inputs.get('sha256_by_path', {})
        if (checked.get('outcome') in ('passed', 'failed')
                and has_operand_proof(checked, witness)
                and checked.get('objective') == objective and checked.get('inventory') == search.get('inventory')
                and inputs.get('status') == 'ready'
                and revision == inputs.get('revision') == search.get('revision') == checked.get('source')):
            observation = checked['operand_observation']
            # Receipts from the first repair observed only lines, without expression identity.
            sites = {tuple(site) for site in checked.get('finding_sites', []) if isinstance(site, list)}
            for f in findings:
                path = f['path']
                site = finding_site(f)
                if site in sites and path in pins and pins[path] == scope.get(path):
                    basis = {'callable':'Callable entered', 'line':'Source line reached',
                             'eval':'Matched evaluation call observed'}[site[2]]
                    constraints.append(dict(path=path, line=f['line'], title=f['title'], basis=basis,
                        native_id=witness['native_id'], assertion_path=witness['method_path'],
                        assertion_line=witness['line'], sha256=pins[path], site=list(site)))
    tests = {w[key] for w in selected for key in ('path', 'method_path')}
    return dict(objective=objective, matched_symbols=locations, operand_observation=observation,
                assertions=[{k:w.get(k) for k in ('native_id','path','method_path','line','source','declaration','symbol')} for w in selected],
                test_imports=[link for link in structure['test_links'] if link[0] in tests],
                constraints=constraints,
                limitation='Names and imports are investigation leads. Finding links cover only the source observed during the selected example. Other relationships remain unknown.')


def display_span(path, at):
    line, col, end, last = at
    return f'{path}:{line}:{col + 1}–{end}:{last}'


def project_findings(report, evidence, binding):
    report['application_findings'] = evidence['findings']
    report['requirement_findings'] = binding['constraints']
    developer = report['details']['developer']
    # Historical cases contain a materialised row built by the old file join.
    developer[:] = [r for r in developer if r['title'] != 'Constraints at matching source locations']
    for item in developer:
        if item['title'] == 'Implementation leads for this objective':
            item['title'] = 'Name matches for investigation'
    observed = binding.get('operand_observation')
    if observed:
        path = binding['assertions'][0]['method_path']
        report['operand_location'] = display_span(path, observed['roles']['call'])
        for role, source, at, count in observed['calls']:
            developer.append(row('Observed ' + role, f'{display_span(source, at)} ({count} call(s)).'))
        linked_sites = {tuple(f['site']) for f in binding['constraints']}
        for site in observed.get('executed_sites', []):
            if tuple(site) not in linked_sites:
                developer.append(row('Executed during the operand, value link unknown',
                                     f'{site[0]}:{site[1]}. This finding remains application-wide.'))
        for source, at in observed.get('unestablished_bindings', []):
            developer.append(row('Requirement relevance not established', f'The observer could not bind the call at {display_span(source, at)}.'))
        for source, at, target, line, symbol in observed.get('value_edges', []):
            developer.append(row('Observed return-value dependency', f'{display_span(source, at)} called {symbol} at {target}:{line}.'))
    for item in binding['constraints']:
        developer.append(row(item['title'], f"{item['path']}:{item['line']}. {item['basis']} during {item['native_id']}"
                             f" at {item['assertion_path']}:{item['assertion_line']}."))
    if not binding['constraints']:
        developer.append(row('Findings linked to this requirement', 'No source relationship has been established by an observed example.'))


def apply_measurements(report, evidence, coverage):
    graph = evidence['structure']
    checks = evidence['checks']
    docs = evidence['documentation']['observations']
    indicators = {i['label']: i for i in report['indicators']}
    findings = evidence['findings']
    def update(label, value, detail):
        indicators[label].update(value=value,detail=detail)
    symbols = sum(len(m.get('symbols', [])) for m in graph['modules'].values())
    parsed = sum(r['parsed_files'] for r in graph['receipts'])
    declared = len(graph['modules'])
    quality = checks['quality']
    update('Code quality', f'{parsed} / {declared} parsed' if declared else 'Unknown',
           f'{symbols} declarations found in the supported source. {quality["detail"]} Type correctness and runtime behaviour require separate checks.')
    dependencies = checks['dependencies']
    advisories = dependencies.get('advisories') or {}
    advisory_count = advisories.get('unique_advisories')
    advisory_value = ('no dependencies to scan' if advisories.get('empty_dependency_inventory') else
                      'advisories unknown' if advisory_count is None else f'{advisory_count} advisory IDs')
    update('Security', checks['security']['value'] + ' · ' + advisory_value,
           checks['security']['detail'] + ' ' + dependencies['detail'])
    references = docs['references']
    missing = sum(r['exists'] is False for r in references)
    update('Documentation', f'{missing} missing link' + ('s' if missing != 1 else '') if missing else
           f'{len(docs["guides"])} ' + ('guide' if len(docs['guides'])==1 else 'guides') if docs['guides'] else 'Unknown',
           f'{len(references)} local references inspected. Sections found: {", ".join(docs["sections"]) or "none recognised"}. '
           + f'{len(docs["procedures"])} documented npm invocations classified.')
    test_paths = sorted(path for path, m in graph['modules'].items() if m.get('tests'))
    if test_paths:
        update('Testing',f'{len(test_paths)} test file(s)', 'Static test declarations found. No tests executed in this assessment yet.')
    edges = graph['edges']
    report['architecture'] = architecture([])
    if edges:
        report['architecture'] = architecture([tuple(e) for e in edges])
        report['architecture']['caption'] = 'Selected source-level dependency relationships. Full paths and lines are in the architect view.'
    report['indicators'].append(dict(label='Architecture',value=f'{len(set((a,b) for a,b,_ in edges))} local links',
        detail=', '.join(f'{n} {k} files' for k,n in graph['languages'].items()) + '. Dynamic dispatch and deployed topology remain unverified.'))
    hotspots = graph['hotspots']
    if hotspots:
        top = hotspots[0]
        update('Maintainability',f'{len(hotspots)} branch hotspot(s)',
               f"{top['name']} contains {top['decisions']} explicit decisions at {top['path']}:{top['line']}. Change effort remains unknown.")
    suggestions, observations = [], []
    for f in findings:
        ref = f"{f['path']}:{f['line']}" if f.get('line') else f['path']
        if not any(x['title']==f['title'] for x in observations):
            observations.append(dict(title=f['title'],consequence=f['consequence']+' '+ref))
        if not any(x['title']==f['recommendation'] for x in suggestions):
            suggestions.append(row(f['recommendation'], ref + '. Accept when: ' + f['acceptance']))
        if len(observations)>=3 and len(suggestions)>=3:
            break
    stale = {'Code is evaluated at runtime'}
    if test_paths:
        stale.add('No test files were identified')
    if docs['guides']:
        stale.add('No project guide was found')
    report['problems'] = (observations + [p for p in report['problems'] if p['title'] not in stale])[:3]
    report['plan'] = suggestions + report['plan']
    report['engineering_summary'] = dict(
        statically_tested_paths=test_paths, recommendations=suggestions[:3], findings=observations[:3],
        incomplete=bool(coverage['omitted'] or coverage['outside_budget'] or coverage['capped']),
        assessed=len(evidence['scope']), eligible=coverage['eligible'], excluded=coverage['excluded'],
        languages=sorted(graph['languages']),
        dependency=dependencies.get('advisory_summary') or 'unknown', static_only=True)
    report['details']['architect'] = []
    architect = report['details']['architect']
    architect[:0] = [row('Languages', ', '.join(graph['languages']) or 'Unknown'),
        row('Framework evidence', ', '.join(sorted({v['name'] for v in graph['frameworks']})) or 'Unknown'),
        row('Build configuration', ', '.join(v['path'] for v in graph['build_systems']) or 'Unknown')]
    architect.extend(row(f'{a} → {b}', f'Source reference at {a}:{line}.') for a,b,line in edges)
    relevance = evidence['requirement']
    report['details']['developer'].insert(0,
        row('Name matches for investigation', ', '.join(f"{s['symbol']} at {s['path']}:{s['line']}" for s in relevance['matched_symbols'][:8]) or 'No symbol-name matches.'))
    report['details']['audit'][:0] = [row(r['tool'], f"{r['status']} · {r.get('version') or 'version unavailable'} · {r.get('output_sha256') or 'no output'}") for r in evidence['receipts']]


def finish(report, assessment, search, checked, result):
    summary = report['engineering_summary']
    decision = assessment.get('decision')
    examples = assessment.get('examples', [])
    if not decision:
        decision = ('Needs fixing' if any(e['status']=='failed' for e in examples) else
                    'Works in the tested conditions' if examples and all(e['status']=='passed' for e in examples) else 'Not yet established')
        assessment['decision'] = decision
    if not checked and not result and decision=='Not yet established' and not (search or {}).get('candidates'):
        languages = ', '.join(summary.get('languages', [])) or 'source'
        assessment['fitness']['detail'] = f"The {languages} assessment found no verified test for this objective. Behaviour remains unobserved."
    if decision == 'Works in the tested conditions':
        report['requirement_next_step'] = row('Keep the verified example', 'Use this observation as a regression check for the requested behaviour.')
    elif decision == 'Needs fixing':
        report['requirement_next_step'] = row('Review the observed mismatch', assessment['fitness']['detail'])
    else:
        report['requirement_next_step'] = row('Find a check for this outcome', 'Obtain a test or observed example that exercises the requested behaviour.')
    verified = decision == 'Works in the tested conditions'
    technical = next(i for i in report['indicators'] if i['label']=='Maintainability')
    if 'hotspot' in technical['value'] and assessment['debt']['title']=='Extent unknown':
        assessment['debt'] = row(technical['value'],technical['detail'])
    ready = 'Fix observed failure' if decision=='Needs fixing' else 'Review broader coverage' if verified else 'Needs evidence'
    report['indicators'].extend([dict(label='Business fitness', value='Not established' if decision=='Not yet established' else decision, detail=assessment['fitness']['detail']),
        dict(label='Readiness',value=ready,detail=f"{summary['assessed']} of {summary['eligible']} eligible files inspected. {summary['excluded']} entries excluded at intake. "
             + f"Dependency advisories: {summary['dependency']}. Release readiness is unverified.")])
    if result:
        report['indicators'][-1]['detail'] += ' The comparison applies to the isolated candidate. The assessed source retains its baseline.'
    # Keep the original API labels for saved cases and clients. The owner sees eight areas.
    by_name = {i['label']:i for i in report['indicators']}
    labels = [('Code quality','Code quality'),('Security','Security'),('Maintainability','Technical debt'),('Testing','Tests'),
              ('Documentation','Documentation'),('Architecture','Architecture'),('Business fitness','Business fitness'),('Readiness','Readiness')]
    report['health_areas'] = [dict(by_name[key],label=display) for key,display in labels]
    steps = report['plan']
    if summary['recommendations'] and not checked and not result and not (search or {}).get('candidates'):
        steps = summary['recommendations'] + steps
    unique = {}
    for step in steps:
        unique.setdefault(step['title'],step)
    report['plan'] = list(unique.values())[:3]


def followup_report(report, baseline, additions):
    """Project dated evidence alongside the saved intake, keeping each attribution explicit."""
    product = additions['product_recheck']
    native = additions['independent_execution']
    if not (product or native):
        return
    audit = []
    projected = dict(measurement_digest=report['engineering_sha256'],
                     product=None, native=None, native_sha256=additions['independent_receipt_sha256'])
    projected['source_scans'] = []
    for receipt in baseline.get('receipts', []):
        if receipt['tool'] in ('Semgrep', 'Gitleaks'):
            detail = receipt['status']
            if detail == 'completed':
                detail = f"{len(receipt['observations'])} findings across {len(receipt['scope'])} files"
            projected['source_scans'].append(receipt['tool'] + ' · ' + detail)
    if product:
        dependencies = product['dependencies']
        guides = product['documentation']['observations']
        commands = guides['procedures']
        newly_read = sorted(set(product['scope']) - set(baseline['scope']))
        old_commands = len(baseline['documentation']['observations']['procedures'])
        statuses = {}
        for command in commands:
            status = command['status']
            statuses[status] = statuses.get(status, 0) + 1
        tally = ', '.join(f'{n} {s}' for s, n in sorted(statuses.items()))
        old_count = len(baseline['scope'])
        covered = len(product['scope'])
        coverage = product['coverage']
        added = ', '.join(newly_read[:5]) + (' and others' if len(newly_read) > 5 else '')
        scope = f"{covered} of {coverage['eligible']} eligible files read. Original intake read {old_count}."
        if added:
            scope += ' Newly read: ' + added + '.'
        manifests = dependencies['manifests']
        new_locks = [f"{r['path']} ({r['entries']} entries)" for r in manifests
                     if r['path'] in newly_read and r['entries'] is not None]
        dependency_detail = dependencies['value'] + '.'
        if new_locks:
            dependency_detail += ' Newly counted: ' + ', '.join(new_locks[:5]) + '.'
        unique_commands = len({c['command'] for c in commands})
        command_detail = (f"{len(commands)} documented npm invocations ({unique_commands} distinct), "
                          f"previously {old_commands}.")
        if tally:
            command_detail += ' ' + tally + '.'
        rows = [row('Pinned source and dependency coverage', scope + ' ' + dependency_detail),
                row('Documented commands', command_detail),
                row('Offline vulnerability scan', dependencies['advisory_summary'])]
        ads = dependencies['advisories']
        rec = next(r for r in product['receipts'] if r['tool'] == 'OSV-Scanner')
        audit.extend([row('Product recheck provenance', 'Same source inventory ' + product['inventory'] +
                          '. Original measurement ' + product['measurement_digest'] +
                          '. Recheck digest ' + additions['product_recheck_digest'] + '.'),
                      *[row('Product recheck · ' + r['tool'], r['status'] + ' · ' +
                            (r.get('output_sha256') or 'no output digest')) for r in [*product['receipts'], product['documentation']['receipt']]]])
        projected['product'] = dict(rows=rows, limitation=ads['exposure'], scan_status=ads['status'],
            commands=[row(f"{c['path']}:{c['line']} · {c['command']}",
                          c['status'] + (f" · {c['manifest']}" if c.get('manifest') else '')) for c in commands],
            locks=[row(c['path'], f"{c['project']} · {c['status']} · " +
                       (f"{c['packages_scanned']} scanned" if c.get('packages_scanned') is not None else 'coverage unknown'))
                   for c in rec['configuration']['coverage']], scan_limits=rec['limitations'])
    if native:
        projected['native'] = native
        audit.append(row('Independent execution provenance', 'Operator-staged receipt SHA-256 ' +
                         additions['independent_receipt_sha256'] + '. ' + native['environment']))
        for check in native['checks']:
            audit.append(row('Independent · ' + check['name'], f"{check['status']} · exit {check['exit_code']}. "
                             + check['summary'] + ' · ' + check['artifact'] + ' · SHA-256 ' + check['sha256']))
    audit.append(row('Original intake measurement', 'Historical engineering evidence SHA-256 ' +
                     report['engineering_sha256'] + '. The original source measurement is downloadable in Audit.'))
    report['details']['audit'][:0] = audit
    report['evidence_update'] = projected
