"""Owner actions over a P5.2 case and its existing revision-bound P4 journal."""
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import shlex
import shutil
import threading
import tomllib

from restricted_paths import matches_restricted_marker

from p3.journal import serial_run
from p4.contracts import digest
from p4.views import requirements_md
from p4.workflow import latest, receipts, record, revise, save, start
from p52.store import atomic
from . import analysis, engineering_agent, checks, documentation, execution_receipts, fixes, health_readings, saved_health, structure
from .analysis import row
from . import scenario_planning
from . import dependency_upgrade, local_verification, request_workflow, task_verification, work_queue
from . import review_guidance
from .commit_monitor import CommitMonitor
from . import assurance, consumer_verification, native_sandbox, verification_strength


def greenfield(brief, *, investigate=False, scenarios=None, scenario_text=''):
    if scenarios:
        return scenario_planning.proposal(brief, scenarios, scenario_text), None
    requirements = [part.strip(' -•\t') for part in re.split(r'[\n]+|(?<=[.!?])\s+', brief) if part.strip()]
    observable = bool(re.search(r'\b(?:given .+when|verified (?:when|by)|acceptance criteri|must (?:display|export|return|reject|allow)|so that .+ can)\b', brief, re.I))
    question = None if observable or investigate else dict(text='What should a user be able to do to show that the first version works?',
                                            choices=[], free_text=True, placeholder='Describe one observable result.')
    risks = [{'title':'Build acceptance needs an example','consequence':'Without a concrete result, the team cannot tell whether the first version meets the objective.'}] if question else []
    alternatives = [row('Extend an existing tool','First check whether an authorised application already supports this workflow.'),
                    row('Build a small standalone prototype','Use one complete workflow to verify the requirement before committing to integration.')]
    design = [row('Requested outcome',part) for part in requirements] + alternatives
    report = dict(stats=[dict(label='Brief requirements',value=len(requirements)),dict(label='Design alternatives',value=2)],
        indicators=[dict(label='Requirements',value='Captured',detail='Owner-supplied brief.'),
                    dict(label='Architecture',value='Open',detail='Compare reuse with a standalone prototype.'),
                    dict(label='Build readiness',value='Needs an example' if question else 'Design pending',detail='Implementation scope is provisional.')],
        problems=risks,architecture=dict(caption='',mermaid='',svg=''),
        plan=[row('Agree the first observable outcome',requirements[0]),*alternatives],
        details=dict(architect=design,developer=[row('Acceptance example','Awaiting an observable result.' if question else brief)],
                     audit=[row('Evidence source','Business objective supplied for this assessment.')]))
    if investigate:
        report['plan'][0]=row('Plan against the supplied business request', 'Trace acceptance checks to the stated outcomes and supplied data.')
        report['details']['developer']=[row('Business outcomes', brief)]
    return report, question


def eligible_offer(files, objective, coverage):
    offer = fixes.proposal(files, objective)
    if offer and offer['id']=='document-unittest-command' and (coverage['outside_budget'] or coverage['omitted'] or coverage['capped'] or coverage['outside_scope']):
        return None
    return offer


def owner_assessment(measured, offer, result):
    findings = {item['title']: item['consequence'] for item in measured['problems']}
    indicators = {item['label']: item for item in measured['indicators']}
    fitness = row('Objective unverified', 'No recorded acceptance check demonstrates the stated business outcome.')
    debt = row('Extent unknown', 'The available evidence does not establish a specific change risk.')
    examples = []
    if (indicators.get('Maintainability', {}).get('value') == 'Deep nesting' or
            'hotspot' in indicators.get('Maintainability', {}).get('value','')):
        debt = row('Local change risk', indicators['Maintainability']['detail'] + ' Edits to that function can affect nearby branches. Its role in the business workflow is unverified.')
    elif 'No test files were identified' in findings:
        debt = row('Regression protection missing', 'No test files were found in the inspected code. A change can break the main workflow without an automated warning.')
    elif 'No project guide was found' in findings:
        debt = row('Setup instructions missing', 'The inspected files have no README. A new maintainer must reconstruct the local verification steps.')

    if offer and offer['id'] == 'document-unittest-command':
        if result and result['status'] == 'verified':
            fitness = row('Test instructions verified', 'The isolated README gives a command that ran the included unit tests successfully. This verifies local test setup.')
        else:
            fitness = row('Test instructions unverified', 'The proposed README command still needs a successful comparison on both copies.')
    return dict(fitness=fitness, debt=debt, examples=examples)


def submit_contract(directory, state, question, acceptance):
    content = dict(understanding=state['request'],requirements=[dict(id='BR-1',statement=state['request'],
        acceptance=[acceptance],basis=['request'] + (['answer-1'] if state['answers'] else []))],assumptions=[],question=None)
    if question:
        content['question'] = dict(text=question['text'],category='outcome',owner='Business owner',
            consequence='The answer determines the next development step.',requirement='BR-1')
    return record(directory, 'contract', dict(base=digest(state), content=content))


def append_state(directory, before, action, **values):
    with serial_run(directory):
        current = latest(directory)
        if digest(current) != digest(before):
            raise ValueError('This assessment changed. Refresh it before continuing.')
        previous = digest(current)
        current.setdefault('owner_view',{}).update(values)
        return save(directory, current, action, previous)


def pinned_inventory(project, folder, search):
    if not project:
        raise ValueError('This project is no longer authorised.')
    root = project['root']
    admitted = json.loads((folder/'inputs/inventory.json').read_bytes())
    if search.get('root') != str(root) or admitted.pop('root') != str(root):
        raise ValueError('The authorised source changed. Start a new assessment.')
    entry = analysis.inventory(root)
    if digest(admitted) != search['inventory'] or digest(entry) != search['inventory']:
        raise ValueError('The source changed. Start a new assessment.')
    return entry


def authorised_roots(home, roots):
    case_home = Path(home).absolute()
    selected = [Path(p).absolute() for p in roots]
    for root in selected:
        if (not root.is_dir() or root != root.resolve() or root in (Path('/'), Path.home())
                or case_home.is_relative_to(root) or root.is_relative_to(case_home)
                or any(matches_restricted_marker(s) or s.lower() in analysis.sources.EXCLUDED
                       or s.startswith('.') for s in root.parts)):
            raise ValueError('Choose a direct authorised project separate from the case store and restricted source.')
    return selected


def health_request(brief, requested):
    if requested not in (None, 'auto', 'application-health', 'functional'):
        raise ValueError('Unknown assessment type.')
    if requested in ('functional', 'application-health'):
        return requested == 'application-health'
    subjects = (r'secur(?:ity|e)', r'code quality', r'architectur\w*', r'technical debt',
                r'documentation', r'dependenc\w*', r'reliab\w*', r'maintainab\w*')
    topics = sum(bool(re.search(term, brief, re.I)) for term in subjects)
    if topics and re.search(r'\b(?:assess|assessment|audit|review|evaluate|health|risks?)\b', brief, re.I):
        return True
    return bool(re.search(r'\b(adopt(?:ion)?|(?:software|application|project|repository|overall)[ -]health|'
                          r'(?:health|adoption) (?:review|assessment)|production[ -]readiness|'
                          r'(?:review|assess|audit|evaluate) (?:this|the|our) (?:codebase|repository|project|library)(?:[.?! ]|$))',
                          brief, re.I) or topics >= 2)


class Health:
    def __init__(self, store, roots, trusted_tests=(), *, ai_advice_enabled=False, integrated=True, python_wheelhouse=None):
        if not integrated:
            raise ValueError('This release supports integrated assessments.')
        self.integrated = True
        self.active_agents = set()
        self.active_local = set()
        self.active_work = {}
        self.ai_advice_enabled = ai_advice_enabled
        self.python_wheelhouse = python_wheelhouse
        self.trusted_tests = {Path(p).resolve() for p in (trusted_tests or ())}
        self.store = store
        self.guard = threading.RLock()
        self.active_fixes = set()
        self.advice_guard = threading.Lock()
        from .__main__ import VERSION
        manifest = Path(__file__).resolve().parents[3] / 'MANIFEST.sha256'
        self.build = dict(version=VERSION, manifest_sha256=hashlib.sha256(manifest.read_bytes()).hexdigest()
                          if manifest.is_file() else None)
        self.projects = {}
        roots = authorised_roots(store.home, roots)
        self.roots = {str(root) for root in roots}
        root_names = Counter(root.name for root in roots)
        for root in roots:
            key = re.sub(r'[^a-z0-9_-]', '-', root.name.lower()).strip('-') or 'project'
            if key in self.projects or key == 'greenfield':
                key += '-' + hashlib.sha256(str(root).encode()).hexdigest()[:8]
            label = str(root.relative_to(root.parent.parent)) if root_names[root.name] > 1 else root.name
            self.projects[key] = dict(root=root, name=label, prefix='')
        self.commits = CommitMonitor(self)

    def project_for(self, meta):
        if meta.get('repository_url'):
            root = self.store.path(meta['id']) / 'source'
            if root.is_symlink() or root != root.resolve() or not root.is_dir():
                raise ValueError('The case’s pinned Git objects are unavailable.')
            return dict(root=root, name=meta['name'], prefix='')
        return self.projects.get(meta['project'])

    def choices(self):
        return dict(agent_available=self.integrated and self.ai_advice_enabled and engineering_agent.available(), projects=[dict(id=k,name=p['name']) for k,p in self.projects.items()],
            cases=[dict(id=m['id'], name=m.get('name') or ', '.join(Path(t).name for t in (m.get('targets') or [m['target']])))
                   for m in self.store.list() if (m.get('owner_experience') and m.get('has_report'))
                   or saved_health.eligible(m,self.roots)])

    def create(self, data, *, previous_case=None, commit=None, commit_series=None, commit_base=None):
        key = data.get('project')
        brief = data.get('objective')
        if not isinstance(brief,str) or not 8 <= len(brief.strip()) <= 1500:
            raise ValueError('Enter a business objective between 8 and 1,500 characters.')
        brief = brief.strip()
        if 'repository_url' in data:
            raise ValueError('Select an authorised local project. URL intake is unavailable.')
        if key != 'greenfield' and (not isinstance(key, str) or key not in self.projects):
            raise ValueError('Select a project from the authorised list.')
        existing = key != 'greenfield'
        project = self.projects.get(key)
        name = project['name'] if existing else 'New project'
        purpose = data.get('purpose')
        if purpose is not None and (not isinstance(purpose, str) or purpose not in review_guidance.PURPOSES
                                    or (purpose == 'design') == existing):
            raise ValueError('Choose a review purpose that matches the selected project.')
        kind = review_guidance.PURPOSES[purpose][1] if purpose else data.get('assessment_type')
        broad = existing and health_request(brief, kind)
        purpose = purpose or ('design' if not existing else 'adopt' if broad else 'verify')
        governed = data.get('request_workflow',False)
        if type(governed) is not bool:
            raise ValueError('Invalid request workflow selection.')
        requested = data.get('investigate',False)
        if commit is not None and (not existing or not commit_series or not commit_base or requested):
            raise ValueError('Commit tracking uses read-only local measurement.')
        if governed and requested:
            raise ValueError('Review the scan first, then approve the relevant Architect work.')
        supplied = data.get('supplied_data','')
        if not isinstance(requested,bool) or not isinstance(supplied,str) or len(supplied)>8000:
            raise ValueError('Invalid investigation consent or supplied data.')
        scenarios = []
        hosted_text = supplied
        if existing and ('supplied_data_format' in data or 'investigation_notes' in data):
            raise ValueError('Scenario CSV intake is available for new projects.')
        if not existing:
            scenarios, hosted_text = scenario_planning.intake(supplied, data.get('supplied_data_format'),
                                                              data.get('investigation_notes', ''))
        consent = bool(self.integrated and requested and self.ai_advice_enabled and engineering_agent.investigation_available()
                       and (not existing or (project and project['root'] in (self.trusted_tests or set()))))
        reason = ('Hosted investigation is disabled or unavailable on this server.' if not self.ai_advice_enabled or not engineering_agent.investigation_available() else
                  'Hosted investigation requires consent at intake.' if not requested else
                  'Offline engineering commands require an operator-trusted project root.')
        meta = self.store.create(dict(owner_experience=True, format_version='standalone-alpha/1',
            kind='repository' if existing else 'greenfield', name=name, request=brief, project=key,
            report=None, package=None, purpose=purpose, previous_case=previous_case, assessment_build=self.build,
            **(dict(commit_series=commit_series,tracked_commit=commit,tracked_base=commit_base) if commit is not None else {})))
        folder = self.store.path(meta['id'])
        try:
            inputs = folder / 'inputs'
            inputs.mkdir(mode=0o700)
            evidence_path = inputs / 'source.md'
            offer = None
            if existing:
                entry = analysis.inventory(project['root'],commit=commit)
                files, coverage = analysis.read_scope(project['root'], entry, project['prefix'], brief)
                revision = entry.get('commit') or entry['snapshot']
                offer = None if broad else eligible_offer(files, brief, coverage)
                measured = analysis.analyse(files, coverage, name, revision, bool(entry.get('commit')), offer)
                manifests = analysis.dependencies(files)
                measured['indicators'].append(dict(label='Dependencies',
                    value=f'{len(manifests)} manifest(s)' if manifests else 'Unknown',
                    detail=' '.join(m['detail'] for m in manifests) or 'No supported dependency manifest in the inspected files.'))
                search = dict(candidates=[], tests=[], witnesses=[])
                search.update(read=sorted(files), skipped=coverage['omitted'], deferred=coverage['deferred'],
                              inventory=digest(entry), revision=revision, root=str(project['root']))
                syntax_receipts = measured.pop('syntax_receipts', [])
                structure_facts = structure.measure(files,revision)
                tool_checks = checks.measure(files,revision)
                guides = documentation.measure(files,project['root'],entry,revision)
                findings = tool_checks['findings'] + guides['findings'] + structure_facts['findings']
                evidence = dict(revision=revision, coverage=coverage, scope=fixes._pins(files),
                    structure=structure_facts, checks=tool_checks, documentation=guides,
                    receipts=[*syntax_receipts, *structure_facts['receipts'], *tool_checks['receipts'], guides['receipt']],
                    findings=findings)
                if 'pyproject.toml' in files:
                    setup = review_guidance.python_setup(files['pyproject.toml'], files)
                    if setup:
                        evidence['python_setup'] = setup
                local_plan = local_verification.plan(project, entry, files, coverage)
                if local_plan:
                    evidence['local_plan'] = local_plan
                elif any(analysis.sources.test_source(p) and p.endswith('.py') for p in entry['files']):
                    evidence['local_limit'] = 'A complete supported unittest discovery scope and bounded input set could not be established for local execution.'
                if broad:
                    from .native_verification import preflight
                    evidence['assessment_type'] = 'application-health'
                    evidence['preflight'] = preflight(project['root'], entry, files, project['prefix'])
                    evidence['origin'] = meta.get('repository_url')
                else:
                    evidence['requirement'] = health_readings.requirement_links(brief,structure_facts,search,findings)
                atomic(inputs/'engineering.json', evidence)
                if not broad:
                    health_readings.apply_measurements(measured,evidence,coverage)
                measured['engineering_sha256'] = digest(evidence)
                measured['search'] = search
                syntax = measured.pop('syntax')
                atomic(inputs/'inventory.json', dict(root=str(project['root']), **entry))
                atomic(inputs/'syntax.json', syntax)
                source_scope = 'Authorised project'
                scope = source_scope + (' · committed source' if entry.get('commit') else ' · folder snapshot')
                evidence_path.write_text(f'{name}. {scope}. Revision {revision}.\n\n'
                    f"{len(files)} of {coverage['eligible']} permitted files in scope read. Inventory SHA-256 {digest(entry)}. "
                    f'Syntax evidence SHA-256 {digest(syntax)}. Measurement SHA-256 {digest(measured)}.\n', encoding='utf-8')
                question = (dict(text=offer['question'], choices=[dict(id='strengthen',label=offer['change_label']),
                    dict(id='keep',label=offer['keep_label'])]) if offer and offer.get('question') else None)
            else:
                measured, question = greenfield(brief, investigate=self.integrated, scenarios=scenarios, scenario_text=supplied)
                revision = digest(brief)
                scope = 'Greenfield · owner-supplied brief'
                evidence_path.write_text(brief,encoding='utf-8')
                greenfield_sources = [str(evidence_path)]
                if scenarios:
                    (inputs / 'scenarios.csv').write_bytes(supplied.encode('utf-8'))
                    scenario_pin = measured['scenario_plan']['source_sha256']
                    revision = digest(dict(brief=brief, scenario_sha256=scenario_pin))
                    scope += f' and {len(scenarios)} local scenarios'
                    note = inputs / 'scenario-source.md'
                    note.write_text(f'Local scenario CSV SHA-256 {scenario_pin}.', encoding='utf-8')
                    greenfield_sources.append(str(note))
            mode = 'existing' if existing else 'greenfield'
            state = start(folder,'journal','improve' if existing else 'build',brief,[] if existing else greenfield_sources,
                          str(evidence_path) if existing else None, pin_inputs=True)
            directory = folder/'journal'
            criterion = ('Review measured software health, adoption conditions and the scope of every check.'
                         if broad else 'Confirm the objective against observable outcomes.')
            if scenarios:
                evidence_id = next(item['id'] for item in state['discovery']['evidence']
                                   if item['text'] == f'Local scenario CSV SHA-256 {scenario_pin}.')
                requirements = [dict(id='BR-1', statement=brief, acceptance=[criterion], basis=['request'])]
                for i, item in enumerate(scenarios, 2):
                    requirements.append(dict(id=f'BR-{i}', statement=item['id'] + ' · ' + item['action'],
                        acceptance=[f"Given {item['initial_state']}, when {item['action']}, expect {item['required_outcome']}."],
                        basis=[evidence_id]))
                state = record(directory, 'contract', dict(base=digest(state), content=dict(
                    understanding=brief, requirements=requirements, assumptions=[], question=None)))
            else:
                state = submit_contract(directory,state,question,criterion)
            state = append_state(directory,state,'source-measurement',source=revision,scope=scope,mode=mode,
                        measured=measured,offer=offer,question=question,answer=None,result=None,
                        assessment_type='application-health' if broad else 'functional',request_workflow=governed,
                        **(dict(agent_workflow=True, agent_consent=consent, agent_reason=reason, supplied_data=hosted_text) if self.integrated else {}))
            self.store.update(meta['id'],status='ready',stage='owner',has_report=True)
            if consent:
                self.active_agents.add(meta['id'])
                threading.Thread(target=engineering_agent.collect,args=(self,meta['id']),daemon=True).start()
        except Exception as error:
            self.store.update(meta['id'],status='failed',error=str(error))
            self.store.event(meta['id'],'analysis-failed',str(error))
            raise
        return self.get(meta['id'])

    def get(self, ident):
        meta = self.store.get(ident)
        if not meta.get('owner_experience'):
            return saved_health.project(meta, saved_health.evidence(self.store, meta, self.roots))
        with self.guard:
            state = latest(self.store.path(ident)/'journal')
            work_active = ident in self.active_work
        model = engineering_agent.decorate(self,meta,state,self.project(meta,state))
        view = state['owner_view']
        purpose = meta.get('purpose') or ('design' if view['mode']=='greenfield' else
                                           'adopt' if view.get('assessment_type')=='application-health' else 'verify')
        label, _, decision = review_guidance.PURPOSES[purpose]
        model['review_purpose'] = dict(id=purpose, label=label, decision=decision)
        model['previous_case'] = meta.get('previous_case')
        build = meta.get('assessment_build')
        if 'details' in model and 'audit' in model['details']:
            description = (build['version']+' · installed manifest SHA-256 '+build['manifest_sha256']
                           if build and build['manifest_sha256'] else build['version']+' · source checkout'
                           if build else 'Build identity was not recorded when this case was created.')
            model['details']['audit'].append(row('Assessment build', description))
        project = self.project_for(meta)
        if (not project or project['root'] not in self.trusted_tests) and model.get('investigation'):
            model['investigation']['offer'] = None
        queue = work_queue.visible(self,meta,state,model,active=work_active)
        if queue:
            model['work_queue'] = queue
            model['candidate_results'] = view.get('candidate_results',{})
            if queue['batches']:
                current = queue['batches'][0]
                recent = ', '.join(job['title']+' · '+job['status'].replace('-',' ') for job in current['jobs'])
                model['details']['audit'].insert(2,row('Most recent work batch',recent+'. Approval '+current['id']+'.'))
        workflow = request_workflow.projection(meta,state,model)
        if workflow:
            model['request_workflow'] = workflow
            if workflow['approval']:
                signoff=workflow['approval']
                model['details']['audit'].insert(2,row('Design sign-off',signoff['who']+' · '+signoff['note']+
                    ' Scope SHA-256 '+workflow['scope_digest']))
            for review in workflow['task_reviews'].values():
                decision = review['decision']
                if decision:
                    notes = [decision['reason'], 'Supporting evidence · '+decision['evidence'] if decision['evidence'] else '',
                             'Saved prompt override · '+decision['prompt_override'] if decision.get('prompt_override') else '']
                    model['details']['audit'].append(row('Task review · '+decision['scope']['task_title'],
                        '\n'.join([request_workflow.REVIEW_DECISIONS[decision['decision']]+' · '+decision['who']+
                                   ' · '+decision['recorded_at'], *filter(None,notes)])))
        if meta.get('format_version') != 'standalone-alpha/1':
            model.update(approval=None, guide_approval=None, question=None, verification=None, native_available=False,
                         search_action=False, can_record_example=False, evidence_actions={}, read_only=True)
            if model.get('investigation'):
                model['investigation']['offer'] = None
            for task in model.get('decision_dashboard', {}).get('tasks', []):
                task['action'] = None
        return model

    def review_source(self, meta, state):
        """Resolve only the exact local source recorded by the original case."""
        view = state['owner_view']
        project = self.projects.get(meta.get('project'))
        root = view['measured'].get('search', {}).get('root')
        if (view['mode'] != 'existing' or meta.get('repository_url') or
                not project or str(project['root']) != root):
            raise ValueError('The original local checkout is unavailable. Select an admitted project to start a new assessment.')
        return analysis.sources.direct_path(root, [project['root']])

    def source_state(self, ident):
        meta = self.store.get(ident)
        if not meta.get('owner_experience') or meta.get('format_version') != 'standalone-alpha/1':
            return dict(status='unavailable', detail='This saved report has historical evidence. Start a new assessment to check a newer revision.')
        state = latest(self.store.path(ident)/'journal')
        view = state['owner_view']
        try:
            root = self.review_source(meta, state)
            git_marker = root/'.git'
            if 'committed source' not in view['scope'] or not git_marker.is_dir() or git_marker.is_symlink():
                return dict(status='unavailable', detail='Revision comparison requires the original standalone Git checkout. Start a new review of a folder snapshot to remeasure it.')
            current = analysis.sources.git(root, 'rev-parse', '--verify', 'HEAD^{commit}', limit=256).decode().strip()
            if not re.fullmatch(r'[a-f0-9]{40}|[a-f0-9]{64}', current):
                raise ValueError('Git revision is unavailable.')
        except (OSError, ValueError):
            return dict(status='unavailable', detail='The original local checkout or Git revision could not be read.')
        return dict(status='same' if current==view['source'] else 'changed', current=current,
                    assessed=view['source'])

    def consumer_runs(self, ident):
        progress = self.get(ident).get('consumer_verification')
        if not progress or not progress['can_submit']:
            return []
        return consumer_verification.available_runs(self,progress)

    def project(self, meta, state):
        if meta.get('format_version')!='standalone-alpha/1':
            return self.base_report(meta,state)
        view = state['owner_view']
        scope = view.get('g3_scope')
        result = view.get('g3_result')
        baseline = None
        if result:
            try:
                comparison = verification_strength.retained(self.store.path(meta['id']),result,scope,view['source'])
                if scope.get('runner')!='node' and not result.get('test_candidate'):
                    baseline = comparison['checks'][0]['baseline']
            except (OSError,ValueError,KeyError,TypeError):
                result = dict(status='blocked',summary='The test-strength receipt could not be verified.')
        model = self.base_report(meta,state,g3_baseline=baseline)
        reviewed, offers = {}, {}
        pin = view.get('independent_receipt')
        if pin and meta.get('purpose')=='govern' and request_workflow.approved(meta,state):
            decision_scope = request_workflow.binding(meta,state)
            try:
                document = execution_receipts.retained(self.store.path(meta['id']),pin,execution_receipts.binding(meta['id'],view))
            except (OSError,ValueError,KeyError,TypeError):
                document = None
            if document:
                for gate in assurance.OPERATOR_CHECKS:
                    checks = assurance.operator_checks(document,gate)
                    if not checks:
                        continue
                    review = view.get('assurance_reviews',{}).get(gate,{})
                    if review.get('scope')==decision_scope and review.get('pin')==pin:
                        reviewed[gate] = review
                    offers[gate] = [dict(name=check['name'],status=check['status'],summary=check['summary'],
                                         artifact=check['sha256']) for check in checks]
        coverage = assurance.project(meta,state,model,result,reviewed)
        coverage['operator_offers'] = offers
        if coverage['purpose']=='govern':
            folder = self.store.path(meta['id'])
            coverage['operator_inbox'] = str(folder.parent/'operator-receipts'/meta['id'])
            coverage['operator_checks'] = assurance.OPERATOR_CHECKS
        if coverage['purpose']=='adopt' and not coverage['criterion']:
            plan = model.get('preflight') or {}
            command = next((item['command'] for item in plan.get('checks',[])
                            if item['id']=='unit' and item['status']=='available'),None)
            command = command or (model.get('local_check') or {}).get('command')
            if command:
                coverage['suggested_criterion'] = dict(check='Run the original tests at the assessed revision with '+ ' '.join(command)+'.',
                    expected='The selected suite runs at least one test and reports zero failures, errors or skips.')
        node = verification_strength.node_supported(model.get('preflight') or {})
        if (model.get('local_check') or scope or node) and coverage['gates'][3]['required'] and (
                not view.get('request_workflow') or request_workflow.approved(meta,state)):
            evidence = self.measurement(meta['id'],view)
            if verification_strength.available(self,meta,state,evidence):
                coverage['strength_check'] = dict(
                    scope_digest=scope['scope_digest'],previous=scope['binding']['previous'],
                    path=scope['binding']['path'],command=scope['offer']['command'],
                    tests=scope['offer']['test_files'],patch_sha256=scope['offer']['patch_sha256'],
                    tarballs=scope['offer'].get('tarballs'), runner=scope.get('runner','python')
                ) if scope else {}
        if coverage['gates'][2]['required'] and model.get('engineering_sha256'):
            coverage['boundary_available'] = request_workflow.approved(meta,state)
        if (coverage['gates'][3]['required'] and 'G3' in coverage['open'] and ('strength_check' not in coverage or result)
                and request_workflow.approved(meta,state) and model.get('decision_dashboard')):
            model['decision_dashboard']['tasks'].append(dict(
                id='G3-PREP',title='Prepare a restored-defect comparison',status='Blocked',action=None,files=[],
                why=result['summary'] if result else 'G3 needs the same tests to pass here and reject one earlier defect.',
                acceptance='The assessed revision passes and the restored implementation fails a named assertion.',
                verify='Identify the earlier implementation, supported isolated test command and exact test selection.',
                blocker=('Select an earlier implementation with a known failing case or extend the test coverage.' if result else
                         'This case has no automatic comparison runner for its current source and test configuration.')))
        model = assurance.apply(model,coverage)
        consumer_verification.project(self,meta,state,model)
        return model

    def base_report(self, meta, state, *, g3_baseline=None):
        view = state['owner_view']
        if meta['request'] != state['request']:
            raise ValueError('The stored objective differs from the measured request.')
        if view.get('assessment_type') == 'application-health':
            return self.application_report(meta, state, g3_baseline=g3_baseline)
        result = view['result']
        report = deepcopy(view['measured'])
        native_answer = state['answers'][-1]['answer'] if state['answers'] else None
        answer = next((choice['id'] for choice in (view['question'] or {}).get('choices',[])
                       if choice['label'] == native_answer), native_answer)
        offer = view['offer']
        chosen = bool(offer and (not offer.get('question') or answer == 'strengthen'))
        question = None if answer else view['question']
        if view['mode']=='greenfield' and answer:
            report['problems'] = []
            report['indicators'][-1]['value'] = 'Design pending'
            report['plan'][0] = row('Verify the proposed workflow',answer)
            report['details']['developer'] = [row('Owner’s acceptance example',answer)]
        answer_label = answer
        if offer and answer:
            answer_label = offer['change_label'] if answer=='strengthen' else offer['keep_label']
        approval = None
        retry = bool(view.get('authorisation') and not result)
        if chosen and not result:
            approval = row('Retry isolated checks' if retry else offer['title'],offer['expected'])
            approval['path'] = offer['path']
            approval['scope'] = digest(offer)
            approval['checks'] = [row(label,shlex.join(argv)) for _,label,_,argv,_ in fixes.planned_checks(offer)]
            if offer.get('command'):
                approval['instruction'] = offer['command']
            report['plan'].insert(0,row('Test the proposed change in a copy',offer['title']))
        verification = None
        search_action = False
        comparison = None
        if result:
            comparison = dict(summary=result['summary'],checks=[dict(name=c['label'],baseline=c['baseline']['status'],
                candidate=c['candidate']['status']) for c in result['checks']])
            focused = result['checks'][0] if result['checks'] else None
            testing = next(x for x in report['indicators'] if x['label']=='Testing')
            if result.get('proposal_id') != fixes.PUBLIC_GUIDE:
                testing.update(value={'verified':'Checks passed','partial':'Mixed results','blocked':'Blocked','failed':'Checks failed'}.get(result['status'],'Unknown'),
                               detail='Baseline and isolated candidate compared.')
            if focused and focused['id']=='focused' and focused['candidate']['status']=='passed':
                report['problems'] = [p for p in report['problems'] if p['title']!='The starter test checks a placeholder']
            if result['status']=='partial':
                report['problems'].insert(0,dict(title='Wider checks remain incomplete',
                    consequence='The focused tests passed. The full inventory behaviour still needs verification.'))
            report['problems'] = report['problems'][:3]
            report['plan'].insert(0,row('Review the isolated comparison',result['summary']))
            for check in result['checks']:
                for side in ['baseline','candidate']:
                    observation = check[side]
                    report['details']['audit'].insert(0,row(f"{check['label']} · {side} · {observation['status']}",shlex.join(observation['command'])+'\n'+observation['output']))
            if result.get('patch'):
                report['details']['developer'].insert(0,{**row('Isolated change','Download the exact patch tested in the candidate.'),
                    'url':f"/api/health/{meta['id']}/patch"})
        report['details']['audit'][:0] = [row('Business objective',meta['request']),
            row('Decision record',requirements_md(state) if state.get('contract') else state['request']),
            row('Release decision','Human review pending. A local check grants no release authority.')]
        if view['mode']=='existing':
            project = self.project_for(meta)
            assessment = owner_assessment(view['measured'], offer, result)
            search = report.pop('search', None)
            report['assessment'] = assessment
            report['details']['architect'][:0] = [row(label, assessment[key]['title'] + '. ' + assessment[key]['detail'])
                for key, label in [('fitness','Fitness for purpose'), ('debt','Technical debt')]]
        if report.get('engineering_sha256'):
            evidence = self.measurement(meta['id'], view)
            binding = self.finding_links(state, evidence)
            health_readings.project_findings(report, evidence, binding)
            health_readings.finish(report,assessment,search,view.get('behaviour_result'),result)
            if view['mode'] == 'existing' and search:
                folder = self.store.path(meta['id'])
                additions = self.followup_evidence(folder, view)
                health_readings.followup_report(report, evidence, additions)
                report['evidence_actions'] = dict(recheck=bool(project),
                    import_receipts=bool(project) and execution_receipts.available(folder))
        if view['mode']=='existing':
            if not project or project['root'] not in self.trusted_tests:
                if verification or approval:
                    report['execution_limit'] = 'Execution requires an operator-trusted test source for this project.'
                verification = approval = None
        if view.get('authorisation'):
            report['details']['audit'].insert(0,row('Isolated execution approval',view['authorisation']['description']))
        if view.get('error'):
            report['details']['audit'].insert(0,row('Verification interrupted',view['error']))
        model = dict(**report,id=meta['id'],revision=digest(state),name=meta['name'],mode=view['mode'],objective=meta['request'],
                    scope=view['scope'],source_revision=view.get('source'),verification=verification,search_action=search_action and self.ai_advice_enabled,question=question,approval=approval,comparison=comparison,answer_label=answer_label,
                    status='Isolated comparison' if result else 'Decision needed' if question else 'Ready for approval' if approval else 'Analysis complete')
        if view['mode'] == 'existing' and report.get('engineering_sha256'):
            context = self.package_context(meta, view, evidence)
            guide = context.get('offer') if not offer else None
            if (guide and not result and context['runner'] and project and project['root'] in self.trusted_tests
                    and meta['id'] not in self.active_fixes):
                model['guide_approval'] = dict(title=guide['title'], scope=digest(guide), path=guide['path'],
                    names=guide['exports'], checks=[label for _,label,*_ in fixes.planned_checks(guide)])
            health_readings.decision_dashboard(model, evidence, view, context, guide, meta['id'] in self.active_fixes)
            self.local_projection(meta, state, model, evidence, g3_baseline=g3_baseline)
        return model

    def local_projection(self, meta, state, model, evidence, retained=None, *, g3_baseline=None):
        if evidence.get('local_limit'):
            model['details']['audit'].append(row('Local Python baseline unavailable',evidence['local_limit']))
        if evidence.get('local_plan'):
            folder = self.store.path(meta['id'])
            project = self.project_for(meta)
            trusted = bool(project and project['root'] in self.trusted_tests and project['root'].is_dir() and
                           project['root'] == project['root'].resolve() and
                           meta.get('format_version') == 'standalone-alpha/1')
            retained = retained or local_verification.retained(folder,state,evidence)
            if not retained and g3_baseline and g3_baseline['status']=='passed' and not evidence['local_plan']['media']:
                return
            local_verification.project(model, state, evidence, trusted,
                                       retained,
                                       in_progress=meta['id'] in self.active_local)

    def package_context(self, meta, view, evidence):
        """Read at most three measured blobs. Never import the assessed package."""
        project = self.project_for(meta)
        context = dict(purpose='', offer=None, runner=bool(shutil.which('git') and native_sandbox.available()))
        if not project or project['prefix'] or not set(fixes.PUBLIC_INPUTS) <= evidence['scope'].keys():
            return context
        folder = self.store.path(meta['id'])
        entry = json.loads((folder/'inputs/inventory.json').read_bytes())
        if (entry.get('root') != str(project['root']) or entry.get('commit') != view['source']
                or digest({k:v for k,v in entry.items() if k!='root'}) != view['measured']['search'].get('inventory')):
            return context
        names = [p for p in (*fixes.PUBLIC_INPUTS, 'pyproject.toml') if p in evidence['scope'] and p in entry['files']]
        raw = analysis.committed_text(project['root'], entry, names)
        if any(hashlib.sha256(raw.get(p,b'')).hexdigest() != evidence['scope'][p] for p in names):
            return context
        try:
            files = {p: b.decode() for p,b in raw.items()}
            manifest = tomllib.loads(files.get('pyproject.toml',''))
            purpose = manifest.get('project', {}).get('description')
            context['purpose'] = purpose[:320] if isinstance(purpose, str) else ''
        except (UnicodeError, tomllib.TOMLDecodeError, AttributeError):
            return context
        context['offer'] = fixes.public_guide_offer(files, meta['request'])
        return context

    def native_evidence(self, folder, view):
        pin = view.get('native_receipt')
        if not pin:
            return None
        if not re.fullmatch(r'[a-f0-9]{64}', pin):
            raise ValueError('Invalid native receipt identifier.')
        result = json.loads((folder/'inputs'/('native-'+pin+'.json')).read_bytes())
        permission = view['native_permission']
        if (digest(result) != pin or result['revision'] != view['source']
                or result['scope_digest'] != permission['scope_digest']
                or result['case_id'] != folder.name or result['measurement_digest'] != view['measured']['engineering_sha256']):
            raise ValueError('The native evidence differs from its authorised case.')
        return result

    @staticmethod
    def validate_interpretation(folder, case_id, objective, evidence, native, record):
        from .historical_binding import binding
        bound = binding(case_id, objective, evidence, native)
        if any(record.get(k) != v for k,v in bound.items()):
            raise ValueError('The interpretation is bound to different engineering evidence.')
        for key in ('initial_facts_digest','tool_contracts_digest','adapter_sha256'):
            if not re.fullmatch(r'[0-9a-f]{64}', record.get(key,'') or ''):
                raise ValueError('Invalid interpretation input binding.')
            bound[key] = record[key]
        if record.get('input_digest') != digest(bound):
            raise ValueError('Interpretation inputs differ from their recorded digest.')
        if record['status'] not in ('accepted','unavailable','rejected') or (
                (record['status']=='accepted') != isinstance(record['recommendation'],dict)):
            raise ValueError('Invalid interpretation status.')
        reviewed = {}
        for call in record['calls']:
            path = folder/call['path']
            if (not re.fullmatch(r'health-reasoning-[a-z0-9_]+/[a-z0-9-]+/call-[a-f0-9]+[.]json',call['path']) or
                    not path.is_relative_to(folder) or path != path.resolve() or not path.is_file() or
                    hashlib.sha256(path.read_bytes()).hexdigest() != call['sha256']):
                raise ValueError('An interpretation exchange differs from its archived receipt.')
            exchange = json.loads(path.read_bytes())
            if (exchange['model'] != call['model'] or digest(exchange['input']) != call['input_digest'] or
                    call['stage'] != path.parent.name):
                raise ValueError('An interpretation exchange has different inputs or attribution.')
            if call['stage'].startswith('grounding-') and exchange['output'].get('supported') is True:
                reviewed[call['sha256']] = exchange['input']
        for advice in record.get('verified_supplements',[]):
            proof = reviewed.get(advice['review_sha256'],{})
            if (proof.get('field') != advice['field'] or proof.get('claim') != {k:advice[k] for k in ('text','refs')}
                    or proof.get('cited_sources') != {ref:record['facts'][ref] for ref in advice['refs']}):
                raise ValueError('Optional advice differs from its reviewed field or evidence.')
        for item in record['investigations']:
            result = {k:item[k] for k in ('status','summary','values')}
            if item['input_digest'] != record['input_digest'] or digest(result) != item['result_digest']:
                raise ValueError('An investigation differs from its bound result.')

    def retained_interpretation(self, folder, state, evidence, native):
        pin = state['owner_view'].get('interpretation_receipt')
        if not pin:
            return None
        if not re.fullmatch('[a-f0-9]{64}',pin):
            raise ValueError('Invalid interpretation identifier.')
        record = json.loads((folder/'inputs'/('interpretation-'+pin+'.json')).read_bytes())
        if digest(record) != pin:
            raise ValueError('The recorded interpretation has changed.')
        self.validate_interpretation(folder, folder.name, state['request'], evidence, native, record)
        return record

    def advice_receipt(self, folder, state, evidence, native):
        try:
            return self.retained_interpretation(folder,state,evidence,native), None
        except (OSError,ValueError,TypeError,KeyError) as exc:
            return None, 'Optional advice receipt could not be verified. ' + str(exc)

    def application_report(self, meta, state, *, g3_baseline=None):
        from . import application_health
        view = state['owner_view']
        folder = self.store.path(meta['id'])
        evidence = self.measurement(meta['id'], view)
        result = self.native_evidence(folder, view)
        local = local_verification.retained(folder, state, evidence)
        plan = evidence['preflight']
        project = self.project_for(meta)
        trusted = bool(project and project['root'] in self.trusted_tests)
        original = local['native'] if local else engineering_agent.original_native(folder,state)
        if g3_baseline and (not original or g3_baseline['status']=='failed'):
            original = g3_baseline
        python_evidence = {'native':original} if original and (local or g3_baseline) else None
        projection = application_health.project(evidence, evidence['coverage'], local_verification.health_native(evidence,result,python_evidence),
                    integrated=bool(view.get('agent_workflow')),
                    original_suite=original)
        interpretation, advice_error = self.advice_receipt(folder,state,evidence,result)
        policy = row('Controlled pilot eligible' if projection['pilot_eligible'] else 'Controlled pilot criteria unmet',
                     projection['rationale'])
        projection['priorities'] = projection['engineering_actions']
        diagram = projection['architecture']
        conns = evidence['structure']['edges']
        audit = [row('Assessed commit', view['source']), row('Case measurement', digest(evidence))]
        audit.extend(row(r['tool'], f"{r['status']} · {r.get('version') or 'version unavailable'} · exit {r.get('exit_status')}")
                     for r in evidence['receipts'])
        if view.get('native_permission'):
            audit.append(row('Native execution permission', view['native_permission']['description']))
        if result:
            audit.append(row('Product native receipt', view['native_receipt']))
        audit.extend([row('Base health policy',policy['title']+'. '+policy['detail']),
                      row('Pilot criteria implementation',projection['policy_sha256']),
                      row('Numeric score','No existing numeric scoring profile applies to this application-health case.')])
        developer = list(projection['checks'])
        developer.extend(row(check['name']+' · '+check['status'],check.get('summary','')) for check in (result or {}).get('checks',[]))
        developer.extend(projection['strengths']+projection['limitations'])
        audit.append(row('Unattended AI recommendations','HOLD. Optional advice is separate from the engineering decision.'))
        if advice_error:
            audit.append(row('Optional advice unavailable',advice_error))
        if interpretation:
            audit.append(row('Local interpretation', interpretation['status']+' · '+view['interpretation_receipt']))
            if interpretation.get('reason'):
                audit.append(row('Reason for withholding advice',interpretation['reason']))
            audit.extend(row('Review disagreement · '+item['field'],item['reason'])
                         for item in interpretation.get('objections',[]))
            audit.extend(row(c['stage'],c['sha256']) for c in interpretation['calls'])
            audit.extend(row(t['tool'],t['initiator']+' requested · '+t['status']+' · '+t['result_digest'])
                         for t in interpretation['investigations'])
            discovery = next((t for t in interpretation['investigations'] if t['tool']=='discover_native'),None)
            if discovery and discovery['status']=='completed':
                observed = discovery['values']
                commands = ', '.join(' '.join(c['command']) + ' (' + c['status'] + ')'
                                     for c in observed['commands'] if c['command'])
                developer.append(row('Follow-up native discovery',
                    f"{observed['selected']} selected file candidates and {observed['fixtures']} fixture candidates. "
                    + commands + '. ' + discovery['summary']))
        for finding in evidence['findings']:
            developer.append(row(finding['title'], f"{finding['path']}:{finding.get('line') or 1}. {finding.get('consequence', '')}"))
        details = dict(audit=audit, architect=[row(f'{a} → {b}', f'{a}:{line}') for a,b,line in conns], developer=developer)
        grouped = {}
        osv = next((r for r in evidence['receipts'] if r['tool'] == 'OSV-Scanner'), {})
        for item in osv.get('configuration', {}).get('coverage', []):
            if item.get('kind') != 'artifact' and item.get('project') != 'upstream build lock':
                continue
            subject = (f"{item['asset']} {item['asset_version']}" if item.get('asset')
                       else item['path'])
            audit.append(row('Dependency audit · '+subject, ' '.join(filter(None, (
                item['status'].capitalize()+'.',
                f"{item['packages_scanned']} recorded identities." if item.get('packages_scanned') is not None else '',
                item.get('basis') or item.get('classification_basis'))))))
        for match in osv.get('observations', []):
            key = match['path'], match['package'], match['version'], match['project'], match['dependency_group']
            grouped.setdefault(key, []).append(row(match['id'], match.get('severity') or 'Severity unavailable'))
        packages = []
        upgrade_reviews = view.get('dependency_upgrades',{})
        # Older batches indexed receipts by the phase-bound approval digest.
        queued_reviews = {dependency_upgrade.package_scope_digest(item['permission']['scope']):item
                          for item in upgrade_reviews.values() if item.get('receipt')}
        for (path,name,version,project_role,scope),rows in sorted(grouped.items()):
            package = dict(title=f'{name} {version}',detail=f'{project_role} · {scope} · {path}',project=project_role,
                           dependency_group=scope,advisories=rows)
            if meta.get('format_version')=='standalone-alpha/1' and project:
                offered = dependency_upgrade.offer(meta['id'],view['source'],digest(evidence),package,path,name,version,rows,osv)
                if offered and str(Path(path).with_name('pyproject.toml')) in evidence['scope']:
                    package['upgrade_review'] = offered
                    key = offered['scope_digest']
                    prior = upgrade_reviews.get(key) or queued_reviews.get(key)
                    if prior and prior.get('receipt'):
                        recorded = dependency_upgrade.retained(folder,prior)['result']
                        offered['result'] = {key:recorded.get(key) for key in
                                             ('status','summary','candidate','registry','checked','project_python')}
                        offered['receipt'] = prior['receipt']
                        audit.insert(2,row('Dependency upgrade · '+package['title'],
                                           recorded['summary']+' Receipt SHA-256 '+prior['receipt']))
            packages.append(package)
        model = dict(id=meta['id'], name=meta['name'], revision=digest(state), source_revision=view['source'],
                    mode='existing', objective=meta['request'], scope=view['scope'], status=projection['recommendation'],
                    project_context='Completed software-health assessment', assessment_type='application-health',
                    health=projection, details=details, dependency_details=packages, architecture=diagram, plan=projection['priorities'],
                    preflight=plan, native_summary=(dict(status=result['status'], summary=result['summary'],
                        checks=[{k:c.get(k) for k in ('id','name','status','summary','exit_code','command')} for c in result['checks']])
                        if result else None),
                    stats=[dict(s,label='Test paths') if s['label']=='Test files' else s for s in view['measured']['stats']],
                    source_origin=evidence.get('origin'), eligibility=policy,
                    evidence_actions=dict(import_receipts=bool(project and execution_receipts.available(folder))),
                    assessment_status='complete', decision_authority='engineering criteria',
                    advice_enabled=self.ai_advice_enabled, unattended_ai='hold',
                    optional_advice=[],
                    advice_status='unverified' if advice_error else interpretation['status'] if interpretation else 'not requested',
                    engineering_sha256=digest(evidence), authorised=bool(view.get('native_permission')),
                    native_available=bool(trusted and plan['available'] and not view.get('native_receipt')),
                    execution_limit=None if trusted else 'Execution requires an operator-trusted test source for this project.',
                    question=None, comparison=None, approval=None, verification=None, search_action=False)
        health_readings.decision_dashboard(model, evidence, view, {}, None, False)
        self.local_projection(meta, state, model, evidence, local, g3_baseline=g3_baseline)
        setup = evidence.get('python_setup') or self.saved_python_setup(meta, state, evidence)
        review_guidance.apply(model, setup, osv.get('configuration', {}).get('coverage', []))
        if meta.get('format_version') == 'standalone-alpha/1':
            if view.get('request_workflow') and meta.get('purpose')=='adopt':
                task_verification.project_pilot(self,meta,state,model,evidence,setup)
            task_verification.project(self,meta,state,model,evidence)
        dependency_scope = self.dependency_scope(view, evidence)
        if dependency_scope:
            model['dependency_scope'] = dependency_scope
            model['details']['audit'].append(row('Python dependency scope receipt',digest(dependency_scope)))
        elif ('uv.lock' in evidence['scope'] and 'pyproject.toml' in evidence['scope']
              and meta.get('format_version') == 'standalone-alpha/1' and 'committed source' in view['scope']
              and project and str(project['root']) == view['measured']['search'].get('root')):
            model['dependency_scope_available'] = True
        return model

    def saved_python_setup(self, meta, state, evidence):
        """Older cases can display an additional reading of the same measured manifest."""
        name = 'pyproject.toml'
        if name not in evidence['scope']:
            return None
        try:
            files = self.measured_git_files(meta,state,evidence,[name])
            return review_guidance.python_setup(files[name], evidence['scope'])
        except (OSError, ValueError, KeyError):
            return None

    def measured_git_files(self, meta, state, evidence, names):
        root = self.review_source(meta,state)
        if not (root/'.git').is_dir() or (root/'.git').is_symlink():
            raise ValueError('The original standalone Git checkout is unavailable.')
        view = state['owner_view']
        folder = self.store.path(meta['id'])
        entry = json.loads(analysis.sources.local_bytes(folder,'inputs/inventory.json',2_000_000) or b'{}')
        if (entry.pop('root',None) != str(root) or entry.get('commit') != view['source'] or
                digest(entry) != view['measured']['search']['inventory']):
            raise ValueError('The recorded source inventory could not be verified.')
        raw = analysis.committed_text(root,entry,names)
        if any(name not in raw or hashlib.sha256(raw[name]).hexdigest() != evidence['scope'][name] for name in names):
            raise ValueError('The input files differ from the pinned assessment.')
        return {name: raw[name].decode() for name in names}

    @staticmethod
    def dependency_scope(view,evidence):
        result = view.get('dependency_scope')
        if result and (result['source_revision'] != view['source'] or
                       result['measurement_sha256'] != digest(evidence)):
            raise ValueError('The recorded dependency scope differs from this assessment.')
        return result

    def run_native(self, folder, meta, state, data):
        from . import native_verification
        project = self.project_for(meta)
        if not project or project['root'] not in self.trusted_tests:
            raise ValueError('Native execution requires an operator-trusted project root.')
        view = state['owner_view']
        evidence = self.measurement(meta['id'], view)
        plan = evidence['preflight']
        if (set(data) != {'revision','scope_digest','approved'} or data['approved'] is not True
                or data['scope_digest'] != plan['scope_digest'] or not plan['available']):
            raise ValueError('Approve the preflight for this source revision and exact lock.')
        if view.get('native_receipt'):
            return self.project(meta, state)
        entry = pinned_inventory(project, folder, view['measured']['search'])
        files, _ = analysis.read_scope(project['root'], entry, project['prefix'], meta['request'])
        if digest(fixes._pins(files)) != digest(evidence['scope']):
            raise ValueError('The pinned assessment inputs changed after preflight.')
        permission = dict(case_id=meta['id'], revision=view['source'], measurement_digest=digest(evidence),
                          scope_digest=plan['scope_digest'], lock_sha256=plan['lock_sha256'],
                          description='Owner authorised the displayed registry, locked inputs, commands and isolated workspace for this revision.')
        if view.get('native_permission') != permission:
            state = append_state(folder/'journal', state, 'authorise-health-verification', native_permission=permission)
        self.store.event(meta['id'], 'native', 'Scoped health verification started.')
        try:
            result = native_verification.execute(project['root'], entry, files, plan['scope_digest'], project['prefix'])
        except (OSError, ValueError, RuntimeError, TimeoutError) as exc:
            result = dict(status='blocked', scope_digest=plan['scope_digest'], revision=view['source'],
                          checks=[], limitations=[str(exc)], summary='Verification stopped. ' + str(exc))
        if result.get('scope_digest') != plan['scope_digest'] or result.get('revision') != view['source']:
            raise ValueError('Execution receipt differs from the authorised plan.')
        result.update(case_id=meta['id'], measurement_digest=digest(evidence))
        pin = digest(result)
        atomic(folder/'inputs'/('native-'+pin+'.json'), result)
        state = append_state(folder/'journal', state, 'health-verification-result', native_receipt=pin, interpretation_receipt=None)
        self.store.event(meta['id'], 'native', result['summary'], outcome=result['status'])
        return self.get(meta['id'])

    def action(self, ident, action, data):
        with self.guard:
            meta = self.store.get(ident)
            if meta.get('format_version') != 'standalone-alpha/1':
                raise ValueError('Historical cases are read-only. Start a new assessment to authorise work.')
            folder = self.store.path(ident)
            directory = folder / 'journal'
            state = latest(directory)
            if not meta.get('owner_experience') or data.get('revision') != digest(state):
                raise ValueError('This assessment changed. Refresh it before continuing.')
            view = state['owner_view']
            if action == 'follow-commits':
                if set(data)!={'revision','enabled'} or type(data['enabled']) is not bool:
                    raise ValueError('Choose whether to follow local commits.')
                return self.commits.toggle(meta,state,data['enabled'])
            if action == 'start-design-review':
                if set(data)!={'revision'} or view.get('request_workflow') or ident in self.active_work or ident in self.active_agents:
                    raise ValueError('Start design review when no prior work is running.')
                append_state(directory,state,'start-request-workflow',request_workflow=True)
                return self.get(ident)
            if action == 'approve-design':
                return request_workflow.approve(self,meta,folder,state,data)
            if action == 'amend-request':
                if set(data)!={'revision','objective'}:
                    raise ValueError('Provide the revised business request.')
                updated=dict(project=meta['project'],objective=data['objective'],purpose=meta.get('purpose'),
                             request_workflow=True)
                if view['mode']=='existing':
                    self.review_source(meta,state)
                else:
                    raw=analysis.sources.local_bytes(folder,'inputs/scenarios.csv',32000)
                    if raw:
                        updated.update(supplied_data=raw.decode(),supplied_data_format='scenario-csv')
                return self.create(updated,previous_case=ident)
            if (view.get('request_workflow') and action in request_workflow.DEVELOPER_ACTIONS and
                    not request_workflow.approved(meta,state)):
                raise ValueError('The architect must approve this request before Developer work can run.')
            if action == 'record-task-decision':
                return request_workflow.record_task_decision(self,meta,folder,state,data)
            if action in ('consumer-evidence','consumer-outcome'):
                return consumer_verification.action(self,meta,folder,state,action,data)
            if action == 'assurance-decision':
                return self.assurance_action(meta, folder, state, data)
            if action in ('prepare-g3','run-g3'):
                return self.g3_action(meta,folder,state,action,data)
            if action=='save-python-acceptance':
                if set(data)!={'revision','source'} or ident in self.active_work:
                    raise ValueError('Provide the exact acceptance test when no batch is running.')
                pilot = self.project(meta,state).get('python_acceptance')
                if not pilot or pilot.get('blocker'):
                    raise ValueError('The offline Python acceptance runner is unavailable for this case.')
                source = task_verification.validate_pilot(data['source'])
                if source!=view.get('python_acceptance'):
                    append_state(directory,state,'save-python-acceptance',python_acceptance=source,python_acceptance_draft=None)
                return self.get(ident)
            if action == 'queue-work' and (view.get('request_workflow') or view['assessment_type'] == 'application-health'):
                return work_queue.approve(self,meta,folder,state,data)
            if ident in self.active_work and action in ('run-task','check-dependency-upgrade'):
                queued = view.get('work_batches',[{}])[0].get('jobs',[])
                if any(job['status'] in work_queue.ACTIVE and (
                        action=='run-task' and job['kind']=='task' and job['permission']['scope']['task']==data.get('task') or
                        action=='check-dependency-upgrade' and job['kind']=='dependency-screen' and
                        job['permission']['scope_digest']==data.get('scope_digest')) for job in queued):
                    raise ValueError('This check is already queued or running.')
            if action == 'rescan':
                if set(data) != {'revision'}:
                    raise ValueError('Start a new assessment using the saved objective and current local commit.')
                self.review_source(meta, state)
                if self.source_state(ident)['status'] == 'unavailable':
                    raise ValueError('The original standalone Git checkout is unavailable.')
                return self.create(dict(project=meta['project'], objective=state['request'],
                                        purpose=meta.get('purpose'), assessment_type=view['assessment_type'],
                                        request_workflow=bool(view.get('request_workflow'))),
                                   previous_case=ident)
            if action == 'map-dependency-scope' and view['assessment_type'] == 'application-health':
                if set(data) != {'revision'}:
                    raise ValueError('This action uses the assessed manifest and lock.')
                evidence = self.measurement(ident,view)
                if self.dependency_scope(view,evidence):
                    return self.get(ident)
                inputs = ['pyproject.toml','uv.lock']
                if not all(name in evidence['scope'] for name in inputs):
                    raise ValueError('Both Python dependency files must be in the assessed source.')
                files = self.measured_git_files(meta,state,evidence,inputs)
                result = review_guidance.uv_scope(files[inputs[0]],files[inputs[1]])
                result.update(source_revision=view['source'], measurement_sha256=digest(evidence),
                              inputs={name:evidence['scope'][name] for name in inputs})
                append_state(directory,state,'map-python-dependency-scope',dependency_scope=result)
                return self.get(ident)
            if action == 'check-dependency-upgrade' and view['assessment_type'] == 'application-health':
                if set(data)!={'revision','approved','scope_digest'} or data['approved'] is not True:
                    raise ValueError('Approve the selected package metadata lookup and candidate scan.')
                selected = next((pkg['upgrade_review'] for pkg in self.project(meta,state).get('dependency_details',[])
                                 if pkg.get('upgrade_review',{}).get('scope_digest')==data['scope_digest']),None)
                if not selected:
                    raise ValueError('The approved package review is unavailable.')
                scope = selected['scope']
                evidence = self.measurement(ident,view)
                path = str(Path(scope['path']).with_name('pyproject.toml'))
                manifest = self.measured_git_files(meta,state,evidence,[path])[path]
                permission = dict(scope=scope,scope_digest=data['scope_digest'],approved_revision=data['revision'])
                key = selected['scope_digest']
                reviews = dict(view.get('dependency_upgrades',{}))
                reviews[key] = dict(permission=permission)
                state = append_state(directory,state,'authorise-dependency-upgrade-review',dependency_upgrades=reviews)
                pin = dependency_upgrade.run(folder,permission,manifest)
                completed = {**reviews,key:dict(permission=permission,receipt=pin)}
                append_state(directory,state,'record-dependency-upgrade-review',dependency_upgrades=completed)
                return self.get(ident)
            if action == 'run-local':
                project = self.project_for(meta)
                if not project or project['root'] not in self.trusted_tests:
                    raise ValueError('Local execution requires an operator-trusted project root.')
                evidence = self.measurement(ident, view)
                if not evidence.get('local_plan') or view.get('local_receipt'):
                    raise ValueError('There is no pending local verification plan.')
                binding = local_verification.binding(ident, state, evidence)
                if (set(data) != {'revision','scope_digest','approved'} or data['approved'] is not True
                        or data['scope_digest'] != digest(binding)):
                    raise ValueError('Approve this exact source, test command and fixture scope.')
                entry = pinned_inventory(project, folder, view['measured']['search'])
                permission = dict(binding=binding, scope_digest=digest(binding), approved_revision=data['revision'])
                self.active_local.add(ident)
                try:
                    state = append_state(directory,state,'authorise-local-verification',local_permission=permission)
                    pin = local_verification.execute(folder,project,entry,state,evidence,permission)
                    append_state(directory,state,'local-verification-result',local_receipt=pin)
                finally:
                    self.active_local.discard(ident)
                return self.get(ident)
            if action == 'run-native' and view.get('assessment_type') == 'application-health':
                return self.run_native(folder, meta, state, data)
            if action == 'run-task' and view.get('assessment_type') == 'application-health':
                if (set(data) != {'revision','task','scope_digest','approved','with_codex'} or
                        data['approved'] is not True or type(data['with_codex']) is not bool):
                    raise ValueError('Approve the exact task scope before running it.')
                task = next((item for item in self.project(meta,state)['decision_dashboard']['tasks']
                             if item['id']==data['task']),{})
                offered = task.get('run_scope')
                if not offered or offered['scope_digest']!=data['scope_digest'] or data['with_codex'] and not offered['codex']:
                    raise ValueError('The approved task scope or Codex permission is unavailable.')
                project = self.project_for(meta)
                entry = pinned_inventory(project,folder,view['measured']['search'])
                permission = dict(scope=offered['scope'],scope_digest=offered['scope_digest'],
                                  with_codex=data['with_codex'],approved_revision=data['revision'])
                runs = dict(view.get('task_verification', {}))
                runs[task['id']] = dict(permission=permission)
                state = append_state(directory,state,'authorise-task-verification',task_verification=runs)
                pin = task_verification.execute(self,folder,project,entry,permission)
                completed = {**runs,task['id']:dict(permission=permission,receipt=pin)}
                append_state(directory,state,'record-task-verification',task_verification=completed)
                return self.get(ident)
            if action=='approve' and view.get('agent_receipt') and 'scope' in data and not view.get('agent_comparison'):
                from . import agent_patch
                report=engineering_agent.retained(folder,state)
                offer=report.get('offer')
                if offer and offer['scope_digest']==data['scope']:
                    if set(data)!={'revision','scope','approved'} or data['approved'] is not True:
                        raise ValueError('Explicit approval of this exact patch is required.')
                    project=self.project_for(meta)
                    if not project or project['root'] not in (self.trusted_tests or set()):
                        raise ValueError('The source is no longer trusted for offline execution.')
                    pinned_inventory(project,folder,view['measured']['search'])
                    scope=engineering_agent.binding(ident,state)
                    state=append_state(directory,state,'authorise-isolated-agent-fix',
                        agent_fix_permission=dict(case=ident,source=view['source'],scope=data['scope'],patch_sha256=offer['patch_sha256']))
                    checked=agent_patch.execute(folder,folder/'agent-source',offer,scope)
                    append_state(directory,state,'isolated-agent-comparison',agent_comparison=checked)
                    return self.get(ident)
            dashboard = self.project(meta,state)
            if (action == 'answer' and dashboard.get('can_record_example') and
                    set(data) == {'revision','answer','decision_kind'} and data['decision_kind'] == 'pilot-example'):
                example = data['answer']
                if not isinstance(example,str) or not 8 <= len(example.strip()) <= 800:
                    raise ValueError('Describe a representative input and expected outcome in 8 to 800 characters.')
                append_state(directory,state,'owner-pilot-example',pilot_example=example.strip())
            elif action == 'answer' and dashboard['question'] and 'decision_kind' not in data:
                answer = data.get('answer')
                choices = {r['id']:r['label'] for r in dashboard['question']['choices']}
                if choices:
                    if not isinstance(answer,str) or answer not in choices:
                        raise ValueError('Select one of the offered decisions.')
                    label = choices[answer]
                else:
                    if not isinstance(answer,str) or not 8 <= len(answer.strip()) <= 800:
                        raise ValueError('Describe one observable outcome in 8 to 800 characters.')
                    label = answer = answer.strip()
                # The native revision invalidates dependent decisions and never confers execution authority.
                state = revise(directory,'answer',digest(state),answer=label)
                submit_contract(directory,state,None,label)
            elif (action == 'recheck' and dashboard.get('evidence_actions', {}).get('recheck')
                  and set(data) == {'revision', 'recheck'} and data['recheck'] is True):
                project = self.project_for(meta)
                entry = pinned_inventory(project, folder, view['measured']['search'])
                baseline = self.measurement(ident, view)
                if (entry.get('commit') or entry.get('snapshot')) != view['source'] or baseline['revision'] != view['source']:
                    raise ValueError('The stored revision differs from the admitted source.')
                files, coverage = analysis.read_scope(project['root'], entry, project['prefix'], meta['request'])
                pins = fixes._pins(files)
                if any(pins.get(k) != v for k, v in baseline['scope'].items() if k in pins):
                    raise ValueError('A rechecked file differs from the original source measurement.')
                receipts, dependencies = checks.dependency_files(files, view['source'])
                guides = documentation.measure(files, project['root'], entry, view['source'])
                implementation = {part.__name__: hashlib.sha256(Path(part.__file__).read_bytes()).hexdigest()
                                  for part in (analysis, analysis.sources, checks, checks.offline_osv, documentation)}
                updated = dict(**execution_receipts.binding(ident, view), inventory=digest(entry),
                    implementation_sha256=implementation, scope=pins, coverage=coverage,
                    dependencies=dependencies, documentation=guides, receipts=receipts)
                append_state(directory, state, 'product-evidence-recheck', product_recheck=updated)
            elif (action == 'import-receipts' and dashboard.get('evidence_actions', {}).get('import_receipts')
                  and set(data) == {'revision', 'import'} and data['import'] is True):
                pin = execution_receipts.import_staged(folder, execution_receipts.binding(ident, view))
                if pin != view.get('independent_receipt'):
                    append_state(directory, state, 'import-independent-execution', independent_receipt=pin)
            elif action == 'approve' and (dashboard['approval'] or dashboard.get('guide_approval')) and data.get('approved') is True:
                project = self.project_for(meta)
                if not project:
                    raise ValueError('The project is no longer authorised on this server.')
                admitted = json.loads((folder/'inputs/inventory.json').read_bytes())
                if admitted['root'] != str(project['root']):
                    raise ValueError('The authorised project path changed. Start a new analysis.')
                entry = analysis.inventory(project['root'])
                if view['source'] != (entry.get('commit') or entry.get('snapshot')):
                    raise ValueError('The source has changed. Start a new analysis before approving a fix.')
                if dashboard.get('guide_approval'):
                    if (set(data) != {'revision','approved','scope'} or data['scope'] != dashboard['guide_approval']['scope']
                            or digest(entry) != view['measured']['search']['inventory']):
                        raise ValueError('Review the pinned README change before approving it.')
                    evidence = self.measurement(ident, view)
                    files = {p:b.decode() for p,b in analysis.committed_text(project['root'],entry,fixes.PUBLIC_INPUTS).items()}
                    if fixes._pins(files) != {p:evidence['scope'][p] for p in fixes.PUBLIC_INPUTS}:
                        raise ValueError('The documentation inputs differ from the measured source.')
                    selected_offer = fixes.public_guide_offer(files, meta['request'])
                    if not selected_offer or digest(selected_offer) != data['scope']:
                        raise ValueError('The public interface changed. Review the updated proposal.')
                else:
                    files, coverage = analysis.read_scope(project['root'],entry,project['prefix'],meta['request'])
                    if set(data) != {'revision','approved','scope'} or data['scope'] != dashboard['approval']['scope']:
                        raise ValueError('Approve the displayed change and its exact scope.')
                    selected_offer = eligible_offer(files, meta['request'], coverage)
                if not selected_offer or (not dashboard.get('guide_approval') and selected_offer != view['offer']):
                    raise ValueError('The proposed edit differs from the measured source.')
                permission = dict(description='The local session authorised isolated preparation and testing of '+selected_offer['path']+'.',
                                  source=view['source'],offer=digest(selected_offer),revision=data['revision'])
                self.active_fixes.add(ident)
                try:
                    state = append_state(directory,state,'authorise-isolated-fix',authorisation=permission)
                    checked = fixes.verify(folder,files,selected_offer,source_revision=view['source'])
                    patch = folder/checked['patch']
                    append_state(directory,state,'isolated-comparison',result=checked,
                                 patch_sha256=hashlib.sha256(patch.read_bytes()).hexdigest(),error=None)
                except Exception as error:
                    append_state(directory,state,'isolated-verification-interrupted',error=str(error))
                    raise ValueError('Verification was interrupted. Refresh to see the retained approval and retry.') from error
                finally:
                    self.active_fixes.discard(ident)
            else:
                raise ValueError('This action is unavailable. Approve the displayed change explicitly before running checks.')
            return self.get(ident)

    def assurance_action(self, meta, folder, state, data):
        ident = meta['id']
        view = state['owner_view']
        if any(ident in active for active in (self.active_work,self.active_agents,self.active_local,self.active_fixes)):
            raise ValueError('Wait for the current work before changing the assurance decision.')
        coverage = self.project(meta,state)['assurance']
        gate = next((row for row in coverage['gates'] if row['id']==data.get('gate') and row['required']),None)
        if not gate:
            raise ValueError('Select a required gate in this assessment.')
        op = data.get('operation')
        payload = set(data)-{'revision','gate','operation'}
        scope = request_workflow.binding(meta,state)
        if gate['id']=='G0' and op in ('criterion','clear-criterion'):
            if op=='criterion' and payload=={'check','expected'}:
                criterion = {k:assurance.text(data[k], label) for k,label in
                             (('check','the scenario or check'),('expected','an observable expected result'))}
            elif op=='clear-criterion' and not payload and view.get('pilot_criterion'):
                criterion = None
            else:
                raise ValueError('Provide a scenario and an observable expected result.')
            if criterion != view.get('pilot_criterion'):
                append_state(folder/'journal',state,'assurance-'+op,pilot_criterion=criterion,design_approval=None)
        elif gate['id']=='G2' and op in ('check-boundary','clear-boundary') and not payload:
            if op=='check-boundary' and not request_workflow.approved(meta,state):
                raise ValueError('Architect sign-off is required before qualifying an implementation constraint.')
            boundary = assurance.boundary_check(self.measurement(ident,view),scope) if op=='check-boundary' else None
            append_state(folder/'journal',state,'assurance-'+op,assurance_boundary=boundary)
        elif gate['id']=='G3' and op=='clear-comparison' and not payload and view.get('g3_scope'):
            append_state(folder/'journal',state,'assurance-'+op,g3_scope=None,g3_permission=None,g3_result=None)
        elif op in ('review-operator-evidence','undo-operator-review') and gate['id'] in assurance.OPERATOR_CHECKS and not payload:
            checks = coverage['operator_offers'].get(gate['id'])
            if not checks:
                raise ValueError('Import the matching deployment or operational receipts and complete Architect review first.')
            reviews = dict(view.get('assurance_reviews',{}))
            if op=='undo-operator-review':
                reviews.pop(gate['id'],None)
            else:
                statuses = {check['status'] for check in checks}
                status = 'passed' if statuses=={'passed'} else 'failed' if 'failed' in statuses else 'blocked'
                reviews[gate['id']] = dict(scope=scope,pin=view['independent_receipt'],status=status,
                    summary='Independent evidence reviewed · '+', '.join(check['name']+' '+check['status'] for check in checks)+'.',
                    reviewer=view['design_approval']['who'])
            append_state(folder/'journal',state,'assurance-'+op,assurance_reviews=reviews)
        elif op in ('request','approve','revoke'):
            fields = {'request':{'name','reason','safeguard','expires'},'approve':{'name'},'revoke':set()}
            if payload!=fields[op] or (op!='revoke' and gate['status']=='passed'):
                raise ValueError('Choose an open gate and supply the exception details.')
            exceptions = dict(view.get('assurance_exceptions',{}))
            exceptions[gate['id']] = assurance.exception_record(data,gate['exception'],scope,gate['id'])
            append_state(folder/'journal',state,'assurance-exception-'+op,assurance_exceptions=exceptions)
        else:
            raise ValueError('That action is unavailable for this gate.')
        return self.get(ident)

    def g3_action(self, meta, folder, state, action, data):
        ident = meta['id']
        view = state['owner_view']
        if not self.project(meta,state)['assurance']['gates'][3]['required']:
            raise ValueError('G3 is outside the selected decision scope.')
        if ident in self.active_work or ident in self.active_agents or ident in self.active_local:
            raise ValueError('Wait for the current check to finish.')
        evidence = self.measurement(ident,view)
        if not verification_strength.available(self,meta,state,evidence):
            raise ValueError('G3 requires a trusted Git checkout and a supported offline Python or built-in Node suite.')
        project = self.project_for(meta)
        entry = pinned_inventory(project,folder,view['measured']['search'])
        if action=='prepare-g3':
            if set(data) not in ({'revision'}, {'revision', 'previous', 'path'}) or view.get('g3_scope'):
                raise ValueError('Review the existing G3 scope.')
            scope = verification_strength.prepare(folder,project,entry,state,evidence,ident,
                                                  previous=data.get('previous'), path=data.get('path'))
            append_state(folder/'journal',state,'prepare-g3',g3_scope=scope)
        else:
            scope = view.get('g3_scope')
            if (set(data)!={'revision','scope_digest','approved'} or data['approved'] is not True or not scope or
                    data['scope_digest']!=scope['scope_digest']):
                raise ValueError('Approve the exact G3 patch and test suite first.')
            current = append_state(folder/'journal',state,'approve-g3',g3_permission=data)
            result = verification_strength.execute(folder,project,entry,current,evidence,ident,scope)
            append_state(folder/'journal',current,'record-g3',g3_result=result)
        return self.get(ident)

    def measurement(self, ident, view):
        evidence = json.loads((self.store.path(ident)/'inputs/engineering.json').read_bytes())
        if digest(evidence) != view['measured'].get('engineering_sha256'):
            raise ValueError('The engineering evidence differs from the measured revision.')
        return evidence

    @staticmethod
    def followup_evidence(folder, view):
        expected = execution_receipts.binding(folder.name, view)
        product = view.get('product_recheck')
        native = view.get('independent_receipt')
        if product:
            execution_receipts.check_binding(product, expected)
        return dict(product_recheck=product, product_recheck_digest=digest(product) if product else None,
                    independent_execution=execution_receipts.retained(folder, native, expected) if native else None,
                    independent_receipt_sha256=native)

    def independent_artifact(self, ident, pin):
        folder = self.store.path(ident)
        view = latest(folder/'journal')['owner_view']
        native = view.get('independent_receipt')
        if not native:
            raise ValueError('No independent receipt has been imported.')
        document = execution_receipts.retained(folder, native, execution_receipts.binding(ident, view))
        if pin == native:
            return execution_receipts.artifact(folder, {'sha256': pin}), 'receipt.json'
        for check in document['checks']:
            if check['sha256'] == pin:
                return execution_receipts.artifact(folder, check), check['artifact']
        raise ValueError('Unknown independent artifact.')

    @staticmethod
    def finding_links(state, evidence):
        view = state['owner_view']
        return health_readings.requirement_links(state['request'], evidence['structure'], view['measured']['search'],
            evidence['findings'], evidence['scope'], view.get('behaviour_result'), evidence['revision'])

    def engineering_evidence(self, ident):
        meta = self.store.get(ident)
        if not meta.get('owner_experience'):
            return self.original_evidence(ident)
        folder = self.store.path(ident)
        state = latest(folder/'journal')
        result = (self.original_evidence(ident) if state['owner_view']['mode']=='existing' else
                  dict(objective=state['request'],source=state['owner_view']['source']))
        measured = state['owner_view']['measured']
        if state['owner_view'].get('consumer_check'):
            result['consumer_verification_history'] = consumer_verification.history(folder)
        if meta.get('format_version')=='standalone-alpha/1':
            if 'assurance' not in result:
                result['assurance'] = self.project(meta,state)['assurance']
            view = state['owner_view']
            if view.get('g3_result'):
                result['g3_comparison'] = verification_strength.retained(folder,view['g3_result'],view.get('g3_scope'),view['source'])
                previous = result['g3_comparison'].get('previous')
                if previous:
                    result['g3_previous_comparison'] = verification_strength.retained(folder,previous,view.get('g3_scope'),view['source'])
                result['g3_permission'] = view['g3_permission']
        if state['owner_view']['mode'] == 'greenfield' and measured.get('scenario_plan'):
            plan = measured['scenario_plan']
            raw = analysis.sources.local_bytes(folder, 'inputs/scenarios.csv', 32000)
            if raw is None or hashlib.sha256(raw).hexdigest() != plan['source_sha256']:
                raise ValueError('The retained scenario CSV differs from the assessed input.')
            result.update(scenario_plan=plan, architecture=measured['architecture'],
                          scenario_csv=raw.decode('utf-8'), journal_digest=digest(state))
        if state['owner_view'].get('agent_workflow'):
            result.update(investigation=engineering_agent.retained(folder,state),
                          agent_permission=state['owner_view'].get('agent_consent'),
                          patch_permission=state['owner_view'].get('agent_fix_permission'),
                          agent_comparison=state['owner_view'].get('agent_comparison'),
                          progress=self.store.events(ident))
        if meta.get('purpose'):
            result.update(review_purpose=meta['purpose'], previous_case=meta.get('previous_case'),
                          assessment_build=meta.get('assessment_build'))
            result['assurance_history'] = [
                dict(action=event['action'], digest=event['digest'], at=event['state']['updated_at'])
                for event in receipts(folder/'journal') if event['action'].startswith(('assurance-','prepare-g3','approve-g3','record-g3'))]
        if state['owner_view'].get('dependency_scope'):
            scope = self.dependency_scope(state['owner_view'], self.measurement(ident,state['owner_view']))
            result.update(dependency_scope=scope, dependency_scope_sha256=digest(scope))
        if state['owner_view'].get('task_verification'):
            result['task_verification'] = {task:dict(sha256=pin,receipt=record)
                                           for task,(pin,record) in task_verification.retained(folder,state).items()}
            history = {}
            for event in receipts(folder/'journal'):
                if event['action'] in ('record-task-verification','record-work-result'):
                    for task,(pin,record) in task_verification.retained(folder,event['state']).items():
                        history.setdefault(pin,dict(task=task,sha256=pin,receipt=record))
            result['task_verification_history'] = list(history.values())
        if state['owner_view'].get('dependency_upgrades'):
            result['dependency_upgrades'] = {key:dict(sha256=item['receipt'],record=dependency_upgrade.retained(folder,item))
                                            for key,item in state['owner_view']['dependency_upgrades'].items() if item.get('receipt')}
        if state['owner_view'].get('work_batches'):
            result['work_queue'] = work_queue.audit(folder)
        if state['owner_view'].get('request_workflow'):
            design_reviews, task_reviews = [], {}
            for event in receipts(folder/'journal'):
                if event['action']=='approve-request-design':
                    design_reviews.append(event['state']['owner_view']['design_approval'])
                if event['action']=='record-task-decision':
                    for decision in event['state']['owner_view']['task_review_decisions'].values():
                        task_reviews.setdefault(digest(decision),decision)
            result.update(design_reviews=design_reviews,task_review_decisions=list(task_reviews.values()))
        return result

    def original_evidence(self, ident):
        meta = self.store.get(ident)
        if not meta.get('owner_experience'):
            return saved_health.evidence(self.store, meta, self.roots)
        state = latest(self.store.path(ident)/'journal')
        view = state['owner_view']
        evidence = self.measurement(ident, view)
        search = view['measured'].get('search', {})
        local = local_verification.retained(self.store.path(ident), state, evidence)
        local_audit = (dict(local_permission=view.get('local_permission'), local_execution=local,
                            local_receipt_sha256=view.get('local_receipt')) if evidence.get('local_plan') else {})
        if view.get('assessment_type') == 'application-health':
            folder = self.store.path(ident)
            native = self.native_evidence(folder,view)
            interpretation, advice_error = self.advice_receipt(folder,state,evidence,native)
            history, exchanges = [], {}
            for event in receipts(folder/'journal'):
                if event['action'] != 'interpret-measured-health':
                    continue
                generation = event['state']
                previous_view = generation['owner_view']
                past, issue = self.advice_receipt(folder,generation,evidence,self.native_evidence(folder,previous_view))
                history.append(dict(generation=generation['revision'], recorded_at=generation['updated_at'],
                                    digest=previous_view['interpretation_receipt'], record=past,integrity_error=issue))
                for call in (past or {}).get('calls',[]):
                    exchanges[call['sha256']] = json.loads((folder/call['path']).read_bytes())
            if meta.get('format_version')=='standalone-alpha/1':
                report = self.project(meta,state)
                policy, gates = report['health'], {'assurance':report['assurance']}
            else:
                from . import application_health
                policy = application_health.project(evidence,evidence['coverage'],local_verification.health_native(evidence,native,local),
                        integrated=bool(view.get('agent_workflow')),
                        original_suite=local['native'] if local else engineering_agent.original_native(folder,state))
                gates = {}
            return dict(objective=state['request'], assessment_type='application-health', revision=view['source'],
                        assessment_status='complete',decision_authority='engineering criteria',unattended_ai='hold',
                        decision=dict(readiness=policy['recommendation'],pilot_eligible=policy['pilot_eligible'],policy_sha256=policy['policy_sha256'],rationale=policy['rationale'],
                                      criteria=policy['criteria'],next_actions=policy['engineering_actions']),
                        advice_enabled=self.ai_advice_enabled,advice_integrity_error=advice_error,
                        measurement=evidence, measurement_digest=digest(evidence), journal_digest=digest(state),
                        native_permission=view.get('native_permission'), native_receipt_digest=view.get('native_receipt'),
                        native_execution=native, interpretation=interpretation,
                        interpretation_digest=view.get('interpretation_receipt'),
                        interpretation_history=history, interpretation_exchanges=exchanges, **local_audit, **gates)
        binding = self.finding_links(state, evidence)
        additions = (self.followup_evidence(self.store.path(ident), view)
                     if view.get('product_recheck') or view.get('independent_receipt') else {})
        if health_readings.extension_planning.extension_requested(state['request']):
            planning = self.project(meta,state).get('decision_dashboard',{}).get('extension_plan')
            if planning:
                additions['extension_plan'] = planning
        return dict(measurement=evidence, measurement_digest=digest(evidence),
                    measurement_scope='Original intake snapshot. Current finding attribution is in current_requirement.',
                    current_requirement=dict(journal_digest=digest(state), source_revision=evidence['revision'],
                                             evidence=binding, observation=view.get('behaviour_result') if binding['operand_observation'] else None),
                    objective=state['request'], behaviour=view.get('behaviour_result'),
                    discovery=search, comparison=view.get('result'), fix_permission=view.get('authorisation'),
                    pilot_example=view.get('pilot_example'), measured_source_revision=view.get('source'),
                    **additions, **local_audit)

    def patch(self, ident):
        folder = self.store.path(ident)
        view = latest(folder/'journal')['owner_view']
        checked = view.get('agent_comparison') or view.get('result')
        if not checked:
            raise ValueError('No tested change is available.')
        path = folder / checked['patch']
        if path.resolve() != path or not path.is_relative_to(folder):
            raise ValueError('Invalid patch path.')
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != (checked.get('patch_sha256') or view.get('patch_sha256')):
            raise ValueError('Patch differs from the tested change.')
        return data
