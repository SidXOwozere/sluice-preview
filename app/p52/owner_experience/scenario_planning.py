"""Local design proposals from owner-supplied acceptance examples."""
import csv
import hashlib
import io
import re

from .analysis import row


COLUMNS = ('scenario', 'initial_state', 'action', 'required_outcome')


def intake(text, data_format, notes):
    """Separate scenario data from the optional text admitted to hosted investigation."""
    if data_format not in (None, 'scenario-csv'):
        raise ValueError('Unknown supplied data format.')
    if not isinstance(notes, str) or len(notes) > 8000:
        raise ValueError('Investigation notes must be text within 8,000 characters.')
    if data_format is None and not text:
        return [], notes
    content = text.lstrip('\ufeff')
    first = next(csv.reader(content.splitlines()[:1]), [])
    recognizable = len(set(COLUMNS).intersection(name.strip().lower() for name in first)) >= 2
    if data_format is None and not recognizable:
        if notes:
            raise ValueError('Use a single notes field, or supply a scenario CSV alongside investigation_notes.')
        return [], text

    reader = csv.reader(io.StringIO(content, newline=''), strict=True)
    scenarios, seen = [], {}
    try:
        header = [name.strip().lower() for name in next(reader, [])]
        if sorted(header) != sorted(COLUMNS):
            raise ValueError('Scenario CSV needs each of these four columns exactly once: ' + ', '.join(COLUMNS) + '.')
        for cells in reader:
            if not cells:
                continue
            line = reader.line_num
            if len(cells) != len(header) or not all(cell.strip() for cell in cells):
                raise ValueError(f'Scenario CSV line {line} needs four nonempty fields.')
            if any('\x00' in cell for cell in cells):
                raise ValueError(f'Scenario CSV line {line} contains a null character.')
            item = dict(zip(header, (cell.strip() for cell in cells)))
            key = item.pop('scenario')
            if key.casefold() in seen:
                raise ValueError(f'Scenario CSV line {line} repeats the scenario identifier from line {seen[key.casefold()]}.')
            seen[key.casefold()] = line
            scenarios.append(dict(id=key, **item))
    except csv.Error as error:
        raise ValueError(f'Scenario CSV near line {reader.line_num} has invalid quoting: {error}.') from error
    if not scenarios:
        raise ValueError('Add at least one data row to the scenario CSV.')
    return scenarios, notes


# A row's terms can justify a particular design and a stronger test method.
# The source fields always remain the acceptance oracle, including for unmapped terminology.
def mechanism(item):
    context = (item['initial_state'] + ' ' + item['action']).casefold()
    outcome = item['required_outcome'].casefold()
    if (re.search(r'\b(concurrent\w*|simultaneous\w*|overlap\w*|parallel|competing|race)\b|'
                  r'\btwo\b.{1,60}\b(request|claim|submit|attempt|compete)\b', context)
            and re.search(r'\b((exactly|only|at most) one|single winner)\b', outcome)):
        return 'exclusive'
    if (re.search(r'\b(unauthenticated|unauthori[sz]ed|visitor|anonymous|permission|role|guest)\b', context)
            and re.search(r'\b(reject\w*|den\w*|forbid\w*|refus\w*|403|401)\b', outcome)):
        return 'access'
    if re.search(r'\b(intact|unchanged|rolled back|remains? unmodified|without state change)\b', outcome):
        return 'preserve'
    if (re.search(r'\b(audit|log|record|capture)\w*\b', outcome)
            and re.search(r'\b(actor|identity|timestamp|who|when|audit)\b', outcome)):
        return 'audit'
    if re.search(r'\b(becomes? available|available again|no longer (reserved|locked)|freed for use)\b', outcome):
        return 'release'
    return 'workflow'


# Each entry supplies a proposed mechanism, implementation step and independent observation.
METHODS = {
    'exclusive': (
        'Arbitrate competing changes at a single commit point',
        'Evaluate competing requests against shared state and commit the winning transition atomically before confirming it.',
        'Start the competing operations from the same fixture using a barrier. Count confirmations and read the committed result from a separate observer.'),
    'access': (
        'Check the acting identity before applying a change',
        'Put the access decision at the workflow entry point so denied requests leave the protected operation uncalled.',
        'Exercise the public entry point using the specified identity. Compare its response and the protected state before and after the attempt.'),
    'preserve': (
        'Protect original values while evaluating the change',
        'Prepare the candidate separately from the original values. Publish any replacement only after validating the complete transition.',
        'Snapshot the original values, trigger the specified attempt, then use a fresh reader to compare the retained values with the snapshot.'),
    'audit': (
        'Capture the change and its audit evidence together',
        'Capture the required event fields at the workflow boundary. Make the audit write part of the accepted change.',
        'Use known values for the requested audit fields. Read the retained entry independently and compare those fields with the action that produced it.'),
    'release': (
        'Make the committed transition visible to subsequent requests',
        'Update all affected availability records in the same unit of work and expose the committed values through the normal read path.',
        'After the action, query every affected item through a fresh reader and compare availability with the supplied postcondition.'),
    'workflow': (
        'Define the operation at the workflow boundary',
        'Give this operation an explicit input and result contract. Isolate the behaviour from its caller so the example can drive development.',
        'Construct the supplied initial state, invoke the public operation and compare its observable result with the supplied expected outcome.'),
}
SHARED_STATE = {'exclusive', 'release', 'audit'}


def brief_statements(brief):
    constraints, context = [], []
    for line in brief.splitlines():
        if re.match(r'^\s*#{1,6}\s', line):
            continue
        for clause in re.split(r'(?<=[.!?;])\s+', line):
            statement = clause.strip(' \t-•')
            if not statement:
                continue
            constrained = re.search(r'\b(must|shall|should|need\w*|require\w*|only|without|exclude\w*|'
                r'no|not|never|cannot|if|prefer\w*|scope|retain\w*|retention|keep|support\w*|limit\w*|'
                r'within|at least|at most|every|each|all|use[sd]?|reliable|compatible|'
                r'authori[sz]\w*|per|a (day|week|month|year)|seconds?|minutes?|hours?)\b|\d', statement, re.I)
            (constraints if constrained else context).append(statement)
    return constraints, context


def retention_period(statement):
    return (re.search(r'\b(retain\w*|retention|keep|stor(?:e|ed|age))\b', statement, re.I)
            and re.search(r'\b(hours?|days?|weeks?|months?|years?)\b', statement, re.I))


def related_examples(statement, scenarios):
    common = {'the', 'and', 'but', 'then', 'from', 'with', 'will', 'must', 'should', 'for',
              'that', 'this', 'they', 'when', 'are', 'was', 'were', 'has', 'have', 'without'}
    def terms(value):
        return set(re.findall(r'\w{3,}', value.casefold())) - common
    words = terms(statement)
    related = []
    for item in scenarios:
        outcome = terms(item['required_outcome'])
        context = terms(item['initial_state'] + ' ' + item['action'])
        if words & outcome and len(words & (outcome | context)) >= 2:
            related.append(item['id'])
    return related


def proposal(brief, scenarios, text):
    ids = [item['id'] for item in scenarios]
    methods = [mechanism(item) for item in scenarios]
    constraints, context = brief_statements(brief)
    tasks, decisions, checks, mapped = [], [], [], []

    def task(title, detail, scenario_ids, depends):
        key = f'T{len(tasks) + 1}'
        tasks.append(dict(id=key, title=title, detail=detail, scenario_ids=scenario_ids, depends=depends))
        return key

    foundation = task('Define the workflow contract and test fixtures',
        'Specify the public input, observable result and fixture setup for every supplied action. Review the contract against the business brief.',
        ids, [])
    state_ids = [item['id'] for item, method in zip(scenarios, methods) if method in SHARED_STATE or
                 (method == 'preserve' and (SHARED_STATE.intersection(methods) or
                  re.search(r'\b(state|database|persist\w*|commit\w*|record|transaction)\b',
                            item['initial_state'] + ' ' + item['required_outcome'], re.I)))]
    identity_ids = [item['id'] for item, method in zip(scenarios, methods)
                    if method == 'access' or (method == 'audit' and
                    re.search(r'\b(actor|identity|who|username|user id)\b', item['required_outcome'], re.I))]
    state_task = task('Define shared state and its commit boundary',
        'Model the affected values, their invariants and the point where a change becomes visible. Provide an independent read path for tests.',
        state_ids, [foundation]) if state_ids else None
    identity_task = task('Establish the identity at the workflow entry point',
        'Supply a trusted identity to the handler and make authorised and unauthorised test contexts reproducible.',
        identity_ids, [foundation]) if identity_ids else None

    implementation = {}
    for index, (item, method) in enumerate(zip(scenarios, methods), 1):
        key, initial, action, outcome = (item[field] for field in ('id', 'initial_state', 'action', 'required_outcome'))
        title, approach, oracle = METHODS[method]
        decisions.append(dict(id=f'D{index}', scenario_id=key, title=title,
            detail=f'For “{action}” starting from “{initial}”, the required result is “{outcome}”. {approach}'))
        depends = [dep for dep, relevant in ((state_task, state_ids), (identity_task, identity_ids)) if key in relevant]
        operation = task(f'Implement “{action}”', f'{approach} From “{initial}”, the observable result must be “{outcome}”.',
                         [key], depends or [foundation])
        implementation[key] = operation
        checks.append(dict(id=f'C{index}', scenario_id=key, task_id=operation, initial_state=initial, action=action,
                           expected=outcome, method=oracle, status='Planned'))
        mapped.append(dict(**item, decision_id=f'D{index}', task_id=operation, check_id=f'C{index}'))

    coverage, additional_tasks = [], []
    for statement in constraints:
        related = related_examples(statement, scenarios)
        detail = ('Check which parts of this statement the related expected outcome covers.' if related else
                  'Record an observable check for this brief statement. The supplied outcomes do not establish its coverage.')
        task_id = None
        if retention_period(statement):
            sentence = next((s.strip() for s in re.split(r'\n+|(?<=[.!?])\s+', brief) if statement in s), statement)
            related_operations = related_examples(sentence, scenarios)
            detail = ('Use a controlled clock and dated fixtures to verify availability throughout the stated period. '
                      'Agree the required disposition at expiry, then check the boundary.')
            task_id = task('Implement and check the stated retention period',
                           f'Apply the policy “{sentence}”. {detail}', related_operations,
                           [implementation[key] for key in related_operations] or [state_task or foundation])
            additional_tasks.append(task_id)
        coverage.append(dict(text=statement, status='Related example' if related else 'Separate check',
                             scenario_ids=related, detail=detail, task_id=task_id))
    review_task = task('Run the acceptance checks and review the remaining brief constraints',
         'Run each listed check against its original expected outcome. Retain observed results and failures. Review each brief constraint separately and identify any supporting evidence still needed.',
         ids, [*implementation.values(), *additional_tasks])
    for item in coverage:
        if item['task_id'] is None:
            item['task_id'] = review_task
    option_name = 'One application with a transactional state boundary' if state_ids else 'One application with a workflow module'
    options = [
        row('Configure an existing product', 'Potentially lower development effort. Obtain a sandbox demonstration for each scenario and evidence for the brief constraints, integration effort and total cost before choosing a product.'),
        row(option_name, 'Keep the entry point and workflow in one deployable unit. '
            + ('A shared transaction can enforce the supplied state guarantees. The team owns the schema, concurrency tests and recovery.' if state_ids
               else 'The team can test the supplied operations through one interface and owns their implementation and maintenance.')),
        row('Independently deployed services', 'Separate release and scaling boundaries can help independently operated workflows. '
            + ('Coordinating changes across services adds failure and consistency cases to the supplied checks.' if state_ids
               else 'Network contracts, partial failures and deployment coordination add work. Confirm a need for independent operation before splitting.')),
    ]
    rationale = ('The supplied state outcomes (' + ', '.join(state_ids) + ') can be exercised against one commit boundary.'
                 if state_ids else 'The supplied actions can be exercised through a single workflow interface.')
    recommendation = row(option_name, rationale + ' Prototype this option and compare its acceptance results and operating effort with the configuration option before selecting an implementation.')
    diagram = ['flowchart LR', '  entry["Input interface"] --> workflow["Workflow handler"]']
    if identity_ids:
        diagram.append('  workflow --> identity["Identity check"]')
    if state_ids:
        diagram.append('  workflow --> state["Transactional state"]')
    if 'audit' in methods:
        diagram.append('  state --> audit["Audit record"]')
    architecture = dict(mermaid='\n'.join(diagram), svg='',
        caption='Proposed relationships for the single-application option. The interface invokes the workflow for the supplied actions.'
                + (f' The identity check supports {", ".join(identity_ids)}.' if identity_ids else '')
                + (f' The state boundary supports {", ".join(state_ids)}.' if state_ids else ''))
    plan = dict(status='Proposed', source_sha256=hashlib.sha256(text.encode('utf-8')).hexdigest(),
                brief_constraints=constraints, brief_context=context, constraint_coverage=coverage,
                recommendation=recommendation, options=options,
                scenarios=mapped, decisions=decisions, tasks=tasks, checks=checks)
    report = dict(scenario_plan=plan, architecture=architecture, problems=[],
        stats=[dict(label='Supplied scenarios', value=len(mapped)), dict(label='Architecture options', value=len(options))],
        indicators=[dict(label='Requirements', value='Mapped', detail=f'{len(mapped)} supplied examples linked to implementation and acceptance.'),
                    dict(label='Architecture', value='Proposed', detail=recommendation['title']),
                    dict(label='Acceptance checks', value='Planned', detail='Execution awaits an implementation and fixtures.')],
        plan=[row(t['id'] + ' · ' + t['title'], t['detail']) for t in tasks],
        details=dict(architect=[recommendation, *options], developer=[row(c['id'] + ' · ' + c['scenario_id'], c['method']) for c in checks],
                     audit=[row('Local scenario CSV', plan['source_sha256']), row('Acceptance evidence', 'All scenario checks are planned. Execution results are outstanding.')]))
    return report
