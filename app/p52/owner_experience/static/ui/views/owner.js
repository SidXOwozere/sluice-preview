import { architectureCard, diagramStage } from '../diagrams.js';
import { bullets, button, cardActions, decisionCard, disclosure, element, heading, ragBadge, sectionDetails } from '../dom.js';
import { conditionReading, indicatorsCard, ownerReading, problemsCard, requestStage, requirementFindings, sourceLocation } from './assessment.js';
import { comparison, nativeNetworkScope } from '../verification.js';
import { assuranceLink } from './assurance.js';
import { consumerOwner } from './consumer.js';

function adoptionStatus(model) {
  return model.decision_dashboard?.areas.find(area => area.name === 'Business fitness') ??
    (model.health?.pilot_eligible === true ? {state:'passed',color:'Green'} :
      model.health?.pilot_eligible === false ? {state:'blocked',color:'Amber'} : {state:'unknown',color:'Grey'});
}

export function createOwner({ actionCard, amendRequest, dependencyScopeControl, evidenceControls, localCheckControl, openArchitectAdvisoryReview, openDeveloperTask, openWorkQueue, referenceControl, reviewLifecycle, selectTab, taskControl, updateReview }) {
  function overview(model) {
    if (model.scenario_plan) return scenarioOwner(model);
    if (model.decision_dashboard) return decisionOwner(model);
    if (model.assessment_type === 'application-health') return applicationOverview(model);
    const grid = element('div', 'dashboard');
    grid.append(actionCard(model));
    if (model.requirement_findings) grid.append(requirementFindings(model));
    grid.append(architectureCard(model), indicatorsCard(model), problemsCard(model));
    if (model.application_findings) {
      const findings = element('section', 'card application-findings');
      findings.append(heading('Application-wide engineering findings', 'code'));
      const rows = model.application_findings.map(f => ({
        title: f.title, detail: sourceLocation(f) + '. ' + f.consequence
      }));
      findings.append(rows.length ? disclosure('View all ' + rows.length + ' findings', sectionDetails(rows))
                                  : element('p', 'muted', 'The checks that ran recorded no findings.'));
      grid.append(findings);
    }
    if (model.health_areas && model.plan?.length) {
      const improvements = element('section', 'card improvements');
      improvements.append(heading('Project-wide improvement plan', 'list'), sectionDetails(model.plan.slice(0,3)));
      if (model.improvement_groups?.length) {
        improvements.append(disclosure('Review all ' + model.improvement_groups.length + ' work items',
          sectionDetails(model.improvement_groups)));
      }
      grid.append(improvements);
    }
    if (model.evidence_update) return updatedOverview(model, grid);
    if (model.evidence_actions?.recheck || model.evidence_actions?.import_receipts) {
      const controls = element('section', 'card evidence-controls');
      controls.append(heading('Follow up on this revision', 'compare'), evidenceControls(model));
      grid.append(controls);
    }
    return grid;
  }

  function applicationOverview(model) {
    const view = element('div', 'updated-overview application-health');
    const health = model.health;
    const card = (title, symbol, cls = '') => {
      const block = element('section', 'card ' + cls);
      block.append(heading(title, symbol));
      return block;
    };
    const fitness = adoptionStatus(model);
    const decision = card('Adoption readiness', 'decision', 'evidence-decision adoption-readiness rag-' + fitness.color.toLowerCase());
    decision.querySelector('.card-heading').append(button('Print summary', 'button subtle', () => window.print()));
    const verdict = element('div', 'adoption-verdict');
    verdict.append(element('h3', 'action-title', health.recommendation), ragBadge(fitness));
    decision.append(verdict, element('p', 'action-detail', health.followup_native
      ? health.followup_native + ' Wider pilot checks still need evidence.' : health.rationale));
    const criteria = health.criteria.map(c => ({title: c.name + ' · ' + c.status, detail: c.requirement + ' ' +
      (health.followup_native && c.name === 'Native verification'
        ? health.followup_native + ' Wider pilot checks still need evidence.' : c.detail)}));
    decision.append(disclosure('Assessment criteria', sectionDetails(criteria)));
    view.append(decision);
    const outcomes = card('Measured outcomes', 'check', 'owner-observations');
    outcomes.append(sectionDetails(health.observations.map(row => health.followup_native && row.title === 'Native test outcomes'
      ? {...row,detail:health.followup_native} : row)));
    view.append(outcomes);
    const actions = card('Next actions', 'list', 'owner-priorities');
    const pending = model.decision_dashboard?.tasks.filter(task=>task.status!=='Verified').map(task=>({title:task.title,detail:task.why}));
    const nextActions = (pending || health.priorities).slice(0,3);
    actions.append(nextActions.length ? sectionDetails(nextActions) : element('p','muted','The recorded tasks are complete.'));
    view.append(actions);
    if (model.native_available) {
      const plan = model.preflight;
      const execution = card('Native verification', 'check', 'execution-plan');
      execution.append(element('p', 'action-detail', plan.reason));
      execution.append(element('p', 'scope', 'Approval permits integrity-checked downloads from registry.npmjs.org, exact-lock installation with lifecycle hooks disabled, and the listed commands in disposable workspaces. ' + nativeNetworkScope(plan)));
      execution.append(element('p', 'scope', 'Node ' + plan.runtime.node_version + ' · npm ' + plan.runtime.npm_version +
        ' · ' + plan.unique_tarballs + ' distinct locked tarballs · ' + plan.lock_name + ' SHA-256 ' + plan.lock_sha256));
      const rows = plan.checks.map(check => ({title: check.name + ' · ' + check.status,
        detail: [check.summary, check.command?.join(' ')].filter(Boolean).join(' · ')}));
      execution.append(sectionDetails(rows));
      if (plan.boundaries?.length) {
        const packages = plan.boundaries.map(b => typeof b === 'string' ? b : [b.path, b.manager, b.scope].filter(Boolean).join(' · '));
        execution.append(disclosure('Project boundaries', bullets(packages)));
      }
      const run = button(model.authorised ? 'Resume approved checks' : 'Approve and run checks', 'button primary',
        () => updateReview('run-native', {approved: true, scope_digest: plan.scope_digest}, run, 'Running isolated checks…'), 'check');
      execution.append(run);
      view.append(execution);
    }
    const architecture = architectureCard(model);
    architecture.classList.add('health-architecture');
    view.append(architecture);
    return view;
  }

  function updatedOverview(model, baseline) {
    const update = model.evidence_update;
    const {product, native} = update;
    const view = element('div', 'updated-overview');
    const decision = element('section', 'card action evidence-decision');
    const print = button('Print summary', 'button subtle', () => window.print());
    decision.append(heading('Adoption decision', 'decision', print));
    if (native) {
      decision.append(element('p', 'minor-heading', 'Operator recommendation'),
        element('h3', 'action-title', native.decision.title),
        element('p', 'action-detail', native.decision.detail));
      decision.append(element('h3', 'evidence-subhead', 'Next steps'), bullets(native.next_steps));
    } else {
      decision.append(element('h3', 'action-title', 'Awaiting independent execution evidence'),
        element('p', 'action-detail', 'Review the corrected measurements and the outcome of native checks before deciding on adoption.'));
    }
    decision.append(element('p', 'scope', 'Human review pending · ' + model.id + ' · ' + model.source_revision));
    const productCard = element('section', 'card evidence-product');
    productCard.append(heading('Product recheck', 'compare'));
    if (product) {
      productCard.append(sectionDetails(product.rows), element('p', 'scope', product.limitation));
      if (product.locks.length) productCard.append(disclosure('Lockfile coverage', sectionDetails(product.locks)));
      if (product.commands.length) productCard.append(disclosure('Documented invocations and source lines', sectionDetails(product.commands)));
      if (product.scan_limits.length) productCard.append(disclosure('Scanner limitations', bullets(product.scan_limits)));
    } else {
      productCard.append(element('p', 'muted', 'A product recheck has yet to be recorded.'));
    }
    const executed = element('section', 'card evidence-native');
    executed.append(heading('Independent execution', 'check'));
    if (native) {
      if (native.print_summary) executed.append(element('p', 'action-detail', native.print_summary));
      executed.append(element('p', 'scope', native.environment));
      const rows = native.checks.map(check => ({title: check.name + ' · ' + check.status, detail: check.summary}));
      const detailed = sectionDetails(rows, 'detail-list native-results');
      executed.append(native.print_summary ? disclosure('Review all ' + rows.length + ' command results', detailed) : detailed);
      if (!native.print_summary) {
        const counts = {};
        for (const check of native.checks) counts[check.status] = (counts[check.status] || 0) + 1;
        executed.append(element('p', 'print-only', Object.entries(counts).map(([status, n]) => n + ' ' + status).join(', ') + '. Full command outcomes are in Audit.'));
      }
      executed.append(element('h3', 'evidence-subhead', 'Limits of the decision'), bullets(native.limitations));
      if (native.limitations.length > 3 || native.next_steps.length > 3) {
        executed.append(element('p', 'scope print-only', 'The dashboard retains the full limits and next steps.'));
      }
    } else {
      executed.append(element('p', 'muted', 'No independent execution receipts have been imported.'));
    }
    const context = element('section', 'card source-context');
    context.append(heading('Original engineering measurements', 'map'));
    const areas = new Set(['Code quality', 'Technical debt', 'Architecture']);
    const sourceReadings = (model.health_areas || []).filter(item => areas.has(item.label));
    context.append(element('p', 'action-detail', sourceReadings.map(item => item.label + ' · ' + item.value).join('  |  ')));
    if (update.source_scans?.length) {
      context.append(element('p', 'action-detail', update.source_scans.join('  |  ')));
    }
    if (model.architecture?.mermaid) {
      context.append(diagramStage(model.architecture));
    }
    const original = disclosure('Open the saved intake dashboard and earlier case actions', baseline);
    context.append(original);
    const controls = evidenceControls(model);
    view.append(decision, productCard, executed, context, controls);
    return view;
  }

  function ownerTaskList(tasks) {
    const list = element('ol','owner-task-list');
    for (const task of tasks) {
      const item = element('li');
      item.append(button(task.title,'rule-link owner-task-title',() => openDeveloperTask(task),'arrow'),
        element('p','execution-note',[task.executor, task.status].filter(Boolean).join(' · ')));
      list.append(item);
    }
    return disclosure('View all '+tasks.length+' '+(tasks.length === 1 ? 'task' : 'tasks')+' in order',list);
  }

  function decisionOwner(model) {
    const data = model.decision_dashboard;
    const areas = new Map(data.areas.map(area => [area.name,area]));
    const fitness = areas.get('Business fitness');
    const grid = element('div','owner-decisions owner-dashboard');
    const hero = decisionCard('Fit for purpose','decision');
    hero.classList.add('owner-decision','owner-fitness','rag-'+(fitness?.color || 'Grey').toLowerCase());
    hero.querySelector('.card-heading').append(button('Print summary', 'button subtle', () => window.print()));
    const decision = element('div','owner-fitness-decision');
    const pilotHeld = data.recommendation === 'HOLD controlled pilot';
    const openCriteria = model.health?.criteria?.filter(c => !['passed','not applicable'].includes(c.status)) || [];
    const onlyTestsOpen = openCriteria.length === 1 && openCriteria[0].name === 'Native verification';
    const reason = pilotHeld && model.health?.followup_native
      ? model.health.followup_native + ' Wider pilot checks still need evidence.'
      : pilotHeld && onlyTestsOpen
      ? (openCriteria[0].status === 'unknown' ? 'The project’s tests still need to run and pass.' :
        openCriteria[0].status === 'failed' ? 'The project’s test run found an issue that needs investigation.' :
        'The project needs a completed test run in a compatible environment.')
      : data.reason;
    decision.append(element('h3','decision-verdict',pilotHeld ? 'Wait before starting a pilot' : data.recommendation),
      element('p','decision-reason',reason));
    if (fitness) {
      decision.append(conditionReading(fitness,model.health ? 'Pilot criteria' : fitness.name));
      areas.delete(fitness.name);
    }
    const action = element('div','owner-fitness-action');
    const next = data.tasks.find(t => t.id === data.next_id);
    if (next) {
      const control = taskControl(model,next);
      const developerRunsTests = !control && next.title === 'Run the declared Python test suite';
      action.append(element('h3','minor-heading next-label','What to do next'),
        element('p','next-title',developerRunsTests ? 'Have a developer run the project’s tests' : next.title),
        element('p','execution-note',developerRunsTests ? 'This installation can show the test instructions. A developer needs to run them separately.' :
          [next.executor,next.status].filter(Boolean).join(' · ')));
      if (control) action.append(control);
      else if (next.advisory_review && model.dependency_details?.length) {
        action.append(button('Open upgrade review','rule-link',openArchitectAdvisoryReview,'arrow'));
      }
      else action.append(button(developerRunsTests ? 'Open test instructions' : 'Open the developer task',
        'rule-link',() => openDeveloperTask(next),'arrow'));
      if (!control) {
        const criteria = data.tasks.filter(t=>t.id!==next.id && t.executor==='Security reviewer');
        const needed = [{title:'Execution details',detail:next.blocker},{title:'Completion criteria',detail:next.acceptance},
          ...criteria.map(t=>({title:t.executor,detail:t.acceptance}))];
        action.append(disclosure('What clears this step',sectionDetails(needed)));
      }
    }
    if (next?.action !== 'run-local' && model.local_check?.available && !model.local_check.result) {
      const secondary = localCheckControl(model);
      if (secondary) action.append(disclosure('Local verification available',secondary));
    }
    if (model.question) action.append(actionCard(model));
    if (model.work_queue) action.append(button('Open work queue','rule-link',openWorkQueue,'list'));
    const fix = data.tasks.find(t => t.id === 'DOC' || t.id === 'EXEC');
    if (fix && fix.id !== next?.id) {
      const shortcut=element('a','download-link',fix.title+' · '+fix.status);
      shortcut.href='#scoped-improvement';
      action.append(shortcut);
    }
    if (model.can_record_example && !data.extension_plan && next?.action !== 'reference') action.append(referenceControl(model));
    const heroBody = element('div','owner-fitness-body');
    heroBody.append(decision,action);
    hero.append(heroBody);
    grid.append(hero);

    const findings = element('div','owner-evidence');
    const groups = [
      {title:'Security',symbol:'shield',readings:[['Security','Source scans'],['Dependencies','Dependency risks']]},
      {title:'Code Quality',symbol:'code',readings:[['Code quality','Basic code checks']]},
      {title:'Technical Debt',symbol:'issue',readings:[['Technical debt','Complex code']]},
      {title:'Engineering Health',symbol:'pulse'}
    ];
    for (const group of groups) {
      const section = element('section','owner-area');
      section.append(heading(group.title,group.symbol));
      const readings = element('div','rag-list');
      for (const [name,label] of group.readings || [...areas.keys()].map(name => [name])) {
        const area = areas.get(name);
        if (!area) continue;
        readings.append(conditionReading(area,label,ownerReading(area,model.health)));
        areas.delete(name);
      }
      section.append(readings);
      if (group.title === 'Security') {
        const dependencyScope = dependencyScopeControl(model);
        if (dependencyScope) section.append(dependencyScope);
      }
      if (group.title === 'Engineering Health' && data.findings?.length) {
        section.append(disclosure('Recorded engineering findings',sectionDetails(data.findings)));
      }
      findings.append(section);
    }
    grid.append(findings);
    if (data.tasks.length) grid.append(ownerTaskList(data.tasks));
    if (fix && fix.id !== next?.id) {
      const work = decisionCard(fix.status==='Verified'?'Isolated improvement verified':'Scoped improvement','check');
      work.id='scoped-improvement';
      work.classList.add('work-panel');
      work.append(element('strong','',fix.title), element('p','',fix.status+' · '+(fix.status==='Verified'?fix.blocker:fix.why)));
      const action = taskControl(model,fix);
      if (action) work.append(action);
      if (model.comparison) work.append(disclosure('Before and after',comparison(model.comparison)));
      grid.append(work);
    }
    if (model.review_purpose && model.mode === 'existing') grid.append(reviewLifecycle(model));
    return grid;
  }

  function scenarioOwner(model) {
    const plan = model.scenario_plan;
    const view = element('div','owner-decisions');
    const recommendation = decisionCard('Recommended approach','decision');
    recommendation.classList.add('owner-decision');
    recommendation.querySelector('.card-heading').append(button('Print summary','button subtle',()=>window.print()));
    recommendation.append(element('h3','decision-verdict',plan.recommendation.title),
      element('p','decision-reason',plan.recommendation.detail));
    const first = plan.tasks[0];
    if (first) recommendation.append(element('h3','minor-heading next-label','First development task'),
      element('p','next-title',first.title), element('p','action-detail',first.detail));
    recommendation.append(element('p','execution-note','Proposed design. Implementation and acceptance checks are pending.'));
    const acceptance = decisionCard('Required business outcomes','check');
    const outcomes = plan.scenarios.map(s=>({title:s.id+' · '+s.action,detail:s.required_outcome}));
    acceptance.append(sectionDetails(outcomes.slice(0,5)));
    if (outcomes.length > 5) acceptance.append(disclosure('View remaining '+(outcomes.length-5)+' outcomes',sectionDetails(outcomes.slice(5))));
    view.append(recommendation,acceptance);
    return view;
  }

  function workflowOwner(model) {
    const view = element('div','request-workflow-view');
    const flow = model.request_workflow;
    view.append(requestStage(model));
    const request = element('div','scope-content');
    const actions = cardActions(button('Amend scope','button subtle',()=>amendRequest(model)));
    if (model.previous_case) {
      const previous = element('a','button subtle link-action','Previous review');
      previous.href = '/?case='+encodeURIComponent(model.previous_case);
      actions.append(previous);
    }
    request.append(element('p','',model.objective),actions);
    const board = model.decision_dashboard;
    const scan = decisionCard(model.mode==='existing'?'Adoption decision':'Proposed approach','pulse');
    scan.querySelector('.card-heading').append(button('Print summary','button subtle',()=>window.print()));
    if (board) {
      const hold = board.recommendation === 'HOLD controlled pilot';
      const headline = element('h3','decision-verdict',hold?'Wait before starting a pilot':board.recommendation);
      const verdict = element('div','adoption-verdict');
      verdict.append(headline);
      if (model.mode==='existing') {
        const fitness = adoptionStatus(model);
        scan.classList.add('adoption-readiness','rag-'+fitness.color.toLowerCase());
        verdict.append(ragBadge(fitness));
      }
      scan.append(verdict,
        element('p','decision-reason',model.health?.followup_native && !model.python_acceptance
          ? model.health.followup_native + ' Wider pilot checks still need evidence.' : board.reason));
    } else {
      const plan = model.scenario_plan;
      if (plan) scan.append(element('h3','decision-verdict',plan.recommendation.title),
        element('p','decision-reason','Proposed design. Implementation and acceptance checks are pending.'));
      else scan.append(element('p','',model.mode==='greenfield'?'Review the proposed design and acceptance checks.':
        'The measured baseline is available in Engineering.'));
    }
    view.append(scan);
    if (model.consumer_verification) view.append(consumerOwner(model,updateReview));
    if (model.question) view.append(actionCard(model));

    const next = element('div','workflow-next');
    const priority = model.assurance?.open[0];
    const gateAction = {'G0':'Define what passes the pilot','G2':'Run the implementation check','G3':'Verify the tests catch the defect',
      'G4':'Review security evidence','G5':'Review deployment evidence','G6':'Review operational evidence','G7':'Review regression evidence'}[priority];
    if (gateAction && (priority==='G0' || flow.approved)) {
      next.append(assuranceLink(priority,gateAction));
    } else if (flow.approved) {
      const native = model.native_available && board?.tasks.find(task=>task.id==='EXEC');
      next.append(native ? button('Run the remaining build and test checks','button primary',
        ()=>openDeveloperTask(native),'arrow') : button('Open approved Developer work','button primary',()=>selectTab('developer'),'arrow'));
    } else if (flow.enrolled) {
      next.append(element('p','','Architect review is required before Developer work can start.'),
        button('Open Architect review','button primary',()=>selectTab('architect'),'arrow'));
    } else {
      const start = button('Start Architect review','button primary',() =>
        updateReview('start-design-review',{},start,'Opening design review…',model.revision),'arrow');
      next.append(element('p','','Start a design review using this saved request and its measured baseline.'),start);
    }
    if (!model.question) scan.append(next);
    if (!flow.enrolled) {
      const local = localCheckControl(model);
      if (local) scan.append(disclosure('Local verification available',local));
    }
    scan.append(disclosure('Business request',request),element('p','print-only workflow-print-request',model.objective));
    if (model.scenario_plan) {
      scan.append(disclosure('Required business outcomes',sectionDetails(model.scenario_plan.scenarios.map(scenario=>({
        title:scenario.id+' · '+scenario.action,detail:scenario.required_outcome
      })))));
    }
    if (board) {
      const findings = decisionCard('Scan findings','pulse');
      const readings = element('ul','workflow-findings');
      for (const area of board.areas) {
        const line = element('li');
        const reading = ownerReading(area,model.health);
        const detail = conditionReading(area);
        if (reading && reading!==area.reason && reading!==area.comparison) {
          detail.querySelector('.rag-detail').prepend(element('p','',reading));
        }
        line.append(detail,element('p','print-only workflow-print-reading',reading));
        readings.append(line);
      }
      findings.append(readings,cardActions(button('Open measured evidence','button subtle link-action',()=>selectTab('engineering'),'arrow')));
      view.append(findings);
    }
    return view;
  }

  return { overview, applicationOverview, updatedOverview, workflowOwner };
}
