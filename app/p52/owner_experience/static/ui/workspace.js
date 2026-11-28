import { api, caseURL, setSessionToken } from './api.js';
import { announce, button, byId, decisionCard, disclosure, element, heading, icon, showError, workSpinner } from './dom.js';
import { commitHistoryApplies, createHistory } from './history.js';
import { assessmentCard } from './views/assessment.js';
import { initialiseDiagrams } from './diagrams.js';
import { createProjects } from './projects.js';
import { createInvestigation } from './investigation.js';
import { createWorkQueue } from './work-queue.js';
import { createDependencies } from './dependencies.js';
import { createVerification } from './verification.js';
import { createOwner } from './views/owner.js';
import { createAssurance } from './views/assurance.js';
import { createArchitect } from './views/architect.js';
import { createDeveloper } from './views/developer.js';
import { createEvidence } from './views/evidence.js';

const tabs = {overview: 'Overview', architect: 'Architect', developer: 'Developer', audit: 'Audit'};

const tabIcons = {overview:'blocks', architect:'map', developer:'code', engineering:'pulse', audit:'list'};

const sidebarLayout = window.matchMedia('(min-width: 1000px)');

const state = {projects: [], cases: [], model: null, tab: 'overview', busy: false, agentAvailable: false, sourceStatus: null};

const developerSelection = {task: null, section: 'task'};

let caseGeneration = 0;

let pollTimer;

let investigationPanel;

let workQueuePanel;

let displayedModel;

function invalidateCaseReads() {
  clearTimeout(pollTimer);
  cancelCommitRefresh();
  return ++caseGeneration;
}

function baselineOf({investigation, work_queue, revision, ...baseline}) {
  return JSON.stringify(baseline.request_workflow && state.tab!=='engineering' ? {...baseline,work_queue} : baseline);
}

function refreshRoleView(workWasRunning = false) {
  const next = state.model;
  if (baselineOf(next) === baselineOf(displayedModel)) {
    displayedModel = next;
    return false;
  }
  const baseline = byId('role-view');
  const modalOpen = document.querySelector('dialog[open]');
  const focused = baseline.contains(document.activeElement) && document.activeElement;
  const protectedView = focused || baseline.querySelector('details[open],input:checked')
    || [...baseline.querySelectorAll('textarea')].some(field => field.value) || modalOpen;
  // A queue update can replace an activity view while preserving any focused form.
  const consumerChanged = next.consumer_verification?.status !== displayedModel.consumer_verification?.status;
  const queueUpdate = workWasRunning || consumerChanged || (displayedModel.request_workflow && displayedModel.work_queue?.active);
  if (protectedView && (!queueUpdate || modalOpen || baseline.querySelector('form:focus-within'))) return true;

  const open = state.tab==='developer' && Array.from(baseline.querySelectorAll('details[open][id]'), node=>node.id);
  const openG3 = baseline.querySelector('details[open] > #assurance-gate-G3');
  baseline.replaceWith(roleView(next));
  if (openG3) byId(openG3.id)?.parentElement.setAttribute('open','');
  if (open) {
    for (const id of open) byId(id)?.setAttribute('open','');
    if (focused) (byId(focused.id) || byId('developer-title-'+developerSelection.task))?.focus({preventScroll:true});
  }
  return false;
}

function scheduleInvestigation(delay = 2000) {
  clearTimeout(pollTimer);
  const running = state.model?.work_queue?.active || ['queued','running'].includes(state.model?.investigation?.status);
  if (!running && !state.model?.consumer_verification?.check) return;
  const generation = caseGeneration;
  const id = state.model.id;
  pollTimer = setTimeout(async () => {
    if (state.busy) { scheduleInvestigation(delay); return; }
    try {
      const next = await api(caseURL(id));
      if (generation !== caseGeneration) return;
      if (!state.busy && next.id === id) {
        const workWasRunning = state.model?.request_workflow && state.model?.work_queue?.active;
        state.model = next;
        const deferred = refreshRoleView(workWasRunning);
        investigationPanel?.update(next.investigation, deferred);
        workQueuePanel?.update(next);
      }
      scheduleInvestigation();
    } catch {
      if (generation !== caseGeneration) return;
      investigationPanel?.connectionIssue();
      scheduleInvestigation(5000);
    }
  }, running ? delay : Math.max(8000, delay));
}

function caseLocation(id, view) {
  const url = new URL(location.href);
  url.searchParams.delete('new');
  url.searchParams.set('case', id);
  if (view === 'overview') url.searchParams.delete('view');
  else url.searchParams.set('view', view);
  return url;
}

function syncLocation(push) {
  const url = caseLocation(state.model.id, state.tab);
  if (url.href !== location.href) history[push ? 'pushState' : 'replaceState'](null, '', url);
}

function setModel(model, {view = state.tab, push = false} = {}) {
  invalidateCaseReads();
  if (state.model?.id !== model.id) {
    resetCommitHistory();
  }
  if (state.model && state.model.id !== model.id) {
    for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
    developerSelection.task = null;
    developerSelection.section = 'task';
  }
  state.model = model;
  state.tab = availableTabs(model).includes(view) ? view : 'overview';
  state.sourceStatus = null;
  if (!state.cases.some(item => item.id === model.id)) state.cases.unshift({id: model.id, name: model.name});
  syncLocation(push);
  showError('');
  render();
  if (model.review_purpose && model.mode === 'existing') refreshSourceStatus();
  scheduleInvestigation();
  if (commitHistoryApplies(model)) refreshCommitHistory();
}

function viewLabel(name) {
  if (state.model?.decision_dashboard || state.model?.investigation) return {overview:'Owner', architect:'Architect', developer:'Developer', engineering:'Engineering', audit:'Audit'}[name];
  return name === 'developer' && state.model?.assessment_type === 'application-health' ? 'Engineering' : tabs[name];
}

function availableTabs(model) {
  return model?.decision_dashboard || model?.investigation
    ? ['overview','architect','developer','engineering','audit'] : Object.keys(tabs);
}

function renderTabs() {
  const nav = byId('tabs');
  nav.hidden = false;
  nav.setAttribute('aria-orientation', sidebarLayout.matches ? 'vertical' : 'horizontal');
  nav.replaceChildren();
  const names = availableTabs(state.model);
  for (const [index, name] of names.entries()) {
    const tab = element('a', 'tab nav-link', viewLabel(name));
    tab.href = caseLocation(state.model.id, name);
    tab.addEventListener('click', event => {
      if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      selectTab(name);
    });
    tab.prepend(icon(tabIcons[name]));
    tab.id = 'tab-' + name;
    tab.setAttribute('role', 'tab');
    tab.setAttribute('aria-controls', 'content');
    tab.setAttribute('aria-selected', String(state.tab === name));
    tab.tabIndex = state.tab === name ? 0 : -1;
    tab.addEventListener('keydown', event => {
      const forward = sidebarLayout.matches ? 'ArrowDown' : 'ArrowRight';
      const back = sidebarLayout.matches ? 'ArrowUp' : 'ArrowLeft';
      const target = {[forward]: names[(index + 1) % names.length], [back]: names[(index + names.length - 1) % names.length], Home: names[0], End: names.at(-1), ' ': name}[event.key];
      if (target) { event.preventDefault(); selectTab(target); }
    });
    nav.append(tab);
  }
}

function selectTab(name) {
  if (state.busy || !availableTabs(state.model).includes(name)) return;
  state.tab = name;
  syncLocation(true);
  render();
  byId('tab-' + name).focus();
}

function render() {
  const model = state.model;
  document.title = model.name + ' · Sluice';
  byId('change-project').hidden = false;
  renderTabs();
  const intro = byId('intro');
  const eyebrow = element('p', 'eyebrow', model.project_context || (model.health_areas ? 'Repository assessment' : null) || (model.mode === 'greenfield' ? 'New project' : 'Project health'));
  const title = element('h1', '', model.name);
  title.id = 'project-title';
  title.tabIndex = -1;
  const project = element('div', 'project-intro');
  project.append(eyebrow, title);
  if (model.review_purpose) {
    project.append(element('p','scope review-purpose',model.review_purpose.label+' · '+model.review_purpose.decision));
  }
  if (model.review_purpose && model.mode === 'existing') {
    const warning = element('p','revision-alert','New local commit. The current assessment still covers the earlier revision.');
    warning.id = 'review-revision-alert';
    warning.hidden = state.sourceStatus?.status !== 'changed';
    warning.setAttribute('role','status');
    project.append(warning);
  }
  if (commitHistoryApplies(model)) {
    const status = element('div','commit-header');
    status.id = 'commit-history-header';
    status.hidden = true;
    project.append(status);
  }
  if (model.objective && !model.request_workflow) {
    const brief = element('p','objective',model.objective);
    project.append(model.decision_dashboard || model.scenario_plan ? disclosure('Assessment objective',brief) : brief);
  }
  intro.replaceChildren(project);
  const showAssessment = !model.decision_dashboard && !model.health_areas && state.tab === 'overview' && model.mode === 'existing' && Boolean(model.assessment);
  intro.classList.toggle('with-assessment', showAssessment);
  if (showAssessment) {
    const {fitness, debt} = model.assessment;
    intro.append(assessmentCard('Fitness for purpose', {...fitness, title: model.assessment.decision || fitness.title}), assessmentCard('Technical debt', debt));
  }
  const content = byId('content');
  content.setAttribute('role', 'tabpanel');
  content.setAttribute('aria-labelledby', 'tab-' + state.tab);
  content.tabIndex = 0;
  content.replaceChildren(roleView(model));
  investigationPanel = null;
  workQueuePanel = null;
  if (model.investigation && state.tab !== 'audit' && !(state.tab==='developer' && model.request_workflow) &&
      (model.investigation.status !== 'disabled' || state.tab === 'engineering')) {
    investigationPanel = buildInvestigationPanel(state.tab);
    investigationPanel.update(model.investigation);
    const evidenceIndex = byId('workflow-evidence-index');
    if (state.tab==='engineering' && evidenceIndex && !['queued','running'].includes(model.investigation.status)) {
      evidenceIndex.append(disclosure('Engineering investigation',investigationPanel.card));
    } else if (state.tab === 'overview' && model.decision_dashboard) content.append(investigationPanel.card);
    else content.prepend(investigationPanel.card);
  }
  if (state.tab === 'engineering' && model.work_queue) {
    workQueuePanel = buildWorkQueue();
    workQueuePanel.update(model);
    content.prepend(workQueuePanel.card);
  }
  if (state.tab==='overview' && commitHistoryApplies(model)) {
    const timeline = decisionCard('Commit health history','pulse');
    timeline.id = 'commit-history';
    timeline.hidden = true;
    content.append(timeline);
  }
  paintCommitHistory();
}

function roleView(model) {
  const workflow = model.request_workflow && {
    overview:workflowOwner,architect:workflowArchitect,developer:workflowDeveloper
  }[state.tab];
  const view = workflow ? workflow(model) : state.tab === 'overview' ? overview(model) : specialist(model);
  if (state.tab==='overview' && model.assurance) {
    const card = assuranceCard(model);
    const lead = view.querySelector(':scope > .decision-panel');
    if (lead) lead.after(card);
    else view.prepend(card);
  }
  view.id = 'role-view';
  displayedModel = model;
  return view;
}

function openDeveloperTask(task, section = 'task') {
  if (state.busy) return;
  developerSelection.task = task.id;
  developerSelection.section = section;
  selectTab('developer');
  if (!state.model.request_workflow) byId('developer-verification-'+task.id)?.setAttribute('open','');
  (byId('developer-title-'+task.id) || byId('developer-task-'+task.id))?.focus();
}

function openArchitectAdvisoryReview() {
  selectTab('architect');
  const evidence = byId('architect-advisory-evidence');
  if (evidence) evidence.open = true;
  byId('architect-advisory-review')?.focus();
}

function openWorkQueue() {
  selectTab('engineering');
  const latest = byId('latest-work-batch');
  if (latest) latest.open = true;
  byId('engineering-work-queue')?.focus();
}

async function perform(control, pending, operation, errorHost) {
  if (state.busy) return;
  const generation = caseGeneration;
  state.busy = true;
  const original = [...control.childNodes];
  control.disabled = true;
  control.setAttribute('aria-busy','true');
  control.replaceChildren(workSpinner(),pending);
  byId('change-project').disabled = true;
  announce(pending);
  showError('', errorHost);
  try { await operation(); }
  catch (error) {
    if (generation !== caseGeneration && !control.isConnected) return;
    showError(error.message, errorHost);
    if ((error.status === 409 || /assessment changed|question changed/i.test(error.message)) && state.model) {
      try {
        const currentGeneration = caseGeneration;
        const latest = await api(caseURL(state.model.id));
        if (currentGeneration !== caseGeneration) return;
        setModel(latest);
        showError('This review changed in another window. The latest version is now open.');
      } catch { /* The original error remains visible. */ }
    }
  } finally {
    state.busy = false;
    control.disabled = false;
    control.removeAttribute('aria-busy');
    control.replaceChildren(...original);
    byId('change-project').disabled = false;
  }
}

function updateReview(action, payload, control, pending, revision = displayedModel.revision, focusId, errorHost) {
  const model = state.model;
  const generation = caseGeneration;
  return perform(control, pending, async () => {
    const next = await api(caseURL(model.id) + '/' + action, {...payload, revision});
    if (generation !== caseGeneration) return;
    let view = state.tab;
    if (action==='start-design-review') view = 'architect';
    if (action==='approve-design' || (action==='queue-work' && state.tab==='architect' &&
        next.work_queue?.batches[0]?.jobs.some(job=>job.phase==='developer'))) view = 'developer';
    setModel(next, {view, push: view !== state.tab});
    const focus = focusId ? byId(focusId) :
      state.tab==='developer' && next.request_workflow && byId('developer-title-'+developerSelection.task);
    if (focus) {
      focus.closest('details')?.setAttribute('open','');
      focus.focus();
    } else {
      const heading = action === 'queue-work' ? (byId('workflow-work-activity') || byId('engineering-work-queue') || document.querySelector('#content h2')) :
        document.querySelector('.action h2') || document.querySelector('#content h2');
      if (heading) { heading.tabIndex = -1; heading.focus(); }
    }
    announce(action === 'approve-design' ? 'Design approved. Developer work is released.' :
      action === 'queue-work' ? 'Selected work approved and queued.' :
      action === 'assurance-decision' ? 'Assurance updated.' :
      action === 'record-task-decision' ? 'Task review decision recorded.' :
      action === 'consumer-evidence' ? 'Consumer evidence attached.' :
      action === 'consumer-outcome' ? 'Business outcome decision recorded.' :
      action === 'save-python-acceptance' ? 'Acceptance test saved. Review and approve its offline run.' :
      action === 'search' ? 'Search results updated.' : action === 'answer' ? 'Decision saved.' : 'Verification results updated.');
  },errorHost);
}

function renderIntake() {
  document.title = 'Sluice';
  byId('tabs').hidden = true;
  byId('change-project').hidden = !state.cases.length;
  const intro = byId('intro');
  intro.classList.remove('with-assessment');
  intro.replaceChildren(element('p', 'eyebrow', 'Project health'), element('h1', '', 'Start a project review'));
  const card = element('section', 'card setup-card');
  card.append(heading('Choose a project', 'folder'), setupForm(false));
  const content = byId('content');
  content.removeAttribute('role');
  content.removeAttribute('aria-labelledby');
  content.replaceChildren(card);
}

async function initialise() {
  byId('content').replaceChildren(element('p', 'loading', 'Opening your workspace…'));
  initialiseDiagrams();
  try {
    const session = await api('/api/session');
    setSessionToken(session.token);
    const inventory = await api('/api/projects');
    state.agentAvailable = inventory.agent_available === true;
    state.projects = inventory.projects;
    state.cases = inventory.cases;
    await restoreLocation();
  } catch (error) {
    showError(error.message);
    byId('content').replaceChildren(button('Try again', 'button subtle', () => { showError(''); initialise(); }));
  }
}

async function restoreLocation() {
  const params = new URL(location.href).searchParams;
  if (params.get('new') === '1' || !state.cases.length) {
    invalidateCaseReads();
    resetCommitHistory();
    state.model = displayedModel = null;
    renderIntake();
    return;
  }
  const id = params.get('case');
  const selected = state.cases.find(item => item.id === id) || state.cases[0];
  if (!selected) return;
  const view = !id || id === selected.id ? params.get('view') || 'overview' : 'overview';
  if (await openSavedReview(selected.id, {view}) && id && id !== selected.id) {
    showError('The requested review is unavailable. The latest review is open.');
  }
}

async function openSavedReview(id, {view = 'overview', push = false} = {}) {
  const generation = invalidateCaseReads();
  try {
    const initial = await api(caseURL(id));
    if (generation !== caseGeneration) return;
    setModel(initial, {view, push});
    return true;
  } catch (error) {
    if (generation !== caseGeneration) return;
    scheduleInvestigation();
    scheduleCommitHistory();
    throw error;
  }
}

function openWorkProposal(model,job) {
  let result;
  if (model.request_workflow && ['architect','developer'].includes(job.phase)) {
    if (state.tab!==job.phase) selectTab(job.phase);
    const item = byId('workflow-job-'+job.id);
    if (item?.dataset.receipt===job.receipt) result = item;
  }
  if (!result) {
    if (state.tab!=='engineering') selectTab('engineering');
    result = byId('engineering-result-'+job.receipt);
  }
  if (!result) return;
  for (let ancestor=result.closest('details'); ancestor; ancestor=ancestor.parentElement.closest('details')) ancestor.open = true;
  const proposal = result.querySelector(':scope > details');
  if (proposal) proposal.open = true;
  result.focus();
}

const currentCaseGeneration = () => caseGeneration;

const {
  cancelCommitRefresh, resetCommitHistory, scheduleCommitHistory, refreshCommitHistory,
  paintCommitHistory, refreshSourceStatus, reviewLifecycle
} = createHistory({ currentCaseGeneration, perform, setModel, state });
const { amendRequest, setupForm, openProjects } = createProjects({ currentCaseGeneration, openSavedReview, perform, setModel, state });
const { buildInvestigationPanel } = createInvestigation({ render, state, updateReview });
const { approveWork, workSelectionForm, buildWorkQueue } = createWorkQueue({ openArchitectAdvisoryReview, openDeveloperTask, state, updateReview });
const { dependencyEvidence } = createDependencies({ openWorkProposal, updateReview, workSelectionForm });
const { actionCard, dependencyScopeControl, evidenceControls, localCheckControl, referenceControl, taskControl } = createVerification({ updateReview });
const { overview, applicationOverview, updatedOverview, workflowOwner } = createOwner({
  actionCard, amendRequest, dependencyScopeControl, evidenceControls, localCheckControl, openArchitectAdvisoryReview,
  openDeveloperTask, openWorkQueue, referenceControl, reviewLifecycle, selectTab, taskControl, updateReview
});
const { assuranceCard } = createAssurance({ approveWork, evidenceControls, openDeveloperTask, selectTab, updateReview, workSelectionForm });
const { decisionArchitect, scenarioArchitect, workflowArchitect } = createArchitect({
  amendRequest, dependencyEvidence, openWorkQueue, selectTab, updateReview, workSelectionForm
});
const { decisionDeveloper, scenarioDeveloper, workflowDeveloper } = createDeveloper({
  approveWork, dependencyEvidence, dependencyScopeControl, openArchitectAdvisoryReview, openWorkQueue,
  referenceControl, reviewLifecycle, selectTab, selection: developerSelection, taskControl, updateReview, workSelectionForm
});
const { specialist } = createEvidence({
  applicationOverview, decisionArchitect, decisionDeveloper, dependencyEvidence, evidenceControls,
  scenarioArchitect, scenarioDeveloper, state, updatedOverview, viewLabel
});

export function startWorkspace() {
  sidebarLayout.addEventListener('change', () => {
    byId('tabs').setAttribute('aria-orientation', sidebarLayout.matches ? 'vertical' : 'horizontal');
  });
  byId('change-project').prepend(icon('switch'));
  byId('change-project').addEventListener('click', openProjects);
  document.querySelectorAll('[data-close]').forEach(control => control.addEventListener('click', () => {
    if (!state.busy) control.closest('dialog').close();
  }));
  byId('project-dialog').addEventListener('cancel', event => { if (state.busy) event.preventDefault(); });
  document.addEventListener('close', event => {
    if (event.target instanceof HTMLDialogElement && !state.busy && displayedModel && displayedModel !== state.model) {
      const deferred = refreshRoleView();
      investigationPanel?.update(state.model.investigation, deferred);
    }
  }, true);
  window.addEventListener('popstate', async () => {
    try { await restoreLocation(); }
    catch (error) { showError(error.message); }
  });
  initialise();
}
