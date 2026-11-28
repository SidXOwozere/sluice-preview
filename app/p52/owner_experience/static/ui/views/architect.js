import { architectureCard } from '../diagrams.js';
import { bullets, button, byId, cardActions, decisionCard, disclosure, element, ragBadge, sectionDetails, workSpinner } from '../dom.js';
import { workResultDetails } from '../work-queue.js';
import { requestStage } from './assessment.js';

export function createArchitect({ amendRequest, dependencyEvidence, openWorkQueue, selectTab, updateReview, workSelectionForm }) {
  function decisionArchitect(model) {
    const view = element('div','audience-grid');
    const design = decisionCard('Architecture decision','map');
    design.append(element('h3','decision-verdict',model.decision_dashboard.strategy),sectionDetails(model.decision_dashboard.architecture_readings));
    if (model.review_purpose) design.append(disclosure('What to verify before proceeding',sectionDetails([
      {title:'Integration boundary',detail:'Identify the entry point the application will call, the data it passes across that boundary and the component that owns configuration and failure handling.'},
      {title:'Acceptance example',detail:'Use the stated objective to choose a representative end-to-end example and an expected outcome. Record the integration revision and run it again when the interface or configuration changes.'}
    ])));
    const data = model.decision_dashboard;
    const pilot = data.tasks.find(t => t.id === data.next_id);
    if (pilot) design.append(element('p','execution-note',(pilot.executor || 'Execution')+' · '+pilot.status+' — '+pilot.blocker));
    if (data.extension_plan && Object.keys(data.extension_plan.references).length) {
      const sources = element('div','scope-content');
      for (const [label,url] of Object.entries(data.extension_plan.references)) {
        const link = element('a','download-link',label);
        link.href=url; link.target='_blank'; link.rel='noreferrer'; sources.append(link);
      }
      design.append(disclosure('Platform and tool documentation',sources));
    }
    const diagram = architectureCard(model);
    if (model.architecture.mermaid) diagram.append(disclosure('Mermaid source',element('pre','',model.architecture.mermaid)));
    view.append(design,diagram);
    if (model.dependency_details?.length) {
      const packages = model.dependency_details;
      const advisories = dependencyEvidence(packages,'Dependency vulnerability advisories',model);
      advisories.id = 'architect-advisory-review';
      advisories.tabIndex = -1;
      advisories.classList.add('condition-panel');
      const count = model.health?.counts?.advisory_ids;
      const scope = element('div','advisory-context');
      if (Number.isInteger(count)) scope.append(element('p','',count+' advisory IDs matched versions in the assessed dependency evidence.'));
      if (packages.every(pkg => pkg.dependency_group === 'development')) {
        scope.append(element('p','','All recorded matches are in development dependencies.'));
      }
      scope.append(element('p','scope','Check how the dependency is used to establish exposure and choose a compatible fix. Open an advisory to see its affected versions and fixes on OSV.'));
      if (packages.some(pkg=>pkg.upgrade_review)) {
        scope.append(element('p','scope','Expand a package to find a stable upgrade and prepare a Codex handoff.'));
      }
      advisories.firstElementChild.after(scope);
      view.append(advisories);
    }
    if (model.health?.criteria?.length) {
      const coverage = decisionCard('Checks and coverage','check');
      coverage.classList.add('condition-panel');
      coverage.append(element('p','scope','Pilot rules evaluated on the assessed commit. Continuous enforcement needs evidence from the project’s validation workflow.'));
      const checks = model.health.criteria.map(check=>({
        title:check.name+' · '+check.status,detail:check.requirement+' '+check.detail
      }));
      coverage.append(disclosure('Pilot rules and results',sectionDetails(checks)),
        button('Open engineering receipts','rule-link',()=>selectTab('engineering'),'arrow'));
      view.append(coverage);
    }
    return view;
  }

  function scenarioArchitect(model) {
    const plan = model.scenario_plan;
    const view = element('div','audience-grid');
    const design = decisionCard('Proposed design decisions','decision');
    design.append(element('h3','decision-verdict',plan.recommendation.title),
      element('p','decision-reason',plan.recommendation.detail),
      sectionDetails(plan.decisions.map(d=>({title:d.scenario_id+' · '+d.id+' · '+d.title,detail:d.detail}))),
      disclosure('Alternatives and trade-offs',sectionDetails(plan.options)));
    if (plan.constraint_coverage?.length) design.append(disclosure('Constraints and verification coverage',sectionDetails(
      plan.constraint_coverage.map(c=>({title:c.text,detail:[c.status,c.detail,c.task_id].filter(Boolean).join(' · ')})))));
    else if (plan.brief_constraints.length) design.append(disclosure('Constraints from the brief',bullets(plan.brief_constraints)));
    view.append(design,architectureCard(model));
    return view;
  }

  function latestWorkflowResults(model, phase) {
    const queue = model.work_queue;
    const seen = new Set();
    const jobs = [];
    for (const batch of queue?.batches || []) {
      for (const job of batch.jobs) {
        if (job.phase!==phase || seen.has(job.id)) continue;
        seen.add(job.id);
        jobs.push(job);
      }
    }
    if (!jobs.length) return null;
    const active = jobs.filter(job=>job.status==='queued' || job.status==='running');
    const result = decisionCard(active.length ? 'Approved work in progress' :
      phase==='architect' ? 'Review architecture results' : 'Developer work results','check');
    result.id = 'workflow-work-activity';
    result.tabIndex = -1;
    if (active.length) {
      const status = element('p','workflow-feedback',active.length+' task'+(active.length===1?'':'s')+
        ' queued or running. Results will appear here automatically.');
      status.setAttribute('role','status');
      status.prepend(workSpinner());
      result.append(status);
    } else {
      const signed = new Set((model.request_workflow.approval?.evidence || []).map(item=>item.receipt));
      const pending = jobs.filter(job=>job.status==='needs-review' && !signed.has(job.receipt)).length;
      const attention = jobs.filter(job=>['failed','blocked','incomplete'].includes(job.status)).length;
      const counts = [pending===jobs.length ? '' : jobs.length+' recorded',pending ? pending+' to review' : '',
        attention ? attention+' need attention' : ''];
      result.append(element('p','scope',counts.filter(Boolean).join(' · ')));
    }
    const list = element('ul','detail-list');
    for (const job of jobs) {
      const item = element('li');
      item.id = 'workflow-job-'+job.id;
      item.tabIndex = -1;
      if (job.receipt) item.dataset.receipt = job.receipt;
      item.append(element('strong','',job.title),element('p','scope',
        [job.status.replace('-',' '),job.summary].filter(Boolean).join(' · ')));
      if (job.result) {
        item.append(disclosure(job.result.comparison?'View test comparison':'Review proposal',workResultDetails(job.result)));
      }
      list.append(item);
    }
    const activity = element('div','scope-content');
    activity.append(list,cardActions(button('Open work evidence','button subtle link-action',openWorkQueue,'arrow')));
    if (phase==='architect') activity.prepend(element('p','scope',
      'Review the proposed changes, verification steps and tool results before signing off.'));
    const runDetails = disclosure('View '+jobs.length+' work results',activity);
    runDetails.id = 'workflow-results-'+phase;
    runDetails.open = byId(runDetails.id)?.open || false;
    result.append(runDetails);
    if (!active.length && phase==='architect' && !model.request_workflow.approved && !model.question) {
      result.append(cardActions(button('Go to design sign-off','button subtle',()=>{
        const signoff = byId('design-signoff-form');
        if (signoff) signoff.open = true;
        byId('design-signoff')?.focus();
      },'arrow')));
    }
    return result;
  }

  function designSignoff(model) {
    const flow = model.request_workflow;
    const card = decisionCard(flow.approved ? 'Design approved' : 'Architect sign-off','check');
    const title = card.querySelector('h2');
    const waiting = !flow.enrolled || model.work_queue?.active || model.question;
    const status = flow.approved ? {state:'Signed off',color:'Green'} : waiting ?
      {state:'Waiting',color:'Amber'} : {state:'Approval needed',color:'Amber'};
    title.parentElement.append(ragBadge(status));
    title.id = 'design-signoff';
    title.tabIndex = -1;
    if (flow.approved) {
      card.append(element('p','','Signed off by '+flow.approval.who+'.'),
        button('Open approved Developer work','button primary',()=>selectTab('developer'),'arrow'),
        disclosure('Sign-off rationale',element('p','scope',flow.approval.note)));
      return card;
    }
    if (waiting) {
      const reason = !flow.enrolled ? 'Start the design review from Owner.' :
        model.work_queue?.active ? 'Wait for the running work, then review the results before signing off.' :
        'Resolve the open Owner decision before approving the design.';
      card.append(element('p','',reason));
      return card;
    }
    const form = element('form','workflow-signoff');
    const items = new Map();
    for (const item of flow.checklist) {
      const row = element('label','workflow-confirm');
      const box = element('input');
      box.type = 'checkbox';
      box.id = 'signoff-'+item.id;
      row.append(box,'Reviewed: '+item.title);
      form.append(row);
      items.set(item.id,box);
    }
    const reviewer = element('input');
    reviewer.id = 'architect-reviewer';
    reviewer.required = true;
    reviewer.maxLength = 100;
    reviewer.minLength = 2;
    const name = element('label','field-label','Architect’s name');
    name.htmlFor = reviewer.id;
    const note = element('textarea');
    note.id = 'architect-review-note';
    note.rows = 3;
    note.required = true;
    note.minLength = 12;
    note.maxLength = 1000;
    const noteLabel = element('label','field-label','Evidence and rationale for approval');
    noteLabel.htmlFor = note.id;
    const noteHint = element('p','scope signoff-hint','Briefly record what supports approval. Use at least '+note.minLength+' characters.');
    noteHint.id = 'architect-note-hint';
    note.setAttribute('aria-describedby',noteHint.id);
    const feedback = element('p','scope signoff-hint');
    feedback.setAttribute('role','status');
    const error = element('p','notice error');
    error.hidden = true;
    error.setAttribute('role','alert');
    const approve = element('button','button primary','Sign off design and open Developer');
    approve.type = 'submit';
    approve.disabled = true;
    const selected = () => [...items].filter(([,box])=>box.checked).map(([id])=>id);
    function updateValidity() {
      const remaining = note.minLength - [...note.value.trim()].length;
      const missing = items.size - selected().length;
      const message = missing ? 'Confirm '+missing+' remaining checklist '+(missing===1?'item.':'items.') :
        [...reviewer.value.trim()].length < reviewer.minLength ? 'Enter the architect’s name.' :
        remaining > 0 ? 'Add '+remaining+' more '+(remaining===1?'character':'characters')+' to the approval note.' : '';
      feedback.textContent = message;
      feedback.hidden = !message;
      approve.disabled = Boolean(message) || !form.checkValidity();
      return !approve.disabled;
    }
    form.addEventListener('input',updateValidity);
    form.addEventListener('submit',event=>{
      event.preventDefault();
      if (updateValidity()) {
        updateReview('approve-design',{scope_digest:flow.scope_digest,reviewer:reviewer.value.trim(),
          note:note.value.trim(),items:selected(),approved:true},approve,'Recording sign-off…',model.revision,undefined,error)
          .finally(updateValidity);
      }
    });
    form.append(name,reviewer,noteLabel,noteHint,note,
      element('p','scope','The local record binds your sign-off to this request, its evidence and current design checklist.'),feedback,error,approve);
    updateValidity();
    const signoff = disclosure('Review and sign off',form);
    signoff.id = 'design-signoff-form';
    card.append(element('p','scope','Confirm the checklist and record your approval to unlock Developer work for this request.'),signoff);
    return card;
  }

  function dependencyDecisions(model) {
    const card = decisionCard('Dependency decisions','shield');
    card.id = 'architect-advisory-review';
    card.tabIndex = -1;
    const criteria = (model.health?.criteria || []).filter(({name})=>
      name==='Dependency audit coverage' || name==='Dependency match disposition');
    const outstanding = criteria.filter(({status})=>!['passed','not applicable'].includes(status));
    const blocker = outstanding.some(({status})=>['failed','blocked'].includes(status));
    if (outstanding.length) {
      card.querySelector('.card-heading').append(ragBadge({
        state:blocker ? 'Pilot blocked' : 'Pilot evidence missing',color:blocker ? 'Red' : 'Amber'
      }));
      card.append(element('p','scope',outstanding.map(check=>check.detail).join(' ')));
    } else {
      card.append(element('p','scope',criteria.some(check=>check.status==='passed') ?
        'The dependency checks meet the current pilot criteria. Review advisory matches and screen upgrades for follow-up.' :
        'Review advisory matches and screen upgrades before proposing changes.'));
    }
    const queue = model.work_queue;
    const flow = model.request_workflow;
    if (queue && flow.enrolled && !flow.approved && !queue.active) {
      const ready = queue.offers.filter(offer=>offer.kind==='upgrade-plan');
      const unscreened = queue.offers.filter(offer=>offer.kind==='dependency-screen' && offer.prior!=='no-candidate');
      if (ready.length) {
        const proposals = element('div','scope-content');
        proposals.append(element('p','scope','Codex proposes compatibility checks and changes for review.'),
          workSelectionForm(model,{...queue,offers:ready},true,{approvalLabel:'Approve and send upgrades to Codex',bulk:true}));
        card.append(disclosure('Send '+ready.length+' screened '+(ready.length===1 ? 'upgrade' : 'upgrades')+' to Codex',
          proposals,{state:'Ready to approve',color:'Amber'}));
      }
      if (unscreened.length) {
        const screen = element('div','scope-content');
        screen.append(element('p','scope','Look up newer stable releases on PyPI and screen them against the pinned OSV snapshot. A candidate still needs compatibility review.'),
          workSelectionForm(model,{...queue,offers:unscreened},true,{approvalLabel:'Approve and screen upgrades',bulk:true}));
        card.append(disclosure('Find candidates for '+unscreened.length+' '+(unscreened.length===1?'package':'packages'),
          screen,{state:'Action available',color:'Amber'}));
      }
    }
    const evidence = disclosure('Review advisory and upgrade evidence',
      dependencyEvidence(model.dependency_details,'',model));
    evidence.id = 'architect-advisory-evidence';
    card.append(evidence);
    if (queue?.batches.some(batch=>batch.jobs.some(job=>job.phase==='architect' && job.dependency))) {
      card.append(cardActions(button('View dependency work results','button subtle link-action',()=>{
        const results = byId('workflow-results-architect');
        if (results) results.open = true;
        byId('workflow-work-activity')?.focus();
      },'arrow')));
    }
    return card;
  }

  function workflowArchitect(model) {
    const view = element('div','request-workflow-view');
    const flow = model.request_workflow;
    view.append(requestStage(model));
    const results = latestWorkflowResults(model,'architect');
    if (results) view.append(results);
    const design = decisionCard('Architecture and requirements','map');
    design.append(element('p','',flow.recommendation || 'Use the request and acceptance criteria to choose an implementation approach.'));
    design.append(element('p','scope','Check what the request needs, how the system fits, and what must be verified.'));
    if (flow.requirements.length) design.append(disclosure('Business requirements · '+flow.requirements.length,
      sectionDetails(flow.requirements.map(requirement=>({
        title:requirement.id+' · '+requirement.statement,detail:requirement.acceptance.join(' ')
      })))));
    const plan = model.scenario_plan;
    if (plan) {
      design.append(element('p','scope',plan.recommendation.detail),disclosure('Design decisions',sectionDetails(plan.decisions.map(decision=>({
        title:decision.scenario_id+' · '+decision.title,
        detail:decision.detail+' '+(plan.scenarios.find(scenario=>scenario.id===decision.scenario_id)?.required_outcome || '')
      })))),disclosure('Alternatives and trade-offs',sectionDetails(plan.options)));
    } else if (model.decision_dashboard?.architecture_readings?.length) {
      design.append(disclosure('Design rationale and trade-offs',sectionDetails(model.decision_dashboard.architecture_readings)));
    }
    if (model.architecture?.mermaid) {
      const diagram = architectureCard(model);
      const diagramBody = element('div','architecture-evidence');
      diagramBody.append(diagram,disclosure('Mermaid source',element('pre','',model.architecture.mermaid)));
      design.append(disclosure('View architecture diagram',diagramBody));
    }
    design.append(disclosure('Architecture checklist · '+flow.checklist.length,sectionDetails(flow.checklist.map(item=>({title:item.title,
      detail:item.acceptance+' · '+item.requirements.join(', ')})))));
    if (flow.enrolled && !flow.approved && !model.work_queue?.active) {
      const offers = model.work_queue?.offers?.filter(item=>item.category==='Architecture') || [];
      if (offers.length) {
        const handoff = element('div','scope-content');
        handoff.append(element('p','scope','Codex returns proposals for you to review before signing off.'),
          workSelectionForm(model,{...model.work_queue,offers},true));
        design.append(disclosure('Ask Codex to review · '+offers.length,handoff));
      } else if (!results) {
        design.append(element('p','scope','Review manually or enable hosted Codex on a trusted source for scoped proposals.'));
      }
    }
    design.append(cardActions(button('Open engineering evidence','button subtle link-action',()=>selectTab('engineering'),'arrow'),
      button('Amend scope','button subtle',()=>amendRequest(model))));
    view.append(design);
    if (model.dependency_details?.length) view.append(dependencyDecisions(model));
    view.append(designSignoff(model));
    return view;
  }

  return { decisionArchitect, scenarioArchitect, workflowArchitect };
}
