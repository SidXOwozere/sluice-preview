import { button, byId, cardActions, decisionCard, disclosure, element, heading, ragBadge, sectionDetails, workSpinner } from '../dom.js';
import { caseURL } from '../api.js';
import { comparison, localCheckEvidence, taskVerificationResult } from '../verification.js';
import { reviewDecisions, workResultDetails } from '../work-queue.js';
import { requestStage } from './assessment.js';
import { consumerDeveloper } from './consumer.js';
import { createDeveloperReview } from './developer-review.js';

export function createDeveloper({ approveWork, dependencyEvidence, dependencyScopeControl, openArchitectAdvisoryReview, openWorkQueue, referenceControl, reviewLifecycle, selectTab, selection, taskControl, updateReview, workSelectionForm }) {
  const { pythonAcceptanceControl, developerApproval, developerDecisionControls } = createDeveloperReview({ approveWork, updateReview });

  function decisionDeveloper(model) {
    const view = element('div','developer-work');
    view.append(heading('Development tasks','list',model.work_queue
      ? button('Open work queue','button subtle',openWorkQueue,'list') : null));
    for (const t of model.decision_dashboard.tasks) {
      const card = decisionCard(t.title,'code');
      const title = card.querySelector('h2');
      title.id = 'developer-task-'+t.id;
      title.tabIndex = -1;
      card.append(element('p','task-status',[t.id,t.executor,t.status].filter(Boolean).join(' · ')),element('p','',t.why));
      const rows = [
        {title:'Affected files',detail:t.files.join(', ') || (t.action === 'reference' ? 'Case journal only. No source file edit.' : 'No implementation file has been established for this task.')},
        {title:'Acceptance',detail:t.acceptance},{title:'Verification',detail:t.verify},
        {title:'Dependencies',detail:t.depends.join(', ') || 'Independent of the other listed tasks.'},
        {title:'Execution scope or blocker',detail:t.blocker},{title:'Effort',detail:t.effort}];
      const details = sectionDetails(rows);
      if (t.commands?.length) details.append(element('pre','',t.commands.join('\n')));
      const instructions = disclosure('Files, acceptance and verification',details);
      instructions.id = 'developer-verification-'+t.id;
      card.append(instructions);
      if (t.advisory_review && model.dependency_details?.length) {
        card.append(button('Open advisory review in Architect','button subtle',openArchitectAdvisoryReview,'arrow'));
      }
      if (t.id==='CHECK' && model.can_record_example) card.append(referenceControl(model));
      const control = taskControl(model,t);
      if (control) card.append(control);
      if (t.run_limit) card.append(element('p','scope',t.run_limit));
      if (t.task_receipt) {
        const receipt = taskVerificationResult(model,t.task_receipt);
        receipt.id = 'task-evidence-'+t.id;
        card.append(receipt);
      }
      if (!control && (t.commands?.length || t.handoff) && t.executor === 'Developer') {
        const queue = model.work_queue;
        const offer = queue?.offers.find(item=>item.scope.task===t.id && item.codex!=='none');
        if (offer && !queue.active && t.status!=='Verified') {
          card.append(disclosure('Prepare Codex handoff',workSelectionForm(model,{...queue,offers:[offer]},true,
            {approvalLabel:'Approve and send to Codex',preselected:offer.id,bulk:true})));
        }
      }
      if (t.scope_check) {
        const scope = dependencyScopeControl(model);
        if (scope) card.append(scope);
      }
      if (t.status === 'Verified' && model.comparison && ['DOC','EXEC'].includes(t.id)) {
        card.append(comparison(model.comparison));
        const link = element('a','download-link','Download verified patch');
        link.href = caseURL(model.id)+'/patch'; link.download = 'isolated-change.diff'; card.append(link);
      }
      view.append(card);
    }
    if (model.review_purpose && model.mode === 'existing') view.append(reviewLifecycle(model));
    return view;
  }

  function scenarioDeveloper(model) {
    const plan = model.scenario_plan;
    const view = element('div','developer-work');
    view.append(heading('Development sequence and acceptance checks','list'));
    for (const task of plan.tasks) {
      const card = decisionCard(task.id+' · '+task.title,'code');
      card.append(element('p','task-status','Proposed · '+(task.depends.length?'After '+task.depends.join(', '):'Start here')),
        element('p','',task.detail));
      const checks = plan.checks.filter(check=>check.task_id===task.id);
      for (const check of checks) {
        const scenario = plan.scenarios.find(s=>s.id===check.scenario_id);
        card.append(element('h3','minor-heading',check.scenario_id+' · '+check.id+' · Acceptance check pending'),
          sectionDetails([{title:'Initial state',detail:check.initial_state},{title:'Action',detail:check.action},
            {title:'Expected outcome',detail:check.expected},{title:'Verification',detail:check.method}]));
        if (scenario) card.append(element('p','scope','Design decision '+scenario.decision_id));
      }
      view.append(card);
    }
    return view;
  }

  function developerTaskSections(task, sections) {
    const tabs = element('div','developer-section-tabs');
    tabs.setAttribute('role','tablist');
    tabs.setAttribute('aria-label','Task views');
    const choices = [];
    const show = key => {
      selection.section = key;
      for (const {id,toggle,body} of choices) {
        const selected = id===key;
        toggle.setAttribute('aria-selected',String(selected));
        toggle.tabIndex = selected ? 0 : -1;
        body.hidden = !selected;
      }
    };
    for (const [id,label,body] of sections) {
      const toggle = button(label,'developer-section-tab',()=>show(id));
      toggle.id = 'developer-section-'+task.id+'-'+id;
      body.id = toggle.id+'-panel';
      body.classList.add('developer-section');
      toggle.setAttribute('role','tab');
      toggle.setAttribute('aria-controls',body.id);
      body.setAttribute('role','tabpanel');
      body.setAttribute('aria-labelledby',toggle.id);
      choices.push({id,toggle,body});
      tabs.append(toggle);
    }
    tabs.addEventListener('keydown',event=>{
      const index = choices.findIndex(({toggle})=>toggle===event.target);
      const next = {ArrowLeft:index-1,ArrowRight:index+1,Home:0,End:choices.length-1}[event.key];
      if (index<0 || next===undefined) return;
      event.preventDefault();
      const {id,toggle} = choices[(next+choices.length)%choices.length];
      show(id);
      toggle.focus();
    });
    return {tabs,select(key) {
      show(choices.some(choice=>choice.id===key) ? key : 'task');
    }};
  }

  function workflowDeveloper(model) {
    const view = element('div','request-workflow-view');
    if (!model.request_workflow.approved) {
      const waiting = decisionCard('Waiting for Architect approval','check');
      waiting.append(element('p','','The architect needs to sign off the request before Developer work opens.'),
        button('Open Architect review','button subtle',()=>selectTab('architect'),'arrow'));
      view.append(requestStage(model),waiting);
      return view;
    }

    const work = decisionCard('Development tasks','code');
    work.classList.add('developer-workspace');
    view.append(work);
    const tasks = model.decision_dashboard?.tasks || model.scenario_plan?.tasks || [];
    if (!tasks.length) {
      work.append(element('p','scope','No development tasks are recorded.'));
      return view;
    }

    const queue = model.work_queue;
    const taskFor = (kind,task) => kind==='acceptance-draft' ? 'PY-PILOT' : task;
    const allOffers = (queue?.offers || []).filter(offer=>tasks.some(task=>task.id===taskFor(offer.kind,offer.scope.task)));
    const offers = allOffers.filter(offer=>offer.prior!=='Verified');
    const jobs = (queue?.batches || []).flatMap(batch=>batch.jobs).filter(job=>job.phase==='developer');
    const active = job => ['queued','running'].includes(job?.status);
    const entries = tasks.map(task=>{
      const available = offers.filter(item=>taskFor(item.kind,item.scope.task)===task.id);
      const offer = available.find(item=>item.kind==='verify-candidate') || available[0];
      const job = jobs.find(job=>taskFor(job.kind,job.task)===task.id);
      const comparison = model.candidate_results?.[task.id];
      const result = comparison || (job?.result?.comparison ? job.result : null);
      const review = model.request_workflow.task_reviews?.[task.id];
      const decision = review?.decision;
      const reviewStatus = reviewDecisions[decision?.decision]?.[0];
      const outcome = {verified:'Candidate verified',failed:'Candidate failed',blocked:'Candidate blocked',
        incomplete:'Comparison incomplete'}[comparison?.status];
      const status = active(job) ? 'Running' : offer?.kind==='verify-candidate' ? 'Approval needed' :
        outcome || (['Verified','Failed','In Progress'].includes(task.status) ? task.status :
          reviewStatus || (offer ? 'Ready' : job?.result?.choice==='hold' ? 'Hold' :
            job?.status==='needs-review' ? 'Review needed' : task.status || 'Planned'));
      return {task,offer,job,result,status,review,decision,reviewStatus};
    });
    const needsWork = item => !['Verified','Candidate verified','Review accepted','Review declined','Review deferred','Accepted'].includes(item.status);

    const layout = element('div','developer-layout');
    const list = element('ul','workflow-task-list');
    list.setAttribute('aria-label','Development tasks');
    const picker = element('label','developer-task-picker');
    const select = element('select');
    select.id = 'developer-task-select';
    picker.append('Choose task',select);
    const stage = element('div','developer-stage');
    layout.append(list,picker,stage);
    const panels = new Map();
    const choose = (id, focus=false) => {
      const section = selection.task===id ? selection.section : 'task';
      selection.task = id;
      select.value = id;
      for (const [key,{toggle,panel,sections}] of panels) {
        const selected = key===id;
        if (selected) toggle.setAttribute('aria-current','true');
        else toggle.removeAttribute('aria-current');
        panel.hidden = !selected;
        if (selected) {
          sections.select(section);
          if (focus) byId('developer-title-'+id)?.focus();
        }
      }
    };
    select.addEventListener('change',()=>choose(select.value));
    for (const [index,{task,offer,job,result,status,review,decision,reviewStatus}] of entries.entries()) {
      const row = element('li','developer-task');
      const panel = element('div','developer-task-body');
      panel.id = 'developer-panel-'+task.id;
      panel.hidden = true;
      const toggle = button(task.title,'developer-task-toggle',()=>choose(task.id));
      toggle.id = 'developer-task-'+task.id;
      toggle.setAttribute('aria-controls',panel.id);
      const tones = {Ready:'Grey',Running:'Amber','In Progress':'Amber','Needs Approval':'Amber','Approval needed':'Amber',
        Verified:'Green','Candidate verified':'Green',Failed:'Red','Candidate failed':'Red',Blocked:'Amber',
        Accepted:'Green','Ready for owner review':'Amber','Retest needed':'Amber','Changes requested':'Amber',
        'Revision check unavailable':'Amber','Integration failed':'Red',
        'Candidate blocked':'Amber','Review needed':'Amber','Comparison incomplete':'Amber',Hold:'Amber'};
      const badge = ragBadge({state:status,color:status===reviewStatus ? reviewDecisions[decision.decision][1] : tones[status] || 'Grey'});
      toggle.append(badge.cloneNode(true));
      row.append(toggle);
      list.append(row);
      select.add(new Option(task.title,task.id));
      stage.append(panel);
      const title = element('h3','developer-task-title',task.title);
      title.tabIndex = -1;
      title.id = 'developer-title-'+task.id;
      const heading = element('div','developer-task-heading');
      heading.append(badge,title);
      panel.append(heading);
      const nextStep = element('div','developer-next-step');
      const sections = [['task','Next step',nextStep]];
      const packages = task.advisory_review ? model.dependency_details : null;
      const matches = packages?.reduce((count,pkg)=>count+pkg.advisories.length,0);
      const reason = matches ? 'The dependency audit recorded '+matches+' advisory matches.' :
        (task.action==='run-local' ? model.local_check?.detail : null) || task.why || task.detail;
      if (reason) nextStep.append(element('p','developer-task-reason',reason));

      const receipt = task.task_receipt;
      const compared = result?.comparison;
      let summary = active(job) ? (job.status==='queued' ? 'Queued. The result will appear here.' :
        'Work is running in the background. The result will appear here.') :
        result?.summary || (task.status==='Verified' ? receipt?.summary : job?.summary || receipt?.summary);
      if (status==='Candidate verified' && compared) {
        const passed = compared.candidate.counts.passed;
        summary = passed+(passed===1 ? ' test passed' : ' tests passed')+' on both copies. Peak decision sites fell from '+
          compared.baseline.peak+' to '+compared.candidate.peak+'.';
      } else if (status==='Hold') {
        summary = 'Keep the current implementation. The review did not select a patch for verification.';
      } else if (!active(job) && offer?.kind==='verify-candidate') {
        summary = 'A patch is ready for your review. Approve it to run the original tests on both copies.';
      } else if (status==='Review needed' && job?.result) {
        summary = packages?.length ? 'Review the proposed upgrades and confirm which packages affect the build or the shipped application.' :
          'A proposal is ready for review.';
      }
      if (decision && !active(job) && !compared && offer?.kind!=='verify-candidate') {
        summary = decision.decision==='request-changes' ? 'Revise the proposal before recording a follow-up decision.' : null;
      }
      if (summary) {
        const message = element('p','developer-task-outcome',summary);
        message.setAttribute('role','status');
        if (active(job)) message.prepend(workSpinner());
        nextStep.append(message);
      }
      if (decision) {
        const reading = element('div','developer-decision-summary');
        if (decision.reason) reading.append(element('p','scope',decision.reason));
        if (decision.prompt_override) reading.append(element('p','scope','Prompt override saved.'));
        if (reading.hasChildNodes()) nextStep.append(reading);
      }

      const available = element('div','developer-task-actions');
      if (task.consumer_verification && model.consumer_verification) {
        available.append(consumerDeveloper(model,updateReview,()=>selectTab('overview')));
      } else if (offer && !queue.active) {
        available.append(developerApproval(model,offer));
      } else if (!active(job) && task.status!=='Verified' && !queue?.active) {
        const control = !allOffers.some(item=>taskFor(item.kind,item.scope.task)===task.id) && taskControl(model,task);
        if (control) available.append(control);
        else if (task.code_review && model.local_check?.available && !model.local_check.result) {
          available.append(button('Run the original tests first','button subtle',()=>choose('LOCAL',true),'arrow'));
        }
      } else if (offer && queue?.active && !active(job)) {
        available.append(element('p','scope','Approve this task after the current batch finishes.'));
      }
      if (!summary && !decision && !available.childElementCount && task.status==='Blocked' && task.blocker) {
        nextStep.append(element('p','scope',task.blocker));
      }
      if (task.id==='PY-PILOT' && model.python_acceptance && !queue?.active && task.status!=='Verified') {
        const acceptance = pythonAcceptanceControl(model,offer?.kind==='acceptance-draft');
        if (acceptance?.tagName==='DETAILS') available.append(acceptance);
      }
      if (available.childElementCount) nextStep.append(available);
      const reviewClosed = decision && decision.decision!=='request-changes';
      const decisionControls = review && !queue?.active && developerDecisionControls(model,review);

      const notes = element('div');
      const details = [
        {title:'Acceptance',detail:task.acceptance},
        {title:'Verification',detail:packages?.length ? task.verify?.replace('Use the linked OSV records in Architect.',
          'Use the linked OSV records in this task’s Evidence.') : task.verify},
        {title:'Affected files',detail:task.files?.join(', ')},
        {title:'Depends on',detail:task.depends?.join(', ')},
        {title:'Execution prerequisite',detail:task.run_limit || task.blocker},
        ...((model.scenario_plan?.checks || []).filter(check=>check.task_id===task.id).map(check=>({
          title:check.scenario_id+' · Acceptance check',detail:[check.expected,check.method].join(' ')
        })))
      ].filter(item=>item.detail);
      if (details.length) {
        const requirements = element('dl','developer-requirements');
        for (const item of details) {
          requirements.append(element('dt','',item.title),element('dd','',item.detail));
        }
        notes.append(requirements);
      }
      if (task.commands?.length) notes.append(element('pre','',task.commands.join('\n')));
      if (task.id==='CHECK' && model.can_record_example && task.action!=='reference') notes.append(referenceControl(model));
      if (task.scope_check) {
        const scope = dependencyScopeControl(model);
        if (scope) notes.append(scope);
      }
      const evidence = element('div','developer-reading');
      if (result) evidence.append(workResultDetails(result));
      if (task.id==='LOCAL' && model.local_check?.result) evidence.append(localCheckEvidence(model.local_check));
      if (task.id==='EXEC' && model.native_summary) {
        evidence.append(sectionDetails(model.native_summary.checks.map(check=>({
          title:check.name+' · '+check.status, detail:check.summary
        }))));
      }
      if (job?.result && !job.result.comparison && !active(job)) {
        const proposal = element('div','developer-reading');
        proposal.append(element('p','',job.result.summary),workResultDetails(job.result));
        if (job.receipt) proposal.append(element('p','scope','Receipt SHA-256 '+job.receipt));
        sections.push(['proposal','Proposal',proposal]);
      }
      if (receipt) {
        const recorded = taskVerificationResult(model,receipt);
        const reading = result || job?.result ? recorded : recorded.lastElementChild;
        reading.id = 'task-evidence-'+task.id;
        evidence.append(reading);
      }
      if (packages?.length) {
        evidence.append(dependencyEvidence(packages,'',model,false));
      }
      if (decision) {
        const record = element('div','developer-decision-summary');
        record.append(element('h4','',reviewStatus),element('p','',decision.who+' · '+decision.recorded_at));
        if (decision.reason) record.append(element('p','',decision.reason));
        if (decision.evidence) record.append(element('p','','Supporting evidence · '+decision.evidence));
        if (decision.prompt_override) record.append(element('p','','Prompt override · '+decision.prompt_override));
        record.append(element('p','scope',decision.scope.proposal ?
          'Proposal receipt · '+decision.scope.proposal : 'Assessment evidence · '+decision.scope.measurement));
        if (decisionControls && reviewClosed) record.append(disclosure('Change decision',decisionControls));
        evidence.prepend(record);
      }
      if (notes.childElementCount) sections.push(['requirements','Requirements',notes]);
      if (evidence.childElementCount) sections.push(['evidence','Evidence',evidence]);
      const controls = developerTaskSections(task,sections);
      panel.append(controls.tabs,...sections.map(section=>section[2]));
      if (decisionControls && !reviewClosed) panel.append(decisionControls);
      if (!needsWork(entries[index]) || reviewClosed) {
        const following = entries.slice(index+1).find(needsWork) || entries.slice(0,index).find(needsWork);
        if (following) panel.append(cardActions(button('Next task','button subtle',()=>choose(following.task.id,true),'arrow')));
      }
      panels.set(task.id,{toggle,panel,sections:controls});
    }
    const next = entries.find(item=>active(item.job)) || entries.find(item=>item.offer?.kind==='verify-candidate') ||
      entries.find(item=>item.task.id==='LOCAL' && model.local_check?.available && !model.local_check.result) ||
      entries.find(item=>item.task.id===model.decision_dashboard?.next_id && needsWork(item)) ||
      entries.find(needsWork);
    choose(panels.has(selection.task) ? selection.task : (next || entries[0]).task.id);
    work.append(layout);
    if (!queue?.active && offers.length>1) {
      work.append(disclosure('Approve several tasks',workSelectionForm(model,{...queue,offers},true)));
    }
    if (model.review_purpose && model.mode==='existing') {
      view.append(disclosure('Retest after repository changes',reviewLifecycle(model)));
    }
    return view;
  }

  return { decisionDeveloper, scenarioDeveloper, workflowDeveloper };
}
