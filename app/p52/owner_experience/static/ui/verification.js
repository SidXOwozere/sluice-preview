import { bullets, button, decisionCard, disclosure, element, heading, icon, sectionDetails } from './dom.js';
import { caseURL } from './api.js';

export function comparison(data) {
  const block = element('div', 'comparison');
  if (data.summary) block.append(element('p', 'result-summary', data.summary));
  if (!data.checks?.length) return block;
  const table = element('table');
  const caption = element('caption', 'sr-only', 'Baseline and candidate checks');
  const header = table.createTHead().insertRow();
  for (const label of ['Check', 'Baseline', 'Candidate']) {
    const th = element('th', '', label);
    th.scope = 'col';
    header.append(th);
  }
  const body = table.createTBody();
  for (const check of data.checks) {
    const row = body.insertRow();
    const name = element('th', '', check.name);
    name.scope = 'row';
    row.append(name);
    for (const value of [check.baseline, check.candidate]) {
      const cell = row.insertCell();
      const text = String(value ?? 'Unmeasured');
      if (/^(fail(ed|ure)?\b|[1-9]\d* fail)/i.test(text)) cell.className = 'failed';
      if (/^pass(ed)?\b/i.test(text)) cell.className = 'passed';
      cell.textContent = text;
    }
  }
  table.prepend(caption);
  block.append(table);
  return block;
}

export function localCheckEvidence(check) {
  const result = check.result;
  const card = decisionCard('Local verification result','check');
  card.append(element('p','action-detail',result.summary),element('p','scope',check.limitation));
  for (const test of result.outcomes) {
    const detail = element('div','scope-content');
    if (test.location) detail.append(element('code','',test.location));
    if (test.diagnostic) detail.append(element('p','',test.diagnostic));
    for (const frame of test.trace || []) detail.append(element('p','scope',frame.path+':'+frame.line));
    for (const assertion of test.assertions || []) detail.append(element('pre','',assertion));
    if (test.requirement) detail.append(element('p','scope','Related wording in the request · '+test.requirement));
    card.append(disclosure(test.name+' · '+test.status,detail));
  }
  if (result.counts?.total > result.outcomes.length) card.append(element('p','scope',
    'Showing '+result.outcomes.length+' individual outcomes from '+result.counts.total+' tests.'));
  if (result.media.length) card.append(sectionDetails(result.media));
  card.append(element('p','scope','Receipt SHA-256 '+result.receipt_sha256));
  return card;
}

export function nativeNetworkScope(plan) {
  return plan.runtime?.system==='Linux' ? 'Project commands run offline. The HTTP fixture relay is unavailable on Linux.' :
    'Fixture networking is confined to a reserved loopback endpoint.';
}

export function taskVerificationResult(model, receipt) {
  const result = element('div','scope-content');
  result.append(element('p','',receipt.summary),
    element('p','scope','Receipt SHA-256 '+receipt.sha256));
  if (receipt.artifact) result.append(element('p','scope',receipt.artifact.name+' · SHA-256 '+receipt.artifact.sha256));
  if (receipt.counts) result.append(element('p','scope',Object.entries(receipt.counts).map(([name,count]) => count+' '+name).join(' · ')));
  if (receipt.codex) result.append(element('p','scope','Codex requested the approved task.'));
  for (const check of receipt.checks) {
    const evidence = element('div','scope-content');
    evidence.append(element('code','',check.command.join(' ')),
      element('p','scope','Exit '+(check.exit_code ?? 'unknown')+' · output SHA-256 '+check.output_sha256),
      element('pre','',check.output));
    const label = check.label || (check.path ? check.path+':'+check.line+' · '+check.status : check.command.slice(0,3).join(' '));
    result.append(disclosure(label,evidence));
  }
  const download = element('a','download-link','Download the case evidence');
  download.href = caseURL(model.id)+'/evidence';
  result.append(download);
  return disclosure('Recorded task evidence',result);
}

export function createVerification({ updateReview }) {
  function plan(model) {
    const block = element('div', 'plan');
    block.append(element('h3', 'minor-heading', 'Improvement plan'), element('p', 'plan-priority', model.plan[0].title));
    const details = sectionDetails(model.plan);
    block.append(disclosure('View plan', details));
    return block;
  }

  function actionCard(model) {
    const card = element('section', 'card action');
    if (model.review_summary) {
      card.append(heading(model.review_summary.title, 'decision'), element('p', 'action-detail', model.review_summary.detail));
      if (model.trial_state) card.append(element('p', 'action-detail', model.trial_state));
      if (!model.approval) return card;
    }
    if (model.comparison) {
      card.classList.add('has-results');
      card.append(heading('Verification results', 'compare'), comparison(model.comparison));
    } else if (model.question) {
      card.append(heading('Your decision', 'decision'));
      const form = element('form', 'decision-form');
      const fieldset = element('fieldset');
      const legend = element('legend', 'action-title', model.question.text);
      fieldset.append(legend);
      if (model.question.free_text) {
        const answer = element('textarea');
        answer.name = 'decision';
        answer.rows = 2;
        answer.required = true;
        answer.minLength = 8;
        answer.maxLength = 800;
        answer.setAttribute('aria-label', model.question.text);
        answer.placeholder = model.question.placeholder || '';
        answer.addEventListener('input', () => answer.setCustomValidity(''));
        fieldset.append(answer);
      }
      for (const choice of model.question.choices || []) {
        const label = element('label', 'choice');
        const input = element('input');
        input.type = 'radio';
        input.name = 'decision';
        input.value = choice.id;
        input.required = true;
        label.append(input, element('span', '', choice.label));
        fieldset.append(label);
      }
      const submit = element('button', 'button primary');
      submit.type = 'submit';
      submit.append('Save decision', icon('arrow'));
      form.append(fieldset, submit);
      form.addEventListener('submit', event => {
        event.preventDefault();
        const answer = String(new FormData(form).get('decision') || '').trim();
        if (!answer && model.question.free_text) {
          form.elements.decision.setCustomValidity('Enter your answer.');
          form.elements.decision.reportValidity();
          return;
        }
        if (answer) updateReview('answer', {answer}, submit, 'Saving decision…');
      });
      card.append(form);
    } else if (model.approval) {
      card.append(heading('Approval needed', 'decision'));
      if (model.answer_label) card.append(element('p', 'saved-answer', 'Decision · ' + model.answer_label));
      card.append(element('h3', 'action-title', model.approval.title));
      if (model.approval.detail) card.append(element('p', 'action-detail', model.approval.detail));
      card.append(element('p', 'action-detail', 'File to change · ' + model.approval.path));
      const inspection = sectionDetails(model.approval.checks);
      if (model.approval.instruction) {
        const line = element('li');
        line.append(element('h3', '', 'New README command'), element('code', '', model.approval.instruction));
        inspection.prepend(line);
      }
      card.append(disclosure('See the checks on both copies', inspection));
      const approve = button('Approve isolated fix', 'button primary',
        () => updateReview('approve', {approved: true, scope: model.approval.scope},
          approve, 'Checking isolated fix…', model.revision), 'arrow');
      card.append(approve);
    } else {
      card.append(heading('Next step', 'decision'));
      if (model.execution_limit) card.append(element('p','action-detail',model.execution_limit));
      if (model.answer_label) card.append(element('p', 'saved-answer', 'Decision · ' + model.answer_label));
      const next = model.requirement_next_step || model.plan?.[0];
      if (next) {
        card.append(element('h3', 'action-title', next.title), element('p', 'action-detail', next.detail));
        if (!model.health_areas && model.plan.length > 1) card.append(disclosure('Remaining plan', sectionDetails(model.plan.slice(1))));
        return card;
      }
      card.append(element('p', 'action-detail', model.status || 'Review the findings.'));
    }
    if (model.plan?.length && !model.health_areas) card.append(plan(model));
    return card;
  }

  function guideControl(model) {
    const approval = model.guide_approval;
    const scope = element('div','scope-content');
    scope.append(element('p','',approval.names.join(' · ')),
      element('p','','Only README.md changes in a disposable copy. Two isolated checks read README.md and __init__.py. No package import, installation or network access.'),
      bullets(approval.checks));
    const run = button('Approve and verify README change','button primary',() =>
      updateReview('approve',{approved:true,scope:approval.scope},run,'In Progress · verifying the isolated README…'),'check');
    scope.append(run);
    return disclosure('Review scope and approve',scope);
  }

  function referenceControl(model) {
      const form = element('form','scope-content');
      const label = element('label','','Which reference input and result would make the pilot acceptable?');
      const field = element('textarea'); field.required=true; field.minLength=8; field.maxLength=800; field.rows=3;
      field.value=model.pilot_example || ''; label.append(field); form.append(label);
      const save = element('button','button subtle','Save pilot example'); save.type='submit'; form.append(save);
      form.addEventListener('submit',event => {
        event.preventDefault();
        updateReview('answer',{answer:field.value.trim(),decision_kind:'pilot-example'},save,'Saving pilot example…');
      });
      return disclosure(model.pilot_example?'Review saved pilot example':'Record a pilot acceptance example',form);
  }

  function localCheckControl(model, includeDetail=true) {
    const check = model.local_check;
    if (!check?.available || check.result || model.read_only) return null;
    const scope = element('div','scope-content');
    if (includeDetail) scope.append(element('p','',check.detail));
    const inputs = element('div','scope-content');
    inputs.append(element('code','',check.command.join(' ')),sectionDetails([
      {title:'Test modules', detail:check.test_files.join(', ')},
      {title:'Fixture inputs', detail:check.fixtures.join(', ') || 'None'}]));
    scope.append(disclosure('Review command and inputs',inputs));
    const execute = button('Approve and run local checks','button primary',
      () => updateReview('run-local',{approved:true,scope_digest:check.scope_digest},execute,
        'Running isolated checks…',model.revision),'check');
    scope.append(execute);
    return scope;
  }

  function taskControl(model, task) {
    if (task.run_scope) return taskVerificationControl(model, task);
    if (task.action === 'run-local') return localCheckControl(model,false);
    if (task.action === 'reference' && model.can_record_example) return referenceControl(model);
    if (task.action === 'guide' && model.guide_approval) return guideControl(model);
    if (task.action === 'existing') {
      if (model.native_available) {
        const scope = element('div','scope-content');
        scope.append(element('p','','Exact locked npm dependencies, disabled install hooks and disposable copies. '+nativeNetworkScope(model.preflight)),
          sectionDetails(model.preflight.checks.map(c => ({title:c.name,detail:[c.summary,c.command?.join(' ')].filter(Boolean).join(' · ')}))));
        const run = button(model.authorised?'Resume approved checks':'Approve and run checks','button primary',
          () => updateReview('run-native',{approved:true,scope_digest:model.preflight.scope_digest},run,'In Progress · running isolated checks…'),'check');
        scope.append(run);
        return disclosure('Review execution scope',scope);
      }
      return actionCard(model);
    }
    return null;
  }

  function taskVerificationControl(model, task) {
    const offered = task.run_scope;
    const {plan,commit} = offered.scope;
    const scope = element('div','scope-content');
    scope.append(element('p','','Assessed commit '+commit),element('p','',plan.bootstrap),
      element('p','scope','Run in a disposable checkout with network access denied. Only this task receives the result.'));
    if (plan.checks) {
      for (const check of plan.checks) {
        scope.append(disclosure(check.path+':'+check.line,
          element('pre','',check.code+'\nExpected output\n'+check.expected.join('\n'))));
      }
    } else {
      scope.append(element('code','',plan.command),
        element('p','scope',plan.wheels+' pinned wheels · wheelhouse SHA-256 '+plan.wheelhouse_sha256));
    }
    if (plan.kind==='pilot') scope.append(disclosure('Review the exact acceptance test',element('pre','',plan.source)));
    const actions = element('div','evidence-buttons');
    const run = (label,withCodex) => {
      const confirm = button(label,'button '+(withCodex?'primary':'subtle'),() =>
        updateReview('run-task',{task:task.id,scope_digest:offered.scope_digest,approved:true,with_codex:withCodex},
          confirm,'Running this approved task…',model.revision),'check');
      actions.append(confirm);
    };
    if (offered.codex) {
      scope.append(element('p','scope','Codex receives the displayed task scope. The isolated runner records the result.'));
      run('Approve and run with Codex',true);
    }
    run('Approve offline run',false);
    scope.append(actions);
    return disclosure('Review and approve this task',scope);
  }

  function dependencyScopeControl(model) {
    if (!model.dependency_scope_available && !model.dependency_scope) return null;
    const host = element('div','scope-actions');
    if (!model.dependency_scope) {
      const run = button('Map dependency scope','button subtle',
        () => updateReview('map-dependency-scope',{},run,'Reading pinned dependency files…'),'list');
      host.append(run,element('p','scope','Reads the committed manifest and lock. No installs or network requests.'));
      return host;
    }
    const result = model.dependency_scope;
    const count = result.runtime_locked.length;
    const rows = [
      {title:'Declared runtime',detail:result.runtime_declared === null ? 'Dynamic or unknown' : result.runtime_declared.join(', ') || 'None declared'},
      {title:'Locked direct runtime',detail:result.runtime_locked.join(', ') || 'None listed'},
      {title:'Declared build requirements',detail:result.build_declared.join(', ') || 'None declared'},
      ...Object.entries(result.extras).map(([name,deps])=>({title:'Optional · '+name,detail:deps.join(', ') || 'No direct dependencies'})),
      ...Object.entries(result.groups).map(([name,deps])=>({title:'Group · '+name,detail:deps.join(', ') || 'No direct dependencies'}))
    ];
    const details = element('div','scope-content');
    details.append(element('p','',count+' direct runtime '+(count === 1 ? 'dependency' : 'dependencies')+' in the root lock entry.'),
      element('p','',result.lock_entries+' package entries across the lock. See Dependency risks for advisory coverage.'),sectionDetails(rows));
    host.append(disclosure('View mapped dependencies',details));
    return host;
  }

  function evidenceControls(model) {
    const controls = element('div', 'evidence-buttons');
    if (model.evidence_actions?.recheck) {
      const recheck = button('Recheck pinned evidence', 'button subtle',
        () => updateReview('recheck', {recheck: true}, recheck, 'Rechecking pinned source…'), 'compare');
      controls.append(recheck);
    }
    if (model.evidence_actions?.import_receipts) {
      const ingest = button('Import independent receipts', 'button subtle',
        () => updateReview('import-receipts', {import: true}, ingest, 'Checking receipt hashes…'), 'folder');
      controls.append(ingest);
    }
    return controls;
  }

  return { actionCard, dependencyScopeControl, evidenceControls, localCheckControl, referenceControl, taskControl };
}
