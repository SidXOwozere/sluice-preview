import { button, cardActions, decisionCard, disclosure, element, ragBadge, sectionDetails, showError } from '../dom.js';
import { api, caseURL } from '../api.js';

const colors = {Accepted:'Green','Integration failed':'Red','Retest needed':'Amber','Ready for owner review':'Amber',
  'Changes requested':'Amber','Revision check unavailable':'Amber',Blocked:'Amber'};

function field(label, control) {
  const output = element('label','field-label',label);
  output.append(control);
  return output;
}

function errorNotice() {
  const error = element('p','notice error');
  error.hidden = true;
  error.setAttribute('role','alert');
  return error;
}

function evidence(model) {
  const {check,decision,changed,unavailable} = model.consumer_verification;
  const content = element('div','scope-content');
  if (!check) {
    content.append(element('p','','No integration result has been attached. This follow-up is needed before production use.'));
    return content;
  }
  const source = check.linked_run ? 'Sluice test result · '+check.status : 'Externally reported · '+check.status;
  content.append(element('p','',check.consumer_name+' · '+source),sectionDetails([
    {title:'Scenario',detail:check.scenario}, {title:'Expected',detail:check.expected}, {title:'Observed',detail:check.observed}
  ]));
  if (check.linked_run) {
    const link = element('a','button subtle link-action','Open consumer assessment');
    link.href = '/?case='+encodeURIComponent(check.linked_run.case);
    content.append(link);
    if (check.observed!==check.linked_run.detail) content.append(element('p','scope',check.linked_run.detail));
    content.append(element('p','scope','Review whether this run covers the required integration and uses the assessed provider.'));
  }
  content.append(disclosure('Evidence scope',sectionDetails([
    {title:'Consumer commit',detail:check.consumer_commit},
    {title:'Provider commit',detail:check.provider_commit},
    {title:'Lockfile',detail:check.lockfile+' · SHA-256 '+check.lock_sha256},
    {title:'Command',detail:check.command.join(' ')},
    {title:'Environment',detail:check.environment},
    {title:'Consumer files tracked',detail:check.integration_paths.length ?
      check.integration_paths.join(', ')+' plus the lockfile and adjacent dependency files' : 'The whole committed consumer tree'},
    ...(check.attachment_sha256?[{title:'Attached receipt SHA-256',detail:check.attachment_sha256}]:[])
  ])));
  if (changed?.length) content.append(element('p','notice',
    changed.includes('provider') ? 'The provider changed. Assess the new provider revision before relying on this integration result.'
      : changed.includes('criterion') ? 'The acceptance criterion changed. Run the agreed scenario and attach a result against the current criterion.'
      : 'The consumer changed in the tracked scope. Rerun this integration scenario and attach the new result here.'));
  else if (unavailable) content.append(element('p','notice','The admitted checkouts are unavailable. The recorded outcome is retained.'));
  if (decision) content.append(element('p','scope',decision.owner+' · '+(decision.decision==='accept'?'Accepted this outcome':'Requested changes')+
    ' · '+new Date(decision.recorded_at).toLocaleString()),decision.note ? element('p','',decision.note) : '');
  return content;
}

export function consumerDeveloper(model, updateReview, openOwner) {
  const progress = model.consumer_verification;
  const content = evidence(model);
  if (progress.status==='Ready for owner review') {
    content.append(cardActions(button('Open Owner review','button subtle',openOwner,'arrow')));
  }
  if (!progress.can_submit || !progress.projects.length) {
    if (!progress.projects.length) content.append(element('p','scope','Admit the actual consuming repository to Sluice to attach its evidence.'));
    return content;
  }
  if (progress.changed?.includes('provider')) return content;
  const form = element('form','consumer-form');
  const project = element('select');
  project.required = true;
  project.append(new Option('Choose a repository',''));
  for (const p of progress.projects) project.append(new Option(p.name,p.id));
  const method = element('select');
  method.append(new Option('Link a Sluice test run','link'),new Option('Attach an external receipt','receipt'));
  const linked = element('fieldset');
  const run = element('select');
  const hint = element('p','scope');
  hint.setAttribute('role','status');
  run.required = true;
  run.disabled = true;
  run.append(new Option('Loading saved test runs…',''));
  linked.append(field('Saved test run',run),hint);
  const uploaded = element('fieldset','');
  const file = element('input');
  file.type = 'file';
  file.accept = '.json,application/json';
  file.required = true;
  const template = {schema:1,consumer_commit:'full Git SHA',provider_commit:model.source_revision,
    lockfile:'package-lock.json',lock_sha256:'SHA-256 of the committed lockfile',scenario:'Agreed integration scenario',
    expected:'Expected outcome',observed:'Observed outcome',environment:'Runtime and test environment',
    command:['npm','test'],status:'passed'};
  uploaded.append(field('Consuming repository',project),field('External JSON receipt',file),
    disclosure('Receipt format',element('pre','',JSON.stringify(template,null,2))));
  const tracked = element('textarea');
  tracked.rows = 3;
  tracked.placeholder = 'tests/integration\nsrc/consumer';
  const submit = element('button','button primary','Link selected run');
  submit.type = 'submit';
  const error = errorNotice();
  const runObjectives = new Map();
  const advanced = element('div','scope-content');
  advanced.append(field('Relevant consumer paths (one per line)',tracked),
    element('p','scope','Leave blank to track the whole consumer checkout. Narrow the scope only when these paths cover the full integration.'));
  form.append(field('Evidence source',method),linked,uploaded,disclosure('Advanced retest scope',advanced),
    cardActions(submit),error);
  const showMethod = () => {
    const attach = method.value==='receipt';
    linked.hidden = linked.disabled = attach;
    uploaded.hidden = uploaded.disabled = !attach;
    submit.textContent = attach ? 'Attach receipt' : 'Link selected run';
    submit.disabled = !attach && !run.value;
  };
  method.addEventListener('change',showMethod);
  run.addEventListener('change',()=>{
    showMethod();
    hint.textContent = runObjectives.get(run.value) || 'Sluice will attach the saved command, outcome, commit and lockfile.';
  });
  showMethod();
  form.addEventListener('submit',async event=>{
    event.preventDefault();
    const payload = {tracked:tracked.value.split('\n').map(line=>line.trim()).filter(Boolean)};
    if (method.value==='receipt') {
      try {
        if (file.files[0].size>16000) throw new Error('Choose a JSON receipt up to 16 KB.');
        payload.receipt = await file.files[0].text();
        payload.consumer_project = project.value;
      } catch(errorMessage) {
        showError(errorMessage.message,error);
        return;
      }
    } else {
      if (!run.value) return;
      payload.case = run.value;
    }
    updateReview('consumer-evidence',payload,submit,'Checking the evidence…',model.revision,undefined,error);
  });
  const intake = disclosure(progress.check?'Attach a new integration result':'Link a run or attach a receipt',form);
  let loaded = false;
  intake.addEventListener('toggle',async()=>{
    if (!intake.open || loaded) return;
    loaded = true;
    try {
      const options = await api(caseURL(model.id)+'/consumer-runs');
      run.replaceChildren(new Option(options.length ? 'Choose a test run' : 'No current test runs',''));
      for (const item of options) {
        const label = item.project+' · '+item.commit.slice(0,12)+' · '+item.status;
        run.add(new Option(label,item.case));
        runObjectives.set(item.case,item.objective);
      }
      run.disabled = !options.length;
      hint.textContent = options.length ? 'Sluice will attach the saved command, outcome, commit and lockfile.' :
        'Run a consumer test in Sluice or switch to an external receipt.';
    } catch {
      loaded = false;
      run.replaceChildren(new Option('Test runs unavailable',''));
      hint.textContent = 'Reopen this section to retry, or attach an external receipt.';
    }
    showMethod();
  });
  content.append(intake);
  return content;
}

export function consumerOwner(model, updateReview) {
  const progress = model.consumer_verification;
  const card = decisionCard('Business outcome','check');
  card.querySelector('.card-heading').append(ragBadge({state:progress.status,color:colors[progress.status] || 'Grey'}));
  card.append(element('p','',model.objective),element('p','scope',
    'Acceptance criterion · The agreed integration scenario returns the expected result in the actual consumer.'),
    evidence(model));
  if (!progress.can_review) return card;
  const form = element('form','consumer-form');
  const owner = element('input');
  owner.maxLength = 100;
  owner.required = true;
  owner.autocomplete = 'name';
  const note = element('textarea');
  note.maxLength = 1200;
  note.rows = 3;
  const accept = element('button','button primary','Accept outcome');
  const change = element('button','button subtle','Request changes');
  accept.type = change.type = 'submit';
  const error = errorNotice();
  form.append(field('Your name',owner),field('What needs to change? (for change requests)',note),
    cardActions(...(progress.check.status==='passed'?[accept,change]:[change])),error);
  form.addEventListener('submit',event=>{
    event.preventDefault();
    const decision = event.submitter===accept ? 'accept' : 'request-changes';
    if (decision==='request-changes' && !note.value.trim()) {
      showError('Describe what needs to change.',error);
      note.focus();
      return;
    }
    updateReview('consumer-outcome',{decision,receipt:progress.receipt,owner:owner.value.trim(),note:note.value.trim()},
      event.submitter,'Recording your decision…',model.revision,undefined,error);
  });
  card.append(form);
  return card;
}
