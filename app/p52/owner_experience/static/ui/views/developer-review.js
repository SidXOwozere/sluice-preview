import { button, cardActions, disclosure, element } from '../dom.js';
import { workOfferScope } from '../work-queue.js';

export function createDeveloperReview({ approveWork, updateReview }) {
  function pythonAcceptanceControl(model, canDraft) {
    const pilot = model.python_acceptance;
    if (pilot.blocker) return element('p','scope',pilot.blocker);
    const form = element('form','setup-form');
    const entry = element('textarea');
    entry.id = 'python-acceptance-source';
    entry.required = true;
    entry.rows = 6;
    entry.maxLength = 8000;
    entry.spellcheck = false;
    entry.value = pilot.source || '';
    const label = element('label','field-label','Python unittest file');
    label.htmlFor = entry.id;
    const save = element('button','button primary','Save acceptance test for review');
    save.type = 'submit';
    const error = element('p','notice error');
    error.hidden = true;
    error.setAttribute('role','alert');
    form.append(label,entry,element('p','scope',
      'Paste one offline unittest file using test data and test keys. The runner installs the wheel in a separate workspace. A passing result covers only the supplied cases.'),error,save);
    form.addEventListener('submit',event=>{
      event.preventDefault();
      if (form.reportValidity()) updateReview('save-python-acceptance',{source:entry.value},save,'Saving test…',model.revision,undefined,error);
    });
    return disclosure(pilot.source?'Review or replace Python acceptance test':canDraft?'Provide an existing test':'Add a Python acceptance test',form);
  }

  function developerApproval(model, offer) {
    const form = element('form','developer-approval');
    form.append(...workOfferScope(offer));
    const local = offer.codex==='optional' ? element('input') : null;
    let prompt;
    if (offer.default_prompt) {
      prompt = element('textarea');
      prompt.value = offer.default_prompt;
      prompt.maxLength = 800;
      prompt.rows = 3;
      const label = element('label','workflow-prompt');
      label.append('Prompt sent to Codex',prompt);
      const notes = disclosure('View or edit the prepared prompt',label);
      notes.addEventListener('toggle',()=>{ if (notes.open) prompt.focus(); });
      if (local) {
        local.type = 'checkbox';
        const offline = element('label','workflow-confirm');
        offline.append(local,'Run locally without Codex');
        local.addEventListener('change',()=>{
          notes.hidden = local.checked;
          notes.open = false;
          submit.textContent = local.checked ? 'Approve offline run' : 'Approve and send to Codex';
        });
        form.append(offline);
      }
      form.append(notes);
    }
    const error = element('p','notice error');
    error.hidden = true;
    error.setAttribute('role','alert');
    const submit = element('button','button primary',offer.kind==='verify-candidate'?'Approve patch and run tests':
      offer.codex==='none'?'Approve offline run':'Approve and send to Codex');
    submit.type = 'submit';
    form.append(error,submit);
    form.addEventListener('submit',event=>{
      event.preventDefault();
      const withCodex = offer.codex!=='none' && !local?.checked;
      approveWork(model,[{offer,withCodex,prompt:prompt?.value}],submit,error);
    });
    return form;
  }

  function developerDecisionControls(model, review) {
    const panel = element('div','developer-review-controls');
    const scope = review.scope;
    const editor = element('label','developer-review-prompt');
    editor.id = 'task-decision-prompt-'+scope.task;
    editor.hidden = true;
    const prompt = element('textarea');
    prompt.rows = 2;
    prompt.maxLength = 800;
    prompt.value = review.decision?.prompt_override || '';
    editor.append('Prompt override for the next approved Codex handoff',prompt);
    const error = element('p','notice error');
    error.hidden = true;
    error.setAttribute('role','alert');
    const decide = (label, decision, style) => {
      const action = button(label,'button '+style,()=>{
        const payload = {task:scope.task,scope_digest:review.scope_digest,decision};
        if (prompt.value.trim()) payload.prompt_override = prompt.value.trim();
        updateReview('record-task-decision',payload,action,'Recording decision…',model.revision,undefined,error);
      });
      return action;
    };
    const optional = button('Prompt override','button subtle',()=>{
      editor.hidden = !editor.hidden;
      optional.setAttribute('aria-expanded',String(!editor.hidden));
      if (!editor.hidden) prompt.focus();
    });
    optional.setAttribute('aria-controls',editor.id);
    optional.setAttribute('aria-expanded','false');
    panel.append(cardActions(decide('Accept','accept','primary'),decide('Decline','decline','subtle'),optional),editor,error);
    return panel;
  }

  return { pythonAcceptanceControl, developerApproval, developerDecisionControls };
}
