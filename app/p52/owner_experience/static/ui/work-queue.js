import { bullets, button, byId, cardActions, decisionCard, disclosure, element, ragBadge } from './dom.js';

export const reviewDecisions = {
  accept:['Review accepted','Green'],decline:['Review declined','Grey'],
  defer:['Review deferred','Grey'],'request-changes':['Changes requested','Amber']
};

export function workOfferScope(offer) {
  const {scope} = offer;
  const parts = [element('p','scope',offer.description)];
  if (offer.prior) parts.push(element('p','scope','Previous result · '+offer.prior));
  if (scope.plan?.command) parts.push(element('code','',scope.plan.command),
    element('p','scope','Wheelhouse SHA-256 '+scope.plan.wheelhouse_sha256));
  if (scope.path || scope.files) parts.push(element('p','scope',(scope.files || [scope.path]).join(' · ')));
  if (scope.original_baseline) {
    const {status,counts,isolation,version} = scope.original_baseline;
    const outcomes = counts?.total == null ? status : counts.passed+' passed, '+counts.failed+' failed, '+counts.skipped+' skipped';
    parts.push(element('p','scope','Includes original test result · '+[outcomes,isolation,version && 'Python '+version].filter(Boolean).join(' · ')));
  }
  if (offer.kind==='verify-candidate') {
    parts.push(element('code','',scope.suite.join(' ')),
      disclosure('Exact patch',element('pre','',scope.patch)));
  }
  if (scope.plan?.checks) {
    const inputs = element('div','scope-content');
    for (const check of scope.plan.checks) {
      inputs.append(element('p','scope',check.path+':'+check.line),
        element('pre','',check.code+'\nExpected output\n'+check.expected.join('\n')));
    }
    parts.push(disclosure('Review README inputs',inputs));
  }
  if (scope.plan?.kind==='pilot') parts.push(disclosure('Review the exact acceptance test',element('pre','',scope.plan.source)));
  return parts;
}

export function workResultDetails(result) {
  const detail = element('div','scope-content');
  if (result.test_candidate) {
    detail.append(element('p','',result.summary),
      element('p','scope','Comparison SHA-256 '+result.comparison_sha256));
    return detail;
  }
  if (result.comparison) {
    for (const [key,label] of [['baseline','Baseline'],['candidate','Isolated candidate']]) {
      const reading = result.comparison[key], counts = reading.counts;
      const tests = counts.total===null ? 'no complete test result' :
        counts.passed+' passed, '+counts.failed+' failed, '+counts.errors+' errors, '+counts.skipped+' skipped';
      detail.append(element('p','',label+' · '+reading.status+' · '+tests+' · '+reading.peak+
        ' peak decision sites, '+reading.sites+' total in scope'));
    }
    detail.append(element('p','scope','Comparison receipt · '+result.comparison.receipt));
    if (result.comparison.patch) detail.append(disclosure('View tested patch',
      element('pre','',result.comparison.patch)));
    return detail;
  }
  detail.append(element('p','',result.compatibility),element('h3','minor-heading','Proposed steps'),bullets(result.steps),
    element('h3','minor-heading','Verification needed'),bullets(result.verification));
  if (result.execution_limit) detail.append(element('p','scope',result.execution_limit));
  if (result.contest) {
    const names = {'minimal-change':'Smallest change','simplify-structure':'Structural simplification',hold:'Hold'};
    const responses = element('ul','detail-list');
    for (const draft of result.contest.drafts) {
      const item = element('li');
      item.append(element('strong','',names[draft.role]),element('p','',draft.proposal?.summary || draft.error));
      if (draft.objection) item.append(element('p','scope',draft.objection));
      if (draft.measurements) item.append(element('p','scope','Static measurement · '+draft.measurements.baseline.peak+
        ' → '+draft.measurements.candidate.peak+' peak decision sites. Original test verification requires approval.'));
      if (draft.proposal) item.append(disclosure('Read proposal',workResultDetails(draft.proposal)));
      if (draft.receipt) item.append(element('p','scope','Receipt SHA-256 '+draft.receipt));
      responses.append(item);
    }
    detail.prepend(element('p','scope',result.choice ? 'Independent challenge · '+names[result.choice] : 'Independent challenge incomplete'));
    if (result.contest.challenge?.error) detail.append(element('p','scope',result.contest.challenge.error));
    detail.append(disclosure('Compare the independent proposals',responses));
  }
  return detail;
}

export function createWorkQueue({ openArchitectAdvisoryReview, openDeveloperTask, state, updateReview }) {
  function approveWork(model, selections, control, error, focusId) {
    const items = selections.map(({offer,withCodex,prompt})=>{
      const draft = withCodex && prompt?.trim();
      return {id:offer.id,scope_digest:offer.scope_digest,with_codex:withCodex,
        ...(draft ? {prompt:draft} : {})};
    });
    return updateReview('queue-work',{approved:true,items},control,'Recording approval…',model.revision,focusId,error);
  }

  function workSelectionForm(model, queue, flat = false, {approvalLabel,bulk = false,preselected} = {}) {
    const form = element('form','work-queue-form');
    const offers = new Map();
    const selections = [];
    const developer = Boolean(model.request_workflow && state.tab==='developer');
    const label = approvalLabel || (model.request_workflow && state.tab==='architect' ? 'Approve and send to Codex' :
      developer ? 'Approve and run selected tasks' : 'Approve selected work');
    const approve = element('button','button primary',label);
    approve.type = 'submit';
    approve.disabled = true;
    form.append(element('p','scope','Choose the tasks you want to approve together.'));
    if (queue.offers.some(offer=>offer.default_prompt)) {
      form.append(element('p','scope',developer ?
        'Select a Codex task to see its prepared prompt. You can edit it or switch an optional check to a local run.' :
        'Each Codex task starts with a prompt you can edit. It’s sent with the approved evidence. Leaving the box blank uses the original prompt.'));
    }
    const count = element('p','scope','0 selected');
    count.setAttribute('role','status');
    for (const offer of queue.offers) {
      if (!offers.has(offer.category)) offers.set(offer.category,[]);
      const row = element('div','work-queue-choice');
      const pick = element('input');
      pick.type = 'checkbox';
      pick.dataset.workId = offer.id;
      pick.checked = offer.id===preselected;
      const label = element('label');
      label.append(pick,element('strong','',offer.title));
      if (developer && offer.codex==='required') label.append(element('span','scope','Codex'));
      row.append(label,...workOfferScope(offer));
      const codex = element('input');
      codex.type = 'checkbox';
      if (offer.codex === 'optional') {
        const hosted = element('label','work-queue-codex');
        codex.checked = developer;
        codex.disabled = true;
        hosted.append(codex,'Use Codex for this check');
        row.append(hosted,element('p','scope','Codex receives only the displayed task scope after secret screening.'));
      }
      let prompt, notes;
      if (offer.default_prompt) {
        prompt = element('textarea');
        prompt.value = offer.default_prompt;
        prompt.maxLength = 800;
        prompt.rows = 2;
        prompt.disabled = true;
        prompt.setAttribute('aria-label','Codex task prompt for '+offer.title);
        notes = element('label','workflow-prompt');
        notes.append('Codex task prompt',prompt);
        notes.hidden = true;
        row.append(notes);
      }
      selections.push({offer,pick,codex,prompt,notes});
      offers.get(offer.category).push({row,kind:offer.kind});
    }
    if (bulk && selections.length > 1) {
      form.append(button('Select all '+selections.length,'button subtle',()=>{
        selections.forEach(({pick})=>{ pick.checked = true; });
        updateSelection();
      }));
    }
    for (const [category,items] of offers) {
      const group = element('div','work-queue-group');
      const screened = category==='Dependencies' && items.some(item=>item.kind==='upgrade-plan');
      const other = screened ? items.filter(item=>item.kind==='dependency-screen') : [];
      group.append(...items.filter(item=>!other.includes(item)).map(item=>item.row));
      if (other.length) {
        const packageList = element('div','work-queue-group');
        packageList.append(...other.map(item=>item.row));
        group.append(disclosure('Other package screenings · '+other.length,packageList));
      }
      if (flat) {
        if (!bulk) form.append(element('h3','minor-heading',category));
        form.append(group);
      } else {
        const list = disclosure(category+' · '+items.length,group);
        list.open = items.length <= 3;
        form.append(list);
      }
    }
    const error = element('p','notice error');
    error.hidden = true;
    error.setAttribute('role','alert');
    form.append(count,error,approve);
    const selection = () => selections.filter(item=>item.pick.checked);
    const usesCodex = ({offer,codex}) => offer.codex==='required' || codex.checked;
    function updateSelection() {
      for (const item of selections) {
        item.codex.disabled = !item.pick.checked;
        if (item.prompt) {
          const showPrompt = item.pick.checked && usesCodex(item);
          item.notes.hidden = item.prompt.disabled = !showPrompt;
        }
      }
      const selected = selection();
      approve.disabled = !selected.length;
      count.textContent = selected.length+' selected';
      if (developer) {
        const codexCount = selected.filter(usesCodex).length;
        approve.textContent = !codexCount ? label : codexCount===selected.length ?
          'Approve and send to Codex' : 'Approve Codex and local tasks';
      }
    }
    form.addEventListener('change',updateSelection);
    updateSelection();
    form.addEventListener('submit',event => {
      event.preventDefault();
      const selected = selection().map(item=>({
        offer:item.offer, withCodex:usesCodex(item), prompt:item.prompt?.value
      }));
      if (selected.length) approveWork(model,selected,approve,error).finally(updateSelection);
    });
    return form;
  }

  function buildWorkQueue() {
    const card = decisionCard('Work queue','list');
    card.id = 'engineering-work-queue';
    card.tabIndex = -1;
    card.classList.add('work-queue');
    const content = element('div','work-queue-content');
    const feedback = element('p','scope');
    feedback.setAttribute('role','status');
    card.append(feedback,content);
    let displayed;

    function batchResults(batch, reviews) {
      const list = element('ul','detail-list');
      const badges = {
        queued:['queued','Grey'],running:['running','Amber'],'needs-review':['needs review','Amber'],
        verified:['verified','Green'],failed:['failed','Red'],blocked:['blocked','Amber'],'no-candidate':['no candidate','Amber'],
        'draft-approved':['draft approved','Green'],incomplete:['comparison incomplete','Amber']
      };
      for (const job of batch.jobs) {
        const row = element('li');
        if (job.receipt) row.id = 'engineering-result-'+job.receipt;
        row.tabIndex = -1;
        const title = element('div','work-queue-job');
        const review = reviews[job.task]?.decision;
        const [status,color] = job.status==='needs-review' && review && review.scope.proposal===job.receipt ?
          reviewDecisions[review.decision] : badges[job.status];
        title.append(element('h3','',job.title),ragBadge({state:status,color}));
        row.append(title,element('p','',job.category+' · '+(job.with_codex?'Codex session':'Engineering tools')));
        if (job.summary) row.append(element('p','',job.summary));
        if (job.result) {
          const detail = disclosure(job.result.comparison?'View test comparison':'View proposal',workResultDetails(job.result));
          detail.dataset.workDetail = batch.id+'/'+job.id;
          row.append(detail);
        }
        if (job.receipt) row.append(element('p','scope','Receipt SHA-256 '+job.receipt));
        if (job.task && job.receipt) {
          row.append(cardActions(button(job.kind==='task'?'Open task evidence':'Open Developer task','button subtle link-action',() => {
            openDeveloperTask({id:job.task},job.kind==='task'?'evidence':'task');
            const saved = byId('task-evidence-'+job.task);
            for (let section=saved?.closest('details'); section; section=section.parentElement.closest('details')) {
              section.open = true;
            }
          },'arrow')));
        } else if (job.dependency && job.receipt) {
          row.append(cardActions(button('Open dependency review','button subtle link-action',openArchitectAdvisoryReview,'arrow')));
        }
        list.append(row);
      }
      return list;
    }


    return {card,update(model) {
      const queue = model.work_queue;
      const reviews = model.request_workflow?.task_reviews || {};
      const key = JSON.stringify([queue,reviews]);
      if (key === displayed || !queue) return;
      displayed = key;
      feedback.textContent = queue.active ? 'Approved work is running in the background.' :
        queue.batches.length ? 'Results and review decisions are attached to this assessment.' :
        'Select work by category and approve the exact scopes together.';
      const open = new Set([...content.querySelectorAll('details[open][data-work-detail]')].map(item=>item.dataset.workDetail));
      const panels = [];
      if (queue.batches.length) {
        const [current,...earlier] = queue.batches;
        if (model.request_workflow) {
          const latest = disclosure('Latest batch · '+current.jobs.length+' '+(current.jobs.length===1?'job':'jobs'),batchResults(current,reviews));
          latest.id = 'latest-work-batch';
          latest.dataset.workDetail = 'latest/'+current.id;
          panels.push(latest);
        } else panels.push(batchResults(current,reviews));
        if (earlier.length) {
          const past = disclosure('Earlier batches',element('div'));
          past.dataset.workDetail = 'history';
          for (const batch of earlier) past.lastElementChild.append(batchResults(batch,reviews));
          panels.push(past);
        }
      }
      if (!model.request_workflow && !queue.active && queue.offers.length) {
        const select = disclosure('Select work for approval',workSelectionForm(model,queue));
        select.dataset.workDetail = 'choose';
        panels.push(select);
      }
      content.replaceChildren(...panels);
      for (const item of content.querySelectorAll('details[data-work-detail]')) item.open = open.has(item.dataset.workDetail);
    }};
  }

  return { approveWork, workSelectionForm, buildWorkQueue };
}
