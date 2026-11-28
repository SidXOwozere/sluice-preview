import { api, caseURL } from './api.js';
import { announce, button, byId, disclosure, element, heading, ragBadge, sectionDetails, workSpinner } from './dom.js';

export function commitHistoryApplies(model) {
  return model?.mode==='existing' && !model.read_only &&
    /^[a-f0-9]{40}$|^[a-f0-9]{64}$/.test(model.source_revision || '');
}

export function createHistory({ currentCaseGeneration, perform, setModel, state }) {
  let commitTimer;

  let commitRequest = 0;

  let commitHistory = null;

  let commitHistoryError = '';

  function scheduleCommitHistory(delay = commitHistory?.enabled ? 2500 : 8000) {
    clearTimeout(commitTimer);
    if (commitHistoryApplies(state.model) && commitHistory?.eligible!==false) {
      commitTimer = setTimeout(refreshCommitHistory,delay);
    }
  }

  async function refreshCommitHistory() {
    const generation = currentCaseGeneration();
    const request = ++commitRequest;
    try {
      const next = await api(caseURL(state.model.id)+'/commits');
      if (generation===currentCaseGeneration() && request===commitRequest) {
        commitHistory = next;
        commitHistoryError = '';
      }
    } catch (error) {
      if (generation===currentCaseGeneration() && request===commitRequest && commitHistory) {
        commitHistoryError = 'Commit history could not be refreshed. Showing the last saved results.';
      }
    } finally {
      if (generation===currentCaseGeneration() && request===commitRequest) {
        paintCommitHistory();
        scheduleCommitHistory();
      }
    }
  }

  function followCommits(control, enabled, errorHost) {
    return perform(control,enabled?'Following…':'Pausing…',async()=>{
      const generation = currentCaseGeneration();
      const model = state.model;
      clearTimeout(commitTimer);
      ++commitRequest;
      try {
        const next = await api(caseURL(model.id)+'/follow-commits',{revision:model.revision,enabled});
        if (generation===currentCaseGeneration()) {
          commitHistory = next;
          commitHistoryError = '';
          paintCommitHistory();
          byId('follow-commits')?.focus({preventScroll:true});
        }
      } finally {
        if (generation===currentCaseGeneration()) scheduleCommitHistory();
      }
    },errorHost);
  }

  function commitCaseLink(label, id, className) {
    const link = element('a',className,label);
    link.href = '/?case='+encodeURIComponent(id);
    return link;
  }

  function measuredCommitTable(rows, model) {
    const scroll = element('div','commit-history-table');
    scroll.tabIndex = 0;
    scroll.setAttribute('role','region');
    scroll.setAttribute('aria-label','Saved assessments by commit');
    const table = element('table');
    const head = table.createTHead().insertRow();
    for (const label of ['Commit','Decision','Health checks','Measurements']) {
      const field = element('th','',label);
      field.scope = 'col';
      head.append(field);
    }
    const body = table.createTBody();
    const formatter = new Intl.DateTimeFormat(undefined,{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});
    for (const row of rows) {
      const record = body.insertRow();
      const commit = element('th','commit-reference');
      commit.scope = 'row';
      const selected = row.id===model.id;
      const link = commitCaseLink(row.commit.slice(0,12),row.id,'commit-link');
      link.title = row.commit;
      if (selected) link.setAttribute('aria-current','page');
      commit.append(link);
      const date = new Date(row.at);
      if (row.at && Number.isFinite(date.getTime())) {
        const time = element('time','scope',formatter.format(date));
        time.dateTime = row.at;
        commit.append(time);
      }
      if (selected) commit.append(element('span','scope','Open assessment'));
      record.append(commit);
      const decision = record.insertCell();
      decision.textContent = row.recommendation || 'No recommendation';
      if (row.assurance) decision.append(element('p','scope',
        row.assurance.passed+' of '+row.assurance.required+' required gates passed'));
      const areas = record.insertCell();
      const results = element('ul','commit-areas');
      for (const area of row.areas || []) {
        const reading = element('li');
        reading.append(element('span','',area.name),ragBadge(area));
        results.append(reading);
      }
      areas.append(results.childElementCount ? results : element('span','scope','Unavailable'));
      const measurements = record.insertCell();
      const counts = element('dl','commit-counts');
      for (const [key,label] of [['findings','Findings'],['hotspots','Hotspots'],['diagnostics','Parser diagnostics'],
        ['advisory_ids','Advisories']]) {
        const count = row.counts?.[key];
        if (Number.isFinite(count)) counts.append(element('dt','',label),element('dd','',count));
      }
      measurements.append(counts.childElementCount ? counts : element('span','scope','Unavailable'));
    }
    scroll.append(table);
    return scroll;
  }

  function paintCommitHistory() {
    const model = state.model;
    const timeline = commitHistory;
    const header = byId('commit-history-header');
    const card = byId('commit-history');
    if (header) header.hidden = !timeline?.eligible;
    if (card) card.hidden = !timeline?.eligible;
    if (!timeline?.eligible) return;
    const latest = timeline.rows.find(row=>row.id===timeline.latest_case);
    const newer = latest && latest.id!==model.id;
    const warning = byId('review-revision-alert');
    if (warning) warning.hidden = state.sourceStatus?.status!=='changed' || Boolean(newer) || timeline.status==='scanning';
    const key = JSON.stringify([timeline,commitHistoryError]);
    if (header && header.dataset.snapshot!==key) {
      header.dataset.snapshot = key;
      const linkWasFocused = header.contains(document.activeElement);
      const commit = element('span','scope','Viewing commit '+model.source_revision.slice(0,12));
      commit.title = model.source_revision;
      header.replaceChildren(commit);
      if (timeline.status==='scanning') {
        const scanning = element('span','commit-activity','Checking new commits');
        scanning.setAttribute('role','status');
        scanning.prepend(workSpinner());
        header.append(scanning);
      }
      if (newer) {
        const link = commitCaseLink('Open latest · '+latest.commit.slice(0,12),latest.id,'commit-link');
        header.append(link);
        if (linkWasFocused) link.focus({preventScroll:true});
      }
    }
    if (!card || card.dataset.snapshot===key) return;
    card.dataset.snapshot = key;
    const currentButton = byId('follow-commits');
    const wasFocused = currentButton===document.activeElement;
    const error = element('p','notice error');
    error.hidden = true;
    error.setAttribute('role','alert');
    const control = button(timeline.enabled?'Pause following':'Follow commits','button subtle',
      ()=>followCommits(control,!timeline.enabled,error));
    control.id = 'follow-commits';
    control.disabled = timeline.can_follow===false && !timeline.enabled;
    const status = element('p','scope',commitHistoryError || timeline.detail ||
      ({tracking:'Watching the local Git branch.',scanning:'Checking new commits.',blocked:'Commit following is blocked.',
        idle:'The latest observed commit has a saved assessment.',off:'Commit following is off.'})[timeline.status]);
    status.setAttribute('role','status');
    card.replaceChildren(heading('Commit health history','pulse',control),status,error);
    if (wasFocused) control.focus({preventScroll:true});
    if (timeline.total>timeline.rows.length) {
      card.append(element('p','scope','Showing the latest '+timeline.rows.length+' of '+timeline.total+' saved assessments.'));
    }
    if (timeline.rows.length) card.append(measuredCommitTable(timeline.rows,model));
  }

  function refreshSourceStatus(control) {
    const model = state.model;
    const generation = currentCaseGeneration();
    const refresh = async () => {
      let next;
      try { next = await api(caseURL(model.id)+'/source-state'); }
      catch (error) { next = {status:'unavailable',detail:error.message}; }
      if (generation !== currentCaseGeneration()) return;
      state.sourceStatus = next;
      const revisionAlert = byId('review-revision-alert');
      if (revisionAlert) revisionAlert.hidden = next.status !== 'changed' ||
        (commitHistory?.eligible && (commitHistory.status==='scanning' || commitHistory.latest_case!==model.id));
      const host = byId('review-source-status');
      if (host) {
        const focused = control && control === document.activeElement;
        host.replaceChildren(...sourceStatusContent(model));
        if (focused) host.querySelector('button')?.focus();
      }
    };
    return control ? perform(control,'Checking…',refresh) : refresh();
  }

  function sourceStatusContent(model) {
    const info = state.sourceStatus;
    if (!info) return [element('p','muted','Checking the local checkout…')];
    const content = [];
    if (info.status === 'unavailable') {
      content.push(element('p','muted',info.detail));
    } else {
      const changed = info.status === 'changed';
      const revisions = element('p','revision-note');
      revisions.append(element('strong','',changed ? 'New local revision available' : 'Assessment matches the local commit'),
        element('span','',changed ? ' Assessed '+info.assessed.slice(0,12)+' · local HEAD '+info.current.slice(0,12) : ' · '+info.assessed.slice(0,12)));
      content.push(revisions,element('p','muted',changed
        ? 'This result covers the earlier commit. Assess the current commit before relying on it.'
        : 'A fresh assessment is useful after a commit, or when the available scanners or test evidence change.'));
    }
    const actions = element('div','evidence-buttons');
    const check = button('Check local revision','button subtle',() => refreshSourceStatus(check));
    actions.append(check);
    if (info.status === 'same' || info.status === 'changed') {
      const fresh = button('Run fresh assessment','button '+(info.status === 'changed' ? 'primary' : 'subtle'),
        () => perform(fresh,'Assessing current commit…',async () => {
          const generation = currentCaseGeneration();
          const next = await api(caseURL(model.id)+'/rescan',{revision:model.revision});
          if (generation !== currentCaseGeneration()) return;
          setModel(next, {view:'overview', push:true});
          byId('project-title').focus();
          announce('New assessment ready. The previous case is available from this review.');
        }),'arrow');
      actions.append(fresh);
    }
    if (model.previous_case) {
      const previous = element('a','button subtle','Previous assessment');
      previous.href = '/?case='+encodeURIComponent(model.previous_case);
      actions.append(previous);
    }
    content.push(actions);
    return content;
  }

  function reviewLifecycle(model) {
    const section = element('section','condition-panel review-lifecycle');
    section.append(element('h2','condition-title','Retest and reassess'));
    const host = element('div','revision-status');
    host.id = 'review-source-status';
    host.append(...sourceStatusContent(model));
    section.append(host,disclosure('When to retest or run a fresh assessment',
      sectionDetails([
        {title:'After a proposed fix',detail:'Repeat the original failing or missing check and the applicable baseline suite in an authorised isolated workspace. Record the command, candidate revision, environment and result.'},
        {title:'After committing or updating the repository',detail:'Use Commit health history on the Owner view to follow new local commits, or run a fresh assessment here. Each assessment and approval stays attached to its original commit.'},
        {title:'Before a pilot or release decision',detail:'Review the new evidence against the open criteria. A fresh scan records the source and available tools. Executable checks still require their own scope and approval.'}
      ])));
    return section;
  }

  function cancelCommitRefresh() { clearTimeout(commitTimer); }

  function resetCommitHistory() {
    commitHistory = null;
    commitHistoryError = '';
  }

  return { cancelCommitRefresh, resetCommitHistory, scheduleCommitHistory, refreshCommitHistory, paintCommitHistory, refreshSourceStatus, reviewLifecycle };
}
