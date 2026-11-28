import { announce, button, byId, element, heading, icon, showError } from './dom.js';
import { api, caseURL } from './api.js';

export function createProjects({ currentCaseGeneration, openSavedReview, perform, setModel, state }) {
  function setupForm(inDialog) {
    const form = element('form', 'setup-form');
    const select = element('select');
    const sourceLabel = element('label', 'field-label', 'Project');
    const sourceId = inDialog ? 'dialog-project' : 'start-project';
    select.id = sourceId;
    sourceLabel.htmlFor = sourceId;
    select.required = true;
    for (const project of state.projects) select.add(new Option(project.name, project.id));
    if (!state.projects.some(project => project.id === 'greenfield')) select.add(new Option('New project (greenfield)', 'greenfield'));
    const objective = element('textarea');
    objective.id = sourceId + '-objective';
    objective.rows = 3;
    objective.required = true;
    objective.minLength = 8;
    objective.maxLength = 1500;
    objective.placeholder = 'What do you want to achieve?';
    const label = element('label', 'field-label', 'Your objective');
    label.htmlFor = objective.id;
    const kind = element('select');
    kind.id = sourceId + '-type';
    const kindLabel = element('label', 'field-label', 'What are you using this for?');
    kindLabel.htmlFor = kind.id;
    const aim = element('p','scope intake-purpose');
    const purposes = {
      auto:['Use my objective to choose','Describe the decision you need to make.'],
      adopt:['Evaluate software for adoption','Find out what is ready for a pilot and what evidence is missing.'],
      govern:['Review health and release readiness','See measured risks, verification gaps and the next release check.'],
      verify:['Verify a requirement or fix','Describe the expected result and when it should happen.'],
      extend:['Plan an extension','Describe the new behaviour, constraints and target environment.'],
      design:['Design a new application','Describe the first workflow people need and what success looks like.']
    };
    const scanObjective = {
      auto: 'Review the health and release readiness of this repository.',
      adopt: 'Assess this repository for a controlled adoption pilot.',
      govern: 'Review the health and release readiness of this repository.'
    };
    aim.id = sourceId+'-purpose-help';
    kind.setAttribute('aria-describedby',aim.id);
    const submit = element('button', 'button primary');
    submit.type = 'submit';
    const submitLabel = document.createTextNode('');
    submit.append(submitLabel, icon('arrow'));
    const errorHost = element('div', 'notice error');
    errorHost.hidden = true;
    errorHost.setAttribute('role', 'alert');
    form.append(sourceLabel, select, kindLabel, kind, aim, label, objective);
    const local = element('div','local-scenarios');
    const scenarioLabel = element('label','field-label','Local acceptance scenarios (CSV)');
    const scenarios = element('textarea');
    scenarios.id = sourceId + '-scenarios';
    scenarioLabel.htmlFor = scenarios.id;
    scenarios.rows = 4;
    const guidance = element('p','scope','Paste scenarios or choose a UTF-8 CSV file. Include scenario, initial_state, action and required_outcome columns. Up to 8,000 characters stay in the local case.');
    guidance.id = sourceId + '-scenario-help';
    scenarios.setAttribute('aria-describedby',guidance.id);
    const fileLabel = element('label','field-label','Load scenarios from a CSV file');
    const file = element('input');
    file.id = sourceId + '-csv';
    fileLabel.htmlFor = file.id;
    file.type = 'file';
    file.accept = '.csv,text/csv';
    let loadedScenarioText = null;
    scenarios.addEventListener('input', () => {
      file.value = '';
      loadedScenarioText = null;
      scenarios.setCustomValidity([...scenarios.value].length > 8000 ? 'Use up to 8,000 characters for local scenarios.' : '');
    });
    file.addEventListener('change',async () => {
      const chosen = file.files[0];
      if (!chosen) return;
      try {
        submit.disabled = file.disabled = true;
        scenarios.readOnly = true;
        if (chosen.size > 32003) throw Error('Use a UTF-8 CSV of up to 8,000 characters.');
        const value = new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(await chosen.arrayBuffer());
        if ([...value].length > 8000 || !value.trim()) throw Error('Choose a nonempty CSV of up to 8,000 characters.');
        loadedScenarioText = value;
        scenarios.value = value;
        scenarios.setCustomValidity('');
        showError('',errorHost);
      } catch (error) {
        const reason = error instanceof TypeError ? 'The selected file must contain UTF-8 text.' : error.message;
        scenarios.value = '';
        loadedScenarioText = null;
        scenarios.setCustomValidity(reason);
        showError(reason,errorHost);
        file.value = '';
      } finally {
        scenarios.readOnly = false;
        file.disabled = select.value !== 'greenfield';
        submit.disabled = false;
      }
    });
    local.append(scenarioLabel,guidance,scenarios,fileLabel,file);
    form.append(local);
    function showPurpose() {
      const guidance = purposes[kind.value][1];
      objective.required = !scanObjective[kind.value];
      objective.setCustomValidity('');
      aim.textContent = objective.required ? guidance : guidance + ' Leave the objective blank for a full scan.';
      objective.placeholder = guidance;
      showSubmitLabel();
    }
    function showSubmitLabel() {
      submitLabel.textContent = !objective.required && !objective.value.trim() ? 'Run full scan' : 'Save request and review';
    }
    function showProjectInputs() {
      const isNew = select.value === 'greenfield';
      local.hidden = !isNew;
      scenarios.disabled = file.disabled = !isNew;
      const previous = kind.value;
      kind.replaceChildren();
      const available = isNew ? ['design'] : ['auto','adopt','govern','verify','extend'];
      for (const value of available) kind.add(new Option(purposes[value][0],value));
      if (available.includes(previous)) kind.value = previous;
      showPurpose();
    }
    select.addEventListener('change', showProjectInputs);
    kind.addEventListener('change',showPurpose);
    objective.addEventListener('input', () => {
      objective.setCustomValidity('');
      showSubmitLabel();
    });
    showProjectInputs();
    form.append(errorHost, submit);
    form.addEventListener('submit', event => {
      event.preventDefault();
      const enteredObjective = objective.value.trim();
      const text = enteredObjective || scanObjective[kind.value];
      if (!text) {
        objective.setCustomValidity('Enter an objective.');
        objective.reportValidity();
        return;
      }
      perform(submit, 'Analysing project…', async () => {
        const generation = currentCaseGeneration();
        const body = {project: select.value, objective: text,
          assessment_type: enteredObjective ? 'auto' : 'application-health', request_workflow: true};
        if (!enteredObjective || kind.value !== 'auto') body.purpose = kind.value === 'auto' ? 'govern' : kind.value;
        const hasScenarios = select.value === 'greenfield' && Boolean(scenarios.value.trim());
        if (hasScenarios) {
          body.supplied_data = loadedScenarioText ?? scenarios.value;
          body.supplied_data_format = 'scenario-csv';
        }
        if (new TextEncoder().encode(JSON.stringify(body)).length > 24000) {
          throw Error('Shorten the objective, scenarios or shared notes. The combined request exceeds 24,000 UTF-8 bytes.');
        }
        const model = await api('/api/health', body);
        if (generation !== currentCaseGeneration()) return;
        if (inDialog) byId('project-dialog').close();
        setModel(model, {view:'overview', push:true});
        byId('project-title').focus();
        announce('Project analysis ready.');
      }, errorHost);
    });
    return form;
  }

  function openProjects() {
    if (state.busy) return;
    const dialog = byId('project-dialog');
    const body = byId('project-dialog-content');
    body.replaceChildren();
    if (state.cases.length) {
      body.append(element('h3', 'minor-heading', 'Saved reviews'));
      const list = element('div', 'case-list');
      for (const item of state.cases) {
        const control = button(item.name, 'saved-case', () => perform(control, 'Opening review…', async () => {
          if (await openSavedReview(item.id, {push:true})) {
            dialog.close();
            byId('project-title').focus();
          }
        }, errorHost), 'chevron');
        list.append(control);
      }
      const errorHost = element('p', 'notice error');
      errorHost.setAttribute('role', 'alert');
      errorHost.hidden = true;
      body.append(list, errorHost);
    }
    body.append(element('h3', 'minor-heading', 'Start a new review'), setupForm(true));
    dialog.showModal();
  }

  function amendRequest(model) {
    const dialog = element('dialog');
    dialog.setAttribute('aria-label','Amend business request');
    const form = element('form','setup-form');
    const label = element('label','field-label','Revised business request');
    const input = element('textarea');
    input.id = 'revised-request';
    input.value = model.objective;
    input.rows = 5;
    input.required = true;
    input.minLength = 8;
    input.maxLength = 1500;
    label.htmlFor = input.id;
    const save = element('button','button primary','Save and review revised scope');
    save.type = 'submit';
    const error = element('p','notice error');
    error.hidden = true;
    form.append(label,input,element('p','scope','Creates a linked review with a new scope and fresh approval.'),error,save);
    dialog.append(heading('Amend scope','decision',button('Close','button subtle',()=>dialog.close())),form);
    dialog.addEventListener('close',()=>dialog.remove(),{once:true});
    form.addEventListener('submit',event=>{
      event.preventDefault();
      perform(save,'Reviewing revised scope…',async()=>{
        const generation = currentCaseGeneration();
        const next = await api(caseURL(model.id)+'/amend-request',{revision:model.revision,objective:input.value.trim()});
        if (generation !== currentCaseGeneration()) return;
        dialog.close();
        setModel(next, {view:'overview', push:true});
        byId('project-title')?.focus();
      },error);
    });
    document.body.append(dialog);
    dialog.showModal();
  }

  return { amendRequest, setupForm, openProjects };
}
