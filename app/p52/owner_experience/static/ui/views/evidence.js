import { architectureCard } from '../diagrams.js';
import { cardActions, decisionCard, disclosure, element, heading, sectionDetails } from '../dom.js';
import { caseURL } from '../api.js';
import { comparison, localCheckEvidence } from '../verification.js';

export function createEvidence({ applicationOverview, decisionArchitect, decisionDeveloper, dependencyEvidence, evidenceControls, scenarioArchitect, scenarioDeveloper, state, updatedOverview, viewLabel }) {
  function specialist(model) {
    if (model.scenario_plan && state.tab === 'architect') return scenarioArchitect(model);
    if (model.scenario_plan && state.tab === 'developer') return scenarioDeveloper(model);
    if (model.decision_dashboard && state.tab === 'architect') return decisionArchitect(model);
    if (model.decision_dashboard && state.tab === 'developer') return decisionDeveloper(model);
    const engineering = state.tab === 'engineering';
    const section = element('section', engineering ? 'specialist engineering-workspace' : 'specialist');
    const role = engineering ? 'developer' : state.tab;
    const compact = Boolean(model.request_workflow) && (engineering || role==='audit');
    const index = compact ? decisionCard(engineering?'Engineering evidence':'Audit','book') : null;
    if (index) {
      index.id = 'workflow-evidence-index';
      section.append(index);
    }
    const columns = !compact && engineering && model.decision_dashboard && (model.health || model.evidence_update)
      ? element('div', 'engineering-columns') : null;
    const summary = columns ? element('div', 'engineering-column') : index || section;
    const details = columns ? element('div', 'engineering-column') : index || section;
    const add = (host,label,body) => host.append(compact ? disclosure(label,body) : body);
    if (engineering && model.local_check?.result) add(summary,'Local verification results',localCheckEvidence(model.local_check));
    if (engineering && model.decision_dashboard) {
      const controls = evidenceControls(model);
      if (controls.childElementCount) {
        if (compact) index.append(controls);
        else section.append(controls);
      }
      if (model.comparison) add(summary,'Before-and-after comparison',comparison(model.comparison));
      if (model.health) add(summary,'Measured outcomes and criteria',applicationOverview({...model,native_available:false}));
      if (model.evidence_update) add(summary,'Follow-up evidence',updatedOverview(model, element('div')));
    }
    if (engineering && model.mode==='greenfield' && model.architecture?.mermaid) {
      add(summary,'Architecture diagram',architectureCard(model));
    }
    if (columns) {
      columns.append(summary, details);
      section.append(columns);
    }
    const card = element('div', compact ? 'scope-content specialist-detail' : 'card specialist-detail');
    const symbols = {architect: 'map', developer: 'code', audit: 'book'};
    if (!compact) card.append(heading(viewLabel(state.tab) + ' details', symbols[role]));
    const items = model.details?.[role] || [];
    if (items.length) card.append(sectionDetails(items, 'detail-list', role === 'developer' ? caseURL(model.id) + '/patch' : ''));
    else card.append(element('p', 'muted empty-note', 'No details have been recorded for this view.'));
    if (role === 'developer' && model.dependency_details?.length) {
      add(summary,'Dependency evidence · '+model.dependency_details.length+' packages',
        dependencyEvidence(model.dependency_details,compact?'':'Dependency evidence'));
    }
    add(details,role==='audit'?'Decision and tool history · '+items.length:'Engineering findings · '+items.length,card);
    if (role === 'architect') {
      const architecture = architectureCard(model);
      if (model.architecture?.mermaid) architecture.append(disclosure('Mermaid source', element('pre', '', model.architecture.mermaid)));
      section.append(architecture);
    }
    if (role === 'developer' && model.plan?.length) {
      const work = element('div', compact ? 'scope-content' : 'card specialist-detail');
      const label = model.application_findings ? 'Project-wide improvement plan' : 'Improvement plan';
      if (!compact) work.append(heading(label, 'list'));
      work.append(sectionDetails(model.improvement_groups?.length ? model.improvement_groups : model.plan));
      add(details,label,work);
    }
    if (role === 'audit' && model.evidence_update?.native) {
      const sources = element('div', 'card specialist-detail');
      const manifest = element('a', 'download-link', 'Download original independent receipt');
      manifest.href = caseURL(model.id) + '/independent-artifact/' + model.evidence_update.native_sha256;
      manifest.download = 'receipt.json';
      sources.append(heading('Independent execution artifacts', 'check'), manifest);
      for (const check of model.evidence_update.native.checks) {
        const summary = element('div', 'action-detail');
        const link = element('a', 'download-link', check.artifact);
        link.href = caseURL(model.id) + '/independent-artifact/' + check.sha256;
        link.download = check.artifact;
        summary.append(element('h3', '', check.name + ' · ' + check.status),
          element('code', '', JSON.stringify(check.command)), element('p', '', check.summary), link);
        sources.append(summary);
      }
      if (compact) add(details,'Independent execution artifacts',sources);
      else section.prepend(sources);
    }
    if (role === 'audit' && (model.engineering_sha256 || model.investigation)) {
      const download = element('a',compact?'button subtle link-action':'download-link',
        compact?'Download evidence and receipts':'Download engineering measurements and tool receipts');
      download.href = caseURL(model.id) + '/evidence';
      download.download = 'engineering-evidence.json';
      if (compact) index.querySelector('.card-heading').after(cardActions(download));
      else card.prepend(download);
    }
    if (role === 'audit' && model.comparison) {
      const results = element('div', 'card specialist-detail');
      results.append(heading('Verification results', 'compare'), comparison(model.comparison));
      add(details,'Verification results',results);
    }
    return section;
  }

  return { specialist };
}
