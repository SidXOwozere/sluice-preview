import { element, heading, icon, ragBadge, sectionDetails } from '../dom.js';

export function assessmentCard(label, assessment) {
  const card = element('section', 'assessment');
  card.setAttribute('aria-label', label);
  card.append(element('h2', 'minor-heading', label), element('h3', 'assessment-verdict', assessment.title),
    element('p', 'assessment-basis', assessment.detail));
  return card;
}

export function sourceLocation(finding) {
  const line = finding.path + (finding.line ? ':' + finding.line : '');
  const span = finding.eval_span || (finding.site?.[2] === 'eval' && finding.site.slice(3));
  if (!span) return line;
  const [startColumn, endLine, endColumn] = span;
  return line + ':' + (startColumn + 1) + '–' + endLine + ':' + endColumn;
}

export function requirementFindings(model) {
  const card = element('section', 'card requirement-findings');
  card.append(heading('Findings linked to this requirement', 'map'));
  if (model.operand_location) card.append(element('p', 'muted', 'Observed assertion operand at ' + model.operand_location + '.'));
  const rows = model.requirement_findings.map(f => ({
    title: f.title,
    detail: sourceLocation(f) + '. ' + f.basis + ' during ' + f.native_id + ' at ' + f.assertion_path + ':' + f.assertion_line + '.'
  }));
  if (rows.length) card.append(sectionDetails(rows));
  else card.append(element('p', 'muted', 'Finding relevance is not established for this example. Project-wide findings are listed separately.'));
  return card;
}

function checkReading(checks, side) {
  const outcomes = checks.map(check => check[side]);
  const passed = outcomes.filter(status => status === 'passed').length;
  const decided = passed + outcomes.filter(status => status === 'failed').length;
  const unscored = outcomes.length - decided;
  return {
    ratio: decided ? passed + ' / ' + decided : '',
    unit: decided === 1 ? 'check' : 'checks',
    remainder: unscored ? ' · ' + unscored + ' unscored' : ''
  };
}

function indicatorReading(item, model) {
  const reading = element('span', 'indicator-value');
  if (model.mode === 'existing' && ['Tests','Testing'].includes(item.label) && model.comparison?.checks?.length) {
    const candidate = checkReading(model.comparison.checks, 'candidate');
    const baseline = checkReading(model.comparison.checks, 'baseline');
    if (candidate.ratio) {
      reading.append(element('strong', 'reading-number', candidate.ratio), ' candidate ' + candidate.unit + ' passed' + candidate.remainder);
    } else {
      reading.append(element('strong', '', 'Candidate unscored'), ' · ' + item.value);
    }
    const before = baseline.ratio ? 'Baseline ' + baseline.ratio + ' passed' + baseline.remainder : 'Baseline unscored';
    reading.append(' ', element('small', 'reading-baseline', before));
    return reading;
  }
  // Earlier case revisions retain their measurements as sentences. Only the
  // typography changes here; the number and its source-supplied unit stay together.
  if (model.health_areas) {
    reading.append(element('strong', '', item.value));
    return reading;
  }
  const measured = model.mode === 'existing' && /^(\d+)(?: of (\d+))? (.+)$/.exec(item.detail || '');
  if (measured) {
    const [, count, total, description] = measured;
    reading.append(element('strong', 'reading-number', total ? count + ' / ' + total : count),
      ' ' + description.replace(/\.$/, ''));
  } else {
    reading.append(element('strong', '', item.value));
  }
  return reading;
}

export function indicatorsCard(model) {
  const section = element('section', 'card indicators');
  section.append(heading(model.mode === 'greenfield' ? 'Build readiness' : (model.health_areas ? 'Application Health' : 'Health indicators'), 'pulse'));
  const list = element('div', 'indicator-list');
  for (const item of model.health_areas || model.indicators || []) {
    const row = element('details', 'indicator');
    const summary = element('summary');
    const reading = indicatorReading(item, model);
    summary.append(element('span', 'indicator-label', item.label), ' ', reading);
    if (item.detail) {
      summary.append(icon('down'));
      const detail = element('p', 'indicator-detail');
      if (reading.textContent !== item.value) detail.append(element('strong', '', item.value + '. '));
      detail.append(item.detail);
      if (model.mode === 'existing' && ['Tests','Testing'].includes(item.label) && model.comparison?.checks?.length) {
        detail.append(' Each ratio counts check commands with a pass or fail result.');
      }
      row.append(summary, detail);
      list.append(row);
    } else {
      const plainRow = element('div', 'indicator plain');
      plainRow.append(...summary.childNodes);
      list.append(plainRow);
    }
  }
  section.append(list);
  return section;
}

export function problemsCard(model) {
  const card = element('section', 'card problems');
  card.append(heading(model.mode === 'greenfield' ? 'Project risks' : (model.review_summary ? 'Key findings' : model.application_findings ? 'Project observations' : 'Key findings'), 'issue'));
  const problems = (model.problems || []).slice(0, 3);
  if (problems.length) {
    const list = element('ul', 'problem-list');
    for (const item of problems) {
      const li = element('li');
      li.append(element('h3', '', item.title), element('p', '', item.consequence));
      list.append(li);
    }
    card.append(list);
  } else {
    card.append(element('p', 'muted empty-note', model.mode === 'greenfield' ? 'No project risks were recorded in this review.' : 'No key problems were recorded in this review.'));
  }
  return card;
}

export function conditionReading(area, label = area.name, reading) {
  const detail = element('details','rag-indicator');
  const summary = element('summary','rag-summary');
  summary.append(element('strong','',label),ragBadge(area),icon('chevron'));
  if (reading) summary.append(element('span','owner-area-reading',reading));
  const text = element('div','rag-detail');
  text.append(element('p','',area.reason),element('p','','Criterion · '+area.criterion),element('p','','Next · '+area.improve));
  if (area.comparison) text.append(element('p','rag-delta',area.comparison));
  detail.append(summary,text);
  return detail;
}

export function ownerReading(area, health) {
  const {name, state} = area;
  if (area.comparison && (name === 'Documentation' || name === 'Reliability')) return area.comparison;
  if (name === 'Dependencies') {
    const counts = health?.counts;
    const audited = health?.criteria?.some(c => c.name === 'Dependency audit coverage' && c.status === 'passed');
    if (audited && counts?.advisory_ids > 0 &&
        counts.root_runtime_advisory_occurrences === 0 && counts.nested_or_unclassified_advisory_occurrences === 0) {
      return counts.advisory_ids + ' advisories matched locked versions. None matched the main package’s required runtime dependencies.';
    }
  }
  const readings = {
    Security: {passed:'The source scans recorded no security flags. Live behaviour is checked separately.',
      partial:'There are scan results or coverage gaps to review.', unknown:'Source security checks are incomplete.'},
    'Code quality': {passed:'The checked files passed the syntax checks.', failed:'The basic code checks found issues.',
      partial:'The basic code checks covered only part of the project.', unknown:'Basic code checks are unavailable.'},
    'Technical debt': {partial:'Some code paths are complex enough to warrant extra testing before changes.',
      passed:'The checked code stayed below the complexity threshold.'},
    Architecture: {passed:'The code shows how local components connect.', partial:'Some component connections could be traced.'},
    Dependencies: {passed:'The dependency check recorded no advisory matches.',
      blocked:'The dependency check could not run in the current setup.', unknown:'The dependency security check is incomplete.',
      'not applicable':'No dependency manifest or lockfile was in scope.'},
    Documentation: {failed:'The documentation checks found issues.',
      partial:'The project has guides. Some instructions still need verification.'},
    Reliability: {unknown:'The required application tests have no confirmed result.',
      blocked:'The required application tests need a compatible setup.'},
    'Release readiness': {blocked:'More evidence is needed before release.',
      partial:'The tested use has supporting evidence. Release still needs review.'}
  };
  return readings[name]?.[state] || area.reason;
}

export function requestStage(model) {
  const flow = model.request_workflow;
  const list = element('ol','request-stages');
  for (const [label,state] of [
    ['Request saved','complete'],
    ['Architect review',flow.approved?'complete':'current'],
    ['Developer work',flow.approved?'current':'waiting']
  ]) {
    const step = element('li',state,label);
    if (state === 'current') step.setAttribute('aria-current','step');
    list.append(step);
  }
  return list;
}
