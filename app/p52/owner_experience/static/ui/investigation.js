import { bullets, button, byId, decisionCard, disclosure, element, sectionDetails } from './dom.js';
import { caseURL } from './api.js';
import { diagramStage } from './diagrams.js';

export function createInvestigation({ render, state, updateReview }) {
  function buildInvestigationPanel(tab) {
    const card = decisionCard('Engineering investigation', 'code');
    card.classList.add('investigation');
    const status = element('p', 'investigation-status');
    status.setAttribute('role', 'status');
    const connection = element('p', 'scope', 'The workspace connection was interrupted. Retrying…');
    connection.hidden = true;
    const refresh = button('Show updated assessment', 'button subtle', () => {
      render();
      byId('tab-' + state.tab).focus();
    });
    refresh.hidden = true;
    card.append(status, connection, refresh);

    const roleData = {
      overview: ['findings', 'Provisional AI findings'],
      architect: ['architecture', 'Provisional AI architecture assessment'],
      developer: ['tasks', 'Provisional AI tasks']
    }[tab];
    const readings = element('section');
    const progress = element('section');
    const receipts = element('section');
    const proposal = element('section');
    const result = element('section');
    card.append(readings, progress, receipts, proposal, result);

    // Preserve each disclosure (and its focused summary) while new entries arrive.
    function rows(host, title, moreLabel, format) {
      const first = element('div');
      const more = element('div');
      const extra = disclosure(moreLabel, more);
      host.append(element('h3', 'evidence-subhead', title), first, extra);
      let previous;
      return (entries = []) => {
        const serialized = JSON.stringify(entries);
        if (serialized === previous) return;
        previous = serialized;
        host.hidden = entries.length === 0;
        first.replaceChildren(format(entries.slice(0, 3)));
        extra.hidden = entries.length <= 3;
        more.replaceChildren(format(entries.slice(3)));
      };
    }
    let diagramSource;
    const proposedDiagram = element('section');
    if (tab === 'architect') card.append(proposedDiagram);
    const showReadings = roleData && rows(readings, roleData[1], 'More provisional AI results', sectionDetails);
    const showProgress = tab === 'engineering' && rows(progress, 'Latest investigation progress', 'Earlier progress', bullets);
    const showReceipts = tab === 'engineering' && rows(receipts, 'Recorded tool receipts', 'More tool receipts', entries => {
      const list = sectionDetails(entries);
      for (const [index, entry] of entries.entries()) {
        if (/^[a-f0-9]{64}$/.test(entry.receipt || '')) {
          list.children[index].append(element('p', 'scope', 'Receipt SHA-256 · ' + entry.receipt));
        }
      }
      return list;
    });
    const patch = element('pre');
    const summary = element('p');
    const scope = element('p', 'scope');
    let currentOffer;
    const approve = button('Approve isolated comparison', 'button primary', () => {
      if (currentOffer) updateReview('approve', {approved: true, scope: currentOffer.scope}, approve, 'Comparing isolated copies…', state.model.revision);
    });
    const contents = element('div', 'scope-content');
    contents.append(scope, patch, approve);
    const fullPatch = disclosure('Inspect full patch and approve', contents);
    proposal.append(element('h3', 'evidence-subhead', 'Provisional AI patch proposal'), summary, fullPatch);
    const resultSummary = element('p');
    const resultRows = element('div');
    result.append(element('h3', 'evidence-subhead', 'Isolated comparison result'), resultSummary, resultRows);
    return {
      card,
      connectionIssue() { connection.hidden = false; },
      update(data, pendingAssessment = false) {
        if (tab === 'architect' && data.proposed_diagram && diagramSource !== data.proposed_diagram) {
          diagramSource = data.proposed_diagram;
          proposedDiagram.replaceChildren(element('h3', 'evidence-subhead', 'Proposed architecture · provisional'),
            diagramStage({mermaid: diagramSource}), disclosure('Mermaid source', element('pre', '', diagramSource)));
        }
        connection.hidden = true;
        refresh.hidden = !pendingAssessment;
        const label = data.status.charAt(0).toUpperCase() + data.status.slice(1);
        const time = tab === 'engineering' && Number.isFinite(data.elapsed_seconds) ? data.elapsed_seconds + ' s elapsed' : '';
        const line = [label, data.message, time].filter(Boolean).join(' · ');
        if (status.textContent !== line) status.textContent = line;
        if (showReadings) showReadings(data[roleData[0]]);
        if (showProgress) showProgress([...(data.progress || [])].reverse());
        if (showReceipts) showReceipts(data.receipts);
        const offer = data.offer;
        proposal.hidden = !offer || Boolean(data.comparison) || !['overview', 'developer'].includes(tab);
        if (offer && !proposal.hidden) {
          if (currentOffer?.scope !== offer.scope) fullPatch.open = false;
          summary.textContent = offer.summary;
          scope.textContent = 'Approval scope · ' + offer.scope;
          patch.textContent = offer.patch;
        }
        currentOffer = offer;
        result.hidden = !data.comparison || tab === 'architect';
        if (!result.hidden) {
          card.insertBefore(result, readings);
          if (roleData) readings.querySelector('h3').textContent = roleData[1] + ' · before approval';
          resultSummary.textContent = data.comparison.summary;
          if (!result.querySelector('a')) {
            const link = element('a', 'download-link', 'Download compared patch');
            link.href = caseURL(state.model.id) + '/patch';
            link.download = 'isolated-change.diff';
            result.append(link);
          }
          resultRows.replaceChildren(sectionDetails(data.comparison.details));
        }
      }
    };
  }

  return { buildInvestigationPanel };
}
