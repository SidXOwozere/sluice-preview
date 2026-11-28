import { button, byId, element, heading, sectionDetails } from './dom.js';

export function architectureCard(model) {
  const card = element('section', 'card architecture');
  const data = model.architecture || {};
  const hasDiagram = Boolean(data.mermaid?.trim());
  const expand = hasDiagram ? button('Expand diagram', 'expand', () => openDiagram(data), 'expand') : null;
  const title = model.mode === 'greenfield' ? (hasDiagram ? 'Proposed architecture' : 'Design alternatives') : 'Project architecture';
  card.append(heading(title, hasDiagram ? 'map' : 'blocks', expand));
  if (hasDiagram || model.mode !== 'greenfield') {
    const figure = element('figure', 'architecture-figure');
    figure.append(diagramStage(data));
    if (data.caption) figure.append(element('figcaption', '', data.caption));
    card.append(figure);
  } else if (model.plan?.length > 1) {
    card.append(sectionDetails(model.plan.slice(1)));
  }
  if (model.stats?.length) {
    const stats = element('dl', 'stats');
    stats.setAttribute('aria-label', 'Project measurements');
    for (const stat of model.stats) {
      const pair = element('div', 'stat');
      pair.append(element('dt', '', stat.label), element('dd', '', stat.value));
      stats.append(pair);
    }
    card.append(stats);
  }
  if (model.scope) card.append(element('p', 'scope', model.scope + (model.mode === 'existing' && model.source_revision ? ' · ' + model.source_revision : '')));
  return card;
}

let diagramCache = {source: null, promise: null};

let diagramId = 0;

export function diagramStage(data) {
  const stage = element('div', 'diagram-stage');
  if (!data.mermaid?.trim()) {
    stage.append(element('p', 'muted', 'A diagram is unavailable for this review.'));
    return stage;
  }
  function showSVG(svg) {
    if (typeof svg !== 'string' || !svg.trim()) return false;
    const parsed = new DOMParser().parseFromString(svg, 'image/svg+xml');
    if (parsed.documentElement.localName !== 'svg' || parsed.querySelector('parsererror')) return false;
    const nodes = parsed.querySelectorAll('g.node');
    const labels = [...(nodes.length ? nodes : parsed.querySelectorAll('text'))]
      .map(node => node.textContent.trim()).filter(Boolean);
    const img = element('img', 'diagram');
    const width = parsed.documentElement.viewBox?.baseVal.width;
    if (Number.isFinite(width) && width > 0) img.style.setProperty('--graph-width', width + 'px');
    img.alt = labels.length ? 'Architecture diagram. ' + [...new Set(labels)].join('. ') : (data.caption || 'Project architecture diagram');
    img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
    stage.replaceChildren(img);
    return true;
  }
  const fallbackShown = showSVG(data.svg);
  if (!fallbackShown) stage.append(element('p', 'muted', 'Drawing the architecture…'));
  if (diagramCache.source !== data.mermaid) {
    const renderer = window.mermaid;
    const promise = renderer
      ? renderer.render('architecture-' + ++diagramId, data.mermaid).then(result => result.svg).catch(() => null)
      : Promise.resolve(null);
    diagramCache = {source: data.mermaid, promise};
  }
  diagramCache.promise.then(svg => {
    if (!showSVG(svg) && !fallbackShown) stage.replaceChildren(element('p', 'muted', 'The diagram could not be displayed.'));
  });
  return stage;
}

function openDiagram(data) {
  const body = byId('diagram-dialog-content');
  const stage = diagramStage(data);
  stage.tabIndex = 0;
  stage.setAttribute('role','region');
  stage.setAttribute('aria-label','Architecture diagram. Scroll inside the diagram to see all components.');
  body.replaceChildren(stage);
  if (data.caption) body.append(element('p', 'muted', data.caption));
  byId('diagram-dialog').showModal();
}

export function initialiseDiagrams() {
  if (window.mermaid) {
    window.mermaid.initialize({
      startOnLoad: false, securityLevel: 'strict', htmlLabels: false, flowchart: {useMaxWidth: true, curve: 'linear'},
      theme: 'base', themeVariables: {fontFamily: 'Arial, sans-serif', primaryColor: '#eff5ef', primaryTextColor: '#163e38', primaryBorderColor: '#638e80', lineColor: '#4e7267', edgeLabelBackground: '#fbfcf8', clusterBkg: '#f3f5f0', clusterBorder: '#b4c5bc'}
    });
  }
}
