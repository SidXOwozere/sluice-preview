export const byId = id => document.getElementById(id);

const drawings = {
  switch: 'M4 8h15m-4-4 4 4-4 4M20 16H5m4 4-4-4 4-4',
  chevron: 'm9 6 6 6-6 6',
  down: 'm6 9 6 6 6-6',
  expand: 'M8 3H3v5m13-5h5v5M3 16v5h5m13-5v5h-5',
  map: 'M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4m-6 4v-4h12v4',
  pulse: 'M2 13h5l3-8 4 14 3-8 2 2h3',
  decision: 'M5 20v-3c0-3 2-4 5-5l4-2c2-1 3-2 3-5m-4 2 4-4 4 4M5 5v3c0 2 1 3 3 4',
  issue: 'M12 4 2.5 20h19zM12 9v5m0 3h.01',
  code: 'm8 7-5 5 5 5m8-10 5 5-5 5m-3-14-2 18',
  list: 'M8 6h12M8 12h12M8 18h12M3 6h.01M3 12h.01M3 18h.01',
  shield: 'M12 3 4 6v5c0 5 3.4 8.3 8 10 4.6-1.7 8-5 8-10V6zM9 12l2 2 4-4',
  check: 'm4 12 5 5L20 6',
  arrow: 'M4 12h16m-6-6 6 6-6 6',
  folder: 'M3 6h7l2 3h9v11H3z',
  compare: 'M3 6h11m-4-4 4 4-4 4m0 8h11m-7-4-4 4 4 4',
  book: 'M4 4h13a2 2 0 0 1 2 2v15H6a2 2 0 0 1-2-2zM4 17h15M8 8h7',
  blocks: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z'
};

export function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

export function icon(name) {
  const root = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  root.setAttribute('viewBox', '0 0 24 24');
  root.setAttribute('aria-hidden', 'true');
  root.setAttribute('class', 'icon');
  const path = document.createElementNS(root.namespaceURI, 'path');
  path.setAttribute('d', drawings[name]);
  root.append(path);
  return root;
}

export function button(label, className, handler, symbol) {
  const node = element('button', className);
  node.type = 'button';
  node.append(label);
  if (symbol) node.append(icon(symbol));
  node.addEventListener('click', handler);
  return node;
}

export function heading(label, symbol, action) {
  const row = element('div', 'card-heading');
  const title = element('h2');
  title.append(icon(symbol), label);
  row.append(title);
  if (action) row.append(action);
  return row;
}

export function announce(message) { byId('announcements').textContent = message; }

export function workSpinner() {
  const spinner = element('span','work-spinner');
  spinner.setAttribute('aria-hidden','true');
  return spinner;
}

export function showError(message, host = byId('problem-message')) {
  host.hidden = !message;
  host.textContent = message || '';
}

export function sectionDetails(items, className = 'detail-list', patchUrl = '') {
  const list = element('ul', className);
  for (const item of items || []) {
    const li = element('li');
    if (item.title) li.append(element('h3', '', item.title));
    if (item.detail) li.append(element('p', '', item.detail));
    if (item.evidence_status) li.append(element('p', 'scope', item.source_tool ?
      'Quoted output in Engineering · tool ' + item.source_tool : 'Provisional interpretation · no matching tool excerpt'));
    if (patchUrl && item.url === patchUrl) {
      const link = element('a', 'download-link', 'Download tested patch');
      link.href = patchUrl;
      link.download = 'isolated-change.diff';
      li.append(link);
    }
    list.append(li);
  }
  return list;
}

export function disclosure(label, body, status) {
  const details = element('details', 'disclosure');
  const summary = element('summary');
  summary.append(element('span','drawer-label',label));
  if (status) summary.append(ragBadge(status));
  summary.append(icon('down'));
  details.append(summary, body);
  return details;
}

export function bullets(items) {
  const list = element('ul', 'evidence-list');
  for (const text of items || []) list.append(element('li', '', text));
  return list;
}

export function decisionCard(title, symbol) {
  const card = element('section','card decision-panel');
  card.append(heading(title,symbol));
  return card;
}

export function cardActions(...controls) {
  const row = element('div','card-actions');
  row.append(...controls);
  return row;
}

export function ragBadge(area) {
  const status = area.name === 'Security' && area.state === 'passed' ? 'Scoped scans passed' :
    area.state.charAt(0).toUpperCase()+area.state.slice(1);
  return element('span','badge rag-pill rag-'+area.color.toLowerCase(),status);
}
