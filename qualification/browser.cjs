// The browser is a test-controller dependency. The installed server never imports it.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {chromium} = require(process.env.QA_PLAYWRIGHT || 'playwright');

const [origin, root, mode, stage] = process.argv.slice(2);
const ev = path.join(root, 'evidence');
const write = (name, data) => fs.writeFileSync(path.join(ev, name), data);
const json = (name, data) => write(name, JSON.stringify(data, null, 2) + '\n');
const read = name => JSON.parse(fs.readFileSync(path.join(ev, name)));
const sha = data => crypto.createHash('sha256').update(data).digest('hex');
const baseline = JSON.parse(fs.readFileSync(path.join(root, 'before.json')));
const docNeed = 'Document how to run the local tests';
const healthNeed = 'Assess the application health and native test evidence for adoption.';
const requests = [], errors = [], external = [];
let page, ctx, token;

async function get(route) {
  const response = await ctx.request.get(origin + route);
  assert.equal(response.status(), 200, route + ' ' + await response.text());
  return response.json();
}

async function decline(model, action, data, label) {
  const url = '/api/health/' + model.id + '/' + action;
  const response = await ctx.request.post(origin + url, {
    headers: {Origin: origin, 'X-P52-Token': token}, data
  });
  const result = await response.json();
  json(label + '.json', {status: response.status(), response: result, data});
  assert.ok(response.status() >= 400 && response.status() < 500 && result.error, label);
  const current = await get('/api/health/' + model.id);
  assert.equal(current.revision, model.revision, label + ' changed the case');
}

async function enter(project, type, objective) {
  await page.goto(origin);
  const form = page.locator('form:visible').first();
  await page.locator('form:visible, #change-project:visible').first().waitFor();
  if (!await form.count()) await page.locator('#change-project').click();
  await form.getByLabel('Project', {exact:true}).selectOption({label:project});
  await form.getByLabel('What are you using this for?').selectOption({
    'application-health': 'adopt', 'functional': 'verify'
  }[type] || type);
  if (objective) await form.getByLabel('Your objective').fill(objective);
  const submit = form.getByRole('button', {name:objective ? 'Save request and review' : 'Run full scan', exact:true});
  await submit.waitFor();
  const pending = page.waitForResponse(r => new URL(r.url()).pathname === '/api/health' && r.request().method() === 'POST',
    {timeout:120000});
  await submit.click();
  const response = await pending;
  assert.equal(response.status(), 201, await response.text());
  const model = await response.json();
  await page.waitForURL(url => url.searchParams.get('case') === model.id);
  await page.getByRole('tab', {name:'Owner', exact:true}).waitFor();
  if (objective) assert.equal(model.objective, objective);
  else {
    assert.equal(model.assessment_type,'application-health');
    assert.equal(model.request_workflow.enrolled,true);
  }
  assert.equal(model.source_revision, baseline[project].commit);
  json(project + '-before.json', model);
  return model;
}

async function role(name) {
  await page.getByRole('tab', {name, exact:true}).click();
  assert.equal(await page.getByRole('tab', {name, exact:true}).getAttribute('aria-selected'), 'true');
  const text = await page.getByRole('tabpanel', {name, exact:true}).innerText();
  assert.ok(text.trim().length > 35, name + ' did not render material case content');
  return text;
}

async function assuranceDrawerLayout() {
  const originalViewport = page.viewportSize();
  const gates = page.locator('.assurance-gates');
  const drawer = gates.locator(':scope > details').filter({has:page.locator('#assurance-gate-G5')});
  const summary = drawer.locator('summary').first();
  await summary.waitFor();
  for (const width of [1320, 600]) {
    await page.setViewportSize({...originalViewport, width});
    const stripes = await page.evaluate(() =>
      ['.assurance-gates > details','.workflow-findings > li'].map(selector =>
        [...document.querySelectorAll(selector)].slice(0,8).map(row=>getComputedStyle(row).backgroundColor)));
    assert.deepEqual(stripes[0],stripes[1],'assurance and findings must use the same row striping');
    assert.equal(new Set(stripes[0]).size,2);
    const before = await drawer.boundingBox();
    const grid = await gates.boundingBox();
    if (width > 650) assert.ok(before.width < grid.width * .51);
    else assert.ok(Math.abs(before.width - grid.width) <= 1);
    await summary.click();
    const after = await drawer.boundingBox();
    assert.ok(Math.abs(after.width - before.width) <= 1, 'opening G5 must preserve its column width');
    assert.ok(Math.abs(after.x - before.x) <= 1, 'opening G5 must preserve its column position');
    assert.ok(after.height > before.height);
    await summary.click();
  }
  await page.setViewportSize(originalViewport);
}

async function viewRouting(model) {
  const ownerURL = page.url();
  await role('Architect');
  const architectURL = new URL(page.url());
  assert.equal(architectURL.searchParams.get('case'), model.id);
  assert.equal(architectURL.searchParams.get('view'), 'architect');
  const engineering = page.getByRole('tab', {name:'Engineering', exact:true});
  const engineeringURL = new URL(await engineering.getAttribute('href'), origin);
  assert.equal(engineeringURL.searchParams.get('view'), 'engineering');
  await role('Engineering');
  await page.goBack();
  await page.getByRole('tabpanel', {name:'Architect', exact:true}).waitFor();
  assert.equal(page.url(), architectURL.href);
  await page.goForward();
  await page.getByRole('tabpanel', {name:'Engineering', exact:true}).waitFor();
  assert.equal(page.url(), engineeringURL.href);
  await page.reload();
  await page.getByRole('tabpanel', {name:'Engineering', exact:true}).waitFor();
  const linked = await ctx.newPage();
  try {
    await linked.goto(architectURL.href);
    await linked.getByRole('tabpanel', {name:'Architect', exact:true}).waitFor();
  } finally {
    await linked.close();
  }
  const unknown = new URL(ownerURL);
  unknown.searchParams.set('view', 'unavailable');
  await page.goto(unknown.href);
  await page.getByRole('tabpanel', {name:'Owner', exact:true}).waitFor();
  assert.equal(page.url(), ownerURL);
  json('browser-navigation.json', {case:model.id, back:'Architect', forward:'Engineering', reload:'Engineering', fallback:'Owner'});
}

async function savedCaseRouting(from, to) {
  await role('Developer');
  const developerURL = page.url();
  await page.getByRole('button', {name:'Change project'}).click();
  await page.getByRole('dialog', {name:'Change project'}).getByRole('button', {name:to.name, exact:true}).click();
  await page.waitForURL(url => url.searchParams.get('case') === to.id);
  await page.getByRole('tabpanel', {name:'Owner', exact:true}).waitFor();
  await page.goBack();
  await page.getByRole('tabpanel', {name:'Developer', exact:true}).waitFor();
  assert.equal(page.url(), developerURL);
  assert.equal(new URL(page.url()).searchParams.get('case'), from.id);
}

async function views(model, name) {
  const content = [];
  for (const label of ['Owner','Developer','Engineering','Audit','Architect']) {
    const text = await role(label);
    write(name + '-' + label + '.txt', text);
    if(label === 'Owner') await page.screenshot({path:path.join(ev,name + '-Owner.png')});
    content.push(text);
  }
  assert.equal(new Set(content).size, 5);
  if (!model.architecture?.mermaid) return false;
  const diagram = page.locator('summary').filter({hasText:'View architecture diagram'});
  if (await diagram.isVisible()) await diagram.click();
  const img = page.locator('img.diagram').first();
  await img.waitFor();
  await img.evaluate(img => img.decode());
  const drawing = await img.evaluate(img => ({
    width:img.naturalWidth, height:img.naturalHeight, labels:img.alt,
    uri:img.src.startsWith('data:image/svg+xml')
  }));
  assert.ok(drawing.width > 10 && drawing.height > 10 && drawing.uri);
  await img.screenshot({path:path.join(ev, name + '-diagram.png')});
  json(name + '-diagram.json', {source:model.architecture.mermaid, ...drawing});
  return true;
}

async function approve(model, buttonName, endpoint, view = 'Owner') {
  await role(view);
  const btn = page.getByRole('button', {name:buttonName}).first();
  if (!await btn.isVisible()) {
    const candidates = page.locator('details:not([open]) > summary:visible').filter({hasText:/scope|check|improvement/i});
    for (const summary of await candidates.all()) {
      if (!await summary.isVisible()) continue;
      await summary.click();
      if (await btn.isVisible()) break;
    }
  }
  await btn.waitFor();
  const pending = page.waitForResponse(r => new URL(r.url()).pathname === '/api/health/' + model.id + '/' + endpoint && r.request().method() === 'POST',
    {timeout:120000});
  await btn.click();
  const response = await pending;
  assert.equal(response.status(), 200, await response.text());
  const result = await response.json();
  assert.notEqual(result.revision, model.revision);
  return result;
}

async function signOff(model) {
  await role('Architect');
  await page.locator('summary').filter({hasText:'Review and sign off'}).click();
  for (const checkbox of await page.getByRole('checkbox', {name:/^Reviewed:/}).all()) await checkbox.check();
  await page.getByLabel('Architect’s name').fill('Qualification fixture');
  await page.getByLabel('Evidence and rationale for approval').fill('Reviewed the fixture requirements and offline test scope.');
  const pending = page.waitForResponse(r => r.url() === origin + '/api/health/' + model.id + '/approve-design' &&
    r.request().method() === 'POST');
  await page.getByRole('button', {name:'Sign off design and open Developer'}).click();
  const response = await pending;
  assert.equal(response.status(), 200, await response.text());
  const approved = await response.json();
  assert.equal(approved.request_workflow.approved, true);
  await page.getByRole('tabpanel', {name:'Developer', exact:true}).waitFor();
  return approved;
}

async function jobFinishesWithDialogOpen(model) {
  const url = origin + '/api/health/' + model.id;
  const job = {id:'fixture-native-job', task:'EXEC', kind:'task', phase:'developer', status:'running'};
  const running = {...model, work_queue:{offers:[], ...model.work_queue, active:true, batches:[{jobs:[job]}]}};
  // Control when the completion arrives so this tests the real rendering without racing a worker.
  let requests = 0;
  let finish;
  const dialogOpened = new Promise(resolve => { finish = resolve; });
  const respond = async route => {
    if (route.request().method() !== 'GET') return route.fallback();
    if (++requests === 1) return route.fulfill({json:running});
    await dialogOpened;
    return route.fulfill({json:model});
  };
  await page.route(url, respond);
  try {
    await page.reload();
    await role('Developer');
    const task = page.locator('#developer-panel-EXEC');
    await task.getByText('Running', {exact:true}).waitFor();
    await page.getByRole('button', {name:'Change project'}).click();
    const dialog = page.getByRole('dialog', {name:'Change project'});
    await dialog.waitFor();
    const completion = page.waitForResponse(r => r.url() === url && r.request().method() === 'GET');
    finish();
    assert.equal(await (await completion).finished(), null);
    // Give the application time to process the completion while the modal is still open.
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    assert.equal(await task.getByText('Running', {exact:true}).count(), 1);
    await dialog.getByRole('button', {name:'Close project selection'}).click();
    await task.getByText('Verified', {exact:true}).waitFor({timeout:4000});
    assert.match(await task.getByRole('tabpanel', {name:'Next step'}).innerText(), /9 passed/);
    assert.equal(requests, 2, 'the displayed completion should use the response already received');
    json('job-status-after-dialog.json', {case: model.id, before:'Running', after:'Verified'});
  } finally {
    finish();
    await page.unroute(url, respond);
  }
}

async function printReport() {
  await role('Owner');
  const button = page.getByRole('button', {name:/print|save PDF/i}).first();
  await button.waitFor();
  const control = await button.textContent();
  const reportURL = page.url();
  await button.click();
  const report = await ctx.newPage();
  await report.goto(reportURL);
  await report.getByRole('tab', {name:'Owner',exact:true}).waitFor();
  const file = await report.pdf({path:path.join(ev,'assessed-report.pdf'), format:'A4', printBackground:true});
  await report.close();
  assert.equal(file.subarray(0,5).toString(), '%PDF-');
  assert.ok(file.length > 4000);
  json('printed.json',{bytes:file.length,sha256:sha(file),control});
}

async function exercise() {
  const projects = await get('/api/projects');
  assert.equal(projects.agent_available,false);
  assert.deepEqual(projects.projects.map(p=>p.name).sort(),Object.keys(baseline).sort());
  const initial = await enter('pond-counter','govern','');
  const empty = await get('/api/health/' + initial.id + '/evidence');
  const skippedOsv = empty.measurement.receipts.find(row=>row.tool==='OSV-Scanner');
  assert.equal(skippedOsv.status,'not applicable');
  assert.deepEqual(skippedOsv.command,[]);
  assert.ok(!skippedOsv.version_probe);
  assert.equal(initial.health.criteria.find(row=>row.name==='Dependency audit coverage').status,'not applicable');
  const dependency = page.locator('#role-view summary').filter({has:page.getByText('Dependencies',{exact:true})});
  await dependency.click();
  await page.locator('#role-view').getByText(/No dependencies to scan/).first().waitFor();
  json('empty-lock-osv-receipt.json',skippedOsv);
  await assuranceDrawerLayout();
  await viewRouting(initial);
  const firstDiagram = await views(initial,'application');
  await printReport();
  assert.equal(initial.authorised,false);
  assert.equal(initial.native_summary,null);
  const permission = {revision:initial.revision, scope_digest:initial.preflight.scope_digest};
  await decline(initial,'run-native',permission,'native-without-approval');
  let node = initial;
  if (mode === 'restricted') {
    assert.equal(initial.preflight.available,false);
    assert.match(initial.preflight.reason,/host|sandbox/i);
  } else {
    assert.equal(initial.preflight.available,true,initial.preflight.reason);
    const approved = await signOff(initial);
    await decline(approved,'prepare-g3',{
      revision:approved.revision, previous:'f'.repeat(40), path:'count.cjs'
    },'g3-missing-restore-commit');
    assert.match(read('g3-missing-restore-commit.json').response.error,/could not find that commit/i);
    await decline(approved,'run-native',{...permission,revision:approved.revision},'native-unsigned-execution');
    node = await approve(approved,/approve and run checks/i,'run-native','Developer');
    const evidence = await get('/api/health/' + node.id + '/evidence');
    json('native-evidence.json', evidence);
    assert.ok(evidence.native_permission);
    const run = evidence.native_execution;
    assert.equal(run.revision,baseline['pond-counter'].commit);
    assert.equal(run.scope_digest,initial.preflight.scope_digest);
    const checks = Object.fromEntries(run.checks.map(c=>[c.id,c]));
    for(const id of ['confinement','retrieval','install-1','install-2','build-1','build-2','lint','reproducibility','unit']) {
      assert.equal(checks[id]?.status,'passed',JSON.stringify(checks[id]));
    }
    assert.equal(checks.retrieval.downloaded,0);
    assert.equal(checks.unit.passed,2);
    assert.equal(checks.unit.failed,0);
    assert.deepEqual(checks.reproducibility.different,[]);
    assert.deepEqual(checks.reproducibility.first,checks.reproducibility.second);
    assert.equal(Object.values(checks.reproducibility.first)[0], baseline['pond-counter'].files['count.cjs']);
    await decline(node,'run-native',{...permission,approved:true},'native-stale-revision');
    await jobFinishesWithDialogOpen(node);
  }
  const incompatible = await enter('older-engine','application-health',healthNeed);
  assert.equal(incompatible.preflight.available,false);
  assert.match(incompatible.preflight.reason, mode === 'restricted' ? /sandbox|host/i : /runtime|engine/i);
  const readonly = await enter('readonly-counter','application-health',healthNeed);
  assert.equal(readonly.native_available,false);
  if (mode !== 'restricted') assert.equal(readonly.preflight.available,true);
  await decline(readonly,'run-native',{revision:readonly.revision,
    scope_digest:readonly.preflight.scope_digest,approved:true},'untrusted-native');
  const dependencyHealth = await get('/api/health/' + readonly.id + '/evidence');
  const osv = dependencyHealth.measurement.receipts.find(row=>row.tool==='OSV-Scanner');
  assert.ok(osv);
  json('osv-receipt.json',osv);
  if (mode !== 'restricted' && osv.configuration.executable) {
    assert.equal(osv.status,'completed',JSON.stringify(osv.limitations));
    assert.deepEqual(osv.configuration.loaded_ecosystems,['npm']);
    assert.equal(osv.configuration.coverage[0].packages_scanned,1);
  }
  const untrusted = await enter('untrusted-labels','functional',docNeed);
  assert.equal(untrusted.approval,null);
  await decline(untrusted,'approve',{revision:untrusted.revision,approved:true},'untrusted-approval');
  const doc = await enter('tide-labels','functional',docNeed);
  assert.ok(doc.approval?.scope,'No scoped improvement offer in trusted fixture');
  const docDiagram = await views(doc,'improvement');
  assert.ok(firstDiagram || docDiagram, 'No evidence-linked diagram rendered');
  const design = await signOff(doc);
  const scope = {revision:design.revision,scope:doc.approval.scope};
  await decline(design,'approve',scope,'improvement-without-approval');
  const task = page.locator('#developer-task-EXEC');
  if (await task.isVisible()) await task.click();
  else await page.locator('#developer-task-select').selectOption('EXEC');
  const updated = await approve(design,/approve isolated fix|approve.*README/i,'approve','Developer');
  const data = await get('/api/health/' + updated.id + '/evidence');
  json('improvement-evidence.json',data);
  const comparison = data.comparison;
  assert.ok(data.fix_permission);
  assert.equal(comparison.source_revision,baseline['tide-labels'].commit);
  assert.equal(comparison.proposal_id,'document-unittest-command');
  assert.deepEqual(comparison.source_sha256,baseline['tide-labels'].files);
  const changed = Object.keys(comparison.candidate_sha256).filter(k=>comparison.candidate_sha256[k]!==comparison.source_sha256[k]);
  assert.deepEqual(changed,['README.md']);
  assert.ok(comparison.candidate_kind.includes('worktree'));
  if(mode === 'restricted') {
    assert.ok(['blocked','failed','verified'].includes(comparison.status));
  } else {
    assert.equal(comparison.status,'verified',comparison.summary);
    const checks = Object.fromEntries(comparison.checks.map(c=>[c.id,c]));
    assert.equal(checks.documentation.baseline.status,'failed');
    assert.equal(checks.documentation.candidate.status,'passed');
    for(const side of ['baseline','candidate']) {
      assert.equal(checks.suite[side].tests,2);
      assert.equal(checks.suite[side].status,'passed');
    }
  }
  const patch = await ctx.request.get(origin + '/api/health/' + updated.id + '/patch');
  assert.equal(patch.status(),200);
  const diff = await patch.text();
  write('candidate.diff',diff);
  assert.match(diff,/README\.md/);
  assert.match(diff,/unittest discover/);
  await decline(updated,'approve',{...scope,approved:true},'improvement-stale-revision');
  await savedCaseRouting(updated, node);
  json('cases.json', [node,incompatible,readonly,untrusted,updated].map(m=>({id:m.id, revision:m.revision, objective:m.objective})));
}

async function recover() {
  const cases = read('cases.json');
  const listing = await get('/api/projects');
  for (const saved of cases) {
    assert.ok(listing.cases.some(c=>c.id===saved.id));
    const model = await get('/api/health/' + saved.id);
    assert.equal(model.revision,saved.revision);
    assert.equal(model.objective,saved.objective);
    await page.goto(origin + '/?case=' + saved.id);
    await role('Owner');
  }
  const doc = cases.at(-1);
  const data = await get('/api/health/' + doc.id + '/evidence');
  assert.deepEqual(data.comparison,read('improvement-evidence.json').comparison);
  if(mode !== 'restricted') {
    const fresh = await get('/api/health/' + cases[0].id + '/evidence');
    assert.deepEqual(fresh.native_execution,read('native-evidence.json').native_execution);
  }
  json('restart.json',{reopened:cases.map(c=>c.id), revision_and_evidence:'matched'});
}

async function main() {
  const browser = await chromium.launch({executablePath:process.env.QA_CHROME ||
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', headless:true});
  try {
    ctx = await browser.newContext({viewport:{width:1320,height:920}});
    ctx.setDefaultTimeout(10000);
    page = await ctx.newPage();
    page.on('pageerror', e => errors.push(e.message));
    await ctx.route('**/*', async route => {
      const url = new URL(route.request().url());
      if (url.protocol.startsWith('http') && url.origin !== origin) {
        external.push(url.origin);
        return route.abort();
      }
      if (url.origin === origin) requests.push({method:route.request().method(),path:url.pathname});
      return route.continue();
    });
    ({token} = await get('/api/session'));
    if(stage === 'exercise') await exercise(); else await recover();
    assert.deepEqual(errors,[]);
    assert.deepEqual(external,[]);
    console.log(stage,'passed,',mode);
  } finally {
    json('browser-' + stage + '.json', {errors,external,requests});
    if(page) write('browser-' + stage + '-last.txt',await page.locator('body').innerText().catch(()=> ''));
    await browser.close();
  }
}
main().catch(err => { console.error(err); process.exitCode = 1; });
