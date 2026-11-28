/* Browser observer for local_workflows.py. Exercise only the fixture checks and local CSV intake. */
const fs = require('node:fs');
const path = require('node:path');
const {createHash} = require('node:crypto');
const {performance} = require('node:perf_hooks');
const {chromium} = require(process.env.QA_PLAYWRIGHT || 'playwright');

const [url, inputs, output] = process.argv.slice(2);
const roles = ['Owner', 'Architect', 'Developer', 'Engineering', 'Audit'];
const ids = ['01-service-health', '02-dispatch-fitness', '03-macos-film-extension', '04-greenfield-room-booking'];
const approval = 'Approve and run local checks';
const service = ids[0], dispatch = ids[1], film = ids[2], booking = ids[3];
const other = '05-temperature-log', readonly = '06-read-only';
const otherBrief = 'Design a local temperature-log summary tool for a workshop. Keep Celsius readings by instrument and reject missing readings. This is a new application with no existing code.';
const otherCsv = 'scenario,initial_state,action,required_outcome\nW17,Instrument A has one sample,Enter a missing temperature,Report an incomplete reading\n';
const expectedBooking = [
  ['G01','Exactly one confirmation'], ['G02','Original B remains intact'],
  ['G03','Studio and kit become available'], ['G04','Record actor and timestamp'],
  ['G05','Reject without state change']
];
const save = (dir, name, value) => fs.writeFileSync(path.join(dir, name),
  typeof value === 'string' ? value : JSON.stringify(value, null, 2) + '\n', {flag:'wx'});

async function tab(page, name) {
  await page.getByRole('tab', {name, exact:true}).click();
  await page.waitForFunction(expected => document.querySelector('[role=tab][aria-selected=true]')?.textContent === expected, name);
  return page.getByRole('tabpanel');
}

async function render(page, dir, name) {
  const panel = await tab(page, name);
  let diagram;
  if (name === 'Architect' && await panel.locator('.diagram-stage').count()) {
    await page.waitForFunction(() => {
      const stage = document.querySelector('[role=tabpanel] .diagram-stage');
      return stage?.querySelector('img')?.naturalWidth > 0 || /unavailable|could not be displayed/.test(stage?.textContent || '');
    });
    diagram = await panel.locator('img.diagram').evaluateAll(nodes => nodes.map(n =>
      ({width:n.naturalWidth,height:n.naturalHeight,alt:n.alt})));
  }
  await page.evaluate(() => window.scrollTo(0, 0));
  const plain = await panel.innerText();
  save(dir, name+'.txt', plain);
  await page.screenshot({path:path.join(dir, name+'.png')});
  for (let i = 0; i < 100; i++) {
    const summary = panel.locator('details:not([open]) > summary:visible').first();
    if (!await summary.count()) break;
    await summary.click();
  }
  const expanded = await panel.innerText();
  save(dir, name+'-expanded.txt', expanded);
  return {plain, expanded, diagram};
}

async function findApproval(page) {
  for (const name of ['Owner','Developer','Engineering']) {
    const panel = await tab(page, name);
    const button = panel.getByRole('button', {name:approval, exact:true});
    if (await button.first().isVisible() && await button.first().isEnabled()) return {button:button.first(), name};
  }
  return null;
}

async function post(page, suffix, action) {
  const [response] = await Promise.all([
    page.waitForResponse(r => new URL(r.url()).pathname.endsWith(suffix) && r.request().method() === 'POST', {timeout:150000}),
    action()
  ]);
  return {http:response.status(), request:response.request().postDataJSON(), model:await response.json()};
}

async function receipts(context, id) {
  const answer = await context.request.get(url+'/api/health/'+id+'/evidence');
  if (!answer.ok()) throw Error('Could not read receipts: '+answer.status());
  return await answer.json();
}

function captureCheck(record, property, ok, detail) {
  record.checks.push({property, ok:Boolean(ok), ...(detail === undefined ? {} : {detail})});
}

function greenfield(record, result, rendered, evidence) {
  const check = (property, ok, detail) => captureCheck(record, property, ok, detail);
  const rows = record.id === booking ? expectedBooking : [['W17','Report an incomplete reading']];
  const plan = result.scenario_plan;
  check('Structured scenario plan is present in both the response and saved evidence',
    plan && JSON.stringify(plan) === JSON.stringify(evidence.scenario_plan));
  if (!plan) return;
  check('Scenario count matches the supplied rows', plan.scenarios?.length === rows.length);
  check('Architect diagram rendered with workflow component labels', rendered.Architect.diagram?.some(
    item => item.width > 0 && item.height > 0 && /workflow/i.test(item.alt)), rendered.Architect.diagram);
  for (const [id, outcome] of rows) {
    const row = plan.scenarios.find(r => r.id === id);
    const decision = plan.decisions.find(d => d.id === row?.decision_id);
    const task = plan.tasks.find(t => t.id === row?.task_id);
    const test = plan.checks.find(t => t.id === row?.check_id);
    check(id+' links its decision, implementation task, and planned check to the exact supplied outcome',
      row && decision && task && test && test.status === 'Planned' && test.expected === outcome && test.method?.length > 8,
      {decision:decision?.id, task:task?.id, check:test?.id, expected:test?.expected, status:test?.status});
    for (const role of roles.slice(0,3)) {
      check(role+' communicates '+id+' and the expected outcome', rendered[role].expanded.includes(id) &&
        rendered[role].expanded.toLowerCase().includes(outcome.toLowerCase()));
    }
  }
  const earlier = new Set();
  const ordered = plan.tasks.every(t => {
    const dependencies = t.depends || [];
    const valid = dependencies.every(parent => earlier.has(parent)) && !earlier.has(t.id);
    earlier.add(t.id);
    return valid;
  });
  check('Tasks have an acyclic, displayed dependency order', ordered && plan.tasks.some(t => t.depends?.length));
  check('One or more architectures and an alternative are documented', plan.options?.length >= 2 && Boolean(plan.recommendation));
  check('All supplied checks remain planned', plan.checks.every(c => c.status === 'Planned'));
  if (record.id === booking) {
    const rules = [
      ['G01', /atomic|single commit|transaction/i, /concurrent|competing|barrier/i],
      ['G02', /single unit of work|rollback|publish[^.]{0,60}only after validating/i, /fresh reader|before and after|snapshot/i],
      ['G03', /availab|releas/i, /read|observer|subsequent/i],
      ['G04', /audit write|acting identity/i, /controlled clock|known values.{0,160}read the retained.{0,100}compare/i],
      ['G05', /identity|access/i, /state before and after|before.*after|protected state/i],
    ];
    for (const [id, design, oracle] of rules) {
      const decision = plan.decisions.find(item => item.scenario_id === id);
      const test = plan.checks.find(item => item.scenario_id === id);
      check(id+' has a relevant proposed mechanism and an independently observable acceptance check',
        design.test(decision?.detail || '') && oracle.test(test?.method || ''));
    }
  }
  for (const role of roles.slice(0,3)) {
    check(role+' labels the plan as unverified, proposed or planned', /unverified|not (yet )?(run|built|implemented|executed)|propos|planned/i.test(rendered[role].plain));
  }
  if (record.id === other) {
    const content = roles.slice(0,3).map(name => rendered[name].expanded).join('\n');
    check('Unrelated CSV creates its own design without booking fixture terminology', !/\bG0[1-5]\b|community studio|Studio A|Kit 1/i.test(content));
  }
}

const countVisible = (content, number, label) => new RegExp(
  '(?:\\b'+number+'\\s+'+label+'\\b|\\b'+label+'\\s*[:=]?\\s*'+number+'\\b)', 'i').test(content);

function brownfield(record, rendered, evidence) {
  const check = (property, ok, detail) => captureCheck(record, property, ok, detail);
  const condition = record.id === service ? /apostrophe|O'Neil/i : record.id === dispatch ? /retry|retrie/i : /manifest/i;
  const outcomes = record.id === service ? [[2,'pass(?:ed|es)?'],[1,'errors?']] :
    record.id === dispatch ? [[2,'pass(?:ed|es)?'],[1,'fail(?:ed|ures?)?']] : [[2,'pass(?:ed|es)?']];
  record.explicitTestCountsByRole = Object.fromEntries(roles.map(role => [role, outcomes.every(([n,label]) => countVisible(rendered[role].expanded,n,label))]));
  const boundary = record.id === service ? /find_tickets|service_desk\.py/i : record.id === dispatch ?
    /DispatchDesk|dispatch\.py/i : /read_manifest|validate_manifest|frame_manifest\.py/i;
  check('Owner identifies the business outcome and its observed failure or baseline scope', condition.test(rendered.Owner.expanded) &&
    (record.id === film ? /current|baseline|input clip/i : /error|fail|fix/i).test(rendered.Owner.expanded));
  check('Architect gives an exercised interface and the proposed change or verification limit', boundary.test(rendered.Architect.expanded) &&
    /propos|change|limit|original|baseline|candidate/i.test(rendered.Architect.expanded));
  check('Developer gives the affected source or test and an actionable implementation or check', boundary.test(rendered.Developer.expanded) &&
    /rerun|implement|verify|candidate|proof of concept/i.test(rendered.Developer.expanded));
  if (record.id !== film) {
    check('Developer names the original failed test', rendered.Developer.expanded.includes(record.id === service ?
      'test_apostrophe_in_customer_name':'test_retry_preserves_stock_and_receipt'));
  } else {
    for (const role of roles.slice(0,3)) {
      check(role+' distinguishes input evidence from the unverified extension', /unverified|unmeasured|not (yet )?(verified|established|assessed|tested|proven|measured)|awaits a candidate|require.{0,40}candidate|remain.*(open|untested)|no .*(transform|prototype)|candidate.{0,60}(check|verif)/i.test(rendered[role].expanded));
    }
  }
  const names = record.id === service ? ['test_apostrophe_in_customer_name','test_known_customer','test_no_matches'] :
    record.id === dispatch ? ['test_first_dispatch','test_retry_preserves_stock_and_receipt','test_reject_insufficient_stock'] :
    ['test_reference_manifest','test_reordered_frames_rejected'];
  const local = evidence.local_execution || {}, native = local.native || {}, counts = native.counts || {};
  const expected = {total:names.length, passed:2, failed:record.id === dispatch ? 1 : 0, errors:record.id === service ? 1 : 0, skipped:0};
  check('Original suite counts match its independent oracle', Object.entries(expected).every(([k,v]) => counts[k] === v), counts);
  check('Suite confinement control passed before executing the original tests', native.control?.exit_code === 0 &&
    /sandbox/i.test(native.isolation) && /^[a-f0-9]{64}$/.test(native.policy_sha256));
  check('Saved evidence contains all original named test outcomes', names.every(name =>
    local.outcomes?.some(o => o.name.endsWith('.'+name) && o.status ===
      (name === 'test_apostrophe_in_customer_name' ? 'error' : name === 'test_retry_preserves_stock_and_receipt' ? 'failed' : 'passed'))), names);
  if (record.id === film) {
    const media = local.media?.['fixtures/reference.mp4'];
    const m = media?.measurements;
    check('Supplied clip hash and independent reference measurements match', media?.input_sha256 ===
      '30b24d4b73acd1d1c21581d44bd4e410b3c04d9ba78dad57cd7d9f0fc4c419f2' && m?.presentation_frames_examined === 48 &&
      m.average_fps_numerator === 24 && m.average_fps_denominator === 1 && m.adjacent_timestamps_checked === 47 &&
      m.nonincreasing_intervals === 0 && m.largest_change_frame_index_zero_based === 24);
  }
}

async function assess(browser, id) {
  const dir = path.join(output,id);
  fs.mkdirSync(dir);
  const ctx = await browser.newContext({viewport:{width:1280,height:800}, serviceWorkers:'block'});
  const page = await ctx.newPage();
  const record = {id, startedUtc:new Date().toISOString(), checks:[], pageErrors:[], external:[], writes:[]};
  const check = (property, ok, detail) => captureCheck(record, property, ok, detail);
  ctx.on('page', p => p.on('pageerror', e => record.pageErrors.push(e.message)));
  page.on('pageerror', e => record.pageErrors.push(e.message));
  ctx.setDefaultTimeout(12000);
  await ctx.route('**/*', route => {
    const request = route.request(), target = new URL(request.url());
    if (target.protocol.startsWith('http') && target.origin !== url) {
      record.external.push(target.origin);
      return route.abort();
    }
    if (request.method() !== 'GET' && request.method() !== 'HEAD') record.writes.push({method:request.method(),path:target.pathname});
    return route.continue();
  });
  const isNew = id === booking || id === other;
  try {
    await page.goto(url);
    await page.locator('form:visible, #change-project:visible').first().waitFor();
    if (!await page.locator('form:visible').count()) await page.getByRole('button',{name:'Change project'}).click();
    const form = page.locator('form:visible');
    const selector = form.getByLabel('Project',{exact:true});
    const choices = await selector.locator('option').allTextContents();
    const inventory = await (await ctx.request.get(url+'/api/projects')).json();
    check('Installed inventory offers no hosted investigation', inventory.agent_available === false);
    const label = choices.find(x => isNew ? /greenfield/i.test(x) : x.includes(id === readonly ? 'untrusted-labels' : id));
    await selector.selectOption({label});
    const brief = id === other ? otherBrief : fs.readFileSync(path.join(inputs, id === readonly ? service : id, 'BRIEF.md'),'utf8').trim();
    await form.getByLabel('Your objective').fill(brief);
    check('Normal form shows the expected review purpose', await form.getByLabel('What are you using this for?').inputValue() === (isNew ? 'design' : 'auto'));
    let csv;
    if (isNew) {
      const textarea = form.getByLabel('Local acceptance scenarios (CSV)', {exact:true});
      if (id === booking) {
        const filename = path.join(inputs, id, 'scenarios.csv');
        csv = fs.readFileSync(filename,'utf8');
        await form.getByLabel(/Load scenarios from a CSV file/i).setInputFiles(filename);
        await page.waitForFunction(expected => [...document.querySelectorAll('form textarea')].some(t => t.value === expected), csv);
      } else {
        csv = otherCsv;
        const duplicate = csv + 'W17,Instrument B empty,Enter zero,Store a zero reading\n';
        await textarea.fill(duplicate);
        const denied = await post(page, '/api/health', () => form.getByRole('button',{name:'Analyse project'}).click());
        save(dir,'invalid-csv.json',denied);
        check('Malformed duplicate-ID CSV is rejected with a diagnostic', denied.http === 400 && /repeat|duplicate/i.test(denied.model.error));
        await textarea.fill(csv);
      }
      check('Complete supplied CSV is visible to the local intake form', await textarea.inputValue() === csv);
      save(dir, 'form.txt',await form.innerText());
      await page.screenshot({path:path.join(dir,'form.png')});
    }
    const start = performance.now();
    const intake = await post(page,'/api/health',() => form.getByRole('button',{name:'Analyse project'}).click());
    save(dir,'intake.json',intake);
    if (intake.http !== 201) throw Error('Intake HTTP '+intake.http);
    check('Complete original objective reached the product', intake.request.objective === brief);
    if (isNew) check('Separate CSV field preserved the complete supplied data', intake.request.supplied_data === csv);
    check('No hosted investigation was requested', intake.request.investigate !== true);
    await page.getByRole('tab',{name:'Owner',exact:true}).waitFor();
    await page.locator('#content h2').first().waitFor();
    record.firstDashboardMs = Math.round(performance.now()-start);
    const caseId = intake.model.id;
    record.case = caseId;
    const before = await receipts(ctx,caseId);
    save(dir,'before.json',before);
    let model = intake.model, evidence = before;
    check('Intake produced no native execution or local permission', !before.local_execution && !before.local_permission);
    if (!isNew) {
      const panel = await tab(page,'Owner');
      save(dir,'before-owner.txt', await panel.innerText());
      await page.screenshot({path:path.join(dir,'before-owner.png')});
      const available = await findApproval(page);
      if (id === readonly) {
        check('Read-only admitted repository has no enabled local execution approval', !available);
      } else {
        if (!available) throw Error('No visible scoped local approval');
        record.approvalTab = available.name;
        const scopePanel = page.getByRole('tabpanel');
        await scopePanel.locator('summary').filter({hasText:'Review command and inputs'}).first().click();
        const scopeText = await scopePanel.innerText();
        save(dir,'approval-scope.txt',scopeText);
        await available.button.scrollIntoViewIfNeeded();
        await page.screenshot({path:path.join(dir,'approval-scope.png')});
        const scope = intake.model.local_check;
        check('Approval shows the proposed unittest command and all admitted test modules and fixtures',
          scopeText.includes(scope.command.join(' ')) && scope.test_files.length > 0 &&
          [...scope.test_files,...scope.fixtures].every(name => scopeText.includes(name)));
        const stale = id === dispatch ? await ctx.newPage() : null;
        let staleButton;
        if (stale) {
          await stale.goto(page.url());
          staleButton = (await findApproval(stale)).button;
        }
        const t = performance.now();
        const answer = await post(page,'/run-local',() => available.button.click());
        save(dir,'run-local.json',answer);
        if (answer.http < 200 || answer.http >= 300) throw Error('Local approval HTTP '+answer.http);
        await page.waitForFunction(() => document.querySelector('#change-project')?.disabled === false);
        record.approvalToResultMs = Math.round(performance.now()-t);
        model = answer.model;
        evidence = await receipts(ctx,caseId);
        check('Scoped approval bound the displayed revision and changed the same case',
          answer.request.approved === true && answer.request.revision === intake.model.revision &&
          answer.request.scope_digest === intake.model.local_check.scope_digest &&
          evidence.local_permission?.approved_revision === intake.model.revision &&
          evidence.local_permission?.scope_digest === answer.request.scope_digest && intake.model.revision !== model.revision && model.id === caseId);
        if (stale) {
          const denied = await post(stale,'/run-local',() => staleButton.click());
          save(dir,'stale-approval.json',denied);
          const afterStale = await receipts(ctx,caseId);
          check('Stale approval was rejected without a further evidence or revision change',
            [400,409].includes(denied.http) && JSON.stringify(evidence) === JSON.stringify(afterStale));
          await stale.close();
        }
      }
    }
    save(dir,'receipts.json',evidence);
    const rendered = {};
    for (const name of roles) rendered[name] = await render(page, dir, name);
    if (isNew) greenfield(record,model,rendered,evidence);
    else if (id !== readonly) brownfield(record,rendered,evidence);
    await page.reload();
    await page.getByRole('tab',{name:'Owner',exact:true}).waitFor();
    check('Saved case reopens after browser reload', new URL(page.url()).searchParams.get('case') === caseId);
    if (isNew) check('Saved case retains the CSV bytes and their digest', evidence.scenario_csv === csv &&
      createHash('sha256').update(csv).digest('hex') === evidence.scenario_plan?.source_sha256);
    if (!isNew && id !== readonly) {
      const reopened = await receipts(ctx,caseId);
      check('Reopened case retains its receipt and no second approval button', reopened.local_receipt_sha256 ===
        evidence.local_receipt_sha256 && /^[a-f0-9]{64}$/.test(reopened.local_receipt_sha256) && !(await findApproval(page)));
    }
    check('Saved evidence carries no hosted or patch consent', !evidence.agent_permission && !evidence.patch_permission && !evidence.fix_permission);
  } catch (error) {
    record.error = String(error);
    save(dir,'observer-error.txt',await page.locator('body').innerText().catch(() => record.error));
    await page.screenshot({path:path.join(dir,'observer-error.png')}).catch(() => {});
  } finally {
    check('No uncaught browser exceptions or external browser requests', !record.pageErrors.length && !record.external.length);
    check('Every browser write used local intake or a scoped local-check action', record.writes.every(
      event => event.method === 'POST' && (event.path === '/api/health' ||
        (ids.slice(0,3).includes(id) && event.path === '/api/health/'+record.case+'/run-local'))));
    record.endedUtc = new Date().toISOString();
    save(dir,'observation.json',record);
    await ctx.close();
  }
  const failed = record.checks.filter(c => !c.ok);
  console.log(id, record.case || '', record.error || '', failed.map(c => c.property).join(' | '));
  return {id, case:record.case, firstDashboardMs:record.firstDashboardMs, approvalToResultMs:record.approvalToResultMs,
    error:record.error, assertions:record.checks.length, failed:failed.map(c => c.property)};
}

(async () => {
  const browser = await chromium.launch({headless:true,executablePath:process.env.QA_CHROME || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'});
  try {
    const results = [];
    for (const id of [...ids,other,readonly]) results.push(await assess(browser,id));
    save(output,'browser-summary.json',{browser:browser.version(),results});
    if (results.some(item => item.error || item.failed.length)) process.exitCode = 1;
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
