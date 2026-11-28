import { button, byId, cardActions, decisionCard, disclosure, element, ragBadge, sectionDetails } from '../dom.js';
import { caseURL } from '../api.js';

export function assuranceLink(id,label) {
  return button(label,'button primary',()=>{
    const target = byId('assurance-gate-'+id);
    target?.closest('details')?.setAttribute('open','');
    target?.focus();
  },'arrow');
}

export function createAssurance({ approveWork, evidenceControls, openDeveloperTask, selectTab, updateReview, workSelectionForm }) {
  function assuranceCard(model) {
    const coverage = model.assurance;
    const card = decisionCard('Assurance coverage','shield');
    card.classList.add('assurance-card','condition-panel');
    const heading = card.querySelector('.card-heading');
    heading.append(ragBadge({state:coverage.hold?'HOLD':'Required gates passed',color:coverage.hold?'Amber':'Green'}));
    card.append(element('p','assurance-tally',coverage.passed+' of '+coverage.required+' required gates passed'));
    const gates = element('div','assurance-gates');
    const colors = {passed:'Green',failed:'Red',blocked:'Amber',unknown:'Grey','not applicable':'Grey'};
    for (const gate of coverage.gates) {
      const content = element('div','scope-content');
      content.append(element('p','',gate.detail));
      if (gate.required) {
        if (gate.id==='G0' && (gate.status!=='passed' || coverage.criterion)) {
          const criterion = coverage.criterion;
          const initial = criterion || coverage.suggested_criterion;
          if (criterion) content.append(sectionDetails([
            {title:'Pilot check',detail:criterion.check}, {title:'Expected result',detail:criterion.expected}]));
          const edit = disclosure(criterion?'Edit or undo pilot criterion':'Define what passes the pilot',
            assuranceForm(model,gate.id,'criterion','Approve pilot criterion',[
              ['check','What will you check?','textarea',initial?.check],
              ['expected','What result counts as a pass?','textarea',initial?.expected]
            ],(coverage.suggested_criterion?'Use this suggestion if the original suite covers your intended use. ':'')+
               'Changes to the criterion reopen Architect review.',criterion && 'clear-criterion'));
          edit.open = !criterion;
          content.append(edit);
          const proposal = model.work_queue?.offers.find(offer=>offer.kind==='architecture-plan' && offer.scope.item==='ARCH-1');
          if (proposal) content.append(disclosure('Ask Codex to propose the pilot check',
            workSelectionForm(model,{...model.work_queue,offers:[proposal]},true,
              {approvalLabel:'Approve scoped Codex review',preselected:proposal.id})));
        } else if (gate.id==='G2' && coverage.boundary_available) {
          content.append(element('p','scope',coverage.boundary_rule+' This check covers static imports in the admitted source.'));
          if (!gate.evidence || gate.status!=='passed') content.append(assuranceButton(model,gate.id,'check-boundary','Run boundary check'));
          if (gate.evidence) content.append(assuranceButton(model,gate.id,'clear-boundary','Undo boundary decision','subtle'));
        } else if (gate.id==='G3') {
          assuranceStrength(content,model,gate);
        } else if (gate.id==='G7' && gate.status!=='passed') {
          const dependency = coverage.open.includes('G2')?'G2':'G3';
          content.append(assuranceLink(dependency,dependency==='G2'?'Check the implementation boundary':'Check for regressions'));
        } else if (coverage.operator_offers?.[gate.id]) {
          content.append(element('p','scope','These case-bound checks were imported from the target environment.'));
          for (const check of coverage.operator_offers[gate.id]) {
            const link = element('a','download-link',check.name+' · '+check.status);
            link.href = caseURL(model.id)+'/independent-artifact/'+check.artifact;
            content.append(link,element('p','scope',check.summary));
          }
          content.append(gate.evidence ? assuranceButton(model,gate.id,'undo-operator-review','Undo evidence review','subtle')
            : assuranceButton(model,gate.id,'review-operator-evidence','Confirm evidence reviewed'));
        } else {
          const role = ['G1','G2','G4'].includes(gate.id)?'architect':'engineering';
          content.append(element('p','scope',gate.next),
            cardActions(button(role==='architect'?'Open Architect review':'Open engineering evidence',
              'button subtle',()=>selectTab(role),'arrow')));
          if (coverage.purpose==='govern' && ['G4','G5','G6'].includes(gate.id)) {
            content.append(element('p','scope','Run the listed checks in the intended environment. Save the completed receipt.json and its logs in this case’s evidence inbox, then refresh.'),
              element('code','',coverage.operator_inbox),operatorReceiptTemplate(model,gate));
            if (model.evidence_actions?.import_receipts) content.append(evidenceControls(model));
          }
        }
        if (gate.status!=='passed' || gate.exception) content.append(assuranceException(model,gate));
      }
      const drawer = disclosure(gate.id+' '+gate.label,content,{state:gate.status,color:colors[gate.status]});
      drawer.name = 'assurance-gates';
      drawer.querySelector('summary').id = 'assurance-gate-'+gate.id;
      gates.append(drawer);
    }
    card.append(gates);
    return card;
  }

  function operatorReceiptTemplate(model,gate) {
    const document = {
      case_id:model.id, revision:model.source_revision, measurement_digest:model.engineering_sha256, schema:1,
      environment:'Describe the exact target and tools.',
      decision:{title:gate.label,detail:'Describe the observed result and whether it supports this release.'},
      limitations:['Record any omitted environments and scenarios.'],
      next_steps:['Record follow-up work.'],
      checks:model.assurance.operator_checks[gate.id].map(kind=>({
        name:kind, assurance_check:kind, summary:'Describe the observed result.',
        command:['Replace with the exact command.'], status:'blocked',exit_code:null,
        artifact:kind+'.log',sha256:'Replace with the SHA-256 of the log.'
      }))
    };
    const link = element('a','button subtle link-action','Download receipt template');
    link.href = 'data:application/json;charset=utf-8,'+encodeURIComponent(JSON.stringify(document,null,2)+'\n');
    link.download = 'receipt.json';
    return cardActions(link);
  }

  function assuranceButton(model, gate, operation, label, className='primary') {
    const error = element('p','notice error');
    error.hidden = true;
    error.setAttribute('role','alert');
    const action = button(label,'button '+className,()=>updateReview('assurance-decision',{gate,operation},
      action,'Updating '+gate+'…',model.revision,'assurance-gate-'+gate,error));
    const group = cardActions(action);
    group.append(error);
    return group;
  }

  function assuranceForm(model, gate, operation, label, fields, help='', undo=null) {
    const form = element('form','scope-content');
    const controls = fields.map(([name,title,type,value])=>{
      const label = element('label','field-label',title);
      const field = element(type==='textarea'?'textarea':'input');
      if (type==='textarea') field.rows = 2;
      else field.type = type;
      field.required = true;
      field.maxLength = name==='name'?100:600;
      field.value = value || '';
      label.append(field);
      form.append(label);
      return [name,field];
    });
    if (help) form.append(element('p','scope',help));
    const error = element('p','notice error');
    error.hidden = true;
    error.setAttribute('role','alert');
    const submit = element('button','button primary',label);
    submit.type = 'submit';
    form.append(error,submit);
    form.addEventListener('submit',event=>{
      event.preventDefault();
      const values = Object.fromEntries(controls.map(([name,field])=>[name,field.value.trim()]));
      updateReview('assurance-decision',{gate,operation,...values},submit,'Saving '+gate+'…',
        model.revision,'assurance-gate-'+gate,error);
    });
    const contents = element('div','scope-content');
    contents.append(form);
    if (undo) contents.append(assuranceButton(model,gate,undo,'Undo pilot criterion','subtle'));
    return contents;
  }

  function assuranceException(model, gate) {
    const current = gate.exception;
    const contents = element('div','scope-content');
    contents.append(element('p','scope','An exception records a temporary risk decision. Required gates still need passing evidence.'));
    if (current && current.status!=='revoked') {
      contents.append(sectionDetails([
        {title:'Decision',detail:current.status+' · expires '+current.expires},
        {title:'Requested by',detail:current.owner},
        {title:'Reason and risk',detail:current.reason},
        {title:'Safeguard or rollback',detail:current.safeguard},
        {title:'Approved by',detail:current.reviewer}
      ].filter(item=>item.detail)));
      if (current.status==='pending' && gate.status!=='passed') contents.append(assuranceForm(model,gate.id,'approve',
        'Approve exception',[['name','Independent reviewer','text']]));
      contents.append(assuranceButton(model,gate.id,'revoke','Revoke exception','subtle'));
    } else if (gate.status!=='passed') {
      contents.append(assuranceForm(model,gate.id,'request','Request exception',[
        ['name','Requester','text'],['reason','Reason and risk','textarea'],
        ['safeguard','Safeguard or rollback condition','textarea'],['expires','Expires on (UTC)','date']
      ]));
    }
    const view = disclosure(current && current.status!=='revoked'?'Exception · '+current.status:'Temporary exception',contents);
    view.open = current?.status==='pending' || current?.status==='approved';
    return view;
  }

  function assuranceStrength(content, model, gate) {
    const result = gate.evidence;
    if (result?.receipt) {
      const counts = (label, row) => element('p','scope',label+' · '+(row.total===null?'No complete test result':
        row.passed+' passed, '+row.failed+' failed, '+row.errors+' errors, '+row.skipped+' skipped'));
      content.append(counts('Assessed commit',result.current),counts('Restored implementation',result.restored));
      for (const check of result.failed_tests) {
        content.append(sectionDetails([{title:check.name,detail:check.diagnostic}]));
      }
      if (result.test_candidate) content.append(disclosure('View verified test addition',
        element('pre','',result.test_candidate.test_file+'\n'+result.test_candidate.addition)));
      const evidence = element('a','download-link','Download test receipts');
      evidence.href = caseURL(model.id)+'/evidence';
      content.append(evidence);
    }
    const check = model.assurance.strength_check;
    if (!check) {
      if (gate.status!=='passed') {
        content.append(element('p','scope',model.request_workflow?.approved
          ? 'A trusted Git checkout and a supported offline test suite are needed for an automatic comparison.'
          : 'Architect sign-off releases the restored-defect check.'));
        if (model.request_workflow?.approved) {
          const task = model.decision_dashboard?.tasks.find(item=>item.id==='G3-PREP');
          if (task) content.append(cardActions(button('Open verification task','button subtle',()=>openDeveloperTask(task),'arrow')));
        } else content.append(cardActions(button('Open Architect review','button subtle',()=>selectTab('architect'),'arrow')));
      }
      return;
    }
    if (check.scope_digest) content.append(assuranceButton(model,gate.id,'clear-comparison','Choose another restore point','subtle'));
    if (gate.status==='passed') return;
    const error = element('p','notice error');
    error.hidden = true;
    error.setAttribute('role','alert');
    const approval = Boolean(check.scope_digest);
    const previous = element('input','');
    const path = element('input','');
    if (approval) {
      content.append(element('p','','Restore '+check.path+' from '+check.previous.slice(0,12)+
        ' in a disposable copy. Run the same suite there and on the assessed commit.'),
        element('code','',check.command.join(' ')),
        element('p','scope','Restoration SHA-256 '+check.patch_sha256));
      if (check.runner==='node') content.append(element('p','scope','Approval covers '+check.tarballs+
        ' integrity-checked npm registry package(s), two exact-lock offline installs with hooks disabled, and the listed tests.'));
    } else {
      const commitLabel = element('label','field-label','Earlier commit SHA');
      const fileLabel = element('label','field-label','Implementation file path');
      commitLabel.append(previous);
      fileLabel.append(path);
      previous.maxLength = 64;
      path.maxLength = 240;
      for (const field of [previous, path]) {
        field.spellcheck = false;
        field.autocomplete = 'off';
      }
      const fields = element('div','scope-content');
      fields.append(element('p','','Leave both fields blank to use the first parent.'),commitLabel,fileLabel);
      content.append(disclosure('Challenge an earlier defect',fields));
    }
    const run = button(approval?'Approve and run G3 check':'Prepare G3 check','button primary',
      ()=>{
        const historical = {previous:previous.value.trim(),path:path.value.trim()};
        const scope = approval ? {scope_digest:check.scope_digest,approved:true} :
          Object.values(historical).some(Boolean) ? historical : {};
        return updateReview(approval?'run-g3':'prepare-g3',scope,run,
          approval?'Running both isolated checks…':'Preparing exact comparison…',model.revision,'assurance-gate-G3',error);
      },'check');
    if (approval && result?.status==='failed' &&
        [result.current,result.restored].every(row=>row.total && row.total===row.passed)) {
      content.append(g3Handoff(model,result,check));
      return;
    }
    content.append(cardActions(run),error);
  }

  function g3Handoff(model,result,check) {
    const panel = element('div','scope-content');
    const queue = model.work_queue;
    const attempts = (queue?.batches || []).flatMap(batch=>batch.jobs)
      .filter(job=>job.comparison_pin===result.comparison_sha256);
    const latest = attempts[0];
    const running = attempts.some(job=>['queued','running'].includes(job.status));
    if (latest) {
      const status = element('p','scope',running ? 'Approved G3 work is running in the background.' : latest.summary);
      status.setAttribute('role','status');
      panel.append(status);
      if (!running && latest.kind==='g3-test-plan' && latest.result?.summary) {
        panel.append(element('p','',latest.result.summary));
      }
    }
    const offer = queue?.offers.find(item=>['g3-test-plan','g3-test-retest'].includes(item.kind));
    if (!offer || queue.active) {
      if (!running && !latest) panel.append(element('p','scope',queue?.active
        ? 'Wait for the current approved work to finish.'
        : 'Codex Handoff requires a configured, enabled Codex runner. You can still choose another restore point.'));
      return panel;
    }
    const withCodex = offer.kind==='g3-test-plan';
    const form = element('form','work-queue-form');
    const error = element('p','notice error');
    error.hidden = true;
    error.setAttribute('role','alert');
    form.append(element('p','scope',offer.description));
    let prompt;
    if (withCodex) {
      const label = element('label','field-label','Prepared Codex prompt (optional edit)');
      prompt = element('textarea');
      prompt.value = offer.default_prompt;
      prompt.maxLength = 800;
      prompt.rows = 4;
      label.append(prompt);
      form.append(element('p','scope','Receipt SHA-256 '+offer.scope.comparison),label);
    } else {
      form.append(element('p','scope',offer.scope.test_file),
        element('pre','',offer.scope.addition),
        element('code','',check.command.join(' ')));
    }
    const submit = element('button','button primary',withCodex?'Approve and send to Codex':'Approve and retest G3');
    submit.type = 'submit';
    form.append(cardActions(submit),error);
    form.addEventListener('submit',event=>{
      event.preventDefault();
      approveWork(model,[{offer,withCodex,prompt:prompt?.value}],submit,error,'assurance-gate-G3');
    });
    const details = disclosure(withCodex?'Codex Handoff':'Review proposed G3 test',form);
    details.open = !withCodex;
    panel.append(details);
    return panel;
  }

  return { assuranceCard };
}
