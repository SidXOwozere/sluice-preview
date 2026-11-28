import { button, disclosure, element, heading, ragBadge, sectionDetails } from './dom.js';

export function createDependencies({ openWorkProposal, updateReview, workSelectionForm }) {
  const severityColors = new Map([
    ['critical','Red'], ['high','Red'], ['moderate','Amber'], ['medium','Amber'], ['low','Green']
  ]);

  function advisorySeverityBadge(severity) {
    const color = severityColors.get(severity);
    return ragBadge({state:color ? severity : 'unknown',color:color || 'Grey'});
  }

  function dependencyAdvisory(pkg, advisory, popoverId) {
    const row = element('li');
    const badge = advisorySeverityBadge(advisory.detail?.trim().toLowerCase());
    const label = advisory.title;
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]*-[A-Za-z0-9][A-Za-z0-9._-]*$/.test(label)) {
      row.append(element('div','advisory-row',label),badge);
      return row;
    }
    const link = element('a','download-link','Open advisory on OSV');
    link.href = 'https://osv.dev/vulnerability/'+encodeURIComponent(label);
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    const line = element('div','advisory-row');
    row.append(line);
    if (typeof row.showPopover !== 'function') {
      link.textContent = label;
      line.append(link,badge);
      return row;
    }
    const trigger = element('button','rule-link',label);
    trigger.type = 'button';
    trigger.setAttribute('popovertarget',popoverId);
    line.append(trigger,badge);

    const panel = element('div','advisory-popover');
    panel.id = popoverId;
    panel.setAttribute('popover','auto');
    panel.setAttribute('role','dialog');
    panel.setAttribute('aria-label',label);
    const header = element('div','advisory-row');
    const close = element('button','button subtle','Close');
    close.type = 'button';
    close.setAttribute('popovertarget',popoverId);
    close.setAttribute('popovertargetaction','hide');
    close.setAttribute('autofocus','');
    header.append(element('h3','',label),close);
    panel.append(header,element('p','',pkg.title),element('p','scope',pkg.detail),
      element('p','scope','Advisory matched the locked package version.'),badge.cloneNode(true),link);
    panel.addEventListener('toggle', ({newState}) => {
      if (newState === 'open') {
        const frame = element('iframe','advisory-frame');
        frame.title = 'OSV advisory ' + label;
        frame.setAttribute('sandbox','');
        frame.referrerPolicy = 'no-referrer';
        frame.src = link.href;
        panel.append(frame);
      } else {
        panel.querySelector('.advisory-frame')?.remove();
      }
    });
    row.append(panel);
    return row;
  }

  function dependencyUpgradeControl(model, review, focusId) {
    const panel = element('div','scope-actions upgrade-review');
    const result = review.result;
    if (!result) {
      panel.append(element('p','scope','Query PyPI for '+review.scope.name+' release metadata and screen versions against OSV '+review.scope.snapshot.date+'.'));
      const run = button('Approve lookup and find upgrade','button subtle',
        () => updateReview('check-dependency-upgrade',{scope_digest:review.scope_digest,approved:true},
          run,'Checking stable releases…',model.revision,focusId),'arrow');
      panel.append(run);
      return panel;
    }
    const summary = element('p');
    summary.append(element('strong','',result.summary));
    panel.append(summary);
    if (result.candidate) {
      const candidate = result.candidate;
      panel.append(element('p','scope',candidate.change.charAt(0).toUpperCase()+candidate.change.slice(1)+' version change. '+
        (candidate.raises_python_floor?'The candidate raises the declared Python floor. ':'')+
        'Check lockfile compatibility and run the project tests before adoption.'));
      if (candidate.requires_python.length) panel.append(element('p','scope','Candidate Python requirement · '+candidate.requires_python.join(' or ')));
      const queue = model.work_queue;
      const proposal = queue?.batches.flatMap(batch=>batch.jobs).find(job=>
        job.kind==='upgrade-plan' && job.screening_receipt===review.receipt && job.result);
      const offer = queue?.offers.find(item=>item.kind==='upgrade-plan' && item.scope.screening_receipt===review.receipt);
      if (proposal) {
        panel.append(button('Review Codex upgrade proposal','button subtle link-action',()=>openWorkProposal(model,proposal),'arrow'));
      } else if (offer && !queue.active) {
        panel.append(disclosure('Prepare upgrade with Codex',workSelectionForm(model,{...queue,offers:[offer]},true,
          {approvalLabel:'Approve and send to Codex',preselected:offer.id,bulk:true})));
      } else {
        panel.append(element('p','scope',queue?.active ? 'The current batch must finish before another approval.' :
          'A direct Codex proposal is unavailable for this package in the current assessment.'));
      }
    }
    if (result.checked?.length) {
      panel.append(element('p','scope',result.checked.length+' published versions checked against OSV '+review.scope.snapshot.date+'.'),
        disclosure('Versions checked',sectionDetails(result.checked.map(item => ({
          title:item.version, detail:item.matched_advisories.length+' advisory matches · '+item.change+' change'
        })))));
    }
    panel.append(element('p','scope','Receipt SHA-256 '+review.receipt));
    return panel;
  }

  function dependencyEvidence(packages, title, model, allowUpgradeActions = true) {
    const dependencies = element('div',title ? 'card specialist-detail' : 'scope-content');
    dependencies.classList.add('dependency-records');
    if (title) dependencies.append(heading(title, 'shield'));
    for (const [group, pkg] of packages.entries()) {
      const info = element('div', 'action-detail');
      const advisories = element('ul','detail-list');
      for (const [index, advisory] of pkg.advisories.entries()) {
        advisories.append(dependencyAdvisory(pkg,advisory,`dependency-advisory-${group}-${index}`));
      }
      info.append(element('p', '', pkg.detail),advisories);
      const reported = new Set(pkg.advisories.map(advisory => advisory.detail?.trim().toLowerCase()));
      const highest = [...severityColors.keys()].find(severity => reported.has(severity));
      const badge = advisorySeverityBadge(highest);
      badge.title = highest ? 'Highest recorded advisory severity' : 'No recorded advisory severity';
      const packageDetails = disclosure(pkg.title, info);
      const packageSummary = packageDetails.querySelector('summary');
      packageSummary.classList.add('dependency-summary');
      packageSummary.lastElementChild.before(badge);
      if (model && pkg.upgrade_review) {
        packageSummary.id = 'upgrade-'+pkg.upgrade_review.scope_digest.slice(0,12);
        const reviewed = pkg.upgrade_review.result;
        if (reviewed?.candidate) {
          badge.after(element('span','upgrade-candidate-note',
            (reviewed.status === 'architect-review' ? 'Review ' : 'Candidate ')+reviewed.candidate.version));
        }
        if (allowUpgradeActions) info.firstElementChild.after(dependencyUpgradeControl(model,pkg.upgrade_review,packageSummary.id));
      }
      dependencies.append(packageDetails);
    }
    return dependencies;
  }

  return { dependencyEvidence };
}
