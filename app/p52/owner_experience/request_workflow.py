"""Case-bound human design review and handoff to the existing engineering queue."""
import re
from pathlib import Path

from p4.contracts import digest
from p4.workflow import now

SKILL_REVISION = 'bf3bc160c922471d9c76a85c2645280ef4239035'
DEVELOPER_ACTIONS = {'approve','run-local','run-native','run-task','save-python-acceptance','record-task-decision','prepare-g3','run-g3'}
REVIEW_KINDS = {'code-plan','code-contest','dependency-review','blocked-task-plan','implementation-plan'}
REVIEW_DECISIONS = {'accept':'Review accepted','decline':'Review declined',
                    'defer':'Review deferred','request-changes':'Changes requested'}

def stage_skills(root, skills):
    source=Path(__file__).with_name('neuromancer')
    destination=root/'guidance'
    destination.mkdir()
    names=[*skills,'doctrine','verification','maintenance','release-readiness','ai-operations']
    if 'plan' in skills:
        names.append('parallel-work')
    if 'specify' in skills:
        names.append('ears')
    files={}
    for name in dict.fromkeys(names):
        content=(source/(name+'.md')).read_text()
        (destination/(name+'.md')).write_text(content)
        files[name]=digest(content)
    return dict(revision=SKILL_REVISION,skills=skills,files=files)


def requirements(state):
    rows = (state.get('contract') or {}).get('requirements') or []
    result = [dict(id=row['id'],statement=row['statement'],acceptance=row.get('acceptance',[]))
              for row in rows]
    criterion = state['owner_view'].get('pilot_criterion')
    if criterion:
        result.append(dict(id='PILOT',statement=criterion['check'],acceptance=[criterion['expected']]))
    return result


def checklist(state):
    ids = [row['id'] for row in requirements(state)]
    return [
        dict(id='ARCH-1',title='Confirm scope and acceptance',
             acceptance='The requested outcomes and boundaries are agreed. Each requirement has an observable acceptance check.',
             requirements=ids,skills=['discover','specify']),
        dict(id='ARCH-2',title='Review the architecture decision',
             acceptance='The design names the components, public interfaces and owners of shared state. Relevant alternatives and trade-offs are recorded.',
             requirements=ids,skills=['design']),
        dict(id='ARCH-3',title='Agree the verification and risk gates',
             acceptance='The plan specifies what will be checked, the evidence to retain, and any unresolved security, compatibility or release conditions.',
             requirements=ids,skills=['plan','review']),
    ]


def binding(meta,state):
    view=state['owner_view']
    return dict(case=meta['id'], source=view['source'], request=digest(state['request']),
                requirements=digest(requirements(state)), checklist=digest(checklist(state)),
                measurement=view['measured'].get('engineering_sha256') or digest(view['measured']),
                skills_revision=SKILL_REVISION)


def architecture_evidence(state):
    rows = []
    for batch in state['owner_view'].get('work_batches',[]):
        for job in batch['jobs']:
            if job['kind'] in ('architecture-plan','upgrade-plan','dependency-screen') and job.get('receipt'):
                rows.append(dict(title=job['title'],status=job['status'],receipt=job['receipt']))
    return rows


def approved(meta,state):
    approval=state['owner_view'].get('design_approval')
    return bool(approval and approval['scope']==binding(meta,state))


def task_reviews(meta,state,model):
    view = state['owner_view']
    if not view.get('request_workflow') or not approved(meta,state):
        return {}
    case = binding(meta,state)
    design_approval = digest(view['design_approval'])
    proposals = {}
    for batch in view.get('work_batches',[]):
        for job in batch['jobs']:
            scope = job['permission']['scope']
            if (job['kind'] in REVIEW_KINDS and job['status']=='needs-review' and job.get('result') and
                    job.get('receipt') and scope.get('phase')=='developer' and scope.get('task') and
                    scope.get('design',design_approval)==design_approval and
                    (scope.get('case'),scope.get('commit'),scope.get('measurement'))==
                    (case['case'],case['source'],case['measurement'])):
                proposals.setdefault(scope['task'],job)
    board = model.get('decision_dashboard') or model.get('scenario_plan') or {}
    reviews = {}
    for task in board.get('tasks',[]):
        job = proposals.get(task['id'])
        decision = view.get('task_review_decisions',{}).get(task['id'])
        scope = dict(**case,design_approval=design_approval,task=task['id'],
                     task_title=task['title'])
        previous = decision['scope'] if decision else {}
        still_bound = bool(previous) and all(previous.get(key)==value for key,value in scope.items())
        if not (job or still_bound or task.get('advisory_review') or task.get('code_review')):
            continue
        scope.update(proposal=job['receipt'] if job else previous.get('proposal') if still_bound else None,
                     proposal_kind=job['kind'] if job else previous.get('proposal_kind') if still_bound else None)
        reviews[task['id']] = dict(scope=scope,scope_digest=digest(scope),
            decision=decision if decision and decision['scope']==scope else None)
    return reviews


def projection(meta,state,model=None):
    if meta.get('format_version')!='standalone-alpha/1':
        return None
    view=state['owner_view']
    enrolled=bool(view.get('request_workflow'))
    signed=approved(meta,state)
    work=architecture_evidence(state)
    board=(model or {}).get('decision_dashboard') or {}
    scenarios=(model or {}).get('scenario_plan') or {}
    design=scenarios.get('recommendation') or {}
    return dict(enrolled=enrolled, approved=signed,
                scope_digest=digest(binding(meta,state)), requirements=requirements(state),
                checklist=checklist(state), evidence=work,
                recommendation=board.get('strategy') or design.get('title'),
                approval=view.get('design_approval') if signed else None,
                task_reviews=task_reviews(meta,state,model or {}),
                skills_revision=SKILL_REVISION)


def approve(health,meta,folder,state,data):
    from .service import append_state
    if (set(data)!={'revision','scope_digest','reviewer','note','items','approved'} or data['approved'] is not True or
            not state['owner_view'].get('request_workflow')):
        raise ValueError('Start design review and approve the exact scope.')
    if health.active_work.get(meta['id']) or meta['id'] in health.active_agents:
        raise ValueError('Wait for the active architecture investigation before signing off.')
    if state['owner_view'].get('question') and not state['owner_view'].get('answer'):
        raise ValueError('Resolve the open owner decision before approving this design.')
    scope=binding(meta,state)
    required=[item['id'] for item in checklist(state)]
    if data['scope_digest']!=digest(scope) or data['items']!=required:
        raise ValueError('Review all architecture checklist items for this version first.')
    reviewer,note=data['reviewer'],data['note']
    if (not isinstance(reviewer,str) or not 2<=len(reviewer.strip())<=100 or not isinstance(note,str) or
            not 12<=len(note.strip())<=1000 or re.search(r'[\x00-\x1f]',reviewer)):
        raise ValueError('Enter the architect’s name and a short evidence-based review note.')
    signoff=dict(scope=scope,who=reviewer.strip(),note=note.strip(),items=required,evidence=architecture_evidence(state),
                 recorded_at=now(),authority='Local architect attestation',approved_revision=data['revision'])
    append_state(folder/'journal',state,'approve-request-design',design_approval=signoff)
    return health.get(meta['id'])


def record_task_decision(health,meta,folder,state,data):
    from . import work_queue
    from .service import append_state

    if set(data)-{'prompt_override'}!={'revision','task','scope_digest','decision'}:
        raise ValueError('Provide the task and review decision.')
    ident = meta['id']
    if ident in health.active_work or ident in health.active_agents:
        raise ValueError('Wait for the current work to finish before recording a review decision.')
    if not isinstance(data['task'],str) or data['decision'] not in ('accept','decline'):
        raise ValueError('Accept or decline the current review.')
    review = task_reviews(meta,state,health.project(meta,state)).get(data['task'])
    if not review or data['scope_digest']!=review['scope_digest']:
        raise ValueError('The task or proposal changed. Open the current review before recording a decision.')
    prompt = data.get('prompt_override','')
    if not isinstance(prompt,str) or len(prompt)>work_queue.MAX_PROMPT:
        raise ValueError(f'The optional prompt must be at most {work_queue.MAX_PROMPT} characters.')
    scope = review['scope']
    if scope['proposal']:
        kind = 'contest' if scope['proposal_kind']=='code-contest' else 'proposal'
        work_queue.retained(folder,kind,scope['proposal'])
    decision = dict(scope=scope,scope_digest=review['scope_digest'],decision=data['decision'],
                    who='Local operator',reason='',evidence='',prompt_override=prompt.strip(),
                    recorded_at=now(),authority='Local operator attestation',reviewed_revision=data['revision'])
    view = state['owner_view']
    changes = dict(task_review_decisions={**view.get('task_review_decisions',{}),data['task']:decision})
    if scope['proposal_kind']=='code-contest':
        declined = set(view.get('declined_candidate_proposals',[]))
        if data['decision']=='decline':
            declined.add(scope['proposal'])
        else:
            declined.discard(scope['proposal'])
        changes['declined_candidate_proposals'] = sorted(declined)
    append_state(folder/'journal',state,'record-task-decision',**changes)
    return health.get(ident)
