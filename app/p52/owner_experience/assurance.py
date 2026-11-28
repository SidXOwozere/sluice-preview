"""Project the current case evidence onto the Owner's assurance gates."""
from datetime import date, datetime, timezone
from pathlib import Path

from p4.contracts import digest
from p4.workflow import now
from p52.sources import test_source

from . import request_workflow

POLICY_SHA256 = digest(Path(__file__).read_text())
GATES = ('Business intent', 'Architecture', 'Implementation', 'Verification',
         'Security', 'Deployment', 'Operations', 'Evolution')
REQUIRED = {
    'design': (0, 1), 'extend': (0, 1), 'verify': (0, 3),
    'adopt': (0, 1, 2, 3, 4, 7), 'govern': tuple(range(8)),
}
NEXT = ('Trace the required outcomes to observable checks.', 'Review the design and its constraints.',
        'Verify the implementation against the approved constraints.', 'Demonstrate behaviour with a check that rejects the defect.',
        'Review scan scope and verify applicable runtime controls.', 'Verify artifact identity, deployment and rollback.',
        'Measure performance and recovery in the intended conditions.', 'Rerun the affected behavioural and architecture checks.')
BOUNDARY = 'Production modules must not import test modules.'
OPERATOR_CHECKS = {
    'G4': ('runtime-controls',),
    'G5': ('artifact-identity','deployment','rollback'),
    'G6': ('load','recovery'),
}


def operator_checks(document, gate):
    checks = document['checks']
    required = set(OPERATOR_CHECKS[gate])
    selected = [check for check in checks if check.get('assurance_check') in OPERATOR_CHECKS[gate]]
    if len(selected)!=len(required) or {check['assurance_check'] for check in selected}!=required:
        return []
    return selected


def text(value, label, limit=600):
    if not isinstance(value, str) or not value.strip() or len(value) > limit or '\x00' in value:
        raise ValueError('Provide '+label+'.')
    return value.strip()


def boundary_check(evidence, scope):
    graph = evidence['structure']
    modules = graph['modules']
    production = {path for path in modules if not test_source(path)}
    tests = set(modules) - production
    edges = [dict(path=source, target=target, line=line) for source,target,line in graph['edges']
             if source in production and target in tests]
    coverage = evidence['coverage']
    complete = (bool(production and tests) and len(modules)==graph['coverage']['code_files'] and
                not any(coverage.get(key) for key in ('capped','omitted','outside_budget')) and
                all('unavailable' not in module and not module.get('diagnostics') for module in modules.values()))
    status = 'failed' if edges else 'passed' if complete else 'blocked'
    if edges:
        summary = f'{len(edges)} production-to-test import(s). First: {edges[0]["path"]}:{edges[0]["line"]} → {edges[0]["target"]}.'
    elif complete:
        summary = f'No prohibited static imports across {len(production)} production and {len(tests)} test modules.'
    else:
        summary = 'The rule needs parsed production and test modules across the admitted source.'
    return dict(scope=scope, status=status, summary=summary, violations=edges, at_utc=now())


def exception_record(data, current, scope, gate):
    operation = data['operation']
    if operation == 'revoke':
        if not current or current['status'] == 'revoked':
            raise ValueError('There is no exception to revoke.')
        return dict(current, status='revoked', revoked_at=now())
    if operation == 'request':
        if current and current['status'] in ('pending','approved'):
            raise ValueError('Revoke the current exception before replacing it.')
        expires = text(data['expires'], 'an expiry date', 10)
        if date.fromisoformat(expires) <= datetime.now(timezone.utc).date() or len(expires)!=10:
            raise ValueError('Choose a future expiry date in YYYY-MM-DD format.')
        return dict(scope=scope, gate=gate, status='pending', requested_at=now(),
                    owner=text(data['name'],'the requester’s name',100), expires=expires,
                    reason=text(data['reason'],'the reason and risk'), safeguard=text(data['safeguard'],'a safeguard or rollback condition'))
    if operation != 'approve' or not current or current['status'] != 'pending':
        raise ValueError('Request an exception before approving it.')
    reviewer = text(data['name'],'the independent reviewer’s name',100)
    if reviewer.casefold()==current['owner'].casefold():
        raise ValueError('A different reviewer must approve this exception.')
    if date.fromisoformat(current['expires'])<=datetime.now(timezone.utc).date():
        raise ValueError('This request expired. Revoke it and request a new scope.')
    return dict(current, status='approved', reviewer=reviewer, approved_at=now())


def project(meta, state, model, strength=None, operator=None):
    view = state['owner_view']
    purpose = meta.get('purpose') or ('design' if view['mode']=='greenfield' else
                                     'adopt' if model.get('health') else 'verify')
    required = REQUIRED[purpose]
    signed = request_workflow.approved(meta,state)
    requirements = (state.get('contract') or {}).get('requirements',[])
    agreed = bool(requirements) and all(r.get('status')=='approved' and r.get('acceptance') for r in requirements)
    board = model.get('decision_dashboard') or {}
    design = model.get('scenario_plan') or {}
    mapped = design.get('constraint_coverage') or []
    agreed = agreed or bool(view.get('pilot_criterion')) or bool(signed and design.get('scenarios') and mapped and
                            all(item.get('status')=='Related example' for item in mapped))
    architecture = model.get('architecture') or {}
    designed = bool(signed and (design.get('decisions') or architecture.get('relationships')) and
                    (design.get('options') or board.get('alternatives') or board.get('strategy')))
    health = model.get('health') or {}
    areas = {a['name']:a for a in board.get('areas',[])}
    criteria = {c['name']:c for c in health.get('criteria',[])}
    code = areas.get('Code quality',{})
    security = [criteria.get(key,{}) for key in ('Source scan coverage','Source findings','Dependency audit coverage',
                                                 'Dependency match disposition')]
    operator = operator or {}
    security_ok = all(c.get('status') in ('passed','not applicable') for c in security) and (
        purpose=='adopt' or purpose=='govern' and operator.get('G4',{}).get('status')=='passed')
    security_status = ('failed' if any(c.get('status')=='failed' for c in security) else
                       'failed' if operator.get('G4',{}).get('status')=='failed' else
                       'blocked' if any(c.get('status')=='blocked' for c in security) else
                       'passed' if security_ok else 'unknown')
    security_detail = ('The scoped source and locked-dependency checks satisfy the pilot criteria.' if security_ok else
                       'Review source and dependency receipts. Verify applicable runtime controls in the intended scope.')
    if security_status in ('failed', 'blocked'):
        detail = ' '.join(c['detail'] for c in security if c.get('status') == security_status and c.get('detail'))
        if detail:
            security_detail = detail + ' ' + security_detail
    builds = next((r['detail'] for r in health.get('observations',[]) if r['title']=='Two clean builds passed'), '')
    native = criteria.get('Native verification',{})
    verification_status = 'failed' if native.get('status')=='failed' else strength['status'] if strength else (
        'blocked' if native.get('status')=='blocked' else 'unknown')
    verification_detail = native['detail'] if native.get('status')=='failed' else (
        strength['summary'] if strength else 'A case-bound test-strength check is still needed.')
    scope = request_workflow.binding(meta,state) if meta.get('id') and view.get('measured') else None
    boundary = view.get('assurance_boundary')
    boundary = boundary if boundary and signed and boundary['scope']==scope else None
    implementation = 'failed' if code.get('state')=='failed' else boundary['status'] if boundary else 'unknown'
    evolved = bool(implementation=='passed' and verification_status=='passed' and strength and strength.get('receipt')
                   and not strength.get('test_candidate'))

    def item(index, status, detail, evidence=None):
        applicable = index in required
        key = 'G'+str(index)
        exception = view.get('assurance_exceptions',{}).get(key)
        if exception and exception['scope']!=scope:
            exception = None
        if exception and exception['status'] in ('pending','approved') and date.fromisoformat(
                exception['expires'])<=datetime.now(timezone.utc).date():
            exception = dict(exception, status='expired')
        return dict(id=key,label=GATES[index],required=applicable,
                    status=status if applicable else 'not applicable',
                    detail=detail if applicable else 'This gate is outside the selected decision scope.',
                    evidence=evidence if applicable else None,next=NEXT[index], exception=exception)

    gates = [
        item(0,'passed' if agreed else 'unknown',
             'The approved requirements have measurable acceptance criteria.' if agreed else
             'The brief and available examples are recorded. Approved acceptance criteria are still needed.'),
        item(1,'passed' if designed else 'unknown',
             'A design and its constraints were reviewed against the current request.' if designed else
             'The current design needs recorded review evidence tied to the requirements.'),
        item(2,implementation,
             boundary['summary'] if boundary and code.get('state')!='failed' else code.get('reason','Implementation conformance is unverified.'),
             boundary),
        item(3,verification_status,verification_detail,strength),
        item(4,security_status,security_detail,operator.get('G4')),
        item(5,operator.get('G5',{}).get('status','unknown'),
             operator.get('G5',{}).get('summary') or ' '.join(filter(None,(builds,'Release requires the exact artifact to be verified in the intended environment.'))),
             operator.get('G5')),
        item(6,operator.get('G6',{}).get('status','unknown'),
             operator.get('G6',{}).get('summary') or 'Representative load and recovery measurements are still needed.',
             operator.get('G6')),
        item(7,'passed' if evolved else 'unknown',
             'The unchanged tests distinguish the restored defect, pass on this revision, and the approved static boundary passes.'
             if evolved else 'Apply the verified test and qualify the resulting commit.'
             if strength and strength.get('test_candidate') else
             'Complete the implementation boundary and restored-defect checks to qualify this change against the scoped regression checks.'),
    ]
    outstanding = [g for g in gates if g['required'] and g['status']!='passed']
    return dict(gates=gates,required=len(required),passed=len(required)-len(outstanding),policy_sha256=POLICY_SHA256,
                purpose=purpose,hold=bool(outstanding),open=[g['id'] for g in outstanding],
                criterion=view.get('pilot_criterion'), boundary_rule=BOUNDARY)


def apply(model, assurance):
    """Required gates add a release condition to the existing readiness decision."""
    model['assurance'] = assurance
    audit = model.get('details',{}).get('audit')
    if audit is not None:
        state = 'HOLD' if assurance['hold'] else 'Required gates passed'
        audit.append(dict(title='Assurance readiness',detail=state+' · '+str(assurance['passed'])+' of '+
                          str(assurance['required'])+' required gates passed. Policy SHA-256 '+POLICY_SHA256))
    if not assurance['hold']:
        return model
    detail = 'Required assurance gates remain open: '+', '.join(assurance['open'])+'.'
    board = model.get('decision_dashboard')
    health = model.get('health')
    if not health:
        if board:
            board.update(recommendation='HOLD. '+board['recommendation'],reason=board['reason']+' '+detail)
        return model
    health.update(pilot_eligible=False,recommendation='HOLD controlled pilot',
                  rationale=' '.join((health['rationale'],detail)).strip())
    model['eligibility'] = dict(title='Controlled pilot criteria unmet',detail=health['rationale'])
    if board:
        board.update(recommendation=health['recommendation'],reason=health['rationale'])
        for area in board['areas']:
            if area['name'] in ('Business fitness','Release readiness') and area['state']!='failed':
                area.update(state='blocked',color='Amber',reason=detail)
    return model
