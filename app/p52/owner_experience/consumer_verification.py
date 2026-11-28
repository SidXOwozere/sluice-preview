"""Review the integration outcome in the adoption case that requested it."""
import json
from pathlib import PurePosixPath

from p4.contracts import digest
from p4.workflow import latest, now, receipts
from p52 import sources
from . import native_sandbox, native_source, request_workflow

COMMAND_LIMIT = 24
MAX_LOCK = 2 * 1024**2
RECEIPT_FIELDS = {'schema','consumer_commit','provider_commit','lockfile','lock_sha256',
                  'scenario','expected','observed','environment','command','status'}


def text(value, label, maximum=1200):
    if not isinstance(value,str) or not value.strip() or len(value)>maximum or '\0' in value:
        raise ValueError('Provide '+label+'.')
    return value.strip()


def file_path(value):
    if not isinstance(value,str) or not native_source.clean_name(value):
        raise ValueError('Choose a regular repository-relative file or directory.')
    return value


def paths(values, lockfile):
    if not isinstance(values,list) or len(values)>20:
        raise ValueError('List at most 20 relevant consumer paths.')
    # Empty means the whole consumer tree. The lock and its adjacent manifests
    # always participate when a developer gives a narrower integration scope.
    if not values:
        return []
    parent = PurePosixPath(lockfile).parent
    manifests = [str(parent/name) for name in sources.PACKAGE_FILES]
    return sorted({*(file_path(value) for value in values),lockfile,*manifests})


def tree(root, revision, tracked=()):
    return sources.git(root,'ls-tree','-r','-z',revision,'--',
                       *(':(literal)'+p for p in tracked))


def head(root):
    if not (root/'.git').is_dir() or (root/'.git').is_symlink() or root.resolve()!=root:
        raise ValueError('Choose an admitted standalone Git checkout.')
    sha = sources.git(root,'rev-parse','--verify','HEAD^{commit}',limit=256).decode().strip()
    if not sources.COMMIT_SHA.fullmatch(sha):
        raise ValueError('The consumer commit could not be pinned.')
    return sha


def lock_digest(root, revision, lockfile):
    if PurePosixPath(lockfile).name not in {'package-lock.json','npm-shrinkwrap.json','yarn.lock','pnpm-lock.yaml',
            'bun.lock','poetry.lock','uv.lock','Pipfile.lock','Cargo.lock','go.sum','Gemfile.lock','composer.lock'}:
        raise ValueError('Choose a supported committed dependency lockfile.')
    records = tree(root,revision,[lockfile]).split(b'\0')
    if len(records)!=2 or not records[0]:
        raise ValueError('The receipt lockfile is absent at the consumer commit.')
    raw, name = records[0].split(b'\t',1)
    mode, kind, oid = raw.split()
    if kind!=b'blob' or mode not in (b'100644',b'100755') or name.decode()!=lockfile:
        raise ValueError('The receipt lockfile must be a regular committed file.')
    return native_sandbox.hash_bytes(sources.git(root,'cat-file','blob',oid.decode(),limit=MAX_LOCK))


def linked_run(health, ident, project_key):
    meta = health.store.get(ident)
    if (meta.get('format_version')!='standalone-alpha/1' or meta.get('project')!=project_key
            or meta.get('repository_url') or project_key not in health.projects):
        raise ValueError('Choose a saved Sluice assessment of the selected local consumer.')
    folder = health.store.path(ident)
    state = latest(folder/'journal')
    view = state['owner_view']
    if view['measured']['search']['root']!=str(health.projects[project_key]['root']):
        raise ValueError('The linked run was measured in a different checkout.')
    run = health.native_evidence(folder,view)
    if not run or not run.get('lock_sha256'):
        raise ValueError('The linked case needs a retained exact-lock native test run.')
    test = next((row for row in run['checks'] if row['id']=='unit'),None)
    if (not test or test['status'] not in ('passed','failed') or not test.get('command') or
            test['status']=='passed' and not test.get('passed')):
        raise ValueError('The linked run has no completed native unit test result.')
    plan = health.measurement(ident,view)['preflight']
    runtime = run.get('runtime') or {}
    return dict(case=ident,receipt=view['native_receipt'],commit=run['revision'],status=test['status'],
                objective=state['request'],
                lockfile=plan['lock_name'], lock_sha256=run['lock_sha256'], command=test['command'],
                detail=test['summary'], environment=' · '.join(filter(None,[
                    'Isolated Sluice runner',runtime.get('node_version') and 'Node '+runtime['node_version'],
                    runtime.get('npm_version') and 'npm '+runtime['npm_version']])))


def available_runs(health, progress):
    projects = {project['id']:project['name'] for project in progress['projects']}
    result = []
    heads = {}
    for meta in health.store.list():
        key = meta.get('project')
        if key not in projects or not meta.get('has_report') or meta.get('format_version')!='standalone-alpha/1':
            continue
        try:
            if key not in heads:
                heads[key] = head(health.projects[key]['root'])
            run = linked_run(health,meta['id'],key)
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if run['commit']==heads[key]:
            result.append({**{field:run[field] for field in ('case','commit','status','objective')},'project':projects[key]})
            if len(result)==30:
                break
    return result


def external_receipt(raw):
    if not isinstance(raw,str) or len(raw.encode())>16_000:
        raise ValueError('Attach a JSON receipt up to 16 KB.')
    try:
        document = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise ValueError('The attached receipt is not valid JSON.') from exc
    if (not isinstance(document,dict) or set(document)!=RECEIPT_FIELDS or type(document['schema']) is not int
            or document['schema']!=1 or document['status'] not in ('passed','failed')
            or not isinstance(document['command'],list) or not 1<=len(document['command'])<=COMMAND_LIMIT):
        raise ValueError('Attach the consumer receipt using the displayed format and a passed or failed outcome.')
    return dict(schema=1, status=document['status'], lockfile=file_path(document['lockfile']),
                attachment_sha256=native_sandbox.hash_bytes(raw.encode()),
                command=[text(part,'each command argument',500) for part in document['command']],
                **{key:text(document[key],key.replace('_',' ')) for key in RECEIPT_FIELDS
                   - {'schema','status','lockfile','command'}})


def current(health, meta, check):
    try:
        provider = health.project_for(meta)['root']
        consumer = health.projects[check['consumer_project']]['root']
        if (str(provider)!=check['provider_root'] or str(consumer)!=check['consumer_root']
                or provider==consumer):
            raise ValueError('The admitted checkout changed.')
        consumer_head = head(consumer)
        provider_head = head(provider)
        changed = []
        if provider_head!=check['provider_commit'] and native_sandbox.hash_bytes(
                tree(provider,provider_head))!=check['provider_tree']:
            changed.append('provider')
        if consumer_head!=check['consumer_commit'] and native_sandbox.hash_bytes(
                tree(consumer,consumer_head,check['tracked']))!=check['consumer_tree']:
            changed.append('consumer')
        return dict(changed=changed, unavailable=False)
    except (ValueError, OSError, KeyError, TypeError):
        return dict(changed=[], unavailable=True)


def project(health, meta, state, model):
    tasks = (model.get('decision_dashboard') or {}).get('tasks', [])
    task = next((item for item in tasks if item.get('consumer_verification')),None)
    if not task:
        return
    view = state['owner_view']
    check = view.get('consumer_check')
    decision = view.get('consumer_outcome')
    if decision and (not check or decision['receipt']!=digest(check)):
        decision = None
    changes = current(health,meta,check) if check else {}
    if check and check['requirement']!=digest([state['request'],view.get('pilot_criterion')]):
        changes['changed'].append('criterion')
    if changes.get('changed'):
        status = 'Retest needed'
    elif changes.get('unavailable'):
        status = 'Revision check unavailable'
    elif decision:
        status = 'Accepted' if decision['decision']=='accept' else 'Changes requested'
    elif check:
        status = 'Ready for owner review' if check['status']=='passed' else 'Integration failed'
    else:
        status = 'Blocked'
    provider = health.project_for(meta)
    can_submit = bool(provider and provider['root'] in health.trusted_tests and request_workflow.approved(meta,state))
    can_review = bool(can_submit and check and not (changes.get('changed') or changes.get('unavailable')) and not decision)
    task.update(status=status)
    shown = {key:value for key,value in check.items() if key not in
             ('provider_root','consumer_root','provider_tree','consumer_tree')} if check else None
    model['consumer_verification'] = dict(task=task['id'], status=status, check=shown, decision=decision,
        receipt=digest(check) if check else None, can_review=can_review, can_submit=can_submit, **changes,
        projects=[dict(id=key,name=p['name']) for key,p in health.projects.items()
                  if provider and p['root']!=provider['root']])


def action(health, meta, folder, state, operation, data):
    from .service import append_state
    model = health.project(meta,state)
    progress = model.get('consumer_verification')
    if not progress or not progress['can_submit']:
        raise ValueError('This task needs an approved adoption assessment and a trusted provider checkout.')
    view = state['owner_view']
    journal = folder/'journal'
    if operation=='consumer-outcome':
        if (set(data)!={'revision','receipt','decision','owner','note'} or not progress['can_review'] or
                data['receipt']!=progress['receipt'] or data['decision'] not in ('accept','request-changes') or
                data['decision']=='accept' and progress['check']['status']!='passed'):
            raise ValueError('Review the current integration evidence before recording this decision.')
        verdict = dict(receipt=data['receipt'],decision=data['decision'],owner=text(data['owner'],'your name',100),
                       note=text(data['note'],'what needs to change') if data['decision']=='request-changes' else '',
                       recorded_at=now(),scope='Local owner attestation')
        append_state(journal,state,'record-consumer-outcome',consumer_outcome=verdict)
        return health.get(meta['id'])
    allowed = {'revision','consumer_project','tracked','receipt'}
    linked = {'revision','case','tracked'}
    legacy = {'revision','consumer_project','tracked','case','scenario','expected','observed','environment'}
    if set(data) not in (allowed,linked,legacy):
        raise ValueError('Select a consumer and link a completed run or attach a receipt.')
    provider = health.project_for(meta)['root']
    case = text(data['case'],'a consumer assessment ID',64) if 'case' in data else None
    project_key = health.store.get(case).get('project') if case and set(data)==linked else data['consumer_project']
    selected = health.projects.get(project_key) if isinstance(project_key,str) else None
    if not selected or selected['root']==provider:
        raise ValueError('Select a different admitted checkout for the consuming application.')
    consumer = selected['root']
    consumer_head = head(consumer)
    provider_head = head(provider)
    if case:
        run = linked_run(health,case,project_key)
        report = {key:run[key] for key in ('lockfile','lock_sha256','command','status')}
        criterion = view.get('pilot_criterion') or {}
        report.update(scenario=data.get('scenario') or run['objective'],
                      expected=data.get('expected') or criterion.get('expected') or
                        'The linked review demonstrates the required integration behavior.',
                      observed=data.get('observed') or run['detail'],
                      environment=data.get('environment') or run['environment'])
        report.update({key:text(report[key],key) for key in ('scenario','expected','observed','environment')})
        report.update(schema=1,consumer_commit=run['commit'],provider_commit=view['source'], linked_run=run)
    else:
        report = external_receipt(data['receipt'])
    if report['consumer_commit']!=consumer_head or report['provider_commit']!=view['source']:
        raise ValueError('The receipt must cover the current consumer commit and the provider revision assessed in this case.')
    if report['lock_sha256']!=lock_digest(consumer,consumer_head,report['lockfile']):
        raise ValueError('The receipt lock hash differs from the committed consumer file.')
    tracking = paths(data['tracked'],report['lockfile'])
    provider_tree = tree(provider,view['source'])
    if provider_head!=view['source'] and tree(provider,provider_head)!=provider_tree:
        raise ValueError('The provider checkout changed. Open an assessment of the new provider revision first.')
    if any(not tree(consumer,consumer_head,[file_path(path)]) for path in data['tracked']):
        raise ValueError('Every specified integration path must exist at the tested consumer commit.')
    check = dict(report, consumer_project=project_key, consumer_name=selected['name'],
        requirement=digest([state['request'],view.get('pilot_criterion')]),
        consumer_root=str(consumer),provider_root=str(provider),tracked=tracking, integration_paths=data['tracked'],
        provider_tree=native_sandbox.hash_bytes(provider_tree),
        consumer_tree=native_sandbox.hash_bytes(tree(consumer,consumer_head,tracking)),recorded_at=now())
    append_state(journal,state,'record-consumer-evidence',consumer_check=check,consumer_outcome=None)
    return health.get(meta['id'])


def history(folder):
    return [dict(action=event['action'],receipt=event['state']['owner_view'].get('consumer_check'),
                 decision=event['state']['owner_view'].get('consumer_outcome'))
            for event in receipts(folder/'journal') if event['action'] in
            ('record-consumer-evidence','record-consumer-outcome')]
