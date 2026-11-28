"""Display a completed workbench assessment through the existing owner views."""
from pathlib import Path
import json

from p4.contracts import digest
from p4.workflow import latest
from p52.output_integrity import read_health
from .analysis import architecture, row


def eligible(meta, roots):
    targets = meta.get('targets') or [meta.get('target')]
    return (meta.get('workflow') == 'health' and bool(meta.get('health_digest'))
            and bool(targets) and set(targets) <= roots)


def evidence(store, meta, roots):
    if not eligible(meta, roots):
        raise ValueError('Choose an authorised saved health assessment.')
    folder = store.path(meta['id'])
    base = digest(latest(folder / 'journal'))
    report = json.loads(read_health(folder, meta['health_digest']))
    targets = set(meta.get('targets') or [meta.get('target')])
    pins = report['source_pins']
    if (report['case_id'] != meta['id'] or report['case_base'] != base
            or set(pins) != targets or pins != {r['root']: r['commit'] for r in report['repositories']}):
        raise ValueError('The health evidence does not match this case and revision.')
    follow = {}
    if meta.get('health_followup_digest'):
        follow = json.loads(read_health(folder, meta['health_followup_digest']))
        required = dict(case_id=meta['id'], case_base=base, source_pins=pins, health_digest=meta['health_digest'])
        if any(follow.get(key) != value for key, value in required.items()):
            raise ValueError('The follow-up evidence belongs to a different assessment.')
    return dict(measurement=report, measurement_digest=meta['health_digest'], follow_up=follow,
                follow_up_digest=meta.get('health_followup_digest'), events=store.events(meta['id']))


def trial_key(bundle):
    offer = bundle['follow_up'].get('isolated_trial')
    if not offer:
        return None
    return dict(receipt=bundle['follow_up_digest'], offer=digest(offer),
                source_pins=bundle['measurement']['source_pins'])


def trial_approved(bundle, key):
    return any(e['stage'] == 'approve-isolated-trial' and e.get('outcome') == key for e in bundle['events'])


def project(meta, bundle):
    report, follow = bundle['measurement'], bundle['follow_up']
    repos = report['repositories']
    checks = report['checks']
    priorities = follow.get('priorities', [])
    if not priorities:
        seen = set()
        for finding in report['findings']:
            if finding['title'] not in seen:
                priorities.append(dict(title=finding['title'], consequence=finding['detail'],
                                       next_step=finding['recommendation']))
                seen.add(finding['title'])
    areas = [dict(area) for area in report['health_areas']]
    for area in areas:
        extra = [o['detail'] for o in follow.get('owner', []) if o['area'] == area['label']]
        if extra:
            area['detail'] += ' ' + ' '.join(extra)
    advisory = [c for c in checks if c['id'] == 'dependency_advisories']
    if advisory and all(c['status'] == 'not run' for c in advisory):
        areas.append(dict(label='Dependency vulnerabilities', value='Unknown', detail=advisory[0]['detail']))
    areas_by_name = {a['label']: a for a in areas}
    guides = [c for c in checks if c['id'] == 'documentation' and c['status'] == 'completed']
    if guides and 'Documentation' in areas_by_name:
        docs = areas_by_name['Documentation']
        missing = sum(ref.get('exists') is False for c in guides for ref in c['observations'])
        docs['detail'] = ' '.join(c['detail'] for c in guides)
        docs['value'] += f' · {missing} missing link' + ('' if missing == 1 else 's')
    if 'Tests' in areas_by_name and any(o['area'] == 'Tests' for o in follow.get('owner', [])):
        areas_by_name['Tests']['value'] += ' (original run)'
    # Later measurements share the same case, source pins and immutable receipt as this projection.
    for reading in follow.get('health_areas', []):
        if reading['label'] in areas_by_name:
            areas_by_name[reading['label']].update(reading)
        else:
            areas.append(dict(reading))
            areas_by_name[reading['label']] = areas[-1]
    graph = architecture([tuple(e) for e in follow.get('architecture_edges', [])])
    scanned = sum(r['coverage']['inspected'] for r in repos)
    eligible_files = sum(r['coverage']['permitted'] for r in repos)
    code = sum(sum(r['structure']['languages'].values()) for r in repos)
    stats = [('Eligible files', eligible_files), ('Code files parsed or attempted', code),
             ('Static declarations', sum(r['structure']['declarations'] for r in repos)),
             ('Files with test declarations', sum(len(r['structure']['test_paths']) for r in repos))]
    scope = ' '.join([o['detail'] for o in follow.get('owner', []) if o['area'] == 'Coverage']
                     or [f'{scanned:,} of {eligible_files:,} eligible files inspected.'])
    scanner_ids = ('semgrep', 'gitleaks', 'dependency_advisories')
    rechecks = follow.get('check_updates', [])
    updated = {c['id'] for c in rechecks}
    current = [c for c in checks if c['id'] not in updated] + rechecks
    scan_status = ' · '.join(c['label'] + ' ' + c['status'] for c in current if c['id'] in scanner_ids)
    events = [row(e['at'] + ' · ' + e['stage'], e['message']) for e in bundle['events']]
    key = trial_key(bundle)
    approval = None
    trial_state = None
    if key:
        if trial_approved(bundle, key):
            trial_state = 'Trial approved. Engineering build, regression and security verification are pending.'
        else:
            trial_state = 'Historical trial proposal. View the retained evidence.'
    return dict(id=meta['id'], revision=key['receipt'] if key else report['case_base'], name=', '.join(Path(r['root']).name for r in repos),
                project_context='Repository health assessment', mode='existing', objective=' · '.join(
                    'Assessed revision ' + r['commit'][:12] for r in repos), architecture=graph,
                scope=scope, stats=[dict(label=k,value=f'{v:,}') for k,v in stats], health_areas=areas,
                review_summary=dict(title='Scanner coverage',detail=scan_status), approval=approval,
                trial_state=trial_state, improvement_groups=follow.get('improvement_groups', []),
                dependency_details=follow.get('dependency_details', []), problems=priorities[:3],
                plan=[row(item['next_step'], '') for item in priorities[:3]],
                details=dict(architect=[row(f'{a} → {b}', f'Source reference at {a}:{line}.') for a,b,line in follow.get('architecture_edges', [])],
                             developer=[row(c['label'], c['detail']) for c in rechecks] + [row(f['title'], f"{f['path']}:{f['line']} · {f['detail']}") for f in report['findings']],
                             audit=[row('Original request',meta['request']),row('Original health receipt',meta['health_digest']),
                                    *[row('Assessed source', r['commit']) for r in repos],
                                    *[row(c['label'] + ' · ' + c['status'], c['detail']) for c in checks],
                                    *[row(o['title'], o['detail']) for o in follow.get('owner', [])], *events]),
                engineering_sha256=meta['health_digest'], status='Health assessment ready')
