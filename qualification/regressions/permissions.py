"""Exercise scoped native and generic execution gates on generated inputs only."""
from pathlib import Path
import hashlib
import json
import sys
import tempfile

install = Path(sys.argv[1]).resolve(strict=True)
sys.path.insert(0, str(install / 'app'))
from p52.owner_experience.transport.server import Application
from p4.workflow import receipts

with tempfile.TemporaryDirectory(prefix='generated-standalone-proof-') as d:
    temp = Path(d).resolve()
    project = temp / 'widget'
    (project / 'tests').mkdir(parents=True)
    (project / 'README.md').write_text('# Widget\n')
    (project / 'widget.py').write_text('def value():\n    return 4\n')
    (project / 'tests/test_widget.py').write_text('import unittest\nfrom widget import value\n\nclass WidgetTest(unittest.TestCase):\n    def test_value(self):\n        self.assertEqual(value(), 4)\n')
    app = Application(temp / 'cases', [project], trusted_tests=[project], ai_advice_enabled=False)
    api = app.health
    data = dict(project='widget', objective='Document how to run the local tests', assessment_type='functional')
    case = api.create(data)
    scope = case['approval']['scope']
    ident = case['id']
    events = lambda: [(r['action'],r['digest']) for r in receipts(api.store.path(ident)/'journal')]
    before = events()
    for revision, pin in ((case['revision'], 'old'), ('old', scope)):
        try:
            api.action(ident, 'approve', dict(approved=True, revision=revision, scope=pin))
        except ValueError:
            assert events() == before
        else:
            raise AssertionError('stale scope accepted')
    report = api.action(ident, 'approve', dict(approved=True, revision=case['revision'], scope=scope))
    rec = api.engineering_evidence(ident)['comparison']
    summary = dict(python=sys.version.split()[0], isolated_status=rec['status'],
                   scope=scope, case_id=ident, revision=case['revision'], checks=[],
                   source_revision=rec['source_revision'], approved_offer=rec['proposal_id'],
                   source_unchanged=rec['source_sha256'] == {str(p.relative_to(project)):hashlib.sha256(p.read_bytes()).hexdigest()
                                    for p in project.rglob('*') if p.is_file()},
                   changed_paths=[k for k in rec['source_sha256'] if rec['source_sha256'][k] != rec['candidate_sha256'][k]],
                   patch_sha256=hashlib.sha256(api.patch(ident)).hexdigest(),
                   fix_permission=api.engineering_evidence(ident)['fix_permission'],
                   stale_journal_size=len(before))
    assert summary['source_unchanged'] and summary['changed_paths']==['README.md']
    for item in rec['checks']:
        summary['checks'].append(dict(id=item['id'], **{side:{key:item[side].get(key) for key in
            ('status', 'tests', 'command', 'isolation', 'output_sha256','exit_status','source_sha256','harness_sha256')}
            for side in ('baseline','candidate')}))
        if any(item[s]['status']=='blocked' for s in ('baseline','candidate')):
            print('Blocked:',item['baseline']['output'][:300],file=sys.stderr)
    assert rec['status'] == 'verified'
    assert api.patch(ident).startswith(b'--- a/README.md') and (project / 'README.md').read_bytes() == b'# Widget\n'
    try:
        api.action(ident, 'approve', dict(approved=True, revision=case['revision'], scope=scope))
    except ValueError:
        assert len(events()) == len(before) + 2
        summary.update(replay_denied=True, post_approval_actions=[r[0] for r in events()])
    else:
        raise AssertionError('replayed grant')
    app.close()
    app = Application(temp/'cases',[project])
    api = app.health
    data.update(assessment_type='application-health', objective='Review project health and architecture')
    case = api.create(data)
    ident = case['id']
    assert case['native_available'] is False and case['execution_limit']
    before = events()
    live_events = api.store.events(ident)
    try:
        api.action(ident, 'run-native', dict(revision=case['revision'],scope_digest=case['preflight']['scope_digest'],approved=True))
    except ValueError as exc:
        assert 'operator-trusted' in str(exc)
        assert events()==before and api.store.events(ident)==live_events
        summary.update(untrusted_exact_scope_denied=True, untrusted_executor_starts=0,
                       untrusted_new_events=len(api.store.events(ident))-len(live_events),
                       untrusted_new_revisions=len(events())-len(before), native_control_available=case['native_available'])
    else: raise AssertionError('untrusted source allowed execution')
    observed = api.engineering_evidence(ident)['measurement_digest']
    assert case['engineering_sha256'] == observed and len(case['decision_dashboard']['areas']) == 9
    app.close()
    app = Application(temp/'cases',[project])
    assert app.health.engineering_evidence(ident)['measurement_digest'] == observed
    app.close()
    summary.update(reopened_measurement_digest=observed, case_directory_mode=oct((temp/'cases').stat().st_mode & 0o777))
    print(json.dumps(summary, indent=2))
