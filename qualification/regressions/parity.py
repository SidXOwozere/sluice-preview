"""Read-only API, import and resource-open comparison on one neutral committed source."""
import hashlib, json, os, sys, subprocess, tempfile
from pathlib import Path
install, root, temp = (Path(value).resolve(strict=True) for value in sys.argv[1:4])

def sha(body):return hashlib.sha256(body).hexdigest()
def run(mode, temp):
    src=temp/'neutral'
    app = root/'engineering-integration/product' if mode=='baseline' else install/'app'
    sys.path.insert(0,str(app))
    if mode=='baseline':sys.path.insert(1,str(root))
    files=set()
    def audit(event,args):
        if event=='open' and isinstance(args[0],str):
            p=Path(args[0]).absolute()
            if (p.is_relative_to(root) or p.is_relative_to(install/'app')) and p.suffix!='.pyc':
                files.add(p)
    sys.addaudithook(audit)
    from p52.owner_experience.transport.server import Application
    casehome=temp/mode
    a=Application(casehome,[src],ai_advice_enabled=False,integrated=True)
    case=a.health.create(dict(project='neutral',objective='Assess the application health and reliability of this library.',assessment_type='application-health'))
    before=a.health.engineering_evidence(case['id'])
    measurement=before['measurement']
    a.close()
    a=Application(casehome,[src],ai_advice_enabled=False,integrated=True)
    after=a.health.engineering_evidence(case['id'])
    assert before['measurement_digest']==after['measurement_digest']
    model=a.health.get(case['id'])
    a.close()
    stable=dict(recommendation=model['decision_dashboard']['recommendation'],status=model['assessment_status'],authority=model['decision_authority'],unattended_ai=model['unattended_ai'],areas=[dict(name=x['name'],state=x['state'],color=x['color']) for x in model['decision_dashboard']['areas']],coverage=measurement['coverage'], source=model['source_revision'], scope=measurement['scope'], stats=model['stats'],preflight_available=model['native_available'])
    # This internal observer itself lives in the custodian's workspace.
    actual_imports = set()
    for name, module in list(sys.modules.items()):
        if name == '__main__' or not getattr(module, '__file__', None):
            continue
        path = Path(module.__file__).resolve()
        if path.is_relative_to(root) or path.is_relative_to(install/'app'):
            actual_imports.add(path)
    # Freeze the observed file list before hashing as these reads also generate audit events.
    seen=sorted(files|actual_imports)
    def label(p):
        if p.is_relative_to(install):
            return 'installed/'+str(p.relative_to(install))
        return 'baseline-workspace/'+str(p.relative_to(root))
    paths={label(p):{'sha256':sha(p.read_bytes()), 'imported':p in actual_imports,'open_observed':p in files} for p in seen if p.is_file()}
    if mode == 'candidate':
        outside = [str(p) for p in seen if not p.is_relative_to(app)]
        assert not outside, outside
    return dict(stable=stable, first_party_files=paths, file_count=len(paths), measurement_digest=before['measurement_digest'],
                reopened_measurement_digest=after['measurement_digest'])
if len(sys.argv)==5:
    print(json.dumps(run(sys.argv[4],temp)))
else:
    t=temp
    p=t/'neutral'
    p.mkdir()
    (p/'labels.py').write_text('def label(value):\n    return str(value)\n')
    for args in (['init','-q','--template='],['add','labels.py'],['-c','user.name=Test','-c','user.email=test@example.invalid','-c','commit.gpgsign=false','commit','-qm','Neutral fixture']):
        subprocess.run(['/usr/bin/git','-C',str(p),*args],cwd='/',check=True,env=dict(PATH='/usr/bin:/bin',HOME=str(t),GIT_CONFIG_GLOBAL='/dev/null',GIT_CONFIG_NOSYSTEM='1',GIT_AUTHOR_DATE='2025-01-07T12:00:00Z',GIT_COMMITTER_DATE='2025-01-07T12:00:00Z'))
    records={m:json.loads(subprocess.check_output([sys.executable,'-I','-B','-S',__file__,str(install),str(root),str(temp),m],cwd=t)) for m in ['baseline','candidate']}
    assert records['baseline']['stable']==records['candidate']['stable']
    print(json.dumps(records, indent=2))
