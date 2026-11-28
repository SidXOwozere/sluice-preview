"""Practical upgrade candidates from published releases and the case's pinned OSV snapshot."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import tomllib
from urllib.request import Request, ProxyHandler, build_opener

from p4.contracts import digest
from p52.store import atomic
from . import checks, native_sandbox, offline_osv
from .native_registry import NoRedirect

MAX_RELEASES = 60
MAX_RESPONSE = 4 * 1024**2
STABLE = r'\d{1,8}(?:\.\d{1,8}){1,3}'


def version_key(version):
    if not isinstance(version,str) or not re.fullmatch(STABLE,version):
        return None
    parts = tuple(map(int,version.split('.')))
    return parts+(0,)*(4-len(parts))


def package_scope_digest(scope):
    return digest({key:value for key,value in scope.items() if key != 'phase'})


def offer(case, commit, measurement, package, path, name, version, advisories, receipt):
    if PurePosixPath(path).name!='uv.lock' or not version_key(version):
        return None
    config = receipt.get('configuration',{})
    snapshot = config.get('snapshots',{}).get('PyPI')
    covered = any(row['path']==path and row['status']=='completed' for row in config.get('coverage',[]))
    if not (snapshot and covered and advisories):
        return None
    scope = dict(case=case,commit=commit,measurement=measurement,name=name,version=version,path=path,
                 project=package['project'],group=package['dependency_group'],snapshot=snapshot,
                 ids=sorted({a['title'] for a in advisories}))
    return dict(scope=scope,scope_digest=digest(scope))


def published(scope):
    name = offline_osv.pypi_name(scope['name'])
    url = 'https://pypi.org/simple/'+name+'/'
    request = Request(url,headers={'Accept':'application/vnd.pypi.simple.v1+json','User-Agent':'Architecture Assurance'})
    with build_opener(ProxyHandler({}),NoRedirect()).open(request,timeout=12) as response:
        raw = response.read(MAX_RESPONSE+1)
    if len(raw)>MAX_RESPONSE:
        raise ValueError('PyPI release metadata exceeded the review limit.')
    data = json.loads(raw)
    if offline_osv.pypi_name(data['name'])!=name or not isinstance(data.get('files'),list):
        raise ValueError('PyPI returned metadata for a different project.')
    # Stable numeric releases with an available non-yanked distribution as of the
    # snapshot day. Pin each candidate release and report requiring Python separately.
    prefix = r'[-_.]'.join(map(re.escape,name.split('-')))
    artifact = re.compile(prefix+r'-('+STABLE+r')(?:-[A-Za-z0-9_.+-]+\.whl|\.tar\.gz|\.zip)\Z',re.I)
    eligible, beyond = {}, set()
    current = version_key(scope['version'])
    for file in data['files']:
        match = artifact.fullmatch(file.get('filename',''))
        if not match or file.get('yanked',False) is not False or version_key(match[1])<=current:
            continue
        version = match[1]
        uploaded = file.get('upload-time','')
        if not isinstance(uploaded,str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}',uploaded[:10]):
            continue
        if uploaded[:10]>scope['snapshot']['date']:
            beyond.add(version)
            continue
        release = eligible.setdefault(version,set())
        if isinstance(required := file.get('requires-python'),str) and required:
            release.add(required)
    ordered = sorted(eligible,key=version_key)
    samples = {v:sorted(eligible[v]) for v in ordered[:MAX_RELEASES]}
    return samples,dict(url=url,sha256=hashlib.sha256(raw).hexdigest(),
                        checked_at=datetime.now(timezone.utc).isoformat(),eligible=len(ordered),
                        newer_than_snapshot=len(beyond-set(eligible)),limit=MAX_RELEASES)


def minimum(spec):
    # Only interpret a lower bound when no other PEP 440 clauses are involved.
    match = re.fullmatch(r'\s*>=\s*('+STABLE+r')\s*',spec or '')
    return version_key(match[1]) if match else None


def assess(scope, project_python):
    candidates, registry = published(scope)
    report = dict(registry=registry,project_python=project_python,checked=[],candidate=None)
    if not candidates:
        return dict(report,status='no-candidate',summary='No newer published stable candidate is covered by this snapshot.')
    baseline=(scope['name'],scope['version'])
    pairs=[baseline,*[(scope['name'],version) for version in candidates]]
    raw=offline_osv.uv_scanner_input(pairs).decode()
    files={'uv.lock':raw}
    receipt=checks.receipt('OSV-Scanner',scope['commit'],files,'Targeted dependency upgrade comparison',[])
    offline_osv.scan(files,receipt,checks.capture)
    report['scanner']=receipt
    if (receipt['status']!='completed' or
            receipt['configuration'].get('snapshots',{}).get('PyPI')!=scope['snapshot'] or
            receipt['configuration']['coverage'][0]['packages_scanned']!=len(pairs)):
        return dict(report,status='blocked',summary='The pinned OSV database could not verify the full candidate scope.')
    baseline_ids=sorted({r['id'] for r in receipt['observations'] if r['version']==scope['version']})
    if baseline_ids!=scope['ids']:
        return dict(report,status='blocked',summary='The candidate scan did not reproduce the recorded advisories on the locked version.')
    current=version_key(scope['version'])
    project_min=minimum(project_python)
    matched={}
    for row in receipt['observations']:
        matched.setdefault(row['version'],[]).append(row['id'])
    for version,python in candidates.items():
        release=version_key(version)
        level=('major' if release[0]!=current[0] or current[0]==0 and release[1]!=current[1] else
               'minor' if release[1]!=current[1] else 'patch')
        requires_higher=bool(project_min and python and all((minimum(spec) or (0,))>project_min for spec in python))
        report['checked'].append(dict(version=version,matched_advisories=sorted(set(matched.get(version,[]))),
                                      requires_python=python,change=level,raises_python_floor=requires_higher))
    cleared=[candidate for candidate in report['checked'] if not candidate['matched_advisories']]
    if not cleared:
        return dict(report,status='no-candidate',summary='No candidate cleared the pinned OSV snapshot within the versions checked.')
    selected=next((item for item in cleared if item['change']!='major' and not item['raises_python_floor']),cleared[0])
    needs_architect=selected['change']=='major' or selected['raises_python_floor']
    return dict(report,status='architect-review' if needs_architect else 'candidate',candidate=selected,
                summary=(('Architect review required for ' if needs_architect else 'Nearest screened stable candidate is ')+
                         scope['name']+' '+selected['version']+'.'))


def run(folder, permission, manifest):
    scope=permission['scope']
    try:
        python=tomllib.loads(manifest).get('project',{}).get('requires-python')
        result=assess(scope,python)
    except (OSError,ValueError,KeyError,TypeError) as exc:
        result=dict(status='blocked',summary='Upgrade check could not complete. '+str(exc)[:350],candidate=None)
    document=dict(permission=permission,result=result)
    pin=digest(document)
    atomic(folder/'inputs'/('upgrade-'+pin+'.json'),document)
    return pin


def retained(folder, item):
    pin = item.get('receipt')
    if not isinstance(pin,str) or not re.fullmatch(r'[a-f0-9]{64}',pin):
        raise ValueError('Invalid dependency upgrade receipt.')
    document=json.loads(native_sandbox.read_regular(folder/'inputs'/('upgrade-'+pin+'.json'),12*1024**2))
    permission=item['permission']
    if digest(document)!=pin or document['permission']!=permission or digest(permission['scope'])!=permission['scope_digest']:
        raise ValueError('The dependency upgrade receipt does not match the approval.')
    return document
