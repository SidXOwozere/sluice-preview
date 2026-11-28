"""Prepare the approved offline scanner pack from separately verified build inputs."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tarfile
from zipfile import ZipFile


LOCK_PYPI = '3d1bb1b4959fba131e3d9d0c75dcac50728bdba783794a8f778e43a89b4ac346'
GITLEAKS_ARCHIVE = 'b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5'
GITLEAKS = 'fa5ad1c35cf30382c4412cb74458deb505815ce502b0512642715a248bf7a7ad'
OSV = 'b37bcdbb201c52bdb7310de945293b6a6b43e0341367f8d8cdd9a6efd42ce429'
SEMGREP_VERSION = '1.187.0'
SEMGREP_CORE = 'ebe3c57f05f1a3988e2ace203bcdc741745f1a4367fff22fba63cadc87ae2097'
SEMGREP_WHEEL = 'a44a8f486719e69fe38c451c70b4808bed5532bbcb4c25a8dd04a74617dfcca0'
SEMGREP_SOURCE = '7fd0614114afc476bf560ac83a8a4c91a47fef5e94df309991780b1784d360b1'
OSV_LICENSE = 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30'
SNAPSHOTS = {
    'npm': ('2026-11-23','6ed34ad13d1fea770eb667e6b00fe75d448d33147b68dcfa6fcd40e8bf219406'),
    'Packagist': ('2026-11-22','233fcb123f571b31892daf572b1c615ea516c7111899d6e865a237ba0391d167'),
    'PyPI': ('2026-11-27',LOCK_PYPI),
    'Go': ('2026-11-27','af38a17002c6cab2b3b556a361dfaadfcf8c42251776c56b91a4efb54074bdd7'),
}


def sha(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source,'sha256').hexdigest()


def checked(path,pin):
    if sha(path)!=pin:
        raise ValueError(f'Input differs from its approved digest: {path.name}')
    return path


def stage(inputs,osv_root,output):
    wheels = list(inputs.glob(f'semgrep-{SEMGREP_VERSION}-*-macosx_11_0_arm64.whl'))
    if len(wheels)!=1:
        raise ValueError('Supply the single pinned Semgrep CE Apple Silicon wheel.')
    wheel = checked(wheels[0],SEMGREP_WHEEL)
    semgrep_source = checked(inputs/f'semgrep-oss-v{SEMGREP_VERSION}-source.tar.gz',SEMGREP_SOURCE)
    archive = checked(inputs/'gitleaks_8.30.1_darwin_arm64.tar.gz',GITLEAKS_ARCHIVE)
    gitleaks_binary = checked(inputs/'gitleaks',GITLEAKS)
    osv_binary = checked(osv_root/'osv-scanner',OSV)
    snapshots = {ecosystem:checked(inputs/f'{ecosystem.lower()}-all.zip' if ecosystem in ('PyPI','Go')
                                  else osv_root/'db/osv-scalibr'/ecosystem/'all.zip',pin)
                 for ecosystem,(_,pin) in SNAPSHOTS.items()}
    output.mkdir(mode=0o700)
    bin_dir = output/'bin'
    notices = output/'notices'
    bin_dir.mkdir()
    notices.mkdir()
    with tarfile.open(archive,'r:gz') as tar:
        member = tar.getmember('LICENSE')
        if not member.isfile():
            raise ValueError('Unexpected Gitleaks license member.')
        with tar.extractfile(member) as src,(notices/'Gitleaks-LICENSE.txt').open('xb') as dst:
            shutil.copyfileobj(src,dst)
    shutil.copyfile(gitleaks_binary,bin_dir/'gitleaks')
    shutil.copyfile(osv_binary,bin_dir/'osv-scanner')
    shutil.copyfile(checked(inputs/'osv-license.txt',OSV_LICENSE),notices/'OSV-Scanner-LICENSE.txt')
    shutil.copyfile(semgrep_source,notices/semgrep_source.name)
    with tarfile.open(semgrep_source,'r:gz') as tar:
        member = tar.getmember(f'semgrep-{SEMGREP_VERSION}/LICENSE')
        if not member.isfile():
            raise ValueError('Semgrep source licence is unavailable.')
        with tar.extractfile(member) as src,(notices/'Semgrep-LICENSE.txt').open('xb') as dst:
            shutil.copyfileobj(src,dst)
    for name,path in snapshots.items():
        dest = output/'db/osv-scalibr'/name/'all.zip'
        dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(path,dest)
    # The native CE scan mode covers the pinned local rules without the upstream Python CLI stack.
    engine_dir = output/'semgrep'
    engine_dir.mkdir()
    core = engine_dir/'semgrep-core'
    with ZipFile(wheel) as archive,archive.open(f'semgrep-{SEMGREP_VERSION}.data/purelib/semgrep/bin/semgrep-core') as src, core.open('xb') as dest:
        shutil.copyfileobj(src,dest)
    checked(core,SEMGREP_CORE).chmod(0o755)
    (bin_dir/'semgrep').write_text(
        '#!/bin/sh\nset -eu\n'
        'bundle=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)\n'
        'export SSL_CERT_FILE=/etc/ssl/cert.pem\n'
        'export SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off OTEL_SDK_DISABLED=true\n'
        'exec "$bundle/../runtime/bin/python3.14" -I -S -B "$bundle/semgrep/launch.py" "$@"\n',
        encoding='utf-8')
    (engine_dir/'launch.py').write_text(
        'from pathlib import Path\nimport os\nimport sys\n\n'
        'engine = Path(__file__).resolve().with_name("semgrep-core")\n'
        'if sys.argv[1:] == ["--version"]:\n'
        '    os.execv(engine, ["semgrep-core", "-version"])\n'
        'if len(sys.argv) < 2 or sys.argv[1] != "scan":\n'
        '    raise SystemExit("The bundled launcher supports the local scan command.")\n'
        'os.execv(engine, ["osemgrep", *sys.argv[1:]])\n',encoding='utf-8')
    for exe in bin_dir.iterdir():
        exe.chmod(0o755)
    profile = dict(version='2.7.1',executable_sha256=OSV,snapshots={
        name:dict(date=date,sha256=pin) for name,(date,pin) in SNAPSHOTS.items()})
    (output/'osv-default.json').write_text(json.dumps(profile,sort_keys=True,indent=2)+'\n')
    inventory = dict(semgrep=SEMGREP_VERSION, semgrep_core_sha256=SEMGREP_CORE,
                     semgrep_source_sha256=SEMGREP_SOURCE, semgrep_source_commit='082ca45478ee4dcc4275d805c0325a7fcd509990',
                     osv='2.7.1', osv_sha256=OSV, gitleaks='8.30.1', gitleaks_sha256=GITLEAKS,
                     gitleaks_archive_sha256=GITLEAKS_ARCHIVE, go_toolchain='1.27.4', snapshots=profile['snapshots'])
    (output/'inventory.json').write_text(json.dumps(inventory,sort_keys=True,indent=2)+'\n')
    entries = {p.relative_to(output).as_posix():dict(sha256=sha(p),executable=bool(p.stat().st_mode & 0o111))
               for p in sorted(output.rglob('*')) if p.is_file()}
    manifest = output/'PACK.json'
    manifest.write_text(json.dumps(entries,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(pack_sha256=sha(manifest),files=len(entries),scanner_python_dependencies=0)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs',required=True,type=Path)
    parser.add_argument('--osv-root',required=True,type=Path)
    parser.add_argument('--output',required=True,type=Path)
    args = parser.parse_args()
    stage(args.inputs,args.osv_root,args.output)
