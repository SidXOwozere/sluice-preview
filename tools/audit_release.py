"""Check an assembled alpha ZIP with local Semgrep, Gitleaks and a pinned offline OSV profile."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import tarfile
import tempfile
from zipfile import ZipFile


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def json_out(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def unpack(archive, root, work):
    with ZipFile(archive) as outer:
        prefix = 'Architecture-Assurance/'
        names = [prefix + n for n in ('GUIDE.md', 'install.sh', 'application.tar.gz')]
        if sorted(outer.namelist()) != sorted(names):
            raise ValueError('Unexpected outer archive members')
        (root / 'install.sh').write_bytes(outer.read(names[1]))
        payload = work / 'application.tar.gz'
        with outer.open(names[2]) as src, payload.open('xb') as dst:
            shutil.copyfileobj(src, dst)
        with tarfile.open(payload) as inner:
            for entry in inner:
                rel = PurePosixPath(entry.name)
                if not entry.isfile() or rel.is_absolute() or '..' in rel.parts:
                    raise ValueError('Unexpected tar member')
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                with inner.extractfile(entry) as src, target.open('xb') as dst:
                    shutil.copyfileobj(src, dst)
        if outer.read(names[0]) != (root / 'GUIDE.md').read_bytes():
            raise ValueError('Outer guide differs from installed guide')
    expected = dict(line.split('  ', 1)[::-1] for line in (root / 'MANIFEST.sha256').read_text().splitlines())
    actual = {str(f.relative_to(root)): digest(f) for f in root.rglob('*') if f.is_file()}
    if expected != {k: v for k, v in actual.items() if k not in ('MANIFEST.sha256', 'install.sh')}:
        raise ValueError('Installed digest manifest differs from payload')
    return actual, digest(payload)


def call(argv, cwd, env, timeout=200):
    return subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)


def semgrep(root, work, env, files):
    tool = shutil.which('semgrep', path=env['PATH'])
    version = call([tool, '--version'], root, env, 20)
    version.check_returncode()
    rulebase = 'app/p52/owner_experience/'
    rules = [rulebase + 'policy/semgrep-direct-eval.yml', rulebase + 'php-evaluation.yml']
    rows = []
    categories = {'app': [], 'browser_distribution': [], 'python_standard_library': []}
    for path in sorted(files):
        if Path(path).suffix not in ('.py', '.js', '.cjs', '.mjs', '.ts', '.php'):
            continue
        category = 'python_standard_library' if path.startswith('runtime/') else 'browser_distribution' if path.startswith('app/vendor/') else 'app'
        categories[category].append(path)
    for category, paths in categories.items():
        out = work / (category + '.json')
        argv = [tool, 'scan', '--config', rules[0], '--config', rules[1], '--metrics=off', '--disable-version-check', '--no-git-ignore', '--disable-nosem', '--no-rewrite-rule-ids', '--max-target-bytes', '8000000', '--timeout', '30', '--jobs', '2', '--json-output', str(out), *paths]
        run = call(argv, root, env)
        data = json.loads(out.read_bytes())
        scanned = set(data['paths']['scanned'])
        rows.append(dict(group=category, exit=run.returncode, submitted=len(paths), scanned=len(scanned), unscanned=sorted(set(paths)-scanned), errors=[{k: x.get(k) for k in ('type','path','level','code')} for x in data['errors']], findings=[dict(file=f['path'], line=f['start']['line'], rule=f['check_id']) for f in data['results']]))
    return dict(version=version.stdout.strip(), rules={r: digest(root / r) for r in rules}, groups=rows, limits='Three direct-eval syntax rules. Findings require source review. Other languages, shell, binaries, data flow and additional vulnerability classes are outside this scan.')


def gitleaks(root, work, env, file_count):
    tool = shutil.which('gitleaks', path=env['PATH'])
    version = call([tool, 'version'], root, env, 10)
    version.check_returncode()
    config = work / 'gitleaks.toml'
    config.write_text('[extend]\nuseDefault = true\n')
    ignore = work / 'empty-ignore'
    ignore.touch()
    out = work / 'leaks.json'
    argv = [tool, 'dir', '--config', str(config), '--gitleaks-ignore-path', str(ignore), '--ignore-gitleaks-allow', '--redact=100', '--no-banner', '--no-color', '--report-format', 'json', '--report-path', str(out), '--max-target-megabytes', '64', '.']
    run = call(argv, root, env)
    results = json.loads(out.read_bytes()) or []
    return dict(version=version.stdout.strip(), exit=run.returncode, files_present=file_count, reported=[dict(file=r['File'], line=r['StartLine'], rule=r['RuleID']) for r in results], limits='Directory scan of the extracted payload and installer, including documentation, with the embedded default rules and allowlists. Gitleaks does not attest per-file coverage. No Git history or exhaustive binary/encoded credential detection.')


def osv(root, work, env, config_path):
    cfg = json.loads(config_path.read_bytes())
    exe = Path(cfg['executable'])
    db = Path(cfg['database'])
    pin = cfg['snapshots']['npm']
    if digest(exe) != cfg['executable_sha256'] or digest(db / 'osv-scalibr/npm/all.zip') != pin['sha256']:
        raise ValueError('OSV executable or database differs from its approved pin')
    env = {**env, 'OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY': str(db)}
    probe = call([str(exe), '--version'], root, env, 10)
    probe.check_returncode()
    if 'osv-scanner version: ' + cfg['version'] not in probe.stdout.splitlines():
        raise ValueError('OSV version differs from its approved version')
    sbom = root / 'dependency-evidence/mermaid.cdx.json'
    entries = json.loads(sbom.read_bytes())['components']
    out = work / 'osv.json'
    run = call([str(exe), 'scan', 'source', '--offline', '--all-packages', '--format=json', '--output-file', str(out), '--sbom', str(sbom)], root, env)
    if run.returncode not in (0, 1) or 'Loaded npm local db from ' + str(db/'osv-scalibr/npm/all.zip') not in run.stderr:
        raise ValueError('Offline database loading or scan failed')
    expected = {(p['name'], p['version']): p['properties'][0]['value'] for p in entries}
    observed = set()
    hits = []
    for section in json.loads(out.read_bytes())['results']:
        for row in section['packages']:
            pkg = row['package']
            identity = pkg['name'], pkg['version']
            if pkg['ecosystem'] != 'npm' or identity not in expected:
                raise ValueError('OSV returned an unexpected component')
            observed.add(identity)
            hits.extend(dict(name=identity[0], version=identity[1], advisory=v['id'], scope=expected[identity]) for v in row.get('vulnerabilities', []))
    if observed != set(expected):
        raise ValueError('Offline scan omitted components')
    return dict(version=cfg['version'], executable_sha256=cfg['executable_sha256'], npm_snapshot=pin, exit=run.returncode, complete=True, package_versions=len(observed), scopes=dict(Counter(expected.values())), advisories=hits, sbom_sha256=digest(sbom), limits='Known advisories in the pinned npm database for the submitted identities. Subpackage artifacts may contain additional anonymous generated code. Code paths, deployment and exploitability were not measured. No compatible advisory snapshot was supplied for the interpreter, native/system libraries or host tools.')


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--archive', type=Path, required=True)
    cli.add_argument('--osv-config', type=Path, required=True)
    cli.add_argument('--output', type=Path, required=True)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp).resolve()
        root = work / 'product'
        root.mkdir()
        files, payload = unpack(args.archive, root, work)
        env = {k: v for k,v in os.environ.items() if k in ('PATH','LANG','LC_ALL')}
        env.update(HOME=str(work), TMPDIR=str(work), SSL_CERT_FILE='/etc/ssl/cert.pem', SEMGREP_SETTINGS_FILE=str(work/'settings.yml'), SEMGREP_LOG_FILE=str(work/'semgrep.log'), SEMGREP_SEND_METRICS='off', SEMGREP_ENABLE_VERSION_CHECK='0')
        report = dict(archive=args.archive.name, archive_sha256=digest(args.archive), payload_sha256=payload, input_file_count=len(files), installed_manifest_sha256=files['MANIFEST.sha256'], runtime_files=sum(p.startswith('runtime/') for p in files), file_roles=dict(Counter(p.split('/')[0] if '/' in p else 'installer or top-level document' for p in files)), semgrep=semgrep(root, work, env, files), gitleaks=gitleaks(root, work, env, len(files)), osv=osv(root, work, env, args.osv_config))
        json_out(args.output, report)
        print(json.dumps(dict(archive_sha256=report['archive_sha256'], semgrep=[(r['group'], r['scanned'], len(r['findings']),len(r['errors'])) for r in report['semgrep']['groups']], gitleaks=len(report['gitleaks']['reported']), osv=len(report['osv']['advisories']))))


if __name__ == '__main__':
    main()
