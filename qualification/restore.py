"""Reopen a stopped qualification store in a second install and compare saved receipts."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.request
from zipfile import ZipFile


def read(path):
    return json.loads(path.read_bytes())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(args):
    run_root = args.stopped_run.resolve(strict=True)
    evidence = run_root / "evidence"
    identity = read(run_root / "artifact.json")
    assert sha(run_root / "release.zip") == identity["sha256"]
    before = {f.relative_to(run_root / "cases"): sha(f) for f in (run_root / "cases").rglob("*") if f.is_file()}
    with tempfile.TemporaryDirectory(prefix="aa-recovery-") as tmp:
        work = Path(tmp).resolve()
        with ZipFile(run_root / "release.zip") as archive:
            archive.extractall(work)
        user = work / "home"
        user.mkdir(mode=0o700)
        env = dict(HOME=str(user), PATH="/usr/bin:/bin", TMPDIR=str(work))
        subprocess.run(["/bin/sh", "Architecture-Assurance/install.sh"], cwd=work, env=env, check=True)
        launcher = user / "Applications/Sluice/bin/sluice"
        if not launcher.is_file():
            launcher = user / "Applications/Architecture Assurance Alpha/bin/architecture-assurance"
        store = work / "restored"
        shutil.copytree(run_root / "cases",store,symlinks=True)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        argv = [str(launcher), "--port", str(port), "--home", str(store)]
        for repo in sorted((run_root / "sources").iterdir()):
            argv.extend(["--allow-source", str(repo)])
        # The reopened process has read permission only. Historical grants are evidence.
        proc = subprocess.Popen(argv, cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        def get(path):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/{path}",timeout=5) as response:
                return json.load(response)
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError(proc.stdout.read().decode()[-1000:])
                try:
                    listing = get("projects")
                    break
                except OSError:
                    time.sleep(.1)
            else:
                raise RuntimeError("Second install never became ready")
            saved = read(evidence / "cases.json")
            assert {c["id"] for c in listing["cases"]} == {c["id"] for c in saved}
            outcomes = []
            for case in saved:
                route = "health/" + case["id"]
                model = get(route)
                assert model["revision"] == case["revision"]
                detail = get(route + "/evidence")
                outcomes.append(dict(case=case["id"],revision=model["revision"],
                                     measurement=detail["measurement_digest"]))
            checks = []
            for case,name,fields in [(saved[0],"native-evidence.json",("measurement_digest","native_permission","native_execution")),
                                     (saved[-1],"improvement-evidence.json",("measurement_digest","fix_permission","comparison"))]:
                restored = get("health/" + case["id"] + "/evidence")
                original = read(evidence / name)
                assert all(restored[key] == original[key] for key in fields)
                checks.append(dict(case=case["id"], identical=fields))
        finally:
            proc.terminate()
            proc.wait(timeout=10)
        after = {p.relative_to(run_root/"cases"):sha(p) for p in (run_root/"cases").rglob("*") if p.is_file()}
        assert before == after
        return dict(archive_sha256=identity["sha256"], relocated_store=True, separate_install=True,
                    same_physical_source_paths=True, execution_grants_configured=False, status="passed",
                    original_files_unchanged=len(before), cases=outcomes, compared=checks)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stopped_run", type=Path)
    parser.add_argument("result", type=Path)
    args = parser.parse_args()
    args.result.write_text(json.dumps(run(args),indent=2)+"\n")
