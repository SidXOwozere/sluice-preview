"""Install a pinned release in a fresh location and run the internal regression and replay checks."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--workspace", type=Path, default=ROOT, help="Custodian workspace holding the frozen baseline and QA oracles")
    parser.add_argument("--output", type=Path, required=True, help="An empty internal records directory")
    args = parser.parse_args()
    archive = args.archive.resolve(strict=True)
    release_hash = digest(archive)
    if release_hash != args.sha256:
        parser.error("The ZIP digest differs from the supplied release pin.")
    out = args.output.resolve()
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    if any(out.iterdir()):
        parser.error("Choose an empty output directory to preserve previous observations.")
    workspace = args.workspace.resolve(strict=True)
    os.umask(0o077)
    observed = dict(started_utc=datetime.now(timezone.utc).isoformat(), archive=archive.name,
                    archive_bytes=archive.stat().st_size, sha256=release_hash, platform=platform.platform(),
                    machine=platform.machine(), script_sha256={p.name:digest(p) for p in sorted(HERE.glob("*.py"))},
                    scope="Isolated disposable installation on the development Mac; not a second-Mac installation.",
                    results={})
    save(out/"run.json", observed)
    with tempfile.TemporaryDirectory(prefix="architecture-regression-") as folder:
        work = Path(folder).resolve()
        home, tmp = work/"home", work/"tmp"
        home.mkdir()
        tmp.mkdir()
        env = dict(PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", HOME=str(home),
                   TMPDIR=str(tmp), LANG="en_US.UTF-8", LC_ALL="en_US.UTF-8", PYTHONNOUSERSITE="1",
                   PYTHONDONTWRITEBYTECODE="1", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null")
        install = work/"Architecture Assurance Alpha"
        with (out/"install.log").open("w") as log:
            for command in (["/usr/bin/unzip", "-q", str(archive), "-d", str(work)],
                            ["/bin/sh", str(work/"Architecture-Assurance/install.sh"), "--prefix", str(install)]):
                subprocess.run(command, check=True, env=env, cwd=work, stdout=log, stderr=subprocess.STDOUT, timeout=120)
        private_python = install/"runtime/bin/python3.14"
        observed.update(private_python=digest(private_python), launcher=digest(install/"bin/architecture-assurance"),
                        version=subprocess.check_output([install/"bin/architecture-assurance", "--version"],
                                                        env=env, cwd=work, text=True).strip())
        commands = [("permissions", [install]), ("replay", [install, workspace]),
                    ("parity", [install, workspace, work]), ("upstream", [install, workspace])]
        for name, arguments in commands:
            # Keep failure output and independently attempted checks for the reviewer.
            command = [private_python, "-I", "-S", "-B", HERE/(name+".py"), *arguments]
            run = subprocess.run(command, cwd=work, env=env, capture_output=True, text=True, timeout=240)
            (out/(name+".log")).write_text(run.stderr, encoding="utf-8")
            if run.returncode:
                (out/(name+".stdout")).write_text(run.stdout, encoding="utf-8")
            else:
                save(out/(name+".json"), json.loads(run.stdout))
            observed["results"][name] = dict(exit=run.returncode, status="passed" if not run.returncode else "failed")
            save(out/"run.json", observed)
    observed["finished_utc"] = datetime.now(timezone.utc).isoformat()
    save(out/"run.json", observed)
    failed = [name for name, row in observed["results"].items() if row["exit"]]
    if failed:
        raise SystemExit("Failed checks: " + ", ".join(failed))
    print("Verified installed archive", release_hash, "with", len(commands), "recorded checks.")


if __name__ == "__main__":
    main()
