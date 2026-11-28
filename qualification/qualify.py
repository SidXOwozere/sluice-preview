"""Qualify an extracted install on macOS. This controller stays outside the app."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

from fixtures import create, git, snapshots


def save(dest, value):
    dest.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def clean_env(run):
    return dict(PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
                HOME=str(run / "home"), TMPDIR=str(run / "tmp"),
                LANG="en_US.UTF-8", LC_ALL="en_US.UTF-8", PYTHONNOUSERSITE="1",
                PYTHONDONTWRITEBYTECODE="1", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
                NO_PROXY="127.0.0.1,localhost,::1")


def prep(args):
    archive = args.archive.resolve(strict=True)
    if not args.digest or digest(archive) != args.digest:
        raise SystemExit("ZIP SHA-256 differs from the expected release digest")
    args.run.mkdir(mode=0o700, parents=False)
    for name in ("home", "tmp", "evidence", "unpacked"):
        (args.run / name).mkdir(mode=0o700)
    shutil.copy2(archive, args.run / "release.zip")
    save(args.run / "artifact.json", dict(sha256=digest(archive), bytes=archive.stat().st_size))
    create(args.run / "sources")
    save(args.run / "before.json", snapshots(args.run / "sources"))


def profile(workspace):
    paths = [workspace, Path.home() / ".codex", Path.home() / ".agents"]
    denies = " ".join("(subpath " + json.dumps(str(path)) + ")" for path in paths)
    return ("(version 1)\n(allow default)\n(deny file-read* " + denies +
            ' (regex #"/(site-packages|dist-packages)(/|$)"))\n')


def policy_command(args, *cmd):
    policy = ["/usr/bin/sandbox-exec", "-f", str(args.run / "restricted.sb")] if args.mode == "restricted" else []
    return [*policy, *map(str, cmd)]


PRELUDE = r"""
import json, os, sys
probe, enforce, *command = sys.argv[1:]
try:
    with open(probe, "rb") as stream:
        stream.read(1)
    access = "readable"
except PermissionError:
    access = "permission denied"
except FileNotFoundError:
    access = "absent"
print(json.dumps(dict(workspace_probe=probe, result=access, cwd=os.getcwd(),
    home=os.environ.get("HOME"), pythonpath_present="PYTHONPATH" in os.environ,
    bootstrap_paths=sys.path, command=command)), flush=True)
if enforce == "restricted" and access != "permission denied":
    sys.exit("The isolation profile did not deny this known workspace file")
if enforce == "independent" and access == "readable":
    sys.exit("This account can read the reference workspace")
os.execv(command[0], command)
"""


def guarded(args, *cmd):
    return policy_command(args, sys.executable, "-I", "-S", "-B", "-c", PRELUDE,
                          args.workspace / "AGENTS.md", args.mode, *cmd)


def install(args):
    run = args.run
    if digest(run / "release.zip") != json.loads((run / "artifact.json").read_text())["sha256"]:
        raise SystemExit("Delivered bytes differ from the recorded SHA-256")
    (run / "restricted.sb").write_text(profile(args.workspace))
    env = clean_env(run)
    with (run / "evidence/install.log").open("w") as out:
        for cmd, cwd in [(["/usr/bin/unzip", "-q", run / "release.zip"], run / "unpacked"),
                         (["/bin/sh", "install.sh", "--prefix", run / "install"],
                          run / "unpacked/Architecture-Assurance")]:
            proc = subprocess.run(guarded(args, *cmd), cwd=cwd, env=env, stdout=out, stderr=subprocess.STDOUT)
            if proc.returncode:
                raise SystemExit("Install failed. Consult " + str(out.name))
    launcher = run / "install/bin/sluice"
    if not os.access(launcher, os.X_OK):
        raise SystemExit("Installed launcher is missing")
    if not os.access(run / "install/Start Sluice.command", os.X_OK):
        raise SystemExit("The Mac setup shortcut is missing")
    (run / "evidence/installed-launcher.txt").write_bytes(launcher.read_bytes())
    private = run / "install/runtime/bin/python3.14"
    probe = (
        "import sys,json,pathlib; "
        "print(json.dumps(dict(executable=sys.executable,version=sys.version,path=sys.path,"
        "isolated=sys.flags.isolated,site_disabled=sys.flags.no_site,site_loaded='site' in sys.modules)))")
    result = subprocess.check_output(policy_command(args,private,"-I","-S","-B","-c",probe),
                                     cwd=run,env=env,text=True)
    report = json.loads(result)
    assert report["isolated"] and report["site_disabled"] and not report["site_loaded"]
    assert all(Path(p).is_relative_to(run / "install/runtime") for p in report["path"])
    save(run / "evidence/private-runtime.json",report)


def startup_check(args, label, flags, expected_status, phrase):
    launcher = args.run / "install/bin/sluice"
    command = guarded(args, launcher, *flags)
    result = subprocess.run(command, cwd=args.run, env=clean_env(args.run), timeout=25,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    output = result.stdout
    (args.run / ("evidence/start-" + label + ".txt")).write_text(output)
    if result.returncode != expected_status or phrase.lower() not in output.lower():
        raise RuntimeError(f"{label} returned {result.returncode}. Read its startup transcript.")


@contextlib.contextmanager
def server(args, label):
    run = args.run
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    sources = run / "sources"
    cmd = [run / "install/bin/sluice", "--home", run / "cases", "--port", str(port)]
    if args.osv_config:
        cmd += ["--osv-config", args.osv_config.resolve(strict=True)]
    for source in sorted(sources.iterdir()):
        cmd += ["--allow-source", source]
        if source.name not in ("untrusted-labels", "readonly-counter"):
            cmd += ["--trust-tests", source]
    url = "http://127.0.0.1:" + str(port)
    with (run / ("evidence/server-" + label + ".log")).open("w") as out:
        process = subprocess.Popen(guarded(args, *cmd), cwd=run, env=clean_env(run),
                                   stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            for i in range(150):
                if process.poll() is not None:
                    raise RuntimeError("Installed server exited. Consult " + str(out.name))
                try:
                    with urllib.request.urlopen(url + "/api/projects", timeout=1) as response:
                        if response.status == 200:
                            break
                except (OSError, urllib.error.URLError):
                    time.sleep(.2)
            else:
                raise RuntimeError("Server readiness deadline")
            yield url
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()


def observe(args, url, stage):
    cmd = ["node", str(Path(__file__).with_name("browser.cjs")), url, str(args.run), args.mode, stage]
    with (args.run / ("evidence/browser-" + stage + ".log")).open("w") as out:
        print(shlex.join(cmd), file=out, flush=True)
        subprocess.run(cmd, cwd=args.run, stdout=out, stderr=subprocess.STDOUT, check=True, timeout=300)


def read_pdf(args):
    evidence = args.run / "evidence"
    command = ["/usr/bin/swift", str(Path(__file__).with_name("pdftext.swift")), str(evidence / "assessed-report.pdf")]
    result = subprocess.run(command, cwd=args.run, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=120)
    (evidence / "assessed-report.txt").write_text(result.stdout)
    words = result.stdout.lower()
    if result.returncode or "pond-counter" not in words or not any(w in words for w in ("recommendation", "adoption", "application condition")):
        raise RuntimeError("Could not verify the assessed project's name and decision content in the printed PDF")


def inspect_change(run):
    evidence = run / "evidence"
    case = json.loads((evidence / "cases.json").read_bytes())[-1]
    checked = json.loads((evidence / "improvement-evidence.json").read_bytes())["comparison"]
    folder = run / "cases" / case["id"]
    base = (folder / checked["baseline"]).resolve(strict=True)
    candidate = (folder / checked["candidate"]).resolve(strict=True)
    assert base.is_relative_to(folder) and candidate.is_relative_to(folder)
    assert (base / ".git").is_dir() and (candidate / ".git").is_file()
    assert git(candidate, "rev-parse", "--abbrev-ref", "HEAD") == "HEAD"
    head = git(candidate, "rev-parse", "HEAD")
    assert head == git(base, "rev-parse", "HEAD") == checked["private_baseline_commit"]
    changed = git(candidate, "diff", "--name-only").splitlines()
    assert changed == ["README.md"]
    captured = evidence / "candidate.diff"
    assert captured.read_bytes() == (folder / checked["patch"]).read_bytes()
    for tree, hashes in ((base, checked["source_sha256"]), (candidate, checked["candidate_sha256"])):
        assert all(digest(tree / name) == expected for name, expected in hashes.items())
    source = run / "sources/tide-labels"
    assert (source / "README.md").read_bytes() == (base / "README.md").read_bytes()
    save(evidence / "worktree-check.json", dict(changed=changed, private_baseline_commit=head,
         candidate_head="detached", patch_sha256=digest(captured), original=checked["source_sha256"],
         candidate=checked["candidate_sha256"]))


def test(args):
    if args.mode == "restricted" and not (args.workspace / "AGENTS.md").is_file():
        raise SystemExit("Choose the existing development workspace as the read-denial control")
    install(args)
    try:
        with server(args, "first") as url:
            startup_check(args, "doctor", ["--doctor"], 0, "hosted investigation: disabled")
            startup_check(args, "missing-profile", ["--osv-config", args.run / "absent-profile.json"],
                          2, "--osv-config must name")
            startup_check(args, "missing-source", ["--allow-source", args.run / "absent-source"],
                          2, "existing direct directory")
            startup_check(args, "missing-authority", ["--trust-tests", args.run / "sources/pond-counter"],
                          2, "requires the same path")
            source = args.run / "sources/pond-counter"
            nested_store = source / "accidental-case-store"
            assert not nested_store.exists()
            startup_check(args, "overlapping-source", ["--home", nested_store, "--allow-source", source],
                          2, "separate")
            assert not nested_store.exists(), "The rejected startup wrote a case store inside the source"
            startup_check(args, "occupied-store", ["--home", args.run / "cases"], 2, "already open")
            startup_check(args, "occupied-port", ["--home", args.run / "other-cases",
                          "--port", url.rsplit(":",1)[1]], 2, "already in use")
            observe(args, url, "exercise")
        with server(args, "restarted") as url:
            observe(args, url, "recover")
        inspect_change(args.run)
        read_pdf(args)
    finally:
        after = snapshots(args.run / "sources")
        save(args.run / "evidence/after.json", after)
        if after != json.loads((args.run / "before.json").read_text()):
            raise RuntimeError("The original repository changed during observation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "test"])
    parser.add_argument("--run", type=Path, required=True, help="New out-of-tree working folder")
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--digest")
    parser.add_argument("--workspace", type=Path, required=True, help="Development workspace to deny")
    parser.add_argument("--mode", choices=["restricted", "host", "independent"], default="independent")
    parser.add_argument("--osv-config", type=Path, help="Optional operator-provisioned, out-of-tree OSV profile")
    args = parser.parse_args()
    args.run = args.run.resolve()
    args.workspace = args.workspace.resolve()
    if args.run == args.workspace or args.run.is_relative_to(args.workspace):
        parser.error("The qualification directory must be outside the development workspace")
    if args.action == "prepare":
        if not args.archive or not args.digest:
            parser.error("Preparation requires the issued archive and expected digest")
        prep(args)
    else:
        test(args)
    print(args.action, "completed in", args.run)


if __name__ == "__main__":
    main()
