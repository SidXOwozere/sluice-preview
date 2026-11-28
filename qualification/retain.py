"""Retain the exact ZIP identity, observed outputs and source-preservation checks."""
import argparse
import hashlib
import json
from pathlib import Path
import shlex
import zipfile


def read(path):
    return json.loads(path.read_bytes())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def describe(mode, run):
    evidence = run / "evidence"
    manifest = read(run / "artifact.json")
    assert manifest["sha256"] == sha(run / "release.zip")
    before = read(run / "before.json")
    assert before == read(evidence / "after.json")
    case_list = read(evidence / "cases.json")
    reopen = read(evidence / "restart.json")
    assert reopen["reopened"] == [c["id"] for c in case_list]
    observed = read(evidence / "improvement-evidence.json")["comparison"]
    worktree = read(evidence / "worktree-check.json")
    assert worktree["changed"] == ["README.md"]
    text = (evidence / "assessed-report.txt").read_text()
    assert "pond-counter" in text and "Pages " in text
    for stage in ("exercise", "recover"):
        receipt = read(evidence / ("browser-" + stage + ".json"))
        assert not receipt["errors"] and not receipt["external"]
    preflight = read(evidence / "pond-counter-before.json")["preflight"]
    processes = [read_first(evidence / name) for name in ("install.log", "server-first.log", "server-restarted.log")]
    assert all(not p["pythonpath_present"] for p in processes)
    assert all(p["result"] == ("permission denied" if mode == "restricted" else "readable") for p in processes)
    rel = "native-evidence.json"
    native = read(evidence / rel)["native_execution"] if (evidence / rel).is_file() else None
    osv = read(evidence / "osv-receipt.json")
    return dict(mode=mode, artifact=manifest, staging_directory=str(run),
        account="Same development-host account in both runs",
        probe_outcomes=[p['result'] for p in processes], fresh_home=processes[0]["home"],
        commands=[shlex.join(p["command"]) for p in processes],
        projects={name:s["commit"] for name,s in before.items()}, source_files_unchanged=True,
        originals_clean=all(not s["status"] for s in before.values()), reopened_cases=len(case_list),
        browser_roles=["Owner","Architect","Developer","Engineering","Audit"],
        diagrams={f.name:read(f) for f in sorted(evidence.glob("*-diagram.json"))},
        printed={**read(evidence / "printed.json"), "pages":text.splitlines()[0]},
        native_preflight=dict(available=preflight["available"],reason=preflight["reason"]),
        native=None if not native else dict(status=native["status"],checks=[
            {k:c.get(k) for k in ("id","status","passed","failed","exit_code","summary")} for c in native["checks"]]),
        improvement=dict(status=observed["status"],summary=observed["summary"],changed=worktree["changed"],
                         patch_sha256=worktree["patch_sha256"],worktree_head=worktree["candidate_head"],
                         checks=[dict(id=c["id"],baseline=c["baseline"]["status"],candidate=c["candidate"]["status"],
                                      baseline_tests=c["baseline"]["tests"],candidate_tests=c["candidate"]["tests"])
                                 for c in observed["checks"]]),
        osv=dict(status=osv["status"],version=osv["version"],limits=osv["limitations"],
                 packages=[c["packages_scanned"] for c in osv["configuration"]["coverage"]]),
        denied={f.name:read(f)["status"] for f in sorted(evidence.glob("*.json"))
                if "without-approval" in f.name or "stale-revision" in f.name or f.name in ("untrusted-native.json","untrusted-approval.json")})


def read_first(path):
    return json.loads(path.read_text().splitlines()[0])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("restricted", "host", "out"):
        p.add_argument("--" + name, required=True, type=Path)
    args = p.parse_args()
    args.out.mkdir(parents=True,exist_ok=True)
    runs = {"restricted":args.restricted, "host":args.host}
    summary = {mode:describe(mode, root) for mode,root in runs.items()}
    assert summary["restricted"]["artifact"] == summary["host"]["artifact"]
    artifact = summary["host"]["artifact"]
    name = artifact["sha256"]
    summary.update(artifact=artifact, human_trial="pending",
        combined_isolation_and_successful_native_execution="pending separate workspace-inaccessible macOS account or Mac",
        scope="Automated local technical qualification against generated neutral Git fixtures.")
    record = args.out / (name + ".json")
    record.write_text(json.dumps(summary,indent=2) + "\n")
    archive = args.out / (name + "-evidence.zip")
    with zipfile.ZipFile(archive,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as out:
        out.write(record,"qualification.json")
        for mode,root in runs.items():
            for f in [root / "artifact.json",root / "before.json",root / "restricted.sb",
                      *sorted((root / "evidence").glob("*"))]:
                if f.is_file():
                    out.write(f, mode + "/" + str(f.relative_to(root)))
    with zipfile.ZipFile(archive) as check:
        assert check.testzip() is None
    print(archive,sha(archive))


if __name__ == "__main__":
    main()
