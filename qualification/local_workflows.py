"""Exercise the installed local workflows with the pinned original four-case input pack."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

from fixtures import git, snapshots
from qualify import clean_env, digest, install, save, server, startup_check


PACK_SHA = "2f973af44a5cb75a4e428bf6fb6d645c4caa088a6fbc684ab8237375e0550e32"
MANIFEST_SHA = "a0972d9862069fcd19088de6173b4acdfdf05d1298ef0c8c5a7f0afba07ce8d4"
COMMITS = {
    "01-service-health": "e13af28443e9abfc740e4a97195c8e3787b61056",
    "02-dispatch-fitness": "331612f56c204bd73bb65e7c3040cd006800dc8d",
    "03-macos-film-extension": "bd624f38108aa6865760ba394b5d6b76662df665",
}


def prepare_inputs(args):
    if digest(args.pack) != PACK_SHA:
        raise ValueError("Four-case input pack differs from its original SHA-256")
    with zipfile.ZipFile(args.pack) as pack:
        manifest = pack.read("SHA256SUMS")
        if hashlib.sha256(manifest).hexdigest() != MANIFEST_SHA:
            raise ValueError("Four-case pack manifest mismatch")
        expected_files = {}
        for line in manifest.decode().splitlines():
            expected, name = line.split(maxsplit=1)
            data = pack.read(name)
            if hashlib.sha256(data).hexdigest() != expected:
                raise ValueError(f"Hash mismatch for {name}")
            dest = args.run / "inputs" / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            expected_files[name] = expected
    sources = args.run / "sources"
    sources.mkdir()
    original_inputs = args.original_inputs
    if original_inputs is None:
        original_inputs = args.run / "inputs"
        # The original fixture creator used this author/committer timestamp for all three initial commits.
        env = {**clean_env(args.run), "GIT_AUTHOR_DATE": "1795518320 +0000",
               "GIT_COMMITTER_DATE": "1795518320 +0000"}
        subprocess.run(["/bin/sh", "prepare.sh"], cwd=original_inputs, env=env, check=True)
    for name, commit in COMMITS.items():
        source = original_inputs / name / "repo"
        if git(source, "rev-parse", "HEAD") != commit:
            raise ValueError(f"Original repository {name} moved")
        git(sources, "clone", "--quiet", "--no-local", "--no-hardlinks", str(source), name)
    git(sources, "clone", "--quiet", "--no-local", "--no-hardlinks", "01-service-health", "untrusted-labels")
    before = snapshots(sources)
    for name, info in before.items():
        original = "01-service-health" if name == "untrusted-labels" else name
        prefix = original + "/repo/"
        expected = {key[len(prefix):]: value for key, value in expected_files.items() if key.startswith(prefix)}
        if info["commit"] != COMMITS[original] or info["status"] or info["files"] != expected:
            raise ValueError(f"Discrepancy between admitted source and frozen inputs for {name}")
    return before, expected_files


def verify_retained_receipts(args):
    """Compare the HTTP display to the independently read journal and disk receipts."""
    for name, commit in COMMITS.items():
        observed = args.output / name
        evidence = json.loads((observed / "receipts.json").read_bytes())
        observation = json.loads((observed / "observation.json").read_bytes())
        receipt = evidence["local_execution"]
        case_id = observation["case"]
        if not re.fullmatch(r"case-[a-f0-9]{16}", case_id):
            raise ValueError("Unexpected case ID")
        case = args.run / "cases" / case_id
        pin = hashlib.sha256(json.dumps(receipt, ensure_ascii=False, sort_keys=True,
                                        separators=(",", ":"), allow_nan=False).encode()).hexdigest()
        native_path = receipt["native"]["receipt"]
        if not re.fullmatch(r"agent-check-[a-f0-9]{32}/receipt\.json", native_path):
            raise ValueError("Unexpected native receipt path")
        aggregate = case / "inputs" / ("local-" + pin + ".json")
        native = case / native_path
        journal = [json.loads(file.read_bytes())["action"] for file in sorted((case / "journal").glob("*.json"))]
        binding = receipt["permission"]["binding"]
        checks = {
            "canonical_aggregate_sha256": pin == evidence["local_receipt_sha256"],
            "retained_aggregate_matches_evidence": json.loads(aggregate.read_bytes()) == receipt,
            "original_native_receipt_matches_evidence": json.loads(native.read_bytes()) == receipt["native"],
            "approval_bound_to_fixture_commit": binding["revision"] == commit,
            "approval_bound_to_case": binding["case"] == case_id,
            "one_permission_and_one_result": journal.count("authorise-local-verification") == 1 and
                                             journal.count("local-verification-result") == 1,
            "sequential_retained_events": journal[-2:] == ["authorise-local-verification", "local-verification-result"],
        }
        save(observed / "disk-receipt-check.json", {
            "checks": checks, "aggregate_sha256_canonical": pin, "native_receipt_path": native_path,
            "native_receipt_sha256_bytes": digest(native), "journal_actions": journal,
        })
        shutil.copy2(native, observed / "native-receipt.json")
        if not all(checks.values()):
            raise RuntimeError(f"Retained receipt mismatch in {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--digest", required=True)
    parser.add_argument("--pack", type=Path, required=True)
    parser.add_argument("--original-inputs", type=Path, help="Optional original prepared Git fixtures. By default recreate the exact commits from the pinned pack.")
    parser.add_argument("--output", type=Path, required=True, help="New directory for this observation")
    args = parser.parse_args()
    args.workspace = Path(__file__).resolve().parents[2]
    args.mode = "host"
    args.osv_config = None
    archive = args.archive.resolve(strict=True)
    if args.original_inputs:
        args.original_inputs = args.original_inputs.resolve(strict=True)
    if digest(archive) != args.digest:
        raise ValueError("ZIP SHA-256 differs from expected")
    args.output = args.output.resolve()
    args.output.mkdir(parents=True)
    args.run = Path(tempfile.mkdtemp(prefix="aa-local-workflows-", dir="/private/tmp")).resolve()
    print(f"Fresh installation and case store under {args.run}", flush=True)
    for name in ("home", "tmp", "evidence", "unpacked"):
        (args.run / name).mkdir(mode=0o700)
    shutil.copy2(archive, args.run / "release.zip")
    save(args.run / "artifact.json", {"sha256": args.digest, "bytes": archive.stat().st_size})
    before, files = prepare_inputs(args)
    save(args.output / "setup.json", {
        "release": str(archive), "sha256": args.digest, "run": str(args.run),
        "pack_sha256": PACK_SHA, "pack_manifest_sha256": MANIFEST_SHA,
        "verified_pack_files": files, "admitted_repositories": before,
        "trusted": list(COMMITS), "read_only_control": "untrusted-labels", "hosted_ai": False,
        "controller_sha256": {f: digest(Path(__file__).with_name(f)) for f in
                              ("local_workflows.py", "local_workflows.cjs", "qualify.py", "fixtures.py")},
    })
    try:
        install(args)
        startup_check(args, "doctor", ["--doctor"], 0, "Hosted investigation: disabled")
        with server(args, "local") as url:
            browser = Path(__file__).with_name("local_workflows.cjs").resolve()
            observed = subprocess.run(["node", str(browser), url, str(args.run / "inputs"), str(args.output)],
                                      cwd=args.run, timeout=600)
        verify_retained_receipts(args)
        observed.check_returncode()
    finally:
        for item in (args.run / "evidence").iterdir():
            if item.is_file():
                shutil.copy2(item, args.output / item.name)
        after = snapshots(args.run / "sources")
        save(args.output / "repositories-after.json", {"unchanged": before == after, "repositories": after})
        if before != after:
            raise RuntimeError("An admitted fixture changed during observation")
        hashes = {str(p.relative_to(args.output)): digest(p) for p in sorted(args.output.rglob("*")) if p.is_file()}
        save(args.output / "seal.json", hashes)


if __name__ == "__main__":
    main()
