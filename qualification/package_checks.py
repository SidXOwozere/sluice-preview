"""Observe a default private installation and verify the reviewed workspace pins."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from zipfile import ZipFile


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def files(root):
    return {p.relative_to(root).as_posix(): sha(p) for p in sorted(root.rglob("*"))
            if p.is_file() and not {"__pycache__", ".DS_Store"}.intersection(p.parts)}


def run(argv, cwd, env, expected=0):
    p = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=90)
    if p.returncode != expected:
        raise ValueError(f"{argv[0]} returned {p.returncode}: {p.stderr[-400:]}")
    return (p.stdout + p.stderr).strip()


PROBE = """
import _decimal, compression.zstd, json, platform, pyexpat, sqlite3, ssl, sys, zlib
print(json.dumps(dict(python=platform.python_version(), architecture=platform.machine(),
    macos=platform.mac_ver()[0], executable=sys.executable, paths=sys.path,
    isolated=sys.flags.isolated, no_site=sys.flags.no_site, no_user_site=sys.flags.no_user_site,
    native_versions=dict(openssl=ssl.OPENSSL_VERSION, sqlite=sqlite3.sqlite_version,
        expat=pyexpat.EXPAT_VERSION, zlib=zlib.ZLIB_RUNTIME_VERSION,
        libmpdec=_decimal.__libmpdec_version__,zstd=compression.zstd.zstd_version))))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("expected_sha256")
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    archive = args.archive.resolve(strict=True)
    assert sha(archive) == args.expected_sha256
    alpha = Path(__file__).resolve().parents[1]
    workspace = alpha.parent
    baseline = json.loads((workspace / "commercial-alpha-review/evidence/inventory.json").read_bytes())
    old = workspace / "engineering-integration/product"
    baseline_files = files(old)
    assert baseline_files == baseline["files"]
    assert all(sha(workspace / path) == pin for path, pin in baseline["imported_files_sha256"].items())
    assert sha(old.parent / "engineering-handoff.zip") == baseline["archive"]["sha256"]
    prod_files = files(alpha / "app")
    overlap = set(baseline_files) & set(prod_files)
    first_party = {k for k in prod_files if not k.startswith("vendor/")}
    with tempfile.TemporaryDirectory(prefix="aa-private-install-") as temp:
        work = Path(temp).resolve()
        user = work / "Neutral developer"
        user.mkdir()
        env = dict(HOME=str(user), PATH="/usr/bin:/bin", TMPDIR=str(work))
        with ZipFile(archive) as outer:
            outer.extractall(work)
        extracted = work / "Architecture-Assurance"
        installer = ["/bin/sh", "Architecture-Assurance/install.sh"]
        result = run(installer, work, env)
        prefix = user / "Applications/Sluice"
        launcher = prefix / "bin/sluice"
        if not launcher.is_file():
            prefix = user / "Applications/Architecture Assurance Alpha"
            launcher = prefix / "bin/architecture-assurance"
        assert prefix.is_dir() and "Sluice installed in" in result
        doctor = run([launcher, "--doctor"], work, env)
        assert "Hosted investigation: disabled" in doctor
        runtime = prefix / "runtime/bin/python3.14"
        observed = json.loads(run([runtime, "-I", "-S", "-B", "-c", PROBE], work, env))
        assert all(Path(p).is_relative_to(prefix) for p in observed["paths"])
        assert not any(prefix.rglob("site-packages")) and not any(prefix.rglob("libpython*.dylib"))
        linked = run(["/usr/bin/otool", "-L", runtime], work, env).splitlines()[1:]
        assert all(line.strip().startswith(("/usr/lib/", "/System/Library/")) for line in linked)
        assert prod_files == files(prefix / "app")
        manifest = sha(prefix / "MANIFEST.sha256")
        refused = run(installer, work, env, 2)
        assert "already exists" in refused and sha(prefix / "MANIFEST.sha256") == manifest
        # Flip one byte of the disposable archive to check the manifest gate.
        payload = extracted / "application.tar.gz"
        with payload.open("r+b") as f:
            data = f.read(1)
            f.seek(0)
            f.write(bytes([data[0] ^ 1]))
        tamper_target = work / "tamper-test"
        tamper = run([*installer, "--prefix", tamper_target], work, env, 2)
        assert "payload differs" in tamper and not tamper_target.exists()
        result = dict(archive_sha256=sha(archive), default_install=result, doctor=doctor.splitlines(),
            existing_install_check=refused, altered_disposable_payload_check=tamper,
            private_runtime=observed, installed_manifest_sha256=manifest, python_linkage=linked,
            runtime_python_packages_installed=0, installed_app_matches_build_tree=True,
            original_product=dict(verified_files=len(baseline_files), tree_sha256=baseline["tree_sha256"],
                imported_files_rechecked=len(baseline["imported_files_sha256"]),
                handoff_sha256=baseline["archive"]["sha256"]),
            app_inventory=dict(files=len(prod_files), first_party_files=len(first_party),
                vendor_files=len(prod_files)-len(first_party), common_overlay_paths=len(overlap),
                identical_at_same_overlay_path=sum(prod_files[k] == baseline_files[k] for k in overlap),
                changed_at_same_overlay_path=sorted(k for k in overlap if prod_files[k]!=baseline_files[k]),
                overlay_paths_omitted=sorted(set(baseline_files)-set(prod_files)),
                other_app_paths=sorted(set(prod_files)-overlap)))
    args.report.write_text(json.dumps(result,indent=2)+"\n")


if __name__ == "__main__":
    main()
