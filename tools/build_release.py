"""Build a Sluice installer from production source and verified toolchain inputs."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tempfile
from zipfile import ZipFile, ZipInfo, ZIP_STORED, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
RUNTIME_SHA = "81fca81fcc8a715288fd12286b66bbdaaf4a0db6818bc91826ddbcffae2ac2cf"
FULL_SHA = "78d8599bafd4d505618dfe170f86d2acf4e0f3619de6280e9112ca0d7f705733"
QUALIFIED_ALPHA1_SHA = "a6859b69d197d1b173f00fe4cc55f8edbedfea38e1e4f475b2ede941a6e45c4f"
SOURCE = "https://github.com/astral-sh/python-build-standalone/releases/tag/20261124"
STANDARD_LIB = "python/lib/python3.14/"
OMIT = {"site-packages", "ensurepip", "idlelib", "tkinter", "turtledemo", "venv", "config-3.14-darwin", "__pycache__", "test"}
COOKIEJAR = "runtime/lib/python3.14/http/cookiejar.py"
COOKIEJAR_BASE_SHA = "5d69036a10084b82609d0b03950edb3b1f6f4237f576905386e9f44542a02a50"
COOKIEJAR_FIXED_SHA = "2b82ea24d49f29f750228e29e8f7f1658305da3c50c4cc77b0a3398255be93de"
COOKIEJAR_BACKPORT = "https://github.com/python/cpython/commit/ac1d49f4fbb33941475c5aa3cb663ab39d64cb73"
TARGETS = {"macos-arm64": "Darwin arm64", "linux-arm64": "Linux aarch64", "linux-amd64": "Linux x86_64"}

def sha(data):
    return hashlib.sha256(data).hexdigest()

def verify(path, pin):
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != pin:
            raise ValueError(f"Input digest differs: {path}")

def runtime_files(runtime, full, cookiejar_backport):
    verify(runtime, RUNTIME_SHA)
    verify(full, FULL_SHA)
    verify(cookiejar_backport, COOKIEJAR_FIXED_SHA)
    members = {}
    with tarfile.open(runtime, "r:gz") as archive:
        for m in archive:
            if not m.isfile():
                continue
            n = m.name
            if n.startswith(STANDARD_LIB):
                parts = PurePosixPath(n[len(STANDARD_LIB):]).parts
                if any(p in OMIT for p in parts) or parts[-1].startswith(("_tkinter.", "_test")) or n.endswith((".pyc",".a",".o")):
                    continue
            elif n != "python/bin/python3.14":
                continue
            members["runtime/"+n.removeprefix("python/")] = (archive.extractfile(m).read(), 0o755 if m.mode & 0o111 else 0o644)
    if sha(members[COOKIEJAR][0]) != COOKIEJAR_BASE_SHA:
        raise ValueError("The CPython cookiejar backport needs the exact verified upstream file.")
    members[COOKIEJAR] = (cookiejar_backport.read_bytes(), 0o644)
    # Python's full distribution publishes the build/link metadata and upstream notices.
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["/usr/bin/tar","-xf",str(full.resolve()),"-C",tmp,"python/PYTHON.json","python/licenses"], check=True)
        base = Path(tmp)/"python"
        for note in sorted((base/"licenses").iterdir()):
            if not note.is_file() or note.is_symlink():
                raise ValueError("Unexpected upstream license member")
            members["notices/python/"+note.name] = (note.read_bytes(),0o644)
        metadata=json.loads((base/"PYTHON.json").read_bytes())
        record={k:metadata[k] for k in ("python_version","target_triple","licenses","apple_sdk_platform","apple_sdk_version","apple_sdk_deployment_target")}
        record.update(upstream=SOURCE,install_only_stripped_sha256=RUNTIME_SHA,full_build_sha256=FULL_SHA,
                      profile="Standalone interpreter and standard library. The separate embedding libpython, pip, installed Python packages, Tk, venv, C headers and build tools are omitted.",
                      file_count=sum(n.startswith("runtime/") for n in members))
        record["backports"] = [{"advisory": "CVE-2026-124249", "path": COOKIEJAR, "source": COOKIEJAR_BACKPORT,
                                "base_sha256": COOKIEJAR_BASE_SHA, "sha256": COOKIEJAR_FIXED_SHA}]
        extensions = metadata["build_info"]["extensions"]
        record["native_links"] = {
            name: [variant.get("links", []) for variant in variants]
            for name, variants in extensions.items() if any(variant.get("links") for variant in variants)
        }
        members["notices/python/BUILD.json"]=(json.dumps(record,indent=2).encode()+b"\n",0o644)
    return members

def prior_runtime_files(archive):
    """Reuse only the private interpreter and its notices from the verified first release."""
    verify(archive, QUALIFIED_ALPHA1_SHA)
    with ZipFile(archive) as outer:
        payload = io.BytesIO(outer.read("Architecture-Assurance/application.tar.gz"))
    with tarfile.open(fileobj=payload, mode="r:gz") as inner:
        return {m.name: (inner.extractfile(m).read(), m.mode)
                for m in inner if m.isfile() and m.name.startswith(("runtime/", "notices/python/"))}

def scan_pack_files(directory, pin):
    manifest = directory/'PACK.json'
    verify(manifest,pin)
    expected = json.loads(manifest.read_bytes())
    files = {}
    for path in sorted(directory.rglob('*')):
        if path.is_symlink():
            raise ValueError('Linked scanner bundle member.')
        if not path.is_file() or path==manifest:
            continue
        name = path.relative_to(directory).as_posix()
        record = expected.get(name)
        body = path.read_bytes()
        if not record or sha(body)!=record['sha256']:
            raise ValueError(f'Unverified scanner bundle member: {name}')
        files['scanners/'+name] = (body,0o755 if record['executable'] else 0o644)
    if len(files)!=len(expected):
        raise ValueError('The scanner bundle is incomplete.')
    files['scanners/PACK.json'] = (manifest.read_bytes(),0o644)
    return files


def build(runtime, full, out, runtime_release=None, scanner_pack=None, scanner_pin=None, cookiejar_backport=None,
          *, target="macos-arm64"):
    linux = target.startswith("linux-")
    files = {} if linux else prior_runtime_files(runtime_release) if runtime_release else runtime_files(runtime, full, cookiejar_backport)
    if scanner_pack:
        pack = scan_pack_files(scanner_pack,scanner_pin)
        declared = json.loads(pack["scanners/inventory.json"][0]).get("target", "macos-arm64")
        if declared != target:
            raise ValueError(f"The scanner pack targets {declared}. The installer targets {target}.")
        files.update(pack)
    files["PLATFORM"] = ((TARGETS[target]+"\n").encode(),0o644)
    # Only approved source/resources under app and the public operator docs in release enter the payload.
    for src,dest in ((ROOT/"app","app/"),(ROOT/"release","")):
        for f in sorted(src.rglob("*")):
            if f.is_symlink():
                raise ValueError(f"Linked release input: {f}")
            rel=f.relative_to(src)
            if (not f.is_file() or "__pycache__" in rel.parts or f.name==".DS_Store"
                    or linux and rel.as_posix()=="Start Sluice.command"):
                continue
            if any(part.startswith(".") or part in ("tests","verification","cases","qualification","node_modules") for part in rel.parts) or f.suffix in (".pyc",".log"):
                raise ValueError(f"Unexpected production member: {f}")
            executable = rel.as_posix() in {"bin/sluice", "bin/architecture-assurance", "Start Sluice.command"}
            files[dest+rel.as_posix()] = (f.read_bytes(), 0o755 if executable else 0o644)
    if "app/vendor/mermaid.min.js" not in files:
        raise ValueError("Mermaid and its notices must be staged")
    for name, (data, _) in list(files.items()):
        if name.startswith("dependency-evidence/") and name.endswith(".artifact-audit.json"):
            artifact = json.loads(data)
            path = artifact.get("installed_path")
            if linux and path and path.startswith(("runtime/", "scanners/")):
                # The retained macOS artifact audits are not receipts for the Linux binaries.
                del files[name]
            elif path and (path in files or path.startswith("runtime/") or scanner_pack):
                if path not in files or sha(files[path][0]) != artifact["sha256"]:
                    raise ValueError(f"Packaged artifact differs from its advisory inventory: {path}")
    manifest="".join(f"{sha(data)}  {name}\n" for name,(data,_) in sorted(files.items()))
    files["MANIFEST.sha256"]=(manifest.encode(),0o644)
    with tempfile.TemporaryDirectory() as tmp:
        payload = Path(tmp)/"application.tar.gz"
        with payload.open("wb") as dest, gzip.GzipFile(filename="",mode="wb",fileobj=dest,mtime=0) as compressed, tarfile.open(fileobj=compressed,mode="w|",format=tarfile.PAX_FORMAT) as tar:
            for name,(data,mode) in sorted(files.items()):
                info=tarfile.TarInfo(name)
                info.size=len(data)
                info.mode=mode
                tar.addfile(info,io.BytesIO(data))
        data=payload.read_bytes()
        prefix = "$HOME/.local/opt/Sluice" if linux else "$HOME/Applications/Sluice"
        installer=(ROOT/"tools/install.sh.in").read_text().replace("@PAYLOAD_SHA256@",sha(data)) \
            .replace("@PLATFORM@",TARGETS[target]).replace("@DEFAULT_PREFIX@",prefix).encode()
        out.parent.mkdir(parents=True,exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=out.parent,delete=False) as f:
            temp=Path(f.name)
        try:
            with ZipFile(temp,"w") as archive:
                for name,body,mode in (("install.sh",installer,0o755),("GUIDE.md",files["GUIDE.md"][0],0o644),("application.tar.gz",data,0o644)):
                    info=ZipInfo("Architecture-Assurance/"+name)
                    info.external_attr=(0o100000|mode)<<16
                    info.compress_type=ZIP_STORED if name.endswith(".gz") else ZIP_DEFLATED
                    archive.writestr(info,body)
            with ZipFile(temp) as archive:
                if archive.testzip() is not None:
                    raise ValueError("Release ZIP integrity check failed")
            os.replace(temp,out)
            out.chmod(0o644)
        finally:
            temp.unlink(missing_ok=True)
    stats=dict(zip=out.name,target=target,sha256=sha(out.read_bytes()),bytes=out.stat().st_size,payload_sha256=sha(data),
               installed_bytes=sum(len(v[0]) for v in files.values()),members=len(files),
               runtime_members=sum(n.startswith("runtime/") for n in files),app_members=sum(n.startswith("app/") for n in files))
    print(json.dumps(stats,indent=2))

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime",type=Path)
    parser.add_argument("--full",type=Path)
    parser.add_argument("--cookiejar-backport", type=Path, help="Exact upstream 3.14 backport file, pinned by its SHA-256.")
    parser.add_argument("--runtime-release",type=Path,help="Use the exact pinned alpha.1 ZIP as the offline CPython source.")
    parser.add_argument("--output",required=True,type=Path)
    parser.add_argument("--scanner-pack",type=Path,help="Staged standalone scanners and snapshots.")
    parser.add_argument("--scanner-pack-sha256",help="SHA-256 of the approved scanner PACK.json.")
    parser.add_argument("--target",choices=TARGETS,default="macos-arm64")
    args=parser.parse_args()
    if args.target=="macos-arm64":
        if args.runtime_release and (args.runtime or args.full or args.cookiejar_backport):
            parser.error("Choose the qualified ZIP or the two upstream interpreter archives.")
        if not args.runtime_release and not (args.runtime and args.full and args.cookiejar_backport):
            parser.error("Supply --runtime, --full and --cookiejar-backport, or --runtime-release for historical rebuilds.")
    elif args.runtime_release or args.runtime or args.full or args.cookiejar_backport or not args.scanner_pack:
        parser.error("Linux builds need a matching scanner pack and use the system Python at runtime.")
    if bool(args.scanner_pack)!=bool(args.scanner_pack_sha256):
        parser.error("Provide both the scanner pack and its approved manifest digest.")
    build(args.runtime,args.full,args.output,args.runtime_release,args.scanner_pack,args.scanner_pack_sha256,
          args.cookiejar_backport,target=args.target)

