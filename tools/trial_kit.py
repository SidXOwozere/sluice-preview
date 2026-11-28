"""Assemble a private trial kit from a pinned installer."""
import argparse
import hashlib
from pathlib import Path
import tarfile
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
CONTROLLER = ["README.md", "fixtures.py", "qualify.py", "browser.cjs", "pdftext.swift"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=Path)
    parser.add_argument("sha256")
    parser.add_argument("output", type=Path)
    parser.add_argument("--wsl-preview", action="store_true", help="Include the Windows dashboard preview walkthrough.")
    args = parser.parse_args()
    data = args.release.read_bytes()
    if hashlib.sha256(data).hexdigest() != args.sha256:
        parser.error("The installer differs from the supplied digest.")
    with ZipFile(args.release) as release:
        guide = release.read("Architecture-Assurance/GUIDE.md")
        if args.wsl_preview:
            with release.open("Architecture-Assurance/application.tar.gz") as payload, \
                    tarfile.open(fileobj=payload, mode="r|gz") as tar:
                platform = next((tar.extractfile(member).read() for member in tar if member.name=="PLATFORM"), None)
            if platform not in (b"Linux aarch64\n", b"Linux x86_64\n"):
                parser.error("Use a matching Linux installer for the WSL preview.")
    start = ROOT / "qualification" / ("WINDOWS-TRIAL.md" if args.wsl_preview else "SECOND-DEVELOPER.md")
    files = {args.release.name: data, "GUIDE.md": guide,
             "EXPECTED-SHA256.txt": f"{args.sha256}  {args.release.name}\n".encode(),
             "START-HERE.md": start.read_text().replace("@INSTALLER@", args.release.name).encode()}
    for name in ["fixtures.py"] if args.wsl_preview else CONTROLLER:
        files["qualification/" + name] = (ROOT / "qualification" / name).read_bytes()
    prefix = "Sluice-Windows-Trial/" if args.wsl_preview else "Architecture-Assurance-Private-Trial/"
    with ZipFile(args.output, "x") as kit:
        for name, body in sorted(files.items()):
            info = ZipInfo(prefix + name)
            info.external_attr = 0o100644 << 16
            info.compress_type = ZIP_STORED if name == args.release.name else ZIP_DEFLATED
            kit.writestr(info, body)
    with ZipFile(args.output) as kit:
        assert kit.testzip() is None and set(kit.namelist()) == {prefix + name for name in files}
        assert kit.read(prefix + args.release.name) == data
    print(hashlib.sha256(args.output.read_bytes()).hexdigest(), args.output.name, sep="  ")


if __name__ == "__main__":
    main()
