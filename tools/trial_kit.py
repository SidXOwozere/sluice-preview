"""Assemble the owner-delivered private kit from an already qualified release."""
import argparse
import hashlib
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
CONTROLLER = ["README.md", "fixtures.py", "qualify.py", "browser.cjs", "pdftext.swift"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=Path)
    parser.add_argument("sha256")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    data = args.release.read_bytes()
    assert hashlib.sha256(data).hexdigest() == args.sha256
    with ZipFile(args.release) as release:
        guide = release.read("Architecture-Assurance/GUIDE.md")
    files = {args.release.name: data, "GUIDE.md": guide,
             "EXPECTED-SHA256.txt": f"{args.sha256}  {args.release.name}\n".encode(),
             "START-HERE.md": (ROOT / "qualification/SECOND-DEVELOPER.md").read_bytes()}
    for name in CONTROLLER:
        files["qualification/" + name] = (ROOT / "qualification" / name).read_bytes()
    prefix = "Architecture-Assurance-Private-Trial/"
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
