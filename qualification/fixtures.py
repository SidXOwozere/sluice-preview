"""Create small, network-free Git repositories owned by the qualification harness."""
import hashlib
import json
import os
from pathlib import Path
import subprocess


def git(root, *args):
    env = dict(PATH="/usr/bin:/bin", HOME=str(root.parent),
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
               GIT_OPTIONAL_LOCKS="0", GIT_AUTHOR_DATE="2025-01-07T12:00:00Z",
               GIT_COMMITTER_DATE="2025-01-07T12:00:00Z")
    return subprocess.check_output(["/usr/bin/git", "-c", "user.name=Fixture",
                                    "-c", "user.email=fixture@example.invalid",
                                    "-c", "commit.gpgsign=false", *args],
                                   cwd=root, env=env, text=True).strip()


def put(root, name, content):
    target = root / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)


def package(root, incompatible=False, advisory_fixture=False):
    manifest = dict(name="pond-counter", version="1.0.0", private=True,
                    files=["dist"], main="dist/count.cjs",
                    scripts=dict(test="node --test", lint="node --check count.cjs",
                                 build="node build.cjs"))
    if incompatible:
        manifest["engines"] = {"node": "1.0.0"}
    entry = {k: v for k, v in manifest.items() if k in {"name", "version", "engines"}}
    lock = dict(name=manifest["name"], version="1.0.0", lockfileVersion=3,
                requires=True, packages={"": entry})
    if advisory_fixture:
        manifest["dependencies"] = {"is-number": "7.0.0"}
        entry["dependencies"] = manifest["dependencies"]
        lock["packages"]["node_modules/is-number"] = {
            "version": "7.0.0", "resolved": "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz",
            "integrity": "sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng=="}
    put(root, "package.json", json.dumps(manifest, indent=2) + "\n")
    put(root, "package-lock.json", json.dumps(lock, indent=2) + "\n")
    put(root, "README.md", "# Pond counter\n\nReports the number of occupied ponds.\n")
    put(root, "count.cjs", "exports.occupied = values => values.filter(Boolean).length;\n")
    put(root, "build.cjs",
        "const fs = require('node:fs');\nfs.mkdirSync('dist', {recursive: true});\n"
        "fs.copyFileSync('count.cjs', 'dist/count.cjs');\n")
    put(root, "tests/count.test.cjs",
        "const test = require('node:test');\nconst assert = require('node:assert/strict');\n"
        "const { occupied } = require('../count.cjs');\n"
        "test('counts occupied ponds', () => assert.equal(occupied([true, false, true]), 2));\n"
        "test('accepts empty lists', () => assert.equal(occupied([]), 0));\n")


def docs(root):
    put(root, "README.md", "# Tide labels\n\nLabels used by a harbour display.\n")
    put(root, "labels.py", "def label(is_high):\n    return 'High' if is_high else 'Low'\n")
    put(root, "tests/test_labels.py", "import unittest\nfrom labels import label\n\n"
        "class LabelsTest(unittest.TestCase):\n"
        "    def test_high(self):\n        self.assertEqual(label(True), 'High')\n\n"
        "    def test_low(self):\n        self.assertEqual(label(False), 'Low')\n")


def create(base):
    base.mkdir(mode=0o700)
    for name in ("pond-counter", "older-engine", "readonly-counter", "tide-labels", "untrusted-labels"):
        root = base / name
        root.mkdir()
        if name in ("pond-counter", "older-engine", "readonly-counter"):
            package(root, incompatible=name == "older-engine", advisory_fixture=name == "readonly-counter")
        else:
            docs(root)
        git(root, "init", "-q", "--template=")
        git(root, "add", "--", ".")
        git(root, "commit", "-qm", "Baseline")


def create_wsl(root):
    root.mkdir(mode=0o700)
    package(root, advisory_fixture=True)
    docs(root)
    put(root, "README.md",
        "# Pond display\n\nLocal tide labels and occupied pond counts.\n\n"
        "```python\nfrom labels import label\nprint(label(True))\n# High\n"
        "print(label(False))\n# Low\n```\n")
    git(root, "init", "-q", "--template=")
    git(root, "add", "--", ".")
    git(root, "commit", "-qm", "WSL trial baseline")


def snapshots(base):
    out = {}
    for root in sorted(base.iterdir()):
        files = {}
        for top, dirs, names in os.walk(root):
            dirs[:] = [d for d in dirs if d != ".git"]
            for name in names:
                p = Path(top) / name
                files[str(p.relative_to(root))] = hashlib.sha256(p.read_bytes()).hexdigest()
        out[root.name] = dict(commit=git(root, "rev-parse", "HEAD"), files=files,
                              status=git(root, "status", "--porcelain=v1", "--untracked-files=all"))
    return out


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Create offline qualification repositories in a new directory.")
    parser.add_argument("destination", type=Path)
    parser.add_argument("--wsl", action="store_true", help="Create one repository that exercises all three scanners and the README task.")
    args = parser.parse_args()
    target = args.destination.resolve()
    if target.exists() or not target.parent.is_dir():
        parser.error("Choose a new directory under an existing parent.")
    (create_wsl if args.wsl else create)(target)
    print(target)
