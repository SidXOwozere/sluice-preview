# Installed-product qualification

The controller exercises the public installer, launcher, localhost HTTP service and dashboard. It creates five disposable Git projects, takes content digests and Git status, supplies local execution permission to three of them, and checks the originals again after restarting the server. The two tiny test suites each contain two assertions and have no external dependencies. The Node package builds one file and has a v3 package lock with zero registry tarballs.

## One-pass check on another Mac

Use a native Apple Silicon macOS account with no access to the development workspace. Copy the issued ZIP and the four controller source files in this folder to that Mac. Obtain the expected archive SHA-256 from the accompanying release record. Use a new directory outside any repository for `--run`. The qualification controller uses Python 3.11+, Git, Node, npm, Chrome, Playwright and the Swift interpreter with PDFKit. These controller tools belong to the observer. The installed app starts its own private Python.

```sh
export QA_PLAYWRIGHT=/absolute/path/to/node_modules/playwright
export QA_CHROME='/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
python3 -B qualify.py prepare --run /private/tmp/assurance-clean-run \
  --workspace /absolute/path/to/reference-workspace \
  --archive /absolute/path/to/release.zip --digest EXPECTED_RELEASE_SHA256
python3 -B qualify.py test --mode independent --run /private/tmp/assurance-clean-run \
  --workspace /absolute/path/to/reference-workspace
```

The installer and both server launches first attempt to read one byte of the reference workspace's AGENTS.md using the same process restrictions that apply to the product. The external-operator mode requires that file to be absent or inaccessible. A developer without access to the author's workspace can supply an absent path. The harness records which outcome it saw. A positive result requires the full browser and isolated-execution checks, the restart, equal before-and-after snapshots, and independent PDF text extraction.

The server receives a new HOME and case directory, a small environment and explicitly listed source paths. Browser actions exercise Owner, Architect, Developer, Engineering and Audit, approve a specific disposable-copy change, run native checks, and print an assessed report. The controller records application receipts and denied actions. Read the `artifact.json` and `evidence/` folders under the chosen run directory. Those folders contain the local account and temporary paths. No step sends a report to another party.

## Development-host checks

Run preparation into a separate new directory for each mode. On the development host, `--mode restricted` applies a macOS profile that denies reading the workspace, the operator's Codex and Agents directories, and Python package installation directories. The external browser controller runs separately. macOS can reject a nested Seatbelt profile in this mode. Read the reported execution outcomes in the case evidence.

`--mode host` exercises the installed release with a fresh HOME and source tree while letting the product apply its own native sandbox to each test run. The launcher probe independently reports whether the development workspace was readable in this mode. Keep these two observations separate in any qualification report.

A developer or owner can run their own clean install and record their experience separately. These automated fixtures measure technical behavior.

## Linux qualification

Use the source launcher on a non-root account in the Linux distribution you want to verify. With the system tools available, run:

```sh
/usr/bin/python3 -I -S -B app/launch.py --doctor
/usr/bin/python3 -I -S -B qualification/linux_isolation.py -v
/usr/bin/python3 -I -S -B -m unittest discover -s qualification/regressions -v
/usr/bin/python3 -I -S -B qualification/regressions/test_local_verification.py --native-sandbox -v
```

The isolation checks exercise read and write denial outside the disposable copy, writable disposable files, host-loopback denial and fail-closed startup. Use the same browser approvals to run pinned Python `unittest` and exact-lock npm verification. Record scanner, test, build and comparison receipts against the fixture commits. When a first-parent file contains a known defect, verify the unchanged tests pass on the assessed revision and fail on a restored copy.

Use system CPython 3.11 or newer, Git and Bubblewrap with unprivileged user namespaces. Add `--trust-tests /absolute/path/to/checkout` alongside `--allow-source` to offer supported native checks. The Linux package supplies the scanners and pinned offline snapshots. A source-only installation can use operator-provisioned scanners in `/usr/bin` and an approved `--osv-config` profile. Node and npm come from the host. On Debian, `node-typescript` can supply the JavaScript and TypeScript parser.

The verified Linux profile is Debian 13 ARM64 with Bubblewrap 0.12.0, CPython 3.13.5, Node 20.19.2 and npm 9.2.0. Scans used Semgrep CE 1.187.0, Gitleaks 8.30.1 and OSV-Scanner 2.7.1 with the approved dated offline snapshots. The Linux source launcher uses operator-provisioned tools. Its HTTP fixture relay, hosted Codex integration, and wheelhouse-backed tox and package checks are outside this qualification. Each other Linux distribution and architecture, WSL 2 and native Windows needs its own evidence.

## Source layout

- `app/` is the shipped application, including the offline rules and dashboard.
- `release/` contains the launcher, guides and third-party notices.
- `tools/` stages scanner inputs, verifies the build pins, and packages the installer.
- `qualification/` contains synthetic fixtures and test controllers. A custodian can also run legacy replay checks against its archived source and evidence.

## Rebuild the full package

Use Apple Silicon macOS, Python 3.11 or later, and the system tar utility with zstd support. Keep the binary inputs outside version control. The staging tool checks the digests before adding them to the pack.

| Directory | Required input |
|---|---|
| Scanner inputs | The Semgrep CE 1.187.0 Apple Silicon wheel and `semgrep-oss-v1.187.0-source.tar.gz`, the rebuilt `gitleaks` and its original 8.30.1 archive for the licence, `osv-license.txt`, and the pinned `pypi-all.zip` and `go-all.zip` |
| OSV inputs | The rebuilt Darwin ARM64 `osv-scanner` and `db/osv-scalibr/{npm,Packagist}/all.zip` |
| Interpreter inputs | The CPython 3.14.10 Apple Silicon install-only and full build archives from python-build-standalone release 20261124, plus the exact upstream `Lib/http/cookiejar.py` backport |

```sh
python3 -I -S -B tools/stage_scanners.py \
  --inputs /absolute/path/to/scanner-inputs \
  --osv-root /absolute/path/to/osv-inputs \
  --output /absolute/new/scanner-pack

python3 -I -S -B tools/build_release.py \
  --runtime /absolute/path/to/install-only-stripped.tar.gz \
  --full /absolute/path/to/full-build.tar.zst \
  --cookiejar-backport /absolute/path/to/cookiejar-fixed.py \
  --scanner-pack /absolute/new/scanner-pack \
  --scanner-pack-sha256 52fe8eb2cb2f79b5accea56103b285d6d46f61ebfba4406b0ce93bd07b1fd332 \
  --output /absolute/new/Sluice-macOS-arm64-alpha4-candidate.zip
```

Historical releases can be rebuilt from their original source and input pins. Refreshing a scanner snapshot changes the pack digest and calls for a fresh qualification. [Upstream runtime release](https://github.com/astral-sh/python-build-standalone/releases/tag/20261124) · [Scanner inventory](../release/THIRD-PARTY.md)

### Build the Debian and WSL 2 bundles

Select `linux-arm64` or `linux-amd64`. Use the Linux artifacts with the digests pinned in [the scanner staging tool](../tools/stage_scanners.py). Supply the matching Semgrep manylinux 2.34 wheel, Gitleaks release archive, and OSV executable named `osv-scanner`. Use the same verified Semgrep source archive, OSV licence and snapshot bytes as the macOS pack.

```sh
python3 -I -S -B tools/stage_scanners.py \
  --target linux-amd64 --inputs /absolute/path/to/linux-inputs \
  --osv-root /absolute/path/to/linux-inputs \
  --snapshot-root /absolute/path/to/verified/db \
  --output /absolute/new/scanner-pack

python3 -I -S -B tools/build_release.py \
  --target linux-amd64 --scanner-pack /absolute/new/scanner-pack \
  --scanner-pack-sha256 APPROVED_PACK_SHA256 \
  --output /absolute/new/Sluice-linux-amd64.zip
```

The Linux ZIP uses system Python and packages the Linux scanners and their native libraries. Its profile explicitly pins the offline database bytes. Test the installed launcher on the matching architecture. On WSL 2 it should show the dashboard preview and keep executable checks blocked.

## Frontend maintenance

The browser loads native JavaScript modules directly from the local server. The entry point is `app/p52/owner_experience/static/app.js`. In the adjacent `ui/` directory, `workspace.js` coordinates navigation, the current case and approved actions. `api.js` owns the local session request headers. View modules render case data using shared controls from `dom.js`. Feature modules handle diagrams, verification, dependencies, investigation, queued work and commit history.

Keep work permissions and evidence validation in the Python service. When adding a browser module, include its path in `STATIC_ASSETS` in `app/p52/owner_experience/transport/server.py`.

Keep customer data, credentials, scanner snapshots, saved cases, local archives and generated installers out of Git.
