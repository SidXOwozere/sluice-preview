# Third-party software and optional tools

## Installed with the application

The private interpreter is CPython 3.14.10 for Apple Silicon from the 20261124 python-build-standalone release. It includes the upstream 3.14 cookie-jar backport for CVE-2026-124249. `notices/python/` contains the upstream licenses, build record and native link inventory. The core uses this interpreter and its standard library. The browser prints the owner report. [CPython 3.14 backport](https://github.com/python/cpython/commit/ac1d49f4fbb33941475c5aa3cb663ab39d64cb73)

The interface uses the original CoreUI for Bootstrap 5.9.0 stylesheet, served locally from `app/p52/owner_experience/static/coreui.min.css`. The HTML pins the official SHA-384 integrity value. The archived npm release supplied the MIT license in `app/vendor/COREUI-LICENSE.txt`. The app keeps its own JavaScript and uses no CoreUI scripts. [CoreUI source](https://github.com/coreui/coreui) · [Pinned npm release](https://www.npmjs.com/package/@coreui/coreui/v/5.9.0)

Mermaid 12.3.0 renders diagrams in the local browser. The release ships the original npm browser bundle. Its SHA-256 is `336df803d87a38b70a01e736e666c8f7601d2ce42f5e47c8fafe5d721074b9a3`. The Mermaid MIT license and the upstream dependency notices are beside it in `app/vendor/`. The notices provide ELK source locations and license choices. `dependency-evidence/` contains the attestation, release commit, exact upstream build lock, package digests and CycloneDX inventory. The inventory labels the 74 identities evidenced in the bundle and the 66 additional locked dependencies, including type declarations. Browser delivery establishes that the asset is present. Diagram-specific code paths and deployed exposure require separate assessment. [Official npm release](https://www.npmjs.com/package/mermaid/v/12.3.0)

## Installed scanner pack

The full build includes Gitleaks 8.30.1 and OSV-Scanner 2.7.1 rebuilt from their published source releases with Go 1.27.4 and updated modules. Native Semgrep CE comes from the pinned 1.187.0 wheel. `scanners/inventory.json` identifies the binary and input pins. The install manifest covers every packaged file. The Semgrep launcher dispatches to the native engine with the packaged local rules. The upstream Semgrep source tree is included with the notices. Third-party rules may have different terms. [Semgrep licensing](https://docs.semgrep.dev/licensing)

The OSV data are dated **2026-11-23 npm**, **2026-11-22 Packagist**, and **2026-11-27 Go and PyPI**. The snapshots remain fixed until the operator supplies a separately verified profile or installs a newer bundle. Attribution and applicable terms vary by record source. [OSV sources and attribution](https://google.github.io/osv.dev/data/)

Repository assessments scan public npm identities from admitted CycloneDX JSON inventories and pnpm v9 locks. The pnpm adapter reconciles extracted versions against the system Ruby YAML reader with RubyGems disabled. An archived `*-pnpm-lock.yaml` has its own upstream build scope. An advisory in that lock needs separate evidence before it can be assigned to the shipped browser bundle.

The `*.artifact-audit.json` files bind the Python runtime and scanner executables to the installed distribution hashes. Add matching entries under `artifacts` in an operator-owned `--osv-config` profile. Each key is the artifact SHA-256. Its value supplies `kind` and the absolute local `path` to the exact installed file. Source inventories alone cannot authorise local paths.

| Artifact kind | Additional inputs | Advisory scope |
|---|---|---|
| `go-binary` | A dated, SHA-256-pinned Go snapshot in `osv-scalibr/Go/all.zip` | OSV reads embedded module versions and the Go standard library from the exact Mach-O file. Development versions and native libraries remain outside version coverage. |
| `pypi-artifact` | The pinned PyPI snapshot, published package name in `package` and release in `version` | Published wheel release for the extracted Semgrep engine. Native OCaml and C/C++ components and host libraries need their own advisory evidence. |
| `git-release` | `upstream` repository URL, `upstream_commit` SHA, absolute `query` path, `query_sha256` and UTC `query_date` | Replay of an operator-retained [OSV exact commit query](https://google.github.io/osv.dev/api/#tag/api/operation/OSV_QueryAffected). The CPython query covers its upstream release. Local patches, linked or embedded native libraries, and runtime control effectiveness need separate evidence. |

Acquire and pin additional public advisory data outside the app. The assessment stages the pinned bytes and runs the scanner offline. The bundled profile supplies npm, Packagist, PyPI and Go snapshots. To verify an installed backport, the operator profile supplies `backports` keyed by advisory ID with the upstream `fixed_commit` and absolute file `path`. The app retains the upstream match and verifies the installed file digest against the release inventory.

## Operator-provided capabilities

These versions describe the qualification host. Keep optional tools in their documented trusted locations, managed by the operator. Verify a tool's distribution, version and local dependencies before enabling it. The installer performs no global installations. An entry-point hash alone covers only that file. Host-linked libraries, interpreter environments, wrappers, plug-ins and the browser need the operator’s ordinary update and vulnerability controls.

| Tool | Reference version | Use |
|---|---|---|
| Git | 2.51.0 | Source provenance and optional repository operations |
| Node.js and npm | 26.3.0 and 11.16.0 | Optional isolated native checks. The selected project must satisfy its engine constraints |
| TypeScript | 6.0.3 | Optional JS/TS structural analysis where an approved compiler library is available |
| PHP CLI and Composer | 8.5.5 and 2.9.7 | PHP structure and Composer lock freshness |
| FFmpeg and FFprobe | 8.0 | Optional constrained media inspection |
| Darwin sandbox-exec | Supplied by macOS | Native and other isolated execution require a successful host policy probe |
| Authenticated Codex CLI | 0.169.0-alpha.11.1 observed in ChatGPT desktop | Optional AI integration requires an operator-configured installation and credentials |

## Override the default offline OSV configuration

1. Obtain the approved `osv-scanner` Darwin ARM64 executable and snapshot files through your operator. Verify their digests against the trusted evidence supplied with them. The reference profile uses binary 2.7.1 and records snapshots dated 2026-11-23 for npm and 2026-11-22 for Packagist. The upstream release and offline guide describe independent acquisition. [OSV-Scanner release](https://github.com/google/osv-scanner/releases/tag/v2.7.1) · [Offline database layout](https://google.github.io/osv-scanner/usage/offline-mode/)
2. Place the data under `offline-db/osv-scalibr/npm/all.zip` and `offline-db/osv-scalibr/Packagist/all.zip`. Copy `osv-profile.example.json` to a private operator-owned location. Replace `executable` and `database` with absolute paths to the executable and `offline-db`. Keep the version, ISO snapshot dates and SHA-256 values aligned with the actual files. A fresh upstream download can differ from these historical snapshots. Record the actual acquisition date, approved release and verified digests for every replacement. Protect this configuration and its inputs from ordinary application writes.
3. Add `--osv-config "/absolute/path/to/osv.json"` to the launch command and assess an admitted `package-lock.json`, `composer.lock` or `uv.lock`. Python locks require the PyPI snapshot under `offline-db/osv-scalibr/PyPI/all.zip` and a `PyPI` pin in the profile. Read the OSV receipt for executable version, snapshot, scanned identities, role and completeness. Missing inputs, a digest mismatch or failed isolation leave those checks unavailable.

OSV-Scanner uses the Apache 2.0 license. OSV publishes data under the terms of the individual upstream sources. The reference npm snapshot contains GitHub, OpenSSF malicious-package, Erlang Ecosystem Foundation and Global Security Database records. The Packagist snapshot contains GitHub, Drupal and OpenSSF records. The operator manages snapshot approval, origin and refresh. The application package supplies the profile separately from those external tools and databases. [Scanner license](https://github.com/google/osv-scanner/blob/v2.7.1/LICENSE) · [OSV sources and attribution](https://google.github.io/osv.dev/data/)
