# <img src="docs/sluice-header.svg" width="208" height="68" alt="Sluice">

Sluice helps engineering teams decide whether software fits a business need. It checks a specific Git commit, shows what passed and where evidence is missing, and records the results of approved tests and fixes. For new projects, it turns the request into an architecture plan with acceptance checks.

## Install and run

**Apple Silicon macOS** is the qualified platform for the private alpha. If you have access to the private release, download the `v0.1.0-alpha.4` ZIP and its checksum into the same folder, then run:

```sh
shasum -a 256 -c Sluice-0.1.0-alpha.4-macOS-arm64.zip.sha256 &&
  unzip Sluice-0.1.0-alpha.4-macOS-arm64.zip &&
  /bin/sh Architecture-Assurance/install.sh
```

From the root of the Git checkout you want to assess:

```sh
"$HOME/Applications/Architecture Assurance Alpha/bin/architecture-assurance" --allow-source "$(pwd -P)"
```

Open [the local dashboard](http://127.0.0.1:8157). [Installation and troubleshooting guide](release/GUIDE.md)

### Linux preview

Use a non-root account with system Python 3.11 or newer and Git. Run from the Sluice source checkout. Keep the target checkout and case store in separate directories.

```sh
/usr/bin/python3 -I -S -B app/launch.py --doctor
/usr/bin/python3 -I -S -B app/launch.py --allow-source /absolute/path/to/checkout
```

The qualified Debian profile uses Bubblewrap and operator-provisioned scanners. See the [Linux tool and isolation requirements](qualification/README.md#linux-qualification) before enabling executable checks.

### Windows preview

Run the Linux commands above in Debian under WSL 2. Keep the source and case store inside Debian, then open [the dashboard](http://localhost:8157) from your Windows browser. This preview covers intake and architecture review. Executable scans, native tests and hosted AI are unavailable. [Microsoft WSL networking](https://learn.microsoft.com/en-us/windows/wsl/networking)

## Tools and assurance

| When | Tools |
| --- | --- |
| Included in the macOS installer | CPython 3.14.10, Semgrep CE for source checks, Gitleaks for secret detection, OSV-Scanner with dated offline advisory snapshots, and Mermaid for diagrams. |
| Approved native checks | Sluice runs the project's supported tests and builds in disposable copies. Node and npm come from the host. Supported tox checks need a matching Python runtime and an approved offline wheelhouse. |
| Optional AI review | Hosted AI starts off. When enabled, Codex uses the bundled, pinned [Neuromancer skills](app/p52/owner_experience/neuromancer/SOURCE.md) to guide architecture reviews, implementation proposals and independent challenge. |

Assurance gates use measured results and recorded human approvals. Sluice records scanner coverage, test outcomes, and before-and-after evidence against the assessed commit. [Tool versions and licences](release/THIRD-PARTY.md)

## Make your first decision

1. Choose the project, enter your objective, and click **Save request and review**. **Owner** shows the recommendation, what was checked and what still needs evidence.
2. In **Architect**, review the requirements, diagram and trade-offs. **Amend scope** if the findings change the plan. **Review and sign off** to release Developer work.
3. In **Developer**, open the next task to see its scope, acceptance criteria and available action. On a qualified host, supported checks require `--trust-tests` for that same checkout and approval in the dashboard. **Engineering** and **Audit** retain the evidence.

Use **Run fresh assessment** after a new commit when you need evidence for that revision. The local approval and evidence records stay tied to the assessed revision. [Operator guide](release/GUIDE.md)

## Maintainer references

- [Build the macOS package](qualification/README.md#rebuild-the-full-package)
- [Run installation and browser qualification](qualification/README.md)
- [Maintain the dashboard modules](qualification/README.md#frontend-maintenance)
- [Review bundled scanner versions and licences](release/THIRD-PARTY.md) and [pinned Neuromancer skills](app/p52/owner_experience/neuromancer/SOURCE.md)
