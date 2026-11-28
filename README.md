# <img src="docs/sluice-header.svg" width="208" height="68" alt="Sluice">

Sluice helps engineering teams decide whether software fits a business need. It checks a specific Git commit, shows what passed and where evidence is missing, and records the results of approved tests and fixes. For new projects, it turns the request into an architecture plan with acceptance checks.

## Install and run

**Apple Silicon macOS** is the qualified platform for the private alpha. Download the supplied installer ZIP and checksum into the same folder, verify the ZIP, then run the extracted installer:

```sh
/bin/sh Architecture-Assurance/install.sh
```

Open **Applications → Sluice → Start Sluice.command**, then choose a local Git checkout. You can also open setup from Terminal:

```sh
"$HOME/Applications/Sluice/bin/sluice" --setup
```

Open [the local dashboard](http://127.0.0.1:8157). [Installation and troubleshooting guide](release/GUIDE.md)

### Linux preview

Use a non-root account with system Python 3.11 or newer and Git. A matching Debian bundle includes the same three scanner types and offline snapshots. Install the matching ZIP using the [installation guide](release/GUIDE.md), or run these commands from the Sluice source checkout for an operator-provisioned setup. Keep the target checkout and case store in separate directories.

```sh
/usr/bin/python3 -I -S -B app/launch.py --doctor
/usr/bin/python3 -I -S -B app/launch.py --allow-source /absolute/path/to/checkout
```

The qualified Debian profile requires Bubblewrap for executable checks. See the [Linux tool and isolation requirements](qualification/README.md#linux-qualification) before enabling them.

### Windows preview

Use the matching Debian bundle inside WSL 2. The default launch covers the dashboard and static assessment. The supervised execution candidate checks Bubblewrap before offering scans or any approved local tests. Full Windows support is pending a real Windows run. [Windows walkthrough](qualification/WINDOWS-TRIAL.md)

### Edit and run the Windows trial source

Install the [matching Debian bundle](https://github.com/SidXOwozere/sluice-preview/releases/tag/v0.1.0-alpha.4-wsl2-trial.1) once to supply the pinned scanners and offline databases. The Linux source launcher reuses those assets from the default install folder. Keep the trial and target checkout inside Debian.

```sh
git clone --branch wsl2-trial https://github.com/SidXOwozere/sluice-preview.git
cd sluice-preview
/usr/bin/python3 -I -S -B app/launch.py --setup
```

For the execution acceptance run, add `--wsl-trial --codex-cli /absolute/linux/path/to/codex` to the launch command and follow the [verification steps](qualification/WINDOWS-TRIAL.md). Edit the checkout directly. To contribute a change, fork the repository, push your change to your fork and open a pull request against `wsl2-trial`.

## Tools and assurance

| When | Tools |
| --- | --- |
| Included in the installers | Semgrep CE for source checks, Gitleaks for secret detection, OSV-Scanner with dated offline advisory snapshots, and Mermaid for diagrams. The Mac installer also includes CPython 3.14.10. Linux and WSL use system Python. |
| Approved native checks | Sluice runs the project's supported tests and builds in disposable copies. Node and npm come from the host. Supported tox checks need a matching Python runtime and an approved offline wheelhouse. |
| Optional AI review | Hosted AI starts off. When enabled, Codex uses the bundled, pinned [Neuromancer skills](app/p52/owner_experience/neuromancer/SOURCE.md) to guide architecture reviews, implementation proposals and independent challenge. |

Assurance gates use measured results and recorded human approvals. Sluice records scanner coverage, test outcomes, and before-and-after evidence against the assessed commit. [Tool versions and licences](release/THIRD-PARTY.md)

## Make your first decision

1. Choose the project and click **Run full scan**, or enter an objective and click **Save request and review**. **Owner** shows the recommendation, what was checked and what still needs evidence.
2. In **Architect**, review the requirements, diagram and trade-offs. **Amend scope** if the findings change the plan. **Review and sign off** to release Developer work.
3. In **Developer**, open the next task to see its scope, acceptance criteria and available action. On a qualified host, supported checks require `--trust-tests` for that same checkout and approval in the dashboard. **Engineering** and **Audit** retain the evidence.

Use **Run fresh assessment** after a new commit when you need evidence for that revision. The local approval and evidence records stay tied to the assessed revision. [Operator guide](release/GUIDE.md)

## Maintainer references

- [Build the macOS package](qualification/README.md#rebuild-the-full-package)
- [Run installation and browser qualification](qualification/README.md)
- [Maintain the dashboard modules](qualification/README.md#frontend-maintenance)
- [Review bundled scanner versions and licences](release/THIRD-PARTY.md) and [pinned Neuromancer skills](app/p52/owner_experience/neuromancer/SOURCE.md)
