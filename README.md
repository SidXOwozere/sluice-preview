# <img src="docs/sluice-header.svg" width="208" height="68" alt="Sluice">

Sluice is a local Python web dashboard for engineering teams deciding whether to adopt, change or build software. Point it at a local Git checkout and it reviews one commit. The dashboard shows what passed, what needs evidence and which next steps you can approve. For a new project, start with a business request and get an architecture plan with acceptance checks.

For example, the calculator project below received **GO for a controlled pilot** after passing its six required gates. Each gate shows the evidence behind the result. A required gate still open means **HOLD**, with the next step shown in the case. Production use still calls for testing the actual application that uses the calculator.

**Status · Supervised alpha** · [Releases and changes](https://github.com/SidXOwozere/sluice-preview/releases)

![Sluice Owner dashboard showing a controlled-pilot GO and six required assurance gates passed](docs/screenshots/sluice-owner.jpg)

## Make your first decision

1. **Owner.** Choose a checkout and click **Run full scan** for a baseline. If you have a business objective, enter it and click **Save request and review**. Read the recommendation, what was checked and what would change the decision.
2. **Architect.** Review the requirements, diagram and trade-offs. Use **Amend scope** if the findings change the request, or **Review and sign off** to release Developer work.
3. **Developer.** Open the next task to see its acceptance criteria and available action. Review and approve supported checks to run them in a disposable copy. For a library, verify how the real application uses it by linking a saved Sluice test run or attaching an external test receipt. The owner can review that outcome in the same assessment.

Sluice saves each assessment as a **case**, with the request, commit, evidence and approvals in a local data directory. Open **Engineering** for tool results and **Audit** for the decision record. After the target checkout changes, use **Run fresh assessment** to review the new commit in a linked case.

<details>
<summary>See the Architect and Developer views</summary>

![Sluice Architect view with a diagram of the calculator, its tests and its dependency](docs/screenshots/sluice-architect.jpg)

![Sluice Developer view showing a linked consumer test run awaiting Owner review](docs/screenshots/sluice-developer.jpg)

</details>

## How the assurance gates work

Gates are requirements for the decision you are making. A controlled adoption pilot requires G0–G4 and G7. Deployment and operations are also required for a governed release.

| Gate | What it asks |
| --- | --- |
| G0 · Business intent | Is the request clear enough to say what would satisfy it? |
| G1 · Architecture | Does the design fit the requirements and constraints? |
| G2 · Implementation | Does the code respect the applicable architectural boundaries? |
| G3 · Verification | Do the tests demonstrate the expected behaviour and catch the regression being checked? |
| G4 · Security | Do the applicable security checks and dependency reviews support proceeding? |
| G5 · Deployment | Is the release artifact identified and is deployment readiness evidenced? |
| G6 · Operations | Are the relevant reliability and performance requirements evidenced? |
| G7 · Evolution | Do the available checks show the change preserves the behaviour in scope? |

**G3 example.** Sluice runs the same approved suite against the assessed commit and a disposable copy with an earlier bug restored. If both pass, the suite missed the regression. **Codex Handoff** sends the approved task and its evidence to Codex to propose a stronger test. A separate approval runs that exact test in isolation and records both results.

## Install and run

The source is public. Installer access and execution qualification vary by platform.

| Platform | What you can use today |
| --- | --- |
| Apple Silicon macOS | Qualified for the supervised private alpha. [Request the Mac ZIP and checksum from the maintainer](https://github.com/SidXOwozere/sluice-preview/issues/new). |
| Debian Linux | Public preview. The Debian profile was exercised on a Debian VM with Bubblewrap. Choose the matching `arm64` or `amd64` kit. [Download the kits and checksums](https://github.com/SidXOwozere/sluice-preview/releases/tag/v0.1.0-alpha.4-wsl2-trial.1). |
| Windows with Debian in WSL 2 | Use the same public Debian kit for the local dashboard and static review. A supervised execution trial is available. Qualification on a real Windows machine is pending. [Windows trial walkthrough](qualification/WINDOWS-TRIAL.md). |

Verify the ZIP before running the installer. Then open **Start Sluice** on macOS or run the installed launcher from your Debian terminal. The [installation guide](release/GUIDE.md) gives the exact commands, prerequisites and troubleshooting for each platform.

## Run from source

On Debian, use a non-root account with system Python 3.11 or newer and Git. Install the [matching Debian kit](https://github.com/SidXOwozere/sluice-preview/releases/tag/v0.1.0-alpha.4-wsl2-trial.1) to supply the pinned scanners and offline databases, or provision the tools using the [Linux requirements](qualification/README.md#linux-qualification). On macOS, use the [macOS packaging instructions](qualification/README.md#rebuild-the-full-package) for the bundled runtime.

```sh
git clone https://github.com/SidXOwozere/sluice-preview.git
cd sluice-preview
/usr/bin/python3 -I -S -B app/launch.py --setup
```

<details>
<summary>Launch the supervised WSL 2 trial from source</summary>

From the Sluice checkout inside Debian, run the command below. Adjust the Codex path to match your signed-in Linux installation and keep the target checkout inside the Debian filesystem.

```sh
/usr/bin/python3 -I -S -B app/launch.py --setup --wsl-trial \
  --codex-cli "$HOME/.local/bin/codex"
```

[Supervised execution acceptance steps](qualification/WINDOWS-TRIAL.md#supervised-execution-acceptance)

</details>

## Isolation and data sharing

**Native checks.** Sluice runs supported and approved tests or builds in disposable copies. macOS uses a deny-by-default `sandbox-exec` profile that limits file access to the disposable workspace and required runtime paths. Linux uses Bubblewrap with a private network namespace. Native execution requires the isolation checks to pass. Network access is denied during offline runs, with a narrowly scoped loopback allowance on macOS for supported, approved HTTP fixtures. Approved dependency retrieval is separate, with integrity checks before offline installation.

**Hosted AI.** Off by default. When enabled and approved for a task, Codex can receive the task prompt, relevant admitted source, tests or docs, selected findings and test receipts, the case ID and Git commit. Approved attachments may contribute text or derived measurements. Raw media stays local. Sluice screens the staged material with Gitleaks, which can miss sensitive content. Review the scope before sending it. Sluice records approvals and verifies execution results locally.

## Tools

| When | Tools |
| --- | --- |
| Bundled | Semgrep CE for source checks, Gitleaks for secret detection, OSV-Scanner with dated offline advisory snapshots and Mermaid for architecture diagrams. The Mac installer also includes CPython 3.14.10. Linux and WSL use system Python. |
| Approved native checks | Project-declared tests and builds where supported. Node and npm come from the host. Supported tox checks use a matching Python runtime and an approved offline wheelhouse. |
| Optional AI review | Codex uses pinned [Neuromancer skills](app/p52/owner_experience/neuromancer/SOURCE.md), a set of review instructions for architecture, implementation proposals and independent challenge. |

[Tool versions and third-party licences](release/THIRD-PARTY.md)

## Contributing

Report preview issues in [GitHub Issues](https://github.com/SidXOwozere/sluice-preview/issues). For code changes, fork the repository and open a pull request against `main`. Use the [qualification and frontend maintenance guide](qualification/README.md) to verify your changes. Keep private source, credentials and case evidence out of reports and pull requests.

A project licence has yet to be published. Bundled components have their own licence notices.
