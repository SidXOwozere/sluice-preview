# Sluice · Private alpha

Assess a local Git checkout, read the engineering evidence and approve a bounded change in a disposable copy. Each installation serves one trusted developer on loopback. The macOS and Linux packages include Semgrep CE, Gitleaks, OSV-Scanner and pinned offline snapshots. Hosted investigation is off at startup.

## Install

Choose the ZIP for Apple Silicon macOS or the matching Debian Linux architecture (`arm64` or `amd64`). On Debian under WSL 2, use the Linux ZIP from the Debian terminal and extract it inside the Linux filesystem. Compare the ZIP's SHA-256 with the handoff checksum. From the directory containing the extracted `Architecture-Assurance` folder, run:

```sh
/bin/sh Architecture-Assurance/install.sh
```

The installer verifies the payload and installed files, then checks that the launcher starts. It leaves existing installations in place. Use `--prefix "/absolute/new/directory"` for a different destination.

- **macOS** uses its bundled interpreter and installs under `~/Applications/Sluice`.
- **Debian Linux** uses system CPython 3.11 or newer and Git. It installs under `~/.local/opt/Sluice`. Executable checks require working Bubblewrap user namespaces. Run the installed launcher with `--doctor` to inspect the available checks.
- **Windows** uses the Debian installer inside WSL 2. The default is the dashboard preview. The supervised execution trial must pass a host isolation check before it offers executable work. Full Windows support is pending qualification on a real Windows machine.

## Launch

On macOS, open **Applications → Sluice → Start Sluice.command** or use the setup command below. Pick the local Git checkout. Choose **Scan only**, **Enable test approvals**, or **Enable Codex and tests**. The Codex option appears when the supported CLI is signed in. Setup opens the browser directly to a new review. All execution and Codex jobs still use the case’s approval buttons.

For a terminal launch, use:

```sh
# Apple Silicon macOS setup
"$HOME/Applications/Sluice/bin/sluice" --setup

# Apple Silicon macOS, from the target checkout, with Codex enabled
"$HOME/Applications/Sluice/bin/sluice" --allow-source "$(pwd -P)" \
  --trust-tests "$(pwd -P)" --enable-hosted-ai

# Debian and WSL 2 dashboard preview
"$HOME/.local/opt/Sluice/bin/sluice" --setup
```

Open **http://127.0.0.1:8157**. Choose a project and select **Run full scan** for a health review, or describe an outcome and choose **Save request and review**. Owner shows the recommendation and what clears the next step. Architect shows the diagram and integration questions. Developer lists tasks and their available approvals. Engineering and Audit contain measured checks and receipts. Use **Print summary** in Owner to print or save a PDF. Stop the server with Ctrl-C.

For the supervised Windows acceptance trial, use Debian under a standard WSL 2 kernel with Bubblewrap installed. Keep the installation, checkout, case store and temporary directory on Debian's Linux filesystem. Choose the native Linux Codex executable after signing in to it in Debian. A fresh launch requests operator consent for scoped tests and Codex tasks.

```sh
"$HOME/.local/opt/Sluice/bin/sluice" --setup --wsl-trial \
  --codex-cli "$HOME/.local/bin/codex"
```

If you only need the dashboard, use `--setup` alone. The Debian trial covers the scoped README check. The current source also offers proposal-only G3 handoff with a configured Linux Codex CLI. Hosted repository investigation and general Codex implementation workflows use the Mac path. The local runner owns test outcomes and the case retains their receipts.

**Retest and reassess** on Owner and Developer compares the saved revision with the same admitted local Git checkout. After a proposed fix, repeat the relevant checks and retain the result. Update the checkout to the new commit, choose **Check local revision**, then **Run fresh assessment**. This creates a new case linked to the original. Local checkout updates are managed separately. The new case uses fresh evidence and asks for its own execution approval where available.

For an admitted Python project with `pyproject.toml` and `uv.lock`, **Map dependency scope** reads the pinned package and lock entries and records the direct runtime, build, optional and development declarations. Advisory coverage is reported separately. When a declared tox suite is blocked, open its Developer task to see the command, scope and missing prerequisite.

For a neutral first run, create an empty Git repository, save the following as `labels.py`, and commit it locally before launching. Ask “Assess the application health and reliability of this library.” Expect one inspected Python implementation, no dependency lock and no executed native test suite. Case IDs, timestamps and paths vary. Reopen the same case after restarting to compare its measurement digest.

```python
def label(value):
    return str(value)
```

## Checks and permissions

**Existing applications.** Choose an admitted project, enter the business request and select **Save request and review**. Review the baseline in Owner. In Architect, settle the requirements and record a named design sign-off before Developer work can start. Amending the request starts a linked review with a fresh sign-off. For offline execution, start the server with the same physical project path in both `--allow-source` and `--trust-tests`. Developer offers the supported checks and their exact scope. Approve the checks to run them against the pinned commit in a disposable sandbox. Receipts update the same case. Engineering and Audit retain the results and limits. Verify proposed extensions in their target environment.

**New applications.** Choose **New project (greenfield)** and enter the business request. Paste acceptance scenarios or load a UTF-8 CSV file with the columns `scenario,initial_state,action,required_outcome`. Give each scenario a unique ID. The CSV is held in the local case and accepts up to 8,000 characters. Owner shows the proposed approach and required outcomes. Architect shows design decisions and alternatives. Developer links tasks and planned checks to the original scenario IDs. The team can verify them when an implementation is ready. Both workflows work with hosted AI off.

- **Core** includes the local UI, Mermaid, scanner adapters, evidence storage and decision rules. The Mac bundle supplies CPython 3.14.10. Cases default to `~/Library/Application Support/Architecture Assurance/cases` on macOS and `~/.local/share/architecture-assurance/cases` on Linux. Use `--home "/absolute/new/cases"` to choose a separate private store.
- **Source scanning** uses the bundled Semgrep CE and Gitleaks. Run the installed command with `--doctor` for the resolved paths. Additional native build and media tools remain operator-provided. Node, npm and the macOS sandbox enable compatible exact-lock Node verification. JS/TS parsing can use an installed TypeScript compiler library. PHP and FFmpeg/FFprobe are used where applicable.
- **Dependency auditing** uses the bundled OSV-Scanner and dated npm, Packagist and PyPI snapshots for supported locks. See Engineering and Audit for the versions read, scope, date and any incomplete coverage. To use a separately approved profile, pass `--osv-config "/absolute/path/to/osv.json"`. The engine verifies executable and database digests. A match is evidence for triage. Lock coverage and application exposure are different checks.
- **Native checks and changes** require restarting with both `--allow-source "/absolute/project"` and `--trust-tests "/absolute/project"`, then approving the exact proposal in the dashboard. Only trust code you are entitled to execute. For the documentation improvement, use a Git checkout with a README and an existing supported Python unittest suite, choose a functional assessment and enter “Document how to run the local tests”. Inspect the offer and approve it to compare both copies. The original checkout stays under the developer’s control. A successful selected suite still needs engineering review.
- **Optional supervised Codex** requires a configured Codex CLI, the operator flag `--enable-hosted-ai`, and approval for the selected Architect or Developer jobs. Existing source additionally requires a trusted root. After secret screening, Codex receives the approved task context and the bundled, pinned Neuromancer guidance. Gitleaks cannot detect every confidential value. Follow your organization’s source-sharing decision. Evidence and permissions remain under local program control. Unattended AI recommendations are on HOLD.

The qualification host's npm 11.16.0 contains packages with known advisory matches, including tar 7.5.15. The private trial exercises a zero-download Node fixture. Keep execution involving third-party npm archives on hold pending review of the host toolchain. Read-only assessment and Python fixture verification are available independently.

## Review decisions and assurance gates

Developer tasks link directly to their available execution approval, Codex prompt, returned proposal or dependency evidence. For a blocked task without an execution adapter, a scoped Codex planning action can identify a prerequisite when hosted Codex is available. A returned proposal stays reviewable from its original task.

For a measured complexity hotspot, Sluice offers the original test baseline first when the suite is supported. **Approve and send to Codex** then sends the pinned source, approved requirements, verification criteria, and the saved baseline's results, runtime and recorded test names. You can edit the prepared prompt. Two Codex sessions propose approaches and a third challenges them. Engineering and Audit retain the proposals, challenge and guidance hashes.

Where the original Python unittest suite is supported by the isolated runner, **Review and approve the exact change** shows the selected patch and command before approving execution. The runner measures decision sites using the existing Python analyser and compares the unchanged original tests in two disposable copies. Results attach to the Developer task and the assessment keeps the original Git revision. A comparison verifies only that candidate and the checks that ran. Review-only cases name the missing runner or evidence.

Use **Accept** or **Decline** to close a Developer review. Audit records the local decision against the pinned assessment and proposal. **Override Codex prompt** is optional. The saved prompt is used only when you approve a matching Codex handoff. Pilot readiness and execution approval use their existing checks.

In the Owner view, **Follow commits** measures each new commit reachable from the local Git checkout while the app is running. **Commit health history** shows the existing RAG readings and measured counts for each saved assessment. Use **Open latest** to move to the new assessment. A changed history that drops an assessed commit requires a fresh assessment. Automatic scans use static engineering tools. Native checks, Codex calls and changes still require their individual approvals.

**Assurance coverage** shows the current blocker, the next action and the evidence for each required gate. G0 offers to use a discovered native test as the pilot criterion when available. Confirm or edit the expected result before Architect review. G2 checks the displayed production-to-test import boundary in the admitted static graph. G3 can restore one admitted file from Git history and run the same approved offline Python unittest or built-in Node suite on both disposable copies. The current copy must pass and the restored copy must fail an assertion with the same test identities and zero errors or skips. G7 uses the matching boundary and comparison receipts for that scoped regression only.

Use **Choose another restore point** to undo a G3 decision and try a different historical defect. The journal keeps earlier results. A temporary exception records the reason, safeguard, expiry and independent local approval. Revoke it from the same gate. Required gates retain their measured status and keep readiness on HOLD while open.

If both G3 copies pass, **Codex Handoff** sends the verified comparison and restore context for a proposed test addition. Edit the prompt if needed. A second approval runs the proposed addition against both disposable copies. Apply a verified test and assess the resulting commit before relying on it for release readiness.

For **Verify the consuming application**, link a current saved exact-lock Node test run or attach an external JSON receipt. Sluice checks the recorded consumer commit and lockfile. The Owner can accept the outcome or request changes. The case retains both decisions and evidence. A relevant consumer commit reopens the integration task for retesting against the assessed provider.

For an operational governance review, existing independent receipt imports accept an optional `assurance_check` on each check. Use `runtime-controls` for G4, `artifact-identity`, `deployment` and `rollback` for G5, and `load` and `recovery` for G6. The packet and linked logs must match the case and revision. Review the imported evidence at the gate. These target-environment checks need authority and access to that environment.

Amending the request creates a linked review without carrying forward its sign-off. Codex jobs use the bundled Neuromancer skills for their assigned stages.

## Verify a Developer task

Admit a local Git checkout with `--allow-source` and enable scoped task approval for that checkout with `--trust-tests`. The Developer view offers an approval when the exact check is supported. Python README examples need explicit expected output. The tox adapter supports a declared `py3.N` environment with frozen constraints, the matching local Python runtime and an approved offline wheelhouse. Set `--python-task-wheelhouse` to its directory. Its `integrity.json` pins wheel filenames to SHA-256 hashes in `wheels`, lists operator-approved build-backend wheels in `extra_build_wheels`, and pins the relocatable uv `cache` with `uv_cache_sha256`. The runner checks the supplied wheels against the assessed lock and build configuration, and runs with networking denied.

For an admitted Python adoption case with a supported frozen tox setup and zero declared runtime dependencies, use **Developer → Draft acceptance test with Codex** when hosted Codex is available. Review the prepared prompt and approve the handoff. Codex returns a standalone `unittest` draft to the case. You can also provide an existing test. **Review and run acceptance test** shows the exact test before you approve execution. The runner builds a wheel offline, installs it in a fresh isolated workspace, and records the wheel hash and test outcomes against the same assessment. The acceptance receipt covers the tested fixture. Verify the actual consuming application in its intended environment.

With `--enable-hosted-ai`, the separate **Approve and run with Codex** action sends the selected task scope after secret screening. Codex requests the approved check. The isolated runner determines the outcome. The same case shows the task receipt, and Audit exports the saved attempts. A new commit calls for a new assessment.

Select tasks by category in **Architect** or **Developer** and approve their scopes together. Independent jobs run in the background. Dependency jobs sharing a lockfile run in order. Offline verification can return **Verified**. Engineering shows progress. Audit retains the batch, approvals and receipts.

## Recovery and support

Start again with the same case directory and explicit source roots. The original journal and measurement hashes are checked when reopened. An old approval belongs to the recorded case, source and operation. Stop the server before backing up the entire private case directory. Restore the complete directory into an empty private location and use the corresponding application version. Keep earlier research stores and their frozen readers separate.

If the store is locked, return to its open dashboard or stop the other instance. If the port is busy, choose `--port 8167` and open that port on 127.0.0.1. For a failed OS sandbox check, review the recorded limitation on a supported Mac. Company execution policy may block a private unsigned distribution; ask the administrator to review the release digest.

To upgrade, install into a new directory, stop the previous server and open a separate backup copy of its alpha store. To roll back, use the previous installation and its saved pre-upgrade store. To uninstall, stop the server and move the installed program directory to Trash. Manage the private case directory separately according to your retention policy. Case exports can contain proprietary source-derived evidence.

This is a supervised engineering alpha. Production readiness and independent human installation require separate qualification.

## Use receipts in a project governance review

Open Audit and download the engineering measurements and tool receipts. Attach the assessed commit, input scope, results and gaps to the project’s existing architecture contract or change review. A workflow such as Neuromancer can use that evidence to propose rules and verification steps. Project owners approve the rules. Native check receipts establish what actually ran.

