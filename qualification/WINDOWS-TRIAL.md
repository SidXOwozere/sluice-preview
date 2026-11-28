# Sluice for Windows · WSL 2 dashboard preview

Use Debian under WSL 2 with system Python 3.11 or newer, Git and unzip. From PowerShell, `wsl --list --verbose` shows which distributions use WSL 2. Choose the trial kit that matches the output of `uname -m` in Debian.

Extract this kit inside your Debian home directory and open the extracted `Sluice-Windows-Trial` folder in the Debian terminal.

```sh
sha256sum -c EXPECTED-SHA256.txt &&
  unzip @INSTALLER@ &&
  sh Architecture-Assurance/install.sh --prefix "$PWD/installed"
/usr/bin/python3 -I -S -B qualification/fixtures.py "$PWD/fixtures"
"$PWD/installed/bin/sluice" \
  --home "$PWD/cases" --allow-source "$PWD/fixtures/tide-labels"
```

Open [the local dashboard](http://localhost:8157) in Edge or Chrome. Choose **tide-labels**, select **Verify a requirement or fix**, and enter “Document how to run the local tests.” In **Architect**, review the requirements, diagram and checklist. Sign off on the fixture design and inspect the next task in **Developer**. Review the evidence limits in **Engineering** and **Audit**.

The installer includes Semgrep CE, Gitleaks, OSV-Scanner and the offline advisory snapshots. The default launch serves the dashboard preview.

## Supervised execution acceptance

Use a real Windows machine with Debian listed as version 2 by `wsl --list --verbose`. An ARM Linux VM or a simulated WSL flag is useful for rehearsal. Record it separately from Windows evidence.

1. Keep installed files, checkout and case data inside Debian. Use system Bubblewrap and a signed-in native Linux Codex CLI. Choose a disposable directory for the fixture.
2. Run `/usr/bin/python3 -I -S -B qualification/fixtures.py --wsl "$PWD/pond-display"` from this kit. Launch `"$PWD/installed/bin/sluice" --setup --wsl-trial --codex-cli /absolute/linux/path/to/codex`. Pick the fixture and choose **Offer tests and scoped Codex tasks**.
3. In the browser, choose **Run full scan**. In **Engineering** or **Audit**, check that Semgrep, Gitleaks and OSV completed, including one pinned npm version. Choose **Architect**, review the checklist and sign off.
4. In **Developer**, approve **Run the original Python tests locally** and retain the two test outcomes. This fixture uses the dependency lock for OSV coverage. The Python tests need no downloads.
5. Open **Verify the README instructions** and click **Approve and send to Codex**. Check that the same case displays **Verified** and retains the Codex handoff and the local README result. Save the evidence privately. Compare `git status --short` and the pinned revision before and after.

Record the Windows and WSL versions, Debian architecture, whether the startup isolation check passed, tool receipts and any blocked step. If the preflight fails, use the dashboard preview and retain the failure output.

Press Ctrl-C to stop the server. Reuse the last launch command to reopen your saved case.
