# Private second-developer installation

**Assigned by the product owner. Status: awaiting an independent developer.** Use a different Apple Silicon Mac and a standard user account. The developer needs the release ZIP, its expected SHA-256, the enclosed user guide and their own Git installation. Save receipts on the test Mac. Do not use customer repositories, production credentials or a workspace copied from the authors.

Extract the private kit and open Terminal in its folder. Run `/usr/bin/shasum -a 256 -c EXPECTED-SHA256.txt` and compare the digest with the one received from the owner. Extract the inner release ZIP in the same folder, then follow GUIDE.md. Keep the trial local.

1. Record the machine architecture, macOS version, browser and available optional tools. Compare the release digest with the owner's release record. Start with a new local case store and an empty install destination.
2. Using only GUIDE.md, install and launch the product. Record the exact commands, any prerequisite you had to obtain, any outside help and time to the first usable dashboard. Leave hosted AI disabled. Confirm the case list starts empty.
3. Create the guide's neutral Git fixture and assess it offline. Open Owner, Architect, Developer, Engineering and Audit. Check the architecture rendering and print the owner summary. Save the measurement digest and source commit.
4. On a separately trusted disposable fixture, exercise native verification and an isolated improvement through their actual displayed approvals. Use the supplied qualification fixtures if desired. Record actual test counts, scope, original tree status and before/after results. An unavailable tool is a blocked check. Leave secrets, third-party network tests and deployment outside this trial.
5. Stop the process, restart using the same private store, and reopen the case. Compare the saved source pin and measurement digest. Stop and back up that store. On this test machine, install a second copy into a fresh prefix and open a restored copy of the alpha store at a supported location; retain any path-related failure.
6. Return the completed form to the owner through the private channel they select. The owner reviews it before any distribution decision. For a complete combined isolation and native-run receipt, the optional automation in qualification/README.md must run on a supported host that cannot access the authors' development workspace. The developer's own installation experience is required even if the automated checks pass.

## Running the supplied fixtures

After installing, open Terminal in the extracted private kit folder. This creates five small Git repositories under a new directory in your home folder. It needs only the installed private Python and the Mac's Git.

```sh
aa="$HOME/Applications/Architecture Assurance Alpha"
fixtures="$HOME/Architecture Assurance Trial Fixtures"
"$aa/runtime/bin/python3.14" -I -S -B qualification/fixtures.py "$fixtures"
"$aa/bin/architecture-assurance" \
  --allow-source "$fixtures/pond-counter" --trust-tests "$fixtures/pond-counter" \
  --allow-source "$fixtures/tide-labels" --trust-tests "$fixtures/tide-labels" \
  --allow-source "$fixtures/readonly-counter"
```

Stop any earlier trial server first. In the browser select **pond-counter**, **Review health and release readiness** and ask for a reliability assessment. Inspect and approve its native check scope. This fixture has no dependencies to download. Choose **tide-labels**, **Verify a requirement or fix** and enter “Document how to run the local tests”. Inspect and approve the README comparison. Use **readonly-counter** for a lockfile assessment if IT provides an approved OSV executable and database. Pass the profile with `--osv-config "/absolute/path/to/osv.json"` at launch. The missing-profile receipt names an internal environment variable. The public launcher accepts the flag shown here.

The optional full controller has additional observer dependencies listed in qualification/README.md. Record a missing operator tool or blocked check as observed. Share only the completed form and receipts that your organization permits.

## Return form

- Tester, role, date and whether this is a separate physical Mac:
- Release ZIP name and independently checked SHA-256:
- macOS / CPU / browser / optional tools:
- Installation and launch commands, elapsed time and help needed:
- Results for local intake, five views, diagram and printed summary:
- Semgrep, Gitleaks and optional OSV receipts, including limitations:
- Original and candidate native results; source commit/status before and after:
- Evidence digest before restart and after reopen:
- Unavailable controls, failures or confusing instructions:
- Human disposition: accept supervised pilot / request changes / unable to complete
- Evidence attachment names and sign-off:

