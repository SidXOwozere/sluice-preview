# Custodian regression and replay

Run this from the workspace root on a native Apple Silicon Mac with the retained baseline, historical dispatch case and original independent download. The upstream suite also exercises installed Node, npm, the macOS sandbox, FFmpeg and FFprobe. The scripts place generated projects, private stores and the verified installation in a fresh temporary directory. Only the observation files persist.

```sh
python3 -I -S -B standalone-alpha/qualification/regressions/run.py \
  --archive standalone-alpha/dist/Architecture-Assurance-macOS-arm64-alpha1.zip \
  --sha256 a6859b69d197d1b173f00fe4cc55f8edbedfea38e1e4f475b2ede941a6e45c4f \
  --output /absolute/path/to/empty/regression-records
```

| Record | Observation |
|---|---|
| `run.json`, `install.log` | ZIP and installed interpreter identities, operating system, runner hashes, command outcomes and installer transcript. |
| `parity.json` | Matching stable dashboard fields and an unchanged measurement digest after reopening each case. A Python audit hook records file opens and a module inventory records imports for the frozen baseline and the installed app. The trace covers the Python process. A separate browser qualification covers assets served to the reader. |
| `permissions.json` | Fresh source and patch pins, baseline and candidate outcomes, nonzero unit-test counts, unchanged source, private store mode, rejected mismatched grants, rejected replay and rejected native execution on a read-only project. The installed browser test independently covers a supported read-only npm project. |
| `replay.json` | A disposable copy of the approved dispatch case reopens read-only. The measurement, full comparison, approval and patch match the separately held original. All case file hashes remain unchanged. The hosted truth table records invocations of a test-only worker with the capability check mocked as available. |
| `upstream.json`, `upstream.log` | Names, source hashes, outcomes and console output for 28 upstream cases. These cover agent patch validation, static health, media measurements, interface documentation, platform constraints and native verification. The original synthetic media encoder arguments are supplied by the test harness. |

The original suite also contains expectations for the removed URL intake, local-model writers, film-specific planning and earlier trust defaults. Those expectations are outside this regression selection. Historical dispatch replay checks the original decision against its three existing tests. The conflicting-payload requirement remains outside that comparison.

The Python suite can run inside the application’s existing macOS sandbox. Two unit checks use fixed native process output at the runner boundary because this environment prohibits a second sandbox. They still exercise test parsing, receipt integrity, and the dashboard’s handling of failed and skipped fixture tests. Run those checks against the actual macOS sandbox separately from the host, with the same Python interpreter:

```sh
python3 -I -S -B qualification/regressions/test_local_verification.py --native-sandbox -v
```
