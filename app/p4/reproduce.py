"""Verify a downloaded P4 package and optionally repeat its reviewed local gates."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time


def sha(data):
    return hashlib.sha256(data).hexdigest()


def python_runtime_paths():
    """Exact interpreter, shared library and standard library used by isolated Python gates."""
    prefix = Path(sys.base_prefix).resolve()
    version = f"{sys.version_info.major}.{sys.version_info.minor}"
    executable = Path(sys.executable).resolve()
    library = prefix / "lib" / f"libpython{version}.dylib"
    stdlib = prefix / "lib" / f"python{version}"
    return [str(executable), str(library)], [str(stdlib)]


LINUX_SYSTEM_PATH = "/usr/bin:/bin"
LINUX_RUNTIME = ("/usr", "/lib", "/lib64", "/bin")
WSL_EXECUTION_LIMIT = "Executable checks on Windows Subsystem for Linux are pending isolation qualification."
_wsl_qualified = False


def windows_subsystem_for_linux():
    return sys.platform == "linux" and (
        "microsoft" in os.uname().release.lower() or "WSL_DISTRO_NAME" in os.environ
        or Path("/proc/sys/fs/binfmt_misc/WSLInterop").exists()
    )


def wsl_execution_blocked():
    return windows_subsystem_for_linux() and not _wsl_qualified


def wsl_local_storage(path):
    """Require the Linux filesystem for a trial, including the temporary work root."""
    path = Path(path)
    existing = next(p for p in (path, *path.parents) if p.exists())
    system = subprocess.check_output(
        ["/usr/bin/findmnt", "-n", "-o", "FSTYPE", "--target", str(existing)],
        env={"PATH": LINUX_SYSTEM_PATH}, text=True, timeout=5).strip()
    if system not in {"ext4", "tmpfs"}:
        raise ValueError("Use the Debian Linux filesystem for Sluice, the checkout, the case store and temporary files.")


def bubblewrap_command(argv, project, scratch, *, readonly=(), ca_certificates=False):
    """Mount the system runtime and this disposable copy in private namespaces."""
    if wsl_execution_blocked():
        raise RuntimeError(WSL_EXECUTION_LIMIT)
    if windows_subsystem_for_linux():
        wsl_local_storage(scratch)
    return _bubblewrap_command(argv, project, scratch, readonly=readonly, ca_certificates=ca_certificates)


def _bubblewrap_command(argv, project, scratch, *, readonly=(), ca_certificates=False):
    binary = shutil.which("bwrap", path=LINUX_SYSTEM_PATH)
    if not binary or os.geteuid() == 0:
        raise RuntimeError("Linux checks require system Bubblewrap and a non-root account.")
    if (not project.is_relative_to(scratch) or project.resolve() != project
            or scratch.resolve() != scratch or scratch == Path("/")
            or any(scratch.is_relative_to(root) or Path(root).is_relative_to(scratch)
                   for root in LINUX_RUNTIME)):
        raise ValueError("Linux checks require a separate physical disposable directory.")
    command = [binary, "--die-with-parent", "--unshare-all", "--unshare-user", "--disable-userns",
               "--cap-drop", "ALL", "--new-session", "--proc", "/proc", "--dev", "/dev"]
    for name in LINUX_RUNTIME:
        if Path(name).exists():
            command.extend(["--ro-bind", name, name])
    certificates = "/etc/ssl/certs/ca-certificates.crt"
    if ca_certificates and Path(certificates).is_file():
        command.extend(["--ro-bind", certificates, certificates])
    if Path("/usr/local").is_dir():
        command.extend(["--tmpfs", "/usr/local"])
    command.extend(["--tmpfs", "/tmp", "--bind", str(scratch), str(scratch)])
    for name in readonly:
        if not name.is_relative_to(scratch) or name.resolve() != name:
            raise ValueError("Read-only Linux inputs must be within the disposable directory.")
        command.extend(["--ro-bind", str(name), str(name)])
    return [*command, "--chdir", str(project), *argv]


_WSL_PROBE = """import os, pathlib, socket, sys
outside = pathlib.Path(sys.argv[1])
for mode in ('rb', 'r+b'):
    try:
        with outside.open(mode):
            raise SystemExit('The private control file was accessible.')
    except (FileNotFoundError, PermissionError):
        pass
if any(pathlib.Path(name).exists() for name in ('/init', '/mnt', '/run/WSL', '/dev/dxg', '/sys/fs/binfmt_misc')):
    raise SystemExit('A Windows interoperability or host mount path was visible.')
if 'WSL_INTEROP' in os.environ or os.readlink('/proc/self/ns/net') == sys.argv[2]:
    raise SystemExit('The process inherited a host network or interoperability capability.')
if {name for _, name in socket.if_nameindex()} - {'lo'}:
    raise SystemExit('The sandbox exposed a network interface other than its own loopback.')
try:
    socket.create_connection(('127.0.0.1', int(sys.argv[3])), timeout=1).close()
except OSError:
    pass
else:
    raise SystemExit('The host loopback listener was reachable.')
tool = pathlib.Path('tools/input')
assert tool.read_text() == 'pinned'
try:
    tool.write_text('changed')
except OSError as error:
    if error.errno not in (13, 30):
        raise
else:
    raise SystemExit('The read-only tool input was writable.')
pathlib.Path('proof').write_text('confined')
"""


def _probe_wsl_boundary():
    with tempfile.TemporaryDirectory(prefix="sluice-wsl-boundary-") as directory, socket.socket() as listener:
        root = Path(directory).resolve()
        outside = root / "private"
        outside.write_text("private")
        work = root / "work"
        work.mkdir()
        tools = work / "tools"
        tools.mkdir()
        (tools / "input").write_text("pinned")
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        argv = [sys.executable, "-I", "-S", "-B", "-c", _WSL_PROBE, str(outside),
                os.readlink("/proc/self/ns/net"), str(listener.getsockname()[1])]
        result = subprocess.run(_bubblewrap_command(argv, work, work, readonly=(tools,)), cwd=work,
                                env={"PATH": LINUX_SYSTEM_PATH, "HOME": str(work), "LANG": "C"},
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
        if result.returncode or not (work / "proof").is_file() or outside.read_text() != "private":
            raise RuntimeError("Bubblewrap failed the WSL trial isolation check. " + result.stderr.strip()[-350:])


def qualify_wsl(paths):
    """Enable this operator-requested process only after its neutral controls pass."""
    global _wsl_qualified
    _wsl_qualified = False
    if sys.platform != "linux" or "microsoft-standard-wsl2" not in os.uname().release.lower():
        raise ValueError("The WSL execution trial requires a standard Microsoft WSL 2 kernel.")
    for path in (*paths, tempfile.gettempdir()):
        wsl_local_storage(path)
    _probe_wsl_boundary()
    _wsl_qualified = True


def confined_command(argv, project, scratch):
    """Expose the reviewed test copy and system runtime; keep target repositories outside."""
    if sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").is_file():
        readable = ["/System", "/usr", "/bin", "/sbin", "/Library/Apple", "/Library/Frameworks/Python.framework",
                    "/opt/homebrew", "/private/var/db/timezone", "/private/etc", "/dev", str(scratch)]
        literals = ["/"]
        if Path(argv[0]).resolve() == Path(sys.executable).resolve():
            # The private runtime is relocatable, including installs under a user's home.
            # Grant its code and stdlib without admitting sibling application or case files.
            runtime_files, runtime_dirs = python_runtime_paths()
            literals.extend(runtime_files)
            readable.extend(runtime_dirs)
        rules = " ".join([*(f"(subpath {json.dumps(p)})" for p in readable),
                          *(f"(literal {json.dumps(p)})" for p in literals)])
        # dyld's libignition opens the root directory as the base for openat().
        policy = (f'(version 1)(allow default)(deny network*)(deny file-read-data)(allow file-read-data {rules})'
                  f"(deny file-write*)(allow file-write* (subpath {json.dumps(str(scratch))}) "
                  '(literal "/dev/null") (literal "/dev/urandom"))')
        return ["/usr/bin/sandbox-exec", "-p", policy, *argv], "macOS sandbox-exec"
    if sys.platform == "linux":
        return bubblewrap_command(argv, project, scratch), "Linux bubblewrap"
    raise RuntimeError("Automatic checks require macOS sandbox-exec or Linux bubblewrap with user namespaces. "
                       "The package also lists the unittest commands for a separately isolated environment.")


def run_gate(gate, files):
    record = {"id": gate["id"], "scope": gate["scope"], "command": gate["command"],
              "at_utc": datetime.now(timezone.utc).isoformat(), "tests": 0}
    if gate["scope"] == "planned":
        return dict(record, status="planned", output="Requires a separately authorised target check.")
    cmd = gate["command"]
    if (len(cmd) != 10 or cmd[:-1] != ["python", "-I", "-B", "-m", "unittest", "discover", "-s", "tests", "-p"]
            or not re.fullmatch(r"test_[a-zA-Z0-9_]+\.py", cmd[-1]) or "tests/" + cmd[-1] not in files):
        raise ValueError("Invalid executable quality gate.")
    with tempfile.TemporaryDirectory(prefix="p4-gate-") as tmp:
        scratch = Path(tmp).resolve()
        project = scratch / "project"
        project.mkdir()
        for name, body in files.items():
            path = project / name
            if not path.resolve().is_relative_to(project) or path == project:
                raise ValueError("Invalid project path in evidence.")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body.encode("utf-8"))
        argv = [sys.executable, *cmd[1:]]
        try:
            command, isolation = confined_command(argv, project, scratch)
        except RuntimeError as exc:
            return dict(record, status="blocked", output=str(exc))
        env = {"PATH": os.pathsep.join([str(Path(sys.executable).parent), "/usr/bin", "/bin"]),
               "HOME": str(scratch), "TMPDIR": str(scratch), "LANG": "C", "LC_ALL": "C"}
        log = scratch / "gate.log"
        begin = time.monotonic()
        with log.open("wb") as stream:
            worker = subprocess.Popen(command, cwd=project, env=env, stdin=subprocess.DEVNULL, stdout=stream,
                                      stderr=subprocess.STDOUT, start_new_session=True)
            try:
                code = worker.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(worker.pid, signal.SIGKILL)
                worker.wait()
                return dict(record, status="failed", output="The isolated gate exceeded thirty seconds.")
        with log.open("rb") as stream:
            output = stream.read(65536).decode("utf-8", "replace")
        count = re.search(r"^Ran (\d+) tests? in ", output, re.M)
        tests = int(count[1]) if count else 0
        skipped = re.search(r"skipped=(\d+)", output)
        if not tests and ("sandbox_apply:" in output or "bwrap:" in output):
            status = "blocked"
        elif count and not tests and code in (0, 5):
            status = "incomplete"
        elif code:
            status = "failed"
        elif not tests or skipped or "expected failures=" in output:
            status = "incomplete"
        else:
            status = "passed"
        return dict(record, tests=tests, status=status, exit_code=code, isolation=isolation,
                    elapsed_seconds=round(time.monotonic() - begin, 3), output=output)
