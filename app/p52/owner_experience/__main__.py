"""Start the single-developer Sluice alpha on loopback."""
import argparse
import errno
import os
from pathlib import Path
import platform
import shutil
import sys
import tempfile

from p4.reproduce import LINUX_RUNTIME, LINUX_SYSTEM_PATH, windows_subsystem_for_linux

APP = Path(__file__).resolve().parents[2]
MARKER = ".architecture-assurance-alpha"
VERSION = "0.1.0-alpha.4"
TOOLS = {
    "git": "repository intake",
    "semgrep": "source security checks",
    "gitleaks": "secret detection and the hosted transfer gate",
    "osv-scanner": "offline dependency advisory checks",
    "node": "JavaScript structural analysis and native verification",
    "npm": "exact-lock native verification",
    "php": "PHP source analysis",
    "ffmpeg": "optional media evidence",
    "ffprobe": "optional media evidence",
}

def main(argv=None):
    parser = argparse.ArgumentParser(prog="Sluice", description=__doc__)
    system = platform.system()
    linux = system == 'Linux'
    tool_path = LINUX_SYSTEM_PATH if linux else '/opt/homebrew/bin:/usr/bin:/bin'
    default_home = (Path.home() / '.local/share/architecture-assurance/cases' if linux else
                    Path.home() / 'Library/Application Support/Architecture Assurance/cases')
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--home", type=Path, default=default_home,
                        help="Private case directory. Choose an empty directory on first use.")
    parser.add_argument("--port", type=int, default=8157, help="Local HTTP port (default 8157).")
    parser.add_argument("--allow-source", type=Path, action="append", default=[], help="Admit a local project for reading; repeat per project.")
    parser.add_argument("--trust-tests", type=Path, action="append", default=[], help="Permit scoped execution approval for this admitted project.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--enable-hosted-ai", action="store_true", help="Offer hosted Codex on trusted sources; case consent is still required.")
    mode.add_argument("--disable-health-ai", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--osv-config", type=Path, help="Use an operator-provisioned offline OSV profile with pinned binary and snapshots.")
    parser.add_argument("--python-task-wheelhouse", type=Path,
                        help="Use an operator-provisioned offline Python wheelhouse with an integrity.json manifest for task verification.")
    parser.add_argument("--doctor", action="store_true", help="List the runtime and available tool paths, then exit.")
    args = parser.parse_args(argv)
    if not linux and (system != 'Darwin' or platform.machine() != 'arm64'):
        parser.error("Use the Apple Silicon macOS alpha or Linux preview. Native Windows is pending isolation qualification.")
    if linux and os.geteuid() == 0:
        parser.error("Run the Linux preview under your own non-root account.")
    from . import bundled_tools, engineering_agent, native_sandbox
    from .transport import server
    wsl = windows_subsystem_for_linux()
    if linux and not Path(sys.executable).resolve().is_relative_to('/usr/bin'):
        parser.error("Use the system Python at /usr/bin/python3 for the Linux preview.")
    if not 1 <= args.port <= 65535:
        parser.error("Choose a local port between 1 and 65535.")
    diagram = APP / "vendor/mermaid.min.js"
    if not diagram.is_file():
        parser.error("Diagram renderer missing. Reinstall from the verified release ZIP.")
    profile_workspace = None
    profile = None
    if args.osv_config:
        profile = args.osv_config.expanduser().absolute()
        if not profile.is_file() or profile.is_symlink():
            parser.error("--osv-config must name a regular local profile file. See the OSV setup in GUIDE.md.")
    elif bundled_tools.PROFILE.is_file():
        profile_workspace = tempfile.TemporaryDirectory(prefix='aa-offline-profile-')
        profile = bundled_tools.default_profile(profile_workspace.name)
    if profile:
        os.environ["AIOPS_OSV_CONFIG"] = str(profile)
    else:
        os.environ.pop("AIOPS_OSV_CONFIG", None)
    if args.enable_hosted_ai and not engineering_agent.available():
        if linux:
            parser.error("Hosted investigation is unavailable in the Linux preview. Omit --enable-hosted-ai.")
        parser.error("The supported Codex desktop CLI is missing. Install and configure it separately or omit --enable-hosted-ai.")
    if args.doctor:
        if wsl:
            host = 'WSL dashboard preview'
        else:
            host = f'Linux {platform.release()} (preview)' if linux else f'macOS {platform.mac_ver()[0]}'
        print(f"Sluice {VERSION} | {platform.machine()} {host}")
        print(f"{'System' if linux else 'Private'} CPython {platform.python_version()} | {sys.executable}")
        for name, use in TOOLS.items():
            path = shutil.which(name, path=bundled_tools.tool_path(tool_path))
            print(f"{name}: {path or 'unavailable'} ({use})")
        if wsl:
            print("Bubblewrap: executable checks on WSL are pending isolation qualification")
        elif linux:
            print("Bubblewrap:", "verified by isolation preflight" if native_sandbox.available() else
                  "unavailable; isolated checks require system Bubblewrap with enabled user namespaces")
        print(f"Offline OSV: {args.osv_config or ('bundled offline snapshots' if profile else 'unconfigured; dependency advisory coverage unavailable')}")
        print("Hosted investigation:", "operator enabled; case consent required" if args.enable_hosted_ai else "disabled")
        return 0
    roots = [p.expanduser().absolute() for p in args.allow_source]
    trusted = [p.expanduser().absolute() for p in args.trust_tests]
    if any(p != p.resolve() or not p.is_dir() for p in roots):
        parser.error("--allow-source must name an existing direct directory; use its physical absolute path.")
    if any(p not in roots for p in trusted):
        parser.error("--trust-tests requires the same path in --allow-source.")
    wheelhouse = args.python_task_wheelhouse
    if wheelhouse:
        from .task_verification import wheel_manifest
        wheelhouse = wheelhouse.expanduser().absolute()
        try:
            wheel_manifest(wheelhouse)
        except (OSError,ValueError) as exc:
            parser.error("Invalid Python task wheelhouse. " + str(exc))
    folder = args.home.expanduser().absolute()
    install = APP.parent
    if linux and any(p.is_relative_to(Path(root).resolve()) for p in [folder, *roots] for root in LINUX_RUNTIME):
        parser.error("Keep source and case data outside the Linux system runtime directories.")
    if (folder.resolve() != folder or folder in (Path("/"), Path.home(), Path.cwd())
            or folder.is_relative_to(install) or install.is_relative_to(folder)
            or any(p.is_relative_to(install) or install.is_relative_to(p)
                   or p.is_relative_to(folder) or folder.is_relative_to(p) for p in roots)):
        parser.error("Choose separate physical directories for the installation, source and private case data.")
    try:
        if folder.exists() and (not folder.is_dir() or (any(folder.iterdir()) and
                ((folder / MARKER).is_symlink() or not (folder / MARKER).is_file()
                 or (folder / MARKER).read_text() != "architecture-assurance-alpha/1\n"))):
            parser.error("This directory already contains unrelated or historical data. Select a new empty --home.")
        with_app = server.Application(folder, roots, diagram, trusted, ai_advice_enabled=args.enable_hosted_ai,
                                      integrated=True, python_wheelhouse=wheelhouse)
        try:
            marker = folder / MARKER
            if not marker.exists():
                with marker.open("x") as f:
                    f.write("architecture-assurance-alpha/1\n")
            with server.serve(with_app, args.port) as http:
                print(f"Sluice {VERSION}   http://127.0.0.1:{http.server_port}", flush=True)
                if wsl:
                    print("WSL dashboard preview. Executable checks are pending isolation qualification.", flush=True)
                elif linux and not native_sandbox.available():
                    print("Linux isolation preflight failed. Native tests and sandboxed scanners are unavailable.", flush=True)
                for name in ("semgrep", "gitleaks"):
                    if not shutil.which(name, path=bundled_tools.tool_path(tool_path)):
                        print(f"{name} unavailable. Its check will show a coverage limitation. See GUIDE.md.", flush=True)
                http.serve_forever()
        finally:
            with_app.close()
    except BlockingIOError:
        parser.exit(2, "This case store is already open. Use the running dashboard or stop its server before restarting.\n")
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError) as exc:
        if isinstance(exc, OSError) and exc.errno == errno.EADDRINUSE:
            parser.exit(2, f"Port {args.port} is already in use. Open the running dashboard or choose another --port.\n")
        parser.exit(2, f"Could not start Sluice: {exc}\n")
    return 0

