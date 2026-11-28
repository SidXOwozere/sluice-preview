"""Start the single-developer Sluice alpha on loopback."""
import argparse
import errno
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

from p4.reproduce import (LINUX_RUNTIME, LINUX_SYSTEM_PATH, qualify_wsl, windows_subsystem_for_linux,
                          wsl_execution_blocked, wsl_local_storage)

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


def codex_signed_in(path):
    if path and path.is_file():
        try:
            return subprocess.run([str(path), 'login', 'status'], cwd='/', stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            pass
    return False


def linux_setup(agent, execution_requested):
    """Select a checkout before opening the loopback dashboard."""
    if not sys.stdin.isatty():
        raise ValueError('Run sluice --setup in a Debian terminal, or start it with --allow-source.')
    here = Path.cwd()
    fallback = str(here) if (here/'.git').exists() else ''
    entered = input(f'Git checkout [{fallback or "absolute path"}]: ').strip() or fallback
    if not entered:
        return None
    root = Path(entered).expanduser().resolve(strict=True)
    if not (root/'.git').exists():
        raise ValueError('Choose the top-level folder of the Git checkout, where its .git entry lives.')
    if not execution_requested:
        return root, False, False
    cli = agent.cli_path()
    if cli and cli.is_relative_to(root):
        raise ValueError('Choose a Codex executable outside the assessed checkout.')
    codex = codex_signed_in(cli)
    print('1 Scan only · 2 Offer isolated test approvals' + (' · 3 Offer tests and scoped Codex tasks' if codex else ''))
    selected = input('Setup choice [1]: ').strip() or '1'
    if selected not in ('1','2') and not (selected=='3' and codex):
        hint = ' Sign in to the configured Linux Codex CLI to use option 3.' if not codex else ''
        raise ValueError('Choose one of the displayed setup options.' + hint)
    return root, selected in ('2','3'), selected=='3'


def macos_setup(agent):
    """Get source and execution consent in a local OS dialog."""
    def dialog(script):
        result = subprocess.run(['/usr/bin/osascript', '-e', script], text=True, capture_output=True)
        if result.returncode == 0:
            return result.stdout.rstrip('\n')
        if '(-128)' in result.stderr:
            return None
        raise OSError('Could not open the macOS setup dialog. Launch Sluice from your Terminal.')

    selected = dialog('POSIX path of (choose folder with prompt "Choose the root of a local Git checkout for Sluice.")')
    if not selected:
        return None
    root = Path(selected).resolve(strict=True)
    if not (root/'.git').exists():
        raise ValueError('Choose the top-level folder of the Git checkout, where its .git entry lives.')

    signed_in = codex_signed_in(agent.cli_path())
    prompt = ('Sluice will scan this Git checkout locally. Choose whether to offer separately approved tests and Codex tasks.'
              if signed_in else
              'Sluice will scan this Git checkout locally. To use Codex, sign in to the supported Codex CLI and reopen setup.')
    options = '{"Scan only", "Enable test approvals", "Enable Codex and tests"}' if signed_in else '{"Scan only", "Enable test approvals"}'
    selected_mode = dialog(f'button returned of (display dialog "{prompt}" with title "Sluice" '
                           f'buttons {options} default button "Scan only")')
    if not selected_mode:
        return None
    if selected_mode not in ('Scan only', 'Enable test approvals') and not (signed_in and selected_mode == 'Enable Codex and tests'):
        raise ValueError('Choose one of the displayed setup options.')
    return root, selected_mode != 'Scan only', selected_mode == 'Enable Codex and tests'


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
    parser.add_argument("--setup", action="store_true", help="Choose a local Git checkout and start a new dashboard review.")
    parser.add_argument("--wsl-trial", action="store_true", help="Exercise the WSL 2 isolation preflight for this supervised trial.")
    parser.add_argument("--codex-cli", type=Path, help="Operator-installed native Linux Codex for scoped verification.")
    args = parser.parse_args(argv)
    if not linux and (system != 'Darwin' or platform.machine() != 'arm64'):
        parser.error("Use the Apple Silicon macOS alpha or Linux preview. Native Windows is pending isolation qualification.")
    if linux and os.geteuid() == 0:
        parser.error("Run the Linux preview under your own non-root account.")
    from . import bundled_tools, engineering_agent, native_sandbox
    from .transport import server
    wsl = windows_subsystem_for_linux()
    cli = None
    if args.codex_cli:
        if not linux:
            parser.error("--codex-cli only applies to Linux. macOS uses the supported desktop CLI.")
        try:
            cli = engineering_agent.configure_linux_cli(args.codex_cli.expanduser())
        except (ValueError, OSError) as exc:
            parser.error(str(exc))
    if args.wsl_trial:
        try:
            qualify_wsl([APP.parent, args.home.expanduser().absolute(),
                         *([bundled_tools.ROOT] if bundled_tools.PROFILE.is_file() else []),
                         *([cli] if cli else [])])
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            parser.error(str(exc))
    if args.setup:
        if args.allow_source or args.trust_tests or args.enable_hosted_ai or args.disable_health_ai or args.doctor:
            parser.error("Use --setup without source or AI consent flags.")
        try:
            selection = (linux_setup(engineering_agent, not wsl or args.wsl_trial)
                         if linux else macos_setup(engineering_agent))
        except (OSError, ValueError, EOFError) as exc:
            parser.error(str(exc))
        if selection is None:
            return 0
        root, allow_tests, args.enable_hosted_ai = selection
        args.allow_source = [root]
        args.trust_tests = [root] if allow_tests else []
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
            parser.error("Scoped Linux Codex needs a native --codex-cli and verified isolation.")
        parser.error("The supported Codex desktop CLI is missing. Install and configure it separately or omit --enable-hosted-ai.")
    if args.doctor:
        if wsl_execution_blocked():
            host = 'WSL dashboard preview'
        elif wsl:
            host = 'WSL 2 operator-supervised execution trial'
        else:
            host = f'Linux {platform.release()} (preview)' if linux else f'macOS {platform.mac_ver()[0]}'
        print(f"Sluice {VERSION} | {platform.machine()} {host}")
        print(f"{'System' if linux else 'Private'} CPython {platform.python_version()} | {sys.executable}")
        for name, use in TOOLS.items():
            path = shutil.which(name, path=bundled_tools.tool_path(tool_path))
            print(f"{name}: {path or 'unavailable'} ({use})")
        if wsl_execution_blocked():
            print("Bubblewrap: executable checks on WSL are pending isolation qualification")
        elif linux:
            print("Bubblewrap:", "verified by isolation preflight" if native_sandbox.available() else
                  "unavailable; isolated checks require system Bubblewrap with enabled user namespaces")
        print(f"Offline OSV: {args.osv_config or ('bundled offline snapshots' if profile else 'unconfigured; dependency advisory coverage unavailable')}")
        print("Hosted investigation:", ("scoped verification; task approval required" if linux else
                                        "operator enabled; case consent required") if args.enable_hosted_ai else "disabled")
        return 0
    roots = [p.expanduser().absolute() for p in args.allow_source]
    trusted = [p.expanduser().absolute() for p in args.trust_tests]
    if any(p != p.resolve() or not p.is_dir() for p in roots):
        parser.error("--allow-source must name an existing direct directory; use its physical absolute path.")
    if any(p not in roots for p in trusted):
        parser.error("--trust-tests requires the same path in --allow-source.")
    if cli and any(cli.is_relative_to(p) for p in (*roots, args.home.expanduser().absolute())):
        parser.error("Choose a Codex executable outside the assessed checkout and private case store.")
    if args.wsl_trial:
        try:
            for root in roots:
                wsl_local_storage(root)
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            parser.error(str(exc))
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
                url = f"http://127.0.0.1:{http.server_port}"
                print(f"Sluice {VERSION}   {url}", flush=True)
                if args.setup and not linux:
                    subprocess.run(['/usr/bin/open', url + '/?new=1'], check=False)
                elif args.setup:
                    print(f"Open {url}/?new=1 in your browser to start the scan.", flush=True)
                if wsl_execution_blocked():
                    print("WSL dashboard preview. Executable checks are pending isolation qualification.", flush=True)
                elif wsl:
                    print("WSL 2 supervised trial. This session passed the local isolation preflight.", flush=True)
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

