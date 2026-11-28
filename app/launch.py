"""Load only the application and the selected interpreter's standard library."""
from pathlib import Path
import sys

if sys.platform == 'linux':
    if sys.version_info < (3, 11) or not Path(sys.executable).resolve().is_relative_to('/usr/bin'):
        raise SystemExit("The Linux preview requires a system CPython 3.11 or newer under /usr/bin.")
    if not sys.flags.isolated or not sys.flags.no_site:
        raise SystemExit("Start the Linux preview with /usr/bin/python3 -I -S -B app/launch.py.")
elif sys.platform == 'darwin':
    if sys.version_info[:3] != (3, 14, 10) or not sys.flags.isolated or not sys.flags.no_site:
        raise SystemExit("Start the installed bin/architecture-assurance command to use the qualified private Python runtime.")
else:
    raise SystemExit("Native Windows is pending qualification. See the WSL 2 dashboard preview in README.md."
                     if sys.platform == 'win32' else "This operating system has no Sluice runtime.")
sys.path.insert(0, str(Path(__file__).resolve().parent))
from p52.owner_experience.__main__ import main

if __name__ == "__main__":
    raise SystemExit(main())

