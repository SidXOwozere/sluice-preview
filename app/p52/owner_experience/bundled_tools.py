"""Resolve scanner assets from the private installation."""

import json
import os
from pathlib import Path
import re
import sys

from .offline_osv import copy_pinned


ROOT = Path(__file__).resolve().parents[3] / 'scanners'
# An editable Debian checkout can reuse the verified local installer assets.
if sys.platform == 'linux' and not (ROOT/'osv-default.json').is_file():
    installed = Path.home()/'.local/opt/Sluice/scanners'
    if (installed/'osv-default.json').is_file():
        ROOT = installed
PROFILE = ROOT / 'osv-default.json'
LINUX_SCANNER_ROOT = 'bundled-scanners'


def tool_path(fallback):
    # The bundle contains only the intended standalone scanner entry points.
    return os.pathsep.join((str(ROOT / 'bin'), fallback)) if PROFILE.is_file() else fallback


def default_profile(work):
    if not PROFILE.is_file():
        return None
    config = json.loads(PROFILE.read_bytes())
    config.update(executable=str(ROOT / 'bin/osv-scanner'), database=str(ROOT / 'db'))
    path = Path(work) / 'osv.json'
    path.write_text(json.dumps(config), encoding='utf-8')
    return path


def stage_linux_scanner(name, work):
    """Copy only the requested scanner into the restricted Linux workspace."""
    manifest = json.loads((ROOT/'PACK.json').read_bytes())
    if name == 'semgrep':
        libs = sorted(path for path in manifest if re.fullmatch(r'semgrep/libs/lib[A-Za-z0-9_.+-]+\.so\.[A-Za-z0-9.]+',path))
        if not libs:
            raise ValueError('The bundled Semgrep libraries are missing.')
        paths = ['bin/semgrep', 'semgrep/launch.py', 'semgrep/semgrep-core', *libs]
    elif name == 'gitleaks':
        paths = ['bin/gitleaks']
    else:
        raise ValueError('Unsupported bundled Linux scanner.')
    stage = work/LINUX_SCANNER_ROOT
    for path in paths:
        entry = manifest[path]
        destination = stage/path
        copy_pinned(ROOT/path,destination,entry['sha256'],limit=384*1024**2)
        destination.chmod(0o500 if entry['executable'] else 0o400)
    return str(stage/'bin'/name)
