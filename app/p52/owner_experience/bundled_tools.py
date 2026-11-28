"""Resolve scanner assets from the private installation."""

import json
import os
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3] / 'scanners'
PROFILE = ROOT / 'osv-default.json'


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
