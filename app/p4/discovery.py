"""Resolve case evidence notes and the frozen, provenance-bearing P4 policy catalog."""
import hashlib
import json
from pathlib import Path
import re

from restricted_paths import matches_restricted_marker

MAX_ITEMS = 32
MAX_NOTE_BYTES = 16 * 1024
CATALOG = Path(__file__).resolve().parent / 'policy/catalog.json'
CATALOG_SHA256 = '2a9a9b17db8aaea801eac9477c3864f0da8b3231e1c7f1aabec980c987d2cb71'


def _read(path: Path, limit: int) -> bytes:
    if (not path.is_file() or path.stat().st_size > limit or path.resolve() != path):
        raise ValueError(f"Select a regular local file within the size limit: {path}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"File exceeded the intake limit: {path}")
    return data


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _record(text: str, source: str, scope: str, kind: str, status: str, sha256: str,
            locator: str, **metadata) -> dict:
    row = dict(text=text, source=source, scope=scope, kind=kind, status=status,
               sha256=sha256, locator=locator, architecture_status="unknown", **metadata)
    digest = _digest(json.dumps(row, sort_keys=True, ensure_ascii=False).encode())
    return {"id": "EV-" + digest[:24], **row}


def _field(value, label: str, limit: int = 2000) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"Supply a nonempty {label} within {limit} characters.")
    return value.strip()


def _explicit(path: Path, data: bytes) -> list[dict]:
    document = data.decode("utf-8")
    source, pin = str(path), _digest(data)
    paragraphs = list(re.finditer(r"(?:^|(?<=\n))[^\n].*?(?=\n[ \t]*\n|\Z)",
                                  document.replace("\r\n", "\n"), flags=re.DOTALL))
    if not 1 <= len(paragraphs) <= MAX_ITEMS:
        raise ValueError(f"An evidence note must contain between 1 and {MAX_ITEMS} paragraphs.")
    rows = []
    for paragraph in paragraphs:
        statement = _field(paragraph.group().strip(), "evidence paragraph")
        line = paragraph.string.count("\n", 0, paragraph.start()) + 1
        rows.append(_record(statement, source, path.name, "evidence", "documented declaration",
                            pin, f"L{line}"))
    return rows


def discover(sources, *, pin_inputs=False):
    if not 1 <= len(sources) <= 8:
        raise ValueError('Select between one and eight case evidence notes.')
    catalog = CATALOG.read_bytes()
    if _digest(catalog) != CATALOG_SHA256:
        raise ValueError('Packaged policy catalog differs from the reviewed version.')
    records, pins = {}, {}
    for source in sorted(set(sources)):
        path = Path(source).absolute()
        if path.suffix.lower() != '.md' or any(map(matches_restricted_marker, path.parts)):
            raise ValueError('A case evidence note is required.')
        data = _read(path, MAX_NOTE_BYTES)
        pins[str(path)] = _digest(data)
        for record in _explicit(path, data):
            records[record['id']] = record
    result = dict(evidence=[records[key] for key in sorted(records)], rules=json.loads(catalog), gaps=[])
    if pin_inputs:
        result['source_pins'] = pins
    return result
