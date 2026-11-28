"""Import immutable, operator-staged execution records without accepting request paths."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

MAX_FILE = 32 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024


def binding(ident, view):
    return dict(case_id=ident, revision=view['source'], measurement_digest=view['measured']['engineering_sha256'])


def check_binding(document, expected):
    if not isinstance(document, dict) or any(document.get(k) != v for k, v in expected.items()):
        raise ValueError('Evidence does not match the case, source revision and original measurement.')


def validate_document(doc, expected):
    check_binding(doc, expected)
    if type(doc.get('schema')) is not int or doc['schema'] != 1:
        raise ValueError('Unsupported independent receipt schema.')
    def text(value, limit=2400):
        if not isinstance(value, str) or not value.strip() or len(value) > limit:
            raise ValueError('Missing or oversized independent receipt description.')
    def texts(values, count):
        if not isinstance(values, list) or not 1 <= len(values) <= count:
            raise ValueError('Independent receipt requires a bounded list of descriptions.')
        for value in values:
            text(value)
    text(doc.get('environment'))
    if 'print_summary' in doc:
        text(doc['print_summary'], 420)
    if not isinstance(doc.get('decision'), dict):
        raise ValueError('Missing operator decision.')
    text(doc['decision'].get('title'), 200)
    text(doc['decision'].get('detail'))
    texts(doc.get('limitations'), 32)
    texts(doc.get('next_steps'), 32)
    checks = doc.get('checks')
    if not isinstance(checks, list) or not 1 <= len(checks) <= 32:
        raise ValueError('Provide between one and 32 independent check receipts.')
    for check in checks:
        if not isinstance(check, dict):
            raise ValueError('Invalid independent check.')
        text(check.get('name'), 200)
        text(check.get('summary'))
        if 'assurance_check' in check:
            text(check['assurance_check'],40)
        texts(check.get('command'), 100)
        status = check.get('status')
        if status not in ('passed', 'failed', 'blocked', 'partial', 'skipped') or 'exit_code' not in check:
            raise ValueError('Invalid independent check status.')
        code = check['exit_code']
        if (code is not None and type(code) is not int or status == 'passed' and code != 0
                or status == 'failed' and code in (0, None) or status == 'skipped' and code is not None):
            raise ValueError('Exit code conflicts with the independent check status.')
        name = check.get('artifact')
        if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,150}', name) or name == 'receipt.json':
            raise ValueError('An independent artifact must be a plain filename.')
        if not isinstance(check.get('sha256'), str) or not re.fullmatch('[0-9a-f]{64}', check['sha256']):
            raise ValueError('Missing or invalid SHA-256 for an independent artifact.')


def _read(folder, name, limit):
    if folder != folder.resolve():
        raise ValueError('Linked evidence directories are unsupported.')
    flags = os.O_RDONLY | os.O_NOFOLLOW
    directory = os.open(folder, flags | os.O_DIRECTORY)
    try:
        dir_stat = os.fstat(directory)
        if dir_stat.st_uid != os.geteuid() or dir_stat.st_mode & 0o022:
            raise ValueError('The evidence directory must be operator-owned and protected from other writers.')
        fd = os.open(name, flags | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, 'rb') as source:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                    or info.st_mode & 0o022 or info.st_size > limit):
                raise ValueError('Invalid file type, ownership, permissions or size for evidence.')
            content = source.read(limit + 1)
            if len(content) > limit:
                raise ValueError('Evidence exceeds the reading budget.')
            return content
    finally:
        os.close(directory)


def available(case):
    inbox = case.parent / 'operator-receipts' / case.name
    return inbox == inbox.resolve() and (inbox / 'receipt.json').is_file() and not (inbox / 'receipt.json').is_symlink()


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _retain(directory, raw):
    pin = _sha(raw)
    final = directory / pin
    if final.exists():
        if _sha(_read(directory, pin, len(raw))) != pin:
            raise ValueError('Previously retained evidence changed.')
        return pin
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as temp:
        try:
            temp.write(raw)
            temp.flush()
            os.fsync(temp.fileno())
        except BaseException:
            Path(temp.name).unlink(missing_ok=True)
            raise
    os.replace(temp.name, final)
    return pin


def import_staged(case, expected):
    inbox = case.parent / 'operator-receipts' / case.name
    raw = _read(inbox, 'receipt.json', 256 * 1024)
    document = json.loads(raw)
    validate_document(document, expected)
    artifacts = {}
    total = 0
    for check in document['checks']:
        content = _read(inbox, check['artifact'], min(MAX_FILE, MAX_TOTAL - total))
        total += len(content)
        if _sha(content) != check['sha256']:
            raise ValueError('Independent artifact differs from its declared content hash.')
        artifacts[check['sha256']] = content
    target = case / 'inputs' / 'independent-receipts'
    if target != target.resolve():
        raise ValueError('Invalid retained evidence directory.')
    target.mkdir(mode=0o700, exist_ok=True)
    for content in artifacts.values():
        _retain(target, content)
    return _retain(target, raw)


def retained(case, pin, expected):
    if not isinstance(pin, str) or not re.fullmatch('[0-9a-f]{64}', pin):
        raise ValueError('Invalid retained receipt digest.')
    directory = case / 'inputs' / 'independent-receipts'
    raw = _read(directory, pin, 256 * 1024)
    if _sha(raw) != pin:
        raise ValueError('Retained independent receipt changed.')
    document = json.loads(raw)
    validate_document(document, expected)
    total = 0
    for check in document['checks']:
        content = _read(directory, check['sha256'], min(MAX_FILE, MAX_TOTAL - total))
        total += len(content)
        if _sha(content) != check['sha256']:
            raise ValueError('Retained independent artifact changed.')
    return document


def artifact(case, check):
    content = _read(case / 'inputs' / 'independent-receipts', check['sha256'], MAX_FILE)
    if _sha(content) != check['sha256']:
        raise ValueError('Retained independent artifact changed.')
    return content
