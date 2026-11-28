"""Append-only per-run action receipts, separate from assessed projects."""
import json
import fcntl
from contextlib import contextmanager
import os
from pathlib import Path
import re
import tempfile
from time import time_ns
from uuid import uuid4



def run_dir(label, home):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", label):
        raise ValueError("Run name must be a simple label.")
    path = home / label
    if path != path.resolve():
        raise ValueError("Output must be in a local P3 run directory without symlinks.")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


@contextmanager
def serial_run(directory):
    """Take one decision snapshot per action, including concurrent CLI sessions."""
    fd = os.open(directory / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def append(directory, receipt):
    record = dict(receipt, id=f"{time_ns()}-{uuid4().hex[:12]}")
    with tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False) as tmp:
        try:
            json.dump(record, tmp, indent=2, ensure_ascii=False, allow_nan=False)
            tmp.write("\n")
            tmp.flush()
            os.fsync(tmp.fileno())
        except BaseException:
            Path(tmp.name).unlink(missing_ok=True)
            raise
    os.replace(tmp.name, directory / (record["id"] + ".json"))
    return record
