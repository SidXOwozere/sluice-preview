"""Private durable cases and progress; P4 owns the decision journal."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import threading
import uuid


def now():
    return datetime.now(timezone.utc).isoformat()


def atomic(path, value):
    temp=path.with_name('.'+path.name+'.'+uuid.uuid4().hex)
    fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as f:
        json.dump(value,f,ensure_ascii=False,indent=2,allow_nan=False);f.write('\n');f.flush();os.fsync(f.fileno())
    os.replace(temp,path)


class Store:
    def __init__(self, home):
        self.home=Path(home).absolute()
        if self.home!=self.home.resolve():raise ValueError('Use a direct case-store path.')
        self.home.mkdir(parents=True,exist_ok=True,mode=0o700)
        os.chmod(self.home,0o700)
        self.lock=threading.RLock()

    def path(self, ident):
        if not isinstance(ident,str) or not re.fullmatch(r'case-[a-f0-9]{16}',ident):raise ValueError('Unknown case.')
        path=self.home/ident
        if path.is_symlink() or not path.is_dir():raise ValueError('Unknown case.')
        return path

    def create(self, values):
        with self.lock:
            ident='case-'+uuid.uuid4().hex[:16];folder=self.home/ident;folder.mkdir(mode=0o700)
            meta=dict(values,id=ident,status='queued',stage='intake',created_at=now(),updated_at=now(),error=None)
            atomic(folder/'meta.json',meta)
            self.event(ident,'intake','Request saved. Sources remain read-only.')
            return meta

    def get(self, ident):
        with self.lock:
            path=self.path(ident)/'meta.json'
            if path.is_symlink():raise ValueError('Linked case metadata is invalid.')
            return json.loads(path.read_bytes())

    def update(self, ident, **values):
        with self.lock:
            meta=self.get(ident);meta.update(values,updated_at=now());atomic(self.path(ident)/'meta.json',meta);return meta

    def event(self, ident, stage, message, *, outcome=None):
        with self.lock:
            path=self.path(ident)/'events.jsonl'
            fd=os.open(path,os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'a') as f:
                event=dict(at=now(),stage=stage,message=message)
                if outcome is not None:event['outcome']=outcome
                f.write(json.dumps(event,ensure_ascii=False)+'\n');f.flush()

    def events(self, ident):
        path=self.path(ident)/'events.jsonl'
        if path.is_symlink():raise ValueError('Linked progress log is invalid.')
        with self.lock:
            if not path.exists():return []
            with path.open() as journal:
                return [json.loads(line) for line in journal]

    def list(self):
        result=[]
        for p in self.home.glob('case-*'):
            try:result.append(self.get(p.name))
            except (ValueError,OSError):continue
        return sorted(result,key=lambda m:m['created_at'],reverse=True)

    def recover(self):
        for meta in self.list():
            if meta['status'] in ('running','queued','pausing'):
                self.update(meta['id'],status='paused',error=None)
                self.event(meta['id'],'paused','Server restarted. Resume continues the saved generation.')
