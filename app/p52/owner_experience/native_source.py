"""Materialise bounded regular Git blobs by object ID, including executable modes and fixture assets."""
import hashlib
from p52 import sources
import io
from pathlib import Path, PurePosixPath
import re
import tempfile

from restricted_paths import matches_restricted_marker

MAX_SOURCE = 96 * 1024**2
MAX_FILE = 12 * 1024**2
MAX_FILES = 6000
HIDDEN_CONFIG = {'.npmrc', '.gitignore', '.github', '.gitlab-ci.yml', '.nvmrc', '.node-version',
                 '.browserslistrc', '.editorconfig', '.babelrc', '.eslintrc', '.eslintrc.json',
                 '.eslintignore', '.prettierrc', '.prettierignore', '.changeset'}
RESTRICTED = re.compile(r'(?:^|[/_.-])(?:secret|secrets|credential|credentials|passwd|password|'
                        r'private|tokens?|auth\.json|id_rsa|id_ed25519)(?:[/_.-]|$)', re.I)
KEY_MATERIAL = re.compile(rb'-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|\bgh[pousr]_[a-zA-Z0-9]{30,}|\bnpm_[a-zA-Z0-9]{30,}')


def intake():
    """Expose the bounded reader to native verification integrations."""
    return sources


def clean_name(name):
    pure = PurePosixPath(name)
    if (not name or str(pure) != name or pure.is_absolute() or '..' in pure.parts or
            len(name)>512 or any(ord(c)<32 or c in ':\\' for c in name) or
            any(map(matches_restricted_marker, pure.parts)) or
            any(p.lower() in {'.git','.codex','.agents','node_modules','.venv','vendor','__pycache__'} for p in pure.parts)
            or any(p.startswith('.') and p not in HIDDEN_CONFIG for p in pure.parts)
            or RESTRICTED.search(name) or pure.suffix.lower() in ('.key','.p12','.pfx','.jks','.kdbx')):
        return False
    return True


def tree(root, entry, prefix):
    """Inventory without opening blob contents or walking the working tree."""
    if not entry.get('commit'):
        names = sorted(p[len(prefix):] for p in entry['files'] if p.startswith(prefix))
        return {}, dict(kind='folder snapshot', regular_files=len(names), available_files=len(names),
            excluded_count=entry.get('excluded',0), exclusions=[], mode_evidence='Executable modes unavailable in folder inventory.')
    commit = entry['commit']
    if not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', commit):
        raise ValueError('An immutable Git commit is required.')
    rows = sources.git(root,'ls-tree','--long','-r','-z',commit,limit=2_000_000)
    eligible, excluded = {}, []
    total = 0
    folded = set()
    for row in rows.split(b'\0'):
        if not row:
            continue
        raw, path = row.split(b'\t',1)
        mode, kind, oid, size = raw.split()
        name = path.decode('utf-8')
        if not name.startswith(prefix):
            continue
        name = name[len(prefix):]
        if not clean_name(name) or kind != b'blob' or mode not in (b'100644',b'100755'):
            excluded.append(dict(path=name,reason='Restricted path, link, submodule or unsupported entry.'))
            continue
        if int(size)>MAX_FILE:
            excluded.append(dict(path=name,reason='Above per-file byte budget.'))
            continue
        key = name.casefold()
        if key in folded or any(parent.casefold() in folded for parent in map(str,PurePosixPath(name).parents)):
            raise ValueError('Case-colliding source paths are unsupported.')
        folded.add(key)
        total += int(size)
        if total>MAX_SOURCE or len(eligible)>=MAX_FILES:
            raise ValueError('The committed source exceeds the bounded execution snapshot budget.')
        eligible[name] = (oid.decode(), int(size), mode==b'100755')
    return eligible, dict(kind='committed Git blobs', regular_files=len(eligible)+len(excluded), available_files=len(eligible),
                          bytes=total, executable_files=sum(e[2] for e in eligible.values()),
                          excluded_count=len(excluded), exclusions=excluded,
                          mode_evidence='Git executable mode is restored in both copies.')


def validate_npmrc(data):
    # The selected project may not change the shell, credentials, proxies or registry.
    allowed = {b'ignore-scripts=true',b'audit=false',b'fund=false',b'update-notifier=false',
               b'registry=https://registry.npmjs.org/',b'registry=https://registry.npmjs.org'}
    if any(line.strip() and not line.lstrip().startswith((b';',b'#')) and line.strip() not in allowed
           for line in data.splitlines()):
        raise ValueError('The root .npmrc requires settings outside the approved installation scope.')


def config_blobs(root, index, inventory, files):
    selected={}
    for name in ('.npmrc','.node-version','.nvmrc'):
        if name in index:
            oid,size,_ = index[name]
            if size > 65536:
                raise ValueError('The root package configuration exceeds its verification limit.')
            selected[name]=sources.git(root,'cat-file','blob',oid,limit=65536)
        elif any(row['path']==name for row in inventory['exclusions']):
            raise ValueError('The root package configuration is linked, oversized or unsupported.')
        elif name in files:
            selected[name]=files[name].encode()
    if '.npmrc' in selected:
        validate_npmrc(selected['.npmrc'])
    return selected


def materialize(root, entry, plan, admitted):
    prefix = plan['prefix']
    index, inventory = tree(root,entry,prefix)
    if inventory != plan['execution_source']:
        raise ValueError('The pinned execution source differs from the approved inventory.')
    source, executable, excluded = {}, set(), []
    if not entry.get('commit'):
        for path,text in admitted.items():
            if not path.startswith(prefix):
                continue
            name = path[len(prefix):]
            data=text.encode()
            if hashlib.sha256(data).hexdigest()!=entry['files'].get(path):
                raise ValueError('An admitted file differs from its source pin.')
            if clean_name(name):
                source[name]=data
        return source, executable, excluded
    unique = dict((oid,size) for oid,size,_ in index.values())
    limit = sum(unique.values()) + 110 * len(unique)
    with tempfile.TemporaryFile() as request:
        for oid in unique:
            request.write(oid.encode() + b'\n')
        request.seek(0)
        stream = io.BytesIO(sources.git(root,'cat-file','--batch',input_stream=request,limit=limit))
    blobs = {}
    for oid,size in unique.items():
        if stream.readline().split()!=[oid.encode(),b'blob',str(size).encode()]:
            raise ValueError('The committed source blob inventory changed.')
        data = stream.read(size)
        alg = 'sha1' if len(oid)==40 else 'sha256'
        if stream.read(1)!=b'\n' or hashlib.new(alg,b'blob '+str(size).encode()+b'\0'+data).hexdigest()!=oid:
            raise ValueError('A native execution source blob failed integrity verification.')
        blobs[oid]=data
    for name, (oid, _, mode) in index.items():
        data = blobs[oid]
        if KEY_MATERIAL.search(data):
            excluded.append(dict(path=name, reason='Potential private credential material.'))
            continue
        if name == '.npmrc':
            validate_npmrc(data)
        elif PurePosixPath(name).name == '.npmrc':
            excluded.append(dict(path=name, reason='Separate package npm configuration outside the root invocation.'))
            continue
        source[name]=data
        if mode:
            executable.add(name)
    return source, executable, excluded
