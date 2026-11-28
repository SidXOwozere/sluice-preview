"""Bounded committed-source reads. No checkout, hooks, target execution or writes."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import stat

from restricted_paths import matches_restricted_marker

MAX_FILES = 2500
MAX_BLOB = 128 * 1024
MAX_FOLDER_BYTES = 16 * 1024 * 1024
MAX_PACKAGE_BYTES = 2 * 1024 * 1024
MAX_TEST_BYTES = 1024 * 1024
COMMIT_SHA = re.compile(r'[a-f0-9]{40}|[a-f0-9]{64}')
PACKAGE_FILES = {'package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock',
                 'pnpm-lock.yaml', 'pnpm-workspace.yaml', 'bun.lock', 'composer.json', 'composer.lock',
                 'pyproject.toml', 'requirements.txt', 'poetry.lock', 'uv.lock', 'Pipfile.lock',
                 'Cargo.toml', 'Cargo.lock', 'go.mod', 'go.sum', 'Gemfile', 'Gemfile.lock'}
MAX_SCANNED = 10000
EXCLUDED = {'.git', '.codex', '.agents', 'node_modules', 'vendor', '.venv', 'dist', 'build', '__pycache__'}
SUFFIXES = {'.py','.mjs','.cjs','.mts','.cts','.rst','.js','.ts','.tsx','.jsx','.json','.toml','.yaml','.yml','.md','.txt','.html','.css','.sql','.rb','.cs','.go','.rs','.php','.java','.xml','.ini','.cfg','.sh'}


def direct_path(value, roots):
    if not isinstance(value, str) or not Path(value).is_absolute() or '\x00' in value or '..' in Path(value).parts:
        raise ValueError('Enter an absolute local checkout/folder path inside an allowed source folder.')
    path = Path(value)
    if path != path.resolve() or not path.exists() or not any(path == r or path.is_relative_to(r) for r in roots):
        raise ValueError('Source path is missing, linked or outside the allowed source folders.')
    return path


def permitted(name):
    path = PurePosixPath(name)
    lowered = name.lower()
    return (not any(ord(c)<32 or c in ':\\' for c in name) and not path.is_absolute() and '..' not in path.parts and not any(p.lower() in EXCLUDED for p in path.parts)
            and not any(map(matches_restricted_marker, path.parts))
            and not any(p.startswith('.') and p not in {'.github','.gitlab-ci.yml'} for p in path.parts)
            and not re.search(r'(^|[/_.-])(secret|secrets|credential|credentials|private|token|password|passwd|auth\.json)([/_.-]|$)',lowered)
            and (path.suffix.lower() in SUFFIXES or path.name == 'Makefile' or path.name in PACKAGE_FILES) and len(name) < 240)


def test_source(name):
    path = PurePosixPath(name)
    return (path.suffix.lower() in {'.py','.mjs','.cjs','.mts','.cts','.js','.ts','.tsx','.jsx','.rb','.cs','.go','.rs','.php','.java'}
            and (any(part.lower() in {'test','tests','spec','specs','__tests__'} for part in path.parts[:-1])
                 or path.name in {'test.py','tests.py'} or path.name.startswith('test_')
                 or path.stem.endswith(('_test','_spec','Test','Tests','.test','.spec'))))


def source_byte_limit(name):
    path = PurePosixPath(name)
    if path.name in PACKAGE_FILES or path.name.endswith(('.cdx.json', '-pnpm-lock.yaml')):
        return MAX_PACKAGE_BYTES
    if path.suffix.lower() == '.css':
        return MAX_TEST_BYTES
    return MAX_TEST_BYTES if test_source(name) else MAX_BLOB


def admission_priority(name):
    path = PurePosixPath(name)
    # Choose root package configuration first. Reserve space for actual
    # application modules before spending the remainder on fixtures and prose.
    if path.name in PACKAGE_FILES:
        return (0, len(path.parts), name)
    if len(path.parts) == 1 and path.name.lower().startswith(('readme', 'contributing')):
        return (1, 0, name)
    if path.suffix.lower() in {'.py','.js','.jsx','.ts','.tsx','.cjs','.mjs','.mts','.cts','.php','.go','.rs','.rb','.cs','.java'}:
        return (3 if test_source(name) else 2, len(path.parts), name)
    return (4, len(path.parts), name)


class GitCommandError(ValueError):
    """A Git command exited unsuccessfully after its local output was captured."""


def git(root, *args, limit=2_000_000, input_stream=None):
    env = {'PATH':os.environ.get('PATH','/usr/bin:/bin'), 'HOME':'/nonexistent', 'GIT_CONFIG_NOSYSTEM':'1',
           'GIT_CONFIG_GLOBAL':'/dev/null', 'GIT_NO_LAZY_FETCH':'1', 'GIT_NO_REPLACE_OBJECTS':'1', 'GIT_OPTIONAL_LOCKS':'0', 'GIT_TERMINAL_PROMPT':'0', 'LC_ALL':'C'}
    cmd = ['git','--no-optional-locks','-c','protocol.allow=never','-c','credential.helper=','-c','core.fsmonitor=false','-c','core.hooksPath=/dev/null','-C',str(root),*args]
    import tempfile
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        process = subprocess.Popen(cmd,env=env,stdin=input_stream or subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True)
        try:
            import time,signal
            deadline=time.monotonic()+15
            while process.poll() is None:
                if time.monotonic()>deadline or out.tell()>limit or err.tell()>65536:
                    raise ValueError('Repository read exceeded its time or output budget.')
                time.sleep(.02)
        except BaseException:
            import signal
            if process.poll() is None:
                try:os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                finally:process.wait(timeout=2)
            raise
        if process.returncode:
            if os.fstatvfs(out.fileno()).f_bavail == 0:
                raise ValueError('Sluice ran out of temporary storage while reading Git. Free space or restart with TMPDIR on a local disk with room, then retry.')
            raise GitCommandError('Could not read this committed standalone Git repository.')
        if out.tell() > limit:
            raise ValueError('Repository read exceeds the bounded inventory limit.')
        out.seek(0)
        return out.read(limit+1)


def directory_fd(root,parts=()):
    root = Path(root)
    if not root.is_absolute():
        raise ValueError('Source root must be absolute.')
    components = (*root.parts[1:], *parts)
    flags = os.O_DIRECTORY | os.O_NOFOLLOW
    search = flags | getattr(os, 'O_SEARCH', os.O_RDONLY)
    read = flags | os.O_RDONLY
    fd = os.open(root.anchor, search if components else read)
    try:
        for index, part in enumerate(components, 1):
            child = os.open(part, read if index == len(components) else search, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def local_bytes(root,name,limit=MAX_BLOB):
    """Open every directory/leaf without following links, and hash these same bytes."""
    fd=directory_fd(root,PurePosixPath(name).parts[:-1])
    try:
        leaf=os.open(PurePosixPath(name).name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
        with os.fdopen(leaf,'rb') as stream:
            info=os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):raise ValueError('Source is no longer a regular file.')
            if info.st_size>limit:return None
            data=stream.read(limit+1)
            if len(data)>limit:return None
            return data
    finally:os.close(fd)


def folder_inventory(root):
    entries={};excluded=0;scanned=0;used=0;capped=False;pending=[()];candidates=[]
    while pending:
        parts=pending.pop();fd=directory_fd(root,parts);children=[]
        try:
            with os.scandir(fd) as iterator:
                for item in iterator:
                    scanned+=1
                    if scanned>MAX_SCANNED:capped=True;break
                    children.append((item.name,item.is_dir(follow_symlinks=False),item.is_file(follow_symlinks=False)))
        finally:os.close(fd)
        for name,is_dir,is_file in sorted(children):
            relative=PurePosixPath(*parts,name).as_posix()
            if is_dir:
                if permitted(relative+'/source.py'):pending.append((*parts,name))
                else:excluded+=1
                continue
            if not is_file or not permitted(relative):excluded+=1;continue
            candidates.append(relative)
        if capped:break
    for relative in sorted(candidates,key=admission_priority):
        data=local_bytes(root,relative,source_byte_limit(relative))
        if data is None or b'\x00' in data:excluded+=1;continue
        try:data.decode('utf-8')
        except UnicodeDecodeError:excluded+=1;continue
        if used+len(data)>MAX_FOLDER_BYTES:capped=True;excluded+=1;continue
        used+=len(data);entries[relative]=hashlib.sha256(data).hexdigest()
    if not entries:raise ValueError('No permitted UTF-8 source files were found in this folder.')
    pin=hashlib.sha256(json.dumps(entries,sort_keys=True).encode()).hexdigest()
    return dict(source_kind='folder',snapshot=pin,files=entries,excluded=excluded,capped=capped,
                scope='Bounded current-folder snapshot, not committed Git HEAD. Links, hidden/secret-like paths, dependencies, binaries and oversized files excluded; traversal/file/byte caps may omit additional files.')


def repository_inventory(root, *, commit=None):
    if not (root/'.git').is_dir() or (root/'.git').is_symlink():
        raise ValueError('Choose a direct standalone Git root, not a worktree link.')
    revision = commit or 'HEAD'
    if commit is not None and not COMMIT_SHA.fullmatch(commit):
        raise ValueError('Choose an exact Git commit.')
    pinned = git(root,'rev-parse','--verify',revision+'^{commit}',limit=256).decode().strip()
    if not COMMIT_SHA.fullmatch(pinned) or commit is not None and pinned!=commit:
        raise ValueError('The exact Git commit is unavailable.')
    commit = pinned
    raw = git(root,'ls-tree','-r','-z',commit)
    entries = {}
    excluded = 0
    for item in raw.split(b'\0'):
        if not item: continue
        metadata, encoded = item.split(b'\t',1)
        mode, kind, blob = metadata.decode().split()
        name = encoded.decode('utf-8','replace')
        if mode not in ('100644','100755') or kind != 'blob' or not permitted(name):
            excluded += 1; continue
        if any(ord(c)<32 or c in ':\\' for c in name):
            excluded += 1; continue
        entries[name] = blob
    if not entries:
        raise ValueError('No permitted committed text files were found.')
    return dict(commit=commit,files=entries,excluded=excluded,scope='Committed HEAD only. Working tree, secret-like paths, dependencies, links and binaries excluded.')
