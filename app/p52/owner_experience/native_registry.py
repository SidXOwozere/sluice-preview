"""Validate modern npm locks and seed an isolated cache with authenticated content."""
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import threading
import time
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler

REGISTRY = 'https://registry.npmjs.org'
MAX_BLOB = 100 * 1024**2
MAX_TOTAL = 1024**3
TARBALL = re.compile(r'/(?:@[A-Za-z0-9_.~-]+/)?[A-Za-z0-9_.~-]+/-/[A-Za-z0-9_.+~-]+\.tgz\Z')


def locked_content(lock, manifest):
    packages = lock.get('packages')
    if lock.get('lockfileVersion') not in (2, 3) or not isinstance(packages, dict) or '' not in packages:
        raise ValueError('A v2 or v3 npm lock with a root package is required.')
    if len(packages) > 8000:
        raise ValueError('The lock exceeds the 8,000-package verification budget.')
    for key in ('dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'):
        if packages[''].get(key, {}) != manifest.get(key, {}):
            raise ValueError(f'Manifest and root lock disagree about {key}.')
    urls = {}
    for path, item in packages.items():
        if not path:
            continue
        if (not isinstance(item, dict) or not path.startswith('node_modules/') or
                '..' in PurePosixPath(path).parts or item.get('link') or item.get('inBundle')):
            raise ValueError('The lock includes linked, bundled or workspace packages outside the registry-only adapter.')
        url = item.get('resolved', '')
        parts = urlsplit(url)
        if (parts.scheme != 'https' or parts.netloc != 'registry.npmjs.org' or parts.query or parts.fragment
                or not TARBALL.fullmatch(parts.path) or '..' in parts.path.split('/')
                or url != REGISTRY + parts.path):
            raise ValueError('Every resolved dependency must be a direct public npm registry tarball.')
        integrity = item.get('integrity', '')
        if not re.fullmatch(r'sha512-[A-Za-z0-9+/]{86}==', integrity):
            raise ValueError('Every locked tarball must have a SHA-512 integrity digest.')
        digest = base64.b64decode(integrity[7:], validate=True)
        if digest in urls and urls[digest] != url:
            raise ValueError('The lock maps one digest to conflicting tarball URLs.')
        urls[digest] = url
    return urls


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError('Registry redirection is outside the approved scope.')


def retrieve(items, destination):
    """Only trusted parent code contacts the exact URLs. Children get private cache copies."""
    roots = [Path.home() / '.npm']
    if os.environ.get('AA_NATIVE_NPM_CACHE'):
        roots.insert(0, Path(os.environ['AA_NATIVE_NPM_CACHE']))
    budget_lock = threading.Lock()
    total_bytes = 0
    deadline = time.monotonic() + 480

    def one(item):
        nonlocal total_bytes
        digest, url = item
        key = digest.hex()
        relative = Path('_cacache/content-v2/sha512', key[:2], key[2:4], key[4:])
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        existing = next((p for root in roots if (p := root / relative).is_file()
                         and p == p.resolve() and p.stat().st_size <= MAX_BLOB), None)
        for source in ('verified cache', 'registry'):
            if time.monotonic() >= deadline:
                raise ValueError('Registry verification exceeded the time budget.')
            if source == 'verified cache' and existing is None:
                continue
            opener = build_opener(ProxyHandler({}), NoRedirect())
            stream = existing.open('rb') if source == 'verified cache' else opener.open(url, timeout=20)
            with stream, target.open('wb') as output:
                verifier, length = hashlib.sha512(), 0
                while chunk := stream.read(256 * 1024):
                    length += len(chunk)
                    with budget_lock:
                        total_bytes += len(chunk)
                        exhausted = total_bytes > MAX_TOTAL
                    if exhausted or length > MAX_BLOB or time.monotonic() >= deadline:
                        raise ValueError('Registry verification exceeded a retrieval budget.')
                    output.write(chunk)
                    verifier.update(chunk)
            if verifier.digest() == digest:
                return source, length
        raise ValueError('Registry tarball failed the lockfile SHA-512 integrity check.')

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(one, items.items()))
    return dict(verified=len(results), downloaded=sum(s == 'registry' for s, _ in results),
                reused=sum(s == 'verified cache' for s, _ in results), bytes=sum(n for _, n in results))
