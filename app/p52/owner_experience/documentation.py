"""Check local Markdown destinations and documented npm scripts against pinned sources."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import stat
from urllib.parse import unquote, urlsplit

from .analysis import sources

LINK = re.compile(r'(?<!!)\[[^\]\n]+\]\(([^\s()<>]+)\)')
SECTION = re.compile(r'^\s*(?:#{1,6}\s+|==+\s*)(.+?)(?:\s*==+)?\s*$')
SHELL_FENCES = {'', 'sh', 'shell', 'bash', 'zsh', 'console', 'terminal', 'shell-session'}
SCRIPT_ALIASES = {'test': 'test', 't': 'test', 'tst': 'test', 'start': 'start',
                  'stop': 'stop', 'restart': 'restart'}
SCOPE_FLAG = re.compile(r'^(?:--(?:prefix|workspace|workspaces|global|location)(?:=|$)|-[wCg])')
TOPICS = {
    'installation': r'install|getting started|quickstart|set.?up',
    'development': r'develop|contribut|testing|build',
    'architecture': r'architect|design|components',
    'operations': r'operat|deploy|troubleshoot|monitor',
}


def destination_exists(root, entry, name):
    if name == '.':
        return True
    if name in entry['files']:
        return True
    if entry.get('commit'):
        listing = sources.git(root, 'ls-tree', '-z', entry['commit'], '--', ':(literal)' + name)
        if not listing:
            return False
        return True if listing.split(b' ',1)[0] in {b'100644',b'100755',b'040000'} else None
    parent = PurePosixPath(name)
    try:
        directory = sources.directory_fd(root, parent.parts[:-1])
        try:
            mode = os.stat(parent.name, follow_symlinks=False, dir_fd=directory).st_mode
        finally:
            os.close(directory)
        return True if stat.S_ISREG(mode) or stat.S_ISDIR(mode) else None
    except FileNotFoundError:
        return False
    except OSError:
        return None


def nearest_manifest(path, root, entry, present, basename='package.json'):
    for directory in PurePosixPath(path).parents:
        candidate = str(directory / basename)
        if candidate not in present:
            present[candidate] = destination_exists(root, entry, candidate)
        # A nearer linked, unreadable or omitted manifest must not fall through
        # to a different package. Only an admitted file can supply its scripts.
        if present[candidate] is not False:
            return candidate
    return None


def declared_scripts(text, composer=False):
    if text is not None:
        try:
            scripts = json.loads(text).get('scripts', {})
            if isinstance(scripts, dict) and all(isinstance(s, str) or
                    (composer and isinstance(s,list) and all(isinstance(v,str) for v in s)) for s in scripts.values()):
                return scripts
        except (ValueError, AttributeError, RecursionError):
            pass
    return None


def command_spans(body):
    """Extract complete inline code spans, or a standalone command/list entry."""
    if '`' not in body:
        yield re.sub(r'^\s*(?:[-*+]\s+|\d+[.)]\s+)?', '', body)
        return
    opening = None
    for tick in re.finditer(r'`+', body):
        if opening is None:
            opening = tick
        elif len(opening[0]) == len(tick[0]):
            yield body[opening.end():tick.start()]
            opening = None


def command_candidates(body, fenced, changed_directory):
    candidates = []
    spans = [body] if fenced else command_spans(body)
    for span in spans:
        content = re.sub(r'^\s*(?:[>$]\s+)?', '', span)
        parts = [part.strip() for part in content.split('&&')]
        if not all(re.fullmatch(r'[\w@./:=+-]+(?:[ \t]+[\w@./:=+-]+)*', part) for part in parts):
            if any(re.match(r'^(?:cd|pushd|popd)(?:\s|$)', part) for part in parts):
                changed_directory = True
            continue
        for part in parts:
            verb = part.split(maxsplit=1)[0]
            if verb in {'cd', 'pushd', 'popd'}:
                changed_directory = True
            if verb in {'npm', 'pnpm', 'yarn', 'bun', 'composer'}:
                candidates.append((part, changed_directory))
    return candidates, changed_directory


def npm_procedure(command, path, line, manifest, scripts, changed_directory):
    if '://' in command:
        return
    words = command.split()
    if len(words) < 2 or not re.fullmatch(r'[a-z][a-z-]*', words[1]):
        return
    manager, verb, args = words[0], words[1], words[2:]
    script = SCRIPT_ALIASES.get(verb) if manager == 'npm' else None
    if manager in {'pnpm','yarn'} and verb in {'test','start'}:
        script = verb
    if manager in {'pnpm','yarn','composer'} and scripts and verb in scripts:
        script = verb
    if verb in {'run', 'run-script'}:
        if not args or args[0].startswith('-') or '=' in args[0]:
            return
        script, args = args[0], args[1:]
    elif verb in {'config', 'set', 'token', 'login', 'adduser', 'profile', 'access'}:
        return
    if script and args and not args[0].startswith('-'):
        return
    # Exclude credential-related arguments and environment assignments.
    if any(re.search(r'auth|token|password|passwd|secret|credential', arg, re.I) for arg in args):
        return
    if any('=' in arg and not arg.startswith('--') for arg in args):
        return
    options = args[:args.index('--')] if '--' in args else args
    declared = None
    if changed_directory or any(SCOPE_FLAG.match(arg) or arg.startswith(('--filter','--cwd','--dir','--working-dir')) for arg in options):
        status, manifest = 'package scope unknown', None
    elif script is None:
        status = f'documented {manager} invocation'
    elif scripts is None:
        status = 'manifest unavailable'
    else:
        declared = script in scripts
        status = 'declared' if declared else 'undeclared'
    return dict(path=path, line=line, command=command, kind='script' if script else manager,
                script=script, manager=manager, manifest=manifest, declared=declared, status=status)


def measure(files, root, entry, revision):
    docs = {p: s for p, s in files.items() if p.lower().endswith('.md') or
            PurePosixPath(p).name.lower() in ('readme.txt', 'readme.rst')}
    topics, references, procedures, findings = {}, [], [], []
    exists, package_cache = {}, {}
    for path, text in docs.items():
        parent = str(PurePosixPath(path).parent)
        contexts = {}
        fence = None
        shell_fence = changed_directory = False
        for line, body in enumerate(text.splitlines(), 1):
            marker = re.match(r'^\s*(`{3,}|~{3,})', body)
            if marker:
                run = marker[1]
                if fence is None:
                    fence = run
                    language = body[marker.end():].strip().split()
                    shell_fence = not language or language[0].lower() in SHELL_FENCES
                    changed_directory = False
                elif run.startswith(fence):
                    fence = None
                continue
            candidates = []
            if (fence and shell_fence) or (not fence and re.search(r'\b(?:npm|pnpm|yarn|bun|composer)\b', body)):
                candidates, changed_directory = command_candidates(body, bool(fence), changed_directory and bool(fence))
            if candidates:
                for command, override in candidates:
                    basename = 'composer.json' if command.startswith('composer ') else 'package.json'
                    if basename not in contexts:
                        contexts[basename] = nearest_manifest(path, root, entry, exists, basename)
                    manifest = contexts[basename]
                    if manifest not in package_cache:
                        package_cache[manifest] = declared_scripts(files.get(manifest), basename=='composer.json')
                    procedure = npm_procedure(command, path, line, manifest, package_cache[manifest], override)
                    if procedure is None:
                        continue
                    procedures.append(procedure)
                    if procedure['declared'] is False:
                        findings.append(dict(title=f"A documented {procedure['manager']} script has no matching declaration",
                            consequence=f"{manifest} has no explicit script named {procedure['script']}.",path=path,line=line,
                            recommendation='Confirm the intended package and command in the guide.',
                            acceptance='A maintainer can verify the documented invocation for the indicated package.'))
            if fence:
                continue
            heading = SECTION.match(body)
            if heading:
                for topic, pattern in TOPICS.items():
                    if re.search(pattern, heading[1], re.I):
                        topics.setdefault(topic, []).append(dict(path=path,line=line))
            for match in LINK.finditer(re.sub(r'`[^`]*`', '', body)):
                try:
                    url = urlsplit(match[1])
                except ValueError:
                    continue
                if url.scheme or url.netloc or not url.path or url.path.startswith('/'):
                    continue
                target = posixpath.normpath(posixpath.join(parent, unquote(url.path)))
                # A permitted directory has no source suffix of its own.
                if not sources.permitted(target) and not (not PurePosixPath(target).suffix and sources.permitted(target+'/source.md')):
                    continue
                if target not in exists:
                    exists[target] = destination_exists(root, entry, target)
                present = exists[target]
                references.append(dict(path=path,line=line,target=target,exists=present))
                if present is False:
                    findings.append(dict(title='A guide points to a missing file',
                        consequence=f'Readers following the link to {target} cannot reach the referenced instructions.',path=path,line=line,
                        recommendation='Correct the destination or restore the referenced guide.',
                        acceptance=f'The local link at {path}:{line} resolves in the assessed revision.'))
    observations = dict(guides=sorted(docs),sections=topics,references=references,procedures=procedures)
    raw = json.dumps(observations, sort_keys=True).encode()
    return dict(observations=observations,findings=findings,receipt=dict(tool='Owner documentation checks',
        version=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),revision=revision,scope=sorted(docs),
        manifest_sha256={p: hashlib.sha256(files[p].encode()).hexdigest() for p in package_cache if p in files},
        configuration='Markdown relative links, headings and literal npm, pnpm, Yarn, Bun and Composer invocations matched to the nearest applicable manifest.',
        command='p52.owner_experience.documentation.measure(files, root, entry, revision)',exit_status=None,
        status='completed in process' if docs else 'no applicable guides',output_sha256=hashlib.sha256(raw).hexdigest(),
        limitations=['Headings indicate subject presence only. Remote URLs, anchors, reference-style links and general prose correctness remain unverified.',
                     'Script checks establish an explicit manifest declaration. CLI availability, defaults, shell expressions, workspace overrides and actual execution remain unverified.']))
