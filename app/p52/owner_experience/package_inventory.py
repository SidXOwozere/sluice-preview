"""Package boundaries and literal declarations found in admitted manifests."""
import json
from pathlib import PurePosixPath
import re

from . import offline_osv


LOCK_MANAGERS = {'package-lock.json':'npm', 'npm-shrinkwrap.json':'npm', 'yarn.lock':'yarn',
                 'pnpm-lock.yaml':'pnpm', 'bun.lock':'bun', 'composer.lock':'composer',
                 'uv.lock':'uv', 'poetry.lock':'poetry', 'Pipfile.lock':'pipenv',
                 'Cargo.lock':'cargo', 'Gemfile.lock':'bundler', 'go.sum':'go'}
MANAGERS = {'package.json':{'npm','pnpm','yarn','bun'}, 'composer.json':{'composer'},
            'pyproject.toml':{'uv','poetry'}, 'requirements.txt':{'pip'}, 'Pipfile.lock':{'pipenv'},
            'Cargo.toml':{'cargo'}, 'Gemfile':{'bundler'}, 'go.mod':{'go'}}
SAFE_NAME = re.compile(r'[a-zA-Z0-9@_./:+-]{1,180}')


def names(mapping):
    return sorted(k for k in mapping if SAFE_NAME.fullmatch(k)) if isinstance(mapping, dict) else []


def entry_kind(entry):
    if 'kind' in entry:
        return entry['kind']
    # Earlier snapshots retained only the field and path, so the condition or
    # subpath behind an export/browser object cannot be reconstructed from them.
    if entry['path'].endswith(('.d.ts','.d.cts','.d.mts')) or entry['field'] in {'types','typings'}:
        return 'type declaration'
    return {'main':'package entry','module':'package entry','bin':'executable'}.get(entry['field'],'manifest target')


def js_entrypoints(doc, manifest, files):
    root = PurePosixPath(manifest).parent
    targets = [(key,'.',(),doc[key]) for key in ('exports','main','module','bin','types','typings') if key in doc]
    if isinstance(doc.get('browser'),str):
        targets.append(('browser','.',(),doc['browser']))
    entries = set()
    while targets:
        field, selector, conditions, target = targets.pop()
        if isinstance(target, dict):
            for key, branch in target.items():
                if field=='exports' and key.startswith('.'):
                    targets.append((field,key,conditions,branch))
                elif field=='exports':
                    targets.append((field,selector,(*conditions,key),branch))
                elif field=='bin':
                    targets.append((field,key,conditions,branch))
        elif isinstance(target, list):
            targets.extend((field,selector,conditions,v) for v in target)
        elif isinstance(target, str) and SAFE_NAME.fullmatch(target):
            relative = PurePosixPath(target)
            if not relative.is_absolute() and '..' not in relative.parts:
                path = str(root / relative)
                if path in files:
                    typed = (field in {'types','typings'} or path.endswith(('.d.ts','.d.cts','.d.mts')) or
                             any(c=='types' or c.startswith('types@') for c in conditions))
                    kind = 'type declaration' if typed else 'executable' if field=='bin' else 'package entry' if selector=='.' else 'exported subpath'
                    entries.add((field,path,kind,selector if SAFE_NAME.fullmatch(selector) else '(pattern)'))
    return [dict(field=field,path=path,kind=kind,selector=selector) for field,path,kind,selector in sorted(entries)]


def workspace_patterns(doc):
    value = doc.get('workspaces', [])
    if isinstance(value, dict):
        value = value.get('packages')
    return [v for v in value if isinstance(v, str) and re.fullmatch(r'[\w@./*!?{}\[\],-]{1,180}', v)] if isinstance(value, list) else []


def discover(files):
    projects = []
    for path in sorted(files):
        manifest = PurePosixPath(path)
        managers = MANAGERS.get(manifest.name)
        if not managers:
            continue
        locks = [str(manifest.with_name(k)) for k,v in LOCK_MANAGERS.items() if v in managers and str(manifest.with_name(k)) in files]
        inferred = {LOCK_MANAGERS[PurePosixPath(k).name] for k in locks}
        if len(managers) == 1:
            inferred.update(managers)
        item = dict(path=path, project=offline_osv.project_role(path), locks=sorted(locks), scripts=[],
                    runtime=[], development=[], optional=[], peer=[], workspace_patterns=[], entrypoints=[])
        if manifest.name in {'package.json', 'composer.json'}:
            try:
                doc = json.loads(files[path])
                if not isinstance(doc, dict):
                    raise ValueError('manifest is not an object')
            except (ValueError, RecursionError):
                item.update(status='invalid manifest', managers=sorted(inferred))
                projects.append(item)
                continue
            item['name'] = doc.get('name') if isinstance(doc.get('name'), str) and SAFE_NAME.fullmatch(doc['name']) else None
            item['scripts'] = names(doc.get('scripts'))
            item['runtime'] = names(doc.get('dependencies' if manifest.name == 'package.json' else 'require'))
            item['development'] = names(doc.get('devDependencies' if manifest.name == 'package.json' else 'require-dev'))
            if manifest.name == 'package.json':
                item.update(optional=names(doc.get('optionalDependencies')), peer=names(doc.get('peerDependencies')),
                            workspace_patterns=workspace_patterns(doc), entrypoints=js_entrypoints(doc,path,files))
                pin = doc.get('packageManager')
                if isinstance(pin, str) and re.fullmatch(r'(npm|pnpm|yarn|bun)@[a-zA-Z0-9.+_-]{1,160}', pin):
                    item['declared_manager'] = pin
                    inferred.add(pin.split('@')[0])
                workspace = str(manifest.with_name('pnpm-workspace.yaml'))
                if workspace in files:
                    item['workspace_configuration'] = workspace
                    inferred.add('pnpm')
            item['status'] = 'manifest inspected'
        else:
            item['status'] = 'project marker'
        item['managers'] = sorted(inferred)
        projects.append(item)
    return projects
