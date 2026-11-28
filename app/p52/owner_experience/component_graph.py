"""Group pinned import sites by component and trace declared public entry files."""
from collections import Counter, defaultdict, deque
from pathlib import PurePosixPath
import re

from .analysis import diagram, sources
from .package_inventory import entry_kind


def source_role(path):
    parts = {part.lower() for part in PurePosixPath(path).parts[:-1]}
    if sources.test_source(path) or parts & {'fixtures','benchmarks','examples'}:
        return 'tests and examples'
    if parts & {'docs','documentation'}:
        return 'documentation'
    if parts & {'tools','scripts','build','tasks'} or '.config.' in PurePosixPath(path).name:
        return 'tooling'
    return 'source'


def component_map(graph, projects):
    modules = {p: m for p,m in graph['modules'].items() if 'unavailable' not in m and not m.get('diagnostics')}
    roots = {str(PurePosixPath(p['path']).parent): p for p in projects if p['path'].endswith('package.json')}
    exports = {e['path'] for p in roots.values() for e in p['entrypoints'] if e['path'] in modules
               and entry_kind(e) in {'package entry','executable'}}
    def owner(path):
        return next((roots[str(p)] for p in PurePosixPath(path).parents if str(p) in roots), None)
    def group(path):
        file = PurePosixPath(path)
        project = owner(path)
        root = PurePosixPath(project['path']).parent if project else PurePosixPath('.')
        directory = file.parent.relative_to(root)
        if path in exports or modules[path].get('interfaces') or not directory.parts or directory.parts in {('src',), ('lib',), ('app',)}:
            return path
        return str(file.parent) + '/'
    components, sites, files = {}, defaultdict(list), defaultdict(set)
    def add(key, role, path):
        components.setdefault(key, dict(name=key,role=role))
        files[key].add(path)
    def connect(a, b, relation, source, line, target):
        if a != b:
            sites[a,b,relation].append(dict(path=source,line=line,target=target))
    for path in modules:
        add(group(path), source_role(path), path)
    for a,b,line in graph['edges']:
        if a in modules and b in modules:
            connect(group(a), group(b), 'source reference', a, line, b)
    entry_nodes = set()
    for project in roots.values():
        for entry in project['entrypoints']:
            if entry['path'] in modules:
                key = project['path']
                add(key, source_role(key), key)
                kind = entry_kind(entry)
                if kind in {'package entry','executable'}:
                    entry_nodes.add(key)
                connect(key, group(entry['path']), kind, key, None, entry['path'])
    # Only associate a bare import with a declared dependency of that file's nearest package.
    for path, module in modules.items():
        if module['language'] not in {'JavaScript','TypeScript'}:
            continue
        project = owner(path)
        if not project:
            continue
        declared = set(project['runtime'] + project['development'] + project['peer'] + project['optional'])
        for entry in module.get('imports', []):
            name = entry['name']
            if name.startswith(('.', '/')):
                continue
            dependency = '/'.join(name.split('/')[:2]) if name.startswith('@') else name.partition('/')[0]
            if dependency in declared:
                key = 'package ' + dependency
                add(key, 'declared dependency', project['path'])
                connect(group(path), key, 'imports dependency', path, entry['line'], project['path'])
    edges = []
    for (a,b,kind), refs in sorted(sites.items()):
        unique = sorted({(r['path'],r['line'] or 0,r['target']) for r in refs})
        edges.append(dict(source=a,target=b,kind=kind,sites=len(unique),
                          examples=[dict(path=p,line=line or None,target=t) for p,line,t in unique[:3]]))
    incoming, neighbours = Counter(), defaultdict(list)
    for edge in edges:
        a,b = edge['source'],edge['target']
        incoming[b] += 1
        if edge['kind'] not in {'type declaration','exported subpath','manifest target'}:
            neighbours[a].append(b)
    distance = {n:0 for n in entry_nodes if components[n]['role'] == 'source'}
    queue = deque(distance)
    while queue:
        a = queue.popleft()
        for b in neighbours[a]:
            if b not in distance:
                distance[b] = distance[a]+1
                queue.append(b)
    def weight(edge):
        a,b = edge['source'],edge['target']
        return (components[a]['role'] != 'source', edge['kind'] in {'type declaration','exported subpath','manifest target'}, a not in distance,
                edge['kind'] == 'imports dependency', distance.get(a,0),
                -len(neighbours[b]), -incoming[a], -edge['sites'], a, b)
    # Prefer a connected application path. Choose additional components when budget permits.
    ordered = sorted(edges, key=weight)
    shown, keys, selected_outgoing = [], [], Counter()
    while ordered and len(shown) < 9:
        viable = [e for e in ordered if len(set(keys) | {e['source'],e['target']}) <= 8]
        if not viable:
            break
        edge = min(viable, key=lambda e: (components[e['source']]['role'] != 'source',
                                          e['kind'] in {'type declaration','exported subpath','manifest target'},
                                          bool(keys) and e['source'] not in keys,
                                          bool(keys) and e['kind'] in {'package entry','executable'},
                                          selected_outgoing[e['source']], weight(e)))
        ordered.remove(edge)
        shown.append(edge)
        selected_outgoing[edge['source']] += 1
        for node in (edge['source'],edge['target']):
            if node not in keys:
                keys.append(node)
    ids = {n:'n'+str(i) for i,n in enumerate(keys)}
    labels = [dict(id=ids[n],name=n) for n in keys]
    arrows = [{'from':ids[e['source']], 'to':ids[e['target']], 'label':e['kind']} for e in shown]
    mermaid = ['flowchart LR'] + [f'  {n["id"]}["' + re.sub(r'[^a-zA-Z0-9@._ /-]', '_', n['name']) + '"]' for n in labels]
    mermaid.extend(f'  {e["from"]} -->|{e["label"]}| {e["to"]}' for e in arrows)
    for key, component in components.items():
        component['files'] = sorted(files[key])
    caption = (f'{len(shown)} of {len(edges)} component relationships shown. Arrows trace manifest entries, parsed references and literal imports of declared dependencies.'
               if edges else 'No component relationship could be resolved from the admitted declarations and source.')
    return dict(components=[components[k] for k in sorted(components)], relationships=edges,
                displayed=shown, caption=caption, mermaid='\n'.join(mermaid) if shown else '',
                svg=diagram(dict(components=labels,edges=arrows)) if shown else '')
