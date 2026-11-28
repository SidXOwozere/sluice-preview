"""Read-only extension investigation over admitted symbols and the assessor's toolchain."""
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
import platform
import plistlib
import re

from .analysis import row
from p52.sources import test_source


PLATFORMS = {
    'macOS': r'\b(?:mac\s*os(?:\s*x)?|os\s*x|darwin|MacBook(?:\s+Pro)?)\b',
    'Windows': r'\bWindows\b', 'Linux': r'\bLinux\b',
    'iOS': r'\biOS\b', 'Android': r'\bAndroid\b',
}
def extension_requested(objective):
    clauses = re.split(r'[.!?;\n]+|\s+but\s+',objective,flags=re.I)
    return any(re.search(r'\b(?:extend|extending|extension)\b',clause,re.I) and
               not re.search(r"\b(?:do not|don't|never|without|no need to)\s+(?:an?\s+)?(?:extend(?:ing)?|extension)\b|\bno extension\b",clause,re.I)
               for clause in clauses)


def platform_requirement(objective):
    clauses = [s.strip() for s in re.split(r'[.!?;,\n]+|\b(?:but|whereas)\b',objective,flags=re.I) if s.strip()]
    targets, statements = [], []
    for clause in clauses:
        matches = sorted((match.start(),match.end(),name) for name,pattern in PLATFORMS.items()
                         for match in re.finditer(pattern,clause,re.I))
        for i,(start,end,name) in enumerate(matches):
            before = clause[matches[i-1][1] if i else 0:start]
            after = clause[end:matches[i+1][0] if i+1<len(matches) else len(clause)]
            if re.search(r"\b(?:except|excluding|unlike|was on|formerly|previously|used to|not|never|don't|do not)\b",before,re.I):
                continue
            if re.match(r'\s+(?:is |was )?(?:not required|unsupported|excluded|only historical|previously used)\b',after,re.I):
                continue
            if not re.search(r'\b(?:must|required|requires?|need(?:s|ed)?|target(?:ing)?|shall|should|support(?:s|ed)?|compatib(?:le|ility)|deploy(?:ment)?|run(?:s|ning)? on|work(?:s|ing)? on)\b',clause,re.I):
                continue
            if name not in targets:
                targets.append(name)
            if clause not in statements:
                statements.append(clause)
    return ' and '.join(targets) or 'intended platform', statements


def _binary(name):
    # Resolve installed distribution paths only. No repository-controlled lookup.
    for prefix in ('/opt/homebrew','/usr/local'):
        path = Path(prefix,'bin',name)
        resolved = path.resolve()
        if (resolved.is_relative_to(Path(prefix,'Cellar','ffmpeg')) and resolved.name == name
                and resolved.is_file()):
            return str(resolved)
    return None


@lru_cache(maxsize=2)
def host_observation():
    """One observation per running assessor and capability; new sessions remeasure."""
    system = platform.system()
    host = dict(system=system,arch=platform.machine(),version=platform.mac_ver()[0] if system=='Darwin' else '',
                build=None,desktop=None,observed_at=datetime.now(timezone.utc).isoformat(),
                scope='Local assessment host. No target code, model, media or owner credentials are used.')
    if system == 'Darwin':
        records = [(Path('/System/Library/CoreServices/SystemVersion.plist'),'ProductBuildVersion','build')]
        for path,field,key in records:
            if host[key] is not None:
                continue
            try:
                value = plistlib.loads(path.read_bytes()).get(field)
                if isinstance(value,str):
                    host[key] = value
            except (OSError,ValueError,plistlib.InvalidFileException):
                continue
    return host


def reusable_symbols(graph, *, implementation_only=False):
    symbols = []
    for path, module in sorted(graph['modules'].items()):
        if implementation_only and test_source(path):
            continue
        for item in module.get('symbols', []):
            if item.get('kind') in ('class', 'function') and not item['name'].startswith('_'):
                symbols.append(dict(role='Source declaration', symbol=item['name'], path=path, line=item['line']))
                if len(symbols) == 6:
                    return symbols
    return symbols


def investigate(objective, graph, context, example):
    """Planning evidence is independent of functional fitness and execution grants."""
    target, statements = platform_requirement(objective)
    modules = graph['modules']
    symbols = reusable_symbols(graph, implementation_only=bool(context.get('local_plan')))
    mac = 'macOS' in target
    local = host_observation() if mac else {}
    bindings = [f"{s['path']}:{s['line']}" for s in symbols]
    entry = [p for p in modules if p.rsplit('/',1)[-1] in ('__init__.py','index.ts','index.js')]
    paths = list(dict.fromkeys(bindings + entry))[:7]
    steps, options, sources = [], [], {}

    def step(key,title,why,files,deliverable,verify,*,after=(),status='Ready',executor='Developer',limit='',
             commands=()):
        steps.append(dict(id=key,title=title,why=why,files=files,acceptance=deliverable,verify=verify,
                          depends=list(after),status=status,executor=executor,blocker=limit,
                          commands=list(commands),effort='Estimate after the first timed sample.',action=None))

    options = [row('Extend at the existing interface',
                   'Prototype one operation at a measured entry point and compare it with the current implementation.'),
               row('Isolate the extension',
                   'Use a separate component if its runtime conflicts with existing dependencies. Compare the same fixture across the boundary.')]
    step('RUNTIME', 'Verify the prototype runtime on '+target,
         'Select the toolchain before implementing the feature.', paths,
         'Record the target OS build, hardware, dependency versions and one passing operation.',
         'Run one representative operation in the target environment.',
         limit='Target execution and installation require separate authority.',
         commands=['sw_vers', 'uname -m', 'sysctl -n hw.model hw.memsize'] if mac else [])
    fixtures = context.get('fixtures', [])
    media = context.get('media', [])
    step('FIXTURE', 'Use the supplied reference fixtures' if fixtures else 'Create a minimal reproducible input',
         'Record the current observable behaviour before editing.', fixtures,
         'Save one input, expected outcome and a reproducible comparison.',
         'Repeat the baseline and retain input, output and environment identities.')
    step('EXT', 'Build an isolated extension at the measured interface',
         'Keep the existing output for comparison.', paths,
         'One isolated feature revision consumes the fixture and produces an inspectable output.',
         'Run the fixture against the original and candidate and retain the comparison.',
         after=['RUNTIME','FIXTURE'], status='Blocked', limit='Requires runtime and fixture preparation.')
    step('CHECK', 'Compare prototype output on '+target,
         'Measure whether the extension satisfies the target conditions.', paths,
         'Compare the observed outcome with the agreed acceptance reference.',
         'Record the platform build, runtime, actual output and discrepancies.'
         + (' Saved owner reference: '+example if example else ''), after=['EXT'], status='Blocked',
         limit='Requires the prototype, target environment and a representative reference.')
    if media and re.search(r'\b(?:video|film|footage|clip|frame|media)\w*\b', objective, re.I):
        steps[2].update(title='Run one isolated transformation on the supplied clip',
                        why='Place one local transformation between input decoding and output encoding. Use the current utility at its measured interface.',
                        files=paths + fixtures,
                        acceptance='One local candidate produces a viewable clip and retained input and output frame references.')
        steps[3].update(files=fixtures, verify='Compare source and output presentation timestamps, frame order and cut indices. '
                        'Inspect paired frames across shots for the requested visual continuity. Record elapsed time and peak memory on '+target+'.',
                        acceptance='Retain the output clip, timing and cut comparison, visual review and target runtime observations.')
    return dict(target=target,constraints=statements,target_verified=False,next_id='RUNTIME',tasks=steps,
                host=local,reuse=symbols,options=options,references=sources,reference_scope='Admitted source declarations and supplied constraints.',
                feasibility='A bounded prototype is warranted. End-to-end compatibility, performance and outcome quality are unverified.',
                current_capability=context.get('purpose') or 'Current runtime behaviour is unverified.',
                evidence_scope='Source declarations and assessment-host observations support planning. Target acceptance requires separate execution.')
