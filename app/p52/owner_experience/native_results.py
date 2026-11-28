"""Bounded runner evidence. An interrupted command has no inferred test counts."""
from pathlib import Path
import re

MAX_FAILURES = 16
COUNTS = ('passed', 'failed', 'skipped')


def redacted(value, work, limit=360):
    if not isinstance(value, str):
        return ''
    value = re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', value[:16000]).replace(str(work), '<disposable>')
    value = re.sub(r'(?i)(?:https?://)[^\s/]+@', '<redacted endpoint>@', value)
    value = re.sub(r'(?i)([?&][\w.-]+)=([^&\s]+)', r'\1=<redacted>', value)
    value = re.sub(r'(?i)\b(?:bearer|basic)\s+[A-Za-z0-9+/=_.-]+', '<redacted authorization>', value)
    value = re.sub(r'''(?ix)(["']?(?:authorization|cookie|set-cookie|api[_-]?key|access[_-]?token|token|password|secret)["']?\s*[:=]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^\s,;}]+)''', r'\1<redacted>', value)
    value = re.sub(r'\b(?:gh[pousr]_|npm_)[A-Za-z0-9_]{20,}\b', '<redacted credential>', value)
    value = re.sub(r'(?:/Users|/home)/[^/\s]+/', '<home>/', value)
    return ' '.join(value.split())[:limit]


def empty_observation():
    return dict(passed=None, failed=None, skipped=None, counts_available=False, collected_files=None,
                executed_paths=None, failures=[], failure_details_omitted=0)


def file_name(path, work):
    if not isinstance(path,str):
        return None
    name=Path(path)
    if name.is_absolute():
        if not name.is_relative_to(work/'source'):
            return None
        name=name.relative_to(work/'source')
    if '..' in name.parts or not name.parts or any(ord(c)<32 for c in str(name)):
        return None
    return str(name)[:512]


def keep_failure(result, work, file, title, messages):
    if len(result['failures'])>=MAX_FAILURES:
        result['failure_details_omitted']+=1
        return
    if isinstance(messages,str):
        messages=[messages]
    text=[]
    for message in messages[:2] if isinstance(messages,list) else []:
        if isinstance(message,str):
            lines=[s.strip() for s in message.splitlines() if s.strip() and not s.lstrip().startswith('at ')]
            text.extend(lines[:3])
    result['failures'].append(dict(path=file, test=redacted(title,work,220),
                                   description=redacted(' '.join(text),work) or 'The runner supplied no diagnostic message.'))


def json_observation(raw, runner, work):
    result=empty_observation()
    collected,executed=set(),set()
    if runner=='mocha':
        stats=raw['stats']
        values=[stats.get(k) for k in ('passes','failures','pending')]
        for t in raw['tests']:
            if path:=file_name(t.get('file'),work):
                collected.add(path)
        for kind in ('passes','failures'):
            for t in raw.get(kind,[]):
                path=file_name(t.get('file'),work)
                if path:
                    executed.add(path)
                if kind=='failures':
                    err=t.get('err') or {}
                    keep_failure(result,work,path,t.get('fullTitle') or t.get('title'),err.get('message') or err.get('stack'))
    else:
        values=[raw.get(k) for k in ('numPassedTests','numFailedTests','numPendingTests')]
        for suite in raw['testResults']:
            path=file_name(suite.get('name'),work)
            if path:
                collected.add(path)
            seen_failure=False
            for t in suite.get('assertionResults',[]):
                if t.get('status') in ('passed','failed') and path:
                    executed.add(path)
                if t.get('status')=='failed':
                    seen_failure=True
                    keep_failure(result,work,path,t.get('fullName') or t.get('title'),t.get('failureMessages',[]))
            if not seen_failure and suite.get('status')=='failed':
                keep_failure(result,work,path,'Suite initialization or execution',suite.get('message',''))
    if all(type(v) is int and v>=0 for v in values):
        result.update(zip(COUNTS,values))
        result['counts_available']=True
    result.update(collected_files=sorted(collected), executed_paths=sorted(executed))
    return result


def tap_observation(output,work,paths):
    result=empty_observation()
    labels={'pass':'passed','passed':'passed','fail':'failed','failed':'failed',
            'skip':'skipped','skipped':'skipped','todo':'todo'}
    values={}
    for label,number in re.findall(r'^# (pass(?:ed)?|fail(?:ed)?|skip(?:ped)?|todo)\s+(\d+)\s*$',output,re.M):
        values[labels[label]]=int(number)
    for number,label in re.findall(r'^# (\d+) (?:tests? )?(passed|failed|skipped|todo)\s*$',output,re.M):
        values[labels[label]]=int(number)
    if 'passed' in values or 'failed' in values:
        # Some TAP emitters omit zero-valued categories. Preserve unknown categories.
        result.update(passed=values.get('passed'),failed=values.get('failed'),skipped=values.get('skipped'))
        if 'skipped' in values or 'todo' in values:
            result['skipped']=values.get('skipped',0)+values.get('todo',0)
        result['counts_available']=True
        if len(paths)==1 and ((result['passed'] or 0)+(result['failed'] or 0)>0):
            result.update(collected_files=list(paths),executed_paths=list(paths))
    lines=output.splitlines()
    for index,line in enumerate(lines):
        match=re.match(r'^\s*not ok\s+(?:\d+\s*)?(?:-\s*)?(.*)$',line)
        if match:
            detail=next((s.split(':',1)[1].strip() for s in lines[index+1:index+16]
                         if s.strip().startswith(('error:','message:'))),'')
            keep_failure(result,work,paths[0] if len(paths)==1 else None,match[1],detail)
    return result
