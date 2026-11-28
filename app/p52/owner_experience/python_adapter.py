"""Bounded offline observations. Validation is never execution authentication."""
from __future__ import annotations

import ast
from dataclasses import dataclass
import hashlib
import json
import math
import platform
import re
from typing import Iterable

TOOL_ID = 'python-stdlib-ast'
CALLABLE = 'p52.owner_experience.python_adapter.scan_python'
PARSER_CONFIG = {'parser': 'ast.parse', 'mode': 'exec', 'type_comments': False, 'feature_version': None}
MAX_RAW_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True)
class Target:
    repository_id: str
    git_sha: str


@dataclass(frozen=True)
class Source:
    path: str
    content: bytes


@dataclass(frozen=True)
class Budget:
    max_files: int = 1000
    max_source_bytes: int = 8388608


@dataclass(frozen=True)
class Observation:
    raw_artifact: bytes
    execution: dict


def _need(condition, message):
    if not condition:
        raise ValueError(message)


def _keys(value, expected, label):
    _need(type(value) is dict and set(value) == set(expected), f'invalid {label} fields')


def _integer(value, minimum=0):
    return type(value) is int and value >= minimum


def _text(value):
    return type(value) is str and not any(0xD800 <= ord(c) <= 0xDFFF for c in value)


def _path(path):
    _need(_text(path) and path and '\\' not in path and ':' not in path and '\x00' not in path
          and all(part not in ('', '.', '..') for part in path.split('/')), 'unsafe source path')


def _target(target):
    _need(isinstance(target, Target) and _text(target.repository_id) and bool(target.repository_id), 'invalid repository identifier')
    _need(type(target.git_sha) is str and re.fullmatch(r'(?:[0-9a-f]{40}|[0-9a-f]{64})', target.git_sha), 'exact lowercase full Git SHA required')
    return {'repository_id': target.repository_id, 'git_sha': target.git_sha}


def _json_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False) + '\n').encode('utf-8')


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _reason_set(budget):
    reasons = []
    if budget['used_files'] < budget['selected_files']:
        if budget['used_files'] >= budget['max_files']:
            reasons.append('MAX_FILES')
        if budget['used_files'] < budget['max_files']:
            reasons.append('MAX_SOURCE_BYTES')
    if not budget['selection_complete']:
        reasons.append('SELECTION_NOT_COMPLETE')
    return sorted(reasons)


def scan_python(sources: Iterable[Source], target: Target, *, budget: Budget = Budget(), selection_complete: bool = False) -> Observation:
    """Parse supplied bytes only. No source loading, imports, compile or execution.

    selection_complete is the caller's declaration about this selected input set,
    never authenticated evidence of complete repository enumeration.
    """
    pin = _target(target)
    _need(isinstance(budget, Budget) and _integer(budget.max_files, 1) and _integer(budget.max_source_bytes, 1), 'invalid budget')
    _need(type(selection_complete) is bool, 'selection_complete must be bool')
    selected = list(sources)
    seen = set()
    for source in selected:
        _need(isinstance(source, Source) and type(source.content) is bytes, 'Source content must be bytes')
        _path(source.path)
        _need(source.path not in seen, 'duplicate source path')
        seen.add(source.path)
    selected.sort(key=lambda source: source.path)
    rows = []
    used_bytes = 0
    for source in selected:
        if len(rows) >= budget.max_files or used_bytes + len(source.content) > budget.max_source_bytes:
            break
        row = {'path': source.path, 'sha256': _digest(source.content), 'bytes': len(source.content), 'parse_status': 'parse_ok', 'diagnostic': None}
        try:
            ast.parse(source.content, filename=source.path, mode='exec', type_comments=False, feature_version=None)
        except SyntaxError as exc:
            row['parse_status'] = 'syntax_error'
            row['diagnostic'] = {'message': exc.msg, 'line': exc.lineno, 'offset': exc.offset, 'end_line': exc.end_lineno, 'end_offset': exc.end_offset}
        except (ValueError, RecursionError, MemoryError) as exc:
            # Resource/parser admission failure is not a syntax diagnosis.
            row['parse_status'] = 'not_established'
            row['diagnostic'] = {'message': type(exc).__name__, 'line': None, 'offset': None, 'end_line': None, 'end_offset': None}
        rows.append(row)
        used_bytes += len(source.content)
    accounting = {'max_files': budget.max_files, 'max_source_bytes': budget.max_source_bytes,
                  'used_files': len(rows), 'used_source_bytes': used_bytes, 'selected_files': len(selected),
                  'selected_source_bytes': sum(len(source.content) for source in selected), 'selection_complete': selection_complete}
    accounting['reasons'] = _reason_set(accounting)
    if any(row['parse_status'] == 'not_established' for row in rows):
        accounting['reasons'] = sorted(accounting['reasons'] + ['PARSER_LIMIT'])
    accounting['status'] = 'INCOMPLETE' if accounting['reasons'] else 'COMPLETE_SELECTED_INPUT'
    config = dict(PARSER_CONFIG, max_files=budget.max_files, max_source_bytes=budget.max_source_bytes, selection_complete=selection_complete)
    raw = _json_bytes({'schema_version': '1.0', 'tool': {'id': TOOL_ID, 'version': platform.python_version()}, 'target': pin,
                       'configuration': config, 'sources': rows, 'budget': accounting})
    _need(len(raw) <= MAX_RAW_BYTES, 'raw artifact exceeds output budget')
    execution = {'tool_id': TOOL_ID, 'tool_version': platform.python_version(), 'invocation_kind': 'PYTHON_API', 'callable': CALLABLE,
                 'argv': [], 'configuration': config, 'target': pin, 'exit_status': 0, 'raw_sha256': _digest(raw), 'raw_size': len(raw)}
    return Observation(raw, execution)


def _strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            _need(key not in result, 'duplicate JSON key')
            result[key] = value
        return result

    def constant(value):
        raise ValueError('nonfinite JSON number')

    def scalars(value):
        if type(value) is str:
            _need(_text(value), 'invalid Unicode scalar')
        elif type(value) is float:
            _need(math.isfinite(value), 'nonfinite JSON number')
        elif type(value) is dict:
            for key, child in value.items():
                scalars(key)
                scalars(child)
        elif type(value) is list:
            for child in value:
                scalars(child)
    try:
        result = json.loads(raw.decode('utf-8'), object_pairs_hook=pairs, parse_constant=constant)
        scalars(result)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError('invalid JSON artifact') from exc
    return result


def normalize(observation: Observation, *, expected_target: Target) -> dict:
    """Validate and normalize supplied bytes; never certify their producer."""
    pin = _target(expected_target)
    _need(isinstance(observation, Observation) and type(observation.raw_artifact) is bytes, 'raw artifact bytes required')
    raw = observation.raw_artifact
    _need(len(raw) <= MAX_RAW_BYTES, 'raw artifact too large')
    execution = observation.execution
    _keys(execution, ('tool_id', 'tool_version', 'invocation_kind', 'callable', 'argv', 'configuration', 'target', 'exit_status', 'raw_sha256', 'raw_size'), 'execution')
    _need(execution['raw_sha256'] == _digest(raw) and type(execution['raw_size']) is int and execution['raw_size'] == len(raw), 'raw digest/size mismatch')
    document = _strict_json(raw)
    _keys(document, ('schema_version', 'tool', 'target', 'configuration', 'sources', 'budget'), 'artifact')
    _need(document['schema_version'] == '1.0', 'unsupported schema version')
    _keys(document['tool'], ('id', 'version'), 'tool')
    version = document['tool']['version']
    _need(type(version) is str and re.fullmatch(r'3\.(?:1[0-9]|[2-9][0-9])\.[0-9]+', version), 'unsupported Python version')
    _need(document['tool']['id'] == execution['tool_id'] == TOOL_ID and execution['tool_version'] == version, 'tool identity mismatch')
    _need(document['target'] == execution['target'] == pin, 'target pin mismatch')
    _need(execution['invocation_kind'] == 'PYTHON_API' and execution['callable'] == CALLABLE and type(execution['argv']) is list and execution['argv'] == [], 'unsupported invocation')
    _need(type(execution['exit_status']) is int and execution['exit_status'] == 0, 'invalid exit status')
    config = document['configuration']
    _keys(config, (*PARSER_CONFIG, 'max_files', 'max_source_bytes', 'selection_complete'), 'configuration')
    _need(all(type(config[key]) is type(value) and config[key] == value for key, value in PARSER_CONFIG.items()), 'unsupported parser configuration')
    _need(config == execution['configuration'], 'execution configuration mismatch')
    budget = document['budget']
    _keys(budget, ('max_files', 'max_source_bytes', 'used_files', 'used_source_bytes', 'selected_files', 'selected_source_bytes', 'selection_complete', 'reasons', 'status'), 'budget')
    for key in ('max_files', 'max_source_bytes', 'used_files', 'used_source_bytes', 'selected_files', 'selected_source_bytes'):
        _need(_integer(budget[key], 1 if key.startswith('max_') else 0), 'invalid budget integer')
    _need(type(budget['selection_complete']) is bool and all(type(config[key]) is type(budget[key]) and config[key] == budget[key] for key in ('max_files', 'max_source_bytes', 'selection_complete')), 'budget configuration mismatch')
    rows = document['sources']
    _need(type(rows) is list, 'source rows required')
    paths = []
    for row in rows:
        _keys(row, ('path', 'sha256', 'bytes', 'parse_status', 'diagnostic'), 'source')
        _path(row['path'])
        paths.append(row['path'])
        _need(type(row['sha256']) is str and re.fullmatch('[0-9a-f]{64}', row['sha256']) and _integer(row['bytes']), 'invalid source identity')
        _need(row['parse_status'] in ('parse_ok', 'syntax_error', 'not_established'), 'unsupported parse observation')
        if row['parse_status'] == 'parse_ok':
            _need(row['diagnostic'] is None, 'unexpected parse diagnostic')
        else:
            diagnostic = row['diagnostic']
            _keys(diagnostic, ('message', 'line', 'offset', 'end_line', 'end_offset'), 'diagnostic')
            _need(_text(diagnostic['message']) and diagnostic['message'], 'missing diagnostic message')
            # CPython uses offset=-1 for encoding errors and line=0 when no
            # source line is attributable. Preserve those actual sentinels.
            _need(all(value is None or _integer(value, -1 if key in ('offset', 'end_offset') else 0)
                      for key, value in diagnostic.items() if key != 'message'), 'invalid diagnostic span')
    _need(paths == sorted(set(paths)), 'unsorted or duplicated source paths')
    _need(len(rows) == budget['used_files'] <= min(budget['selected_files'], budget['max_files']), 'file accounting mismatch')
    _need(sum(row['bytes'] for row in rows) == budget['used_source_bytes'] <= min(budget['selected_source_bytes'], budget['max_source_bytes']), 'byte accounting mismatch')
    _need(budget['used_files'] != budget['selected_files'] or budget['used_source_bytes'] == budget['selected_source_bytes'], 'selected byte accounting mismatch')
    reasons = _reason_set(budget)
    if any(row['parse_status'] == 'not_established' for row in rows):
        reasons = sorted(reasons + ['PARSER_LIMIT'])
    _need(budget['reasons'] == reasons and budget['status'] == ('INCOMPLETE' if reasons else 'COMPLETE_SELECTED_INPUT'), 'invalid completeness assertion')
    # JSON round-trip isolates the returned record from mutable producer objects.
    return _strict_json(_json_bytes({'normalization_version': '1.0', 'classification': 'TOOL_OBSERVED', 'target': pin,
             'execution': execution, 'raw_artifact': {'sha256': _digest(raw), 'bytes': len(raw)},
             'observations': [dict(row, raw_reference={'sha256': _digest(raw), 'json_pointer': f'/sources/{index}'}) for index, row in enumerate(rows)], 'budget': budget,
             'trust': {key: 'NOT_ESTABLISHED' for key in ('execution_authenticity', 'source_verification', 'human_adjudication', 'repository_completeness')}}))
