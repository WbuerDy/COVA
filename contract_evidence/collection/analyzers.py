"""Collect explicitly configured static analyzer commands without a shell.

Commands run in a temporary source tree and emit exports to stdout. argv may use
{source} (absolute primary file), {workspace} (temporary directory), and
{filename} (logical primary filename). Dependency paths are relative to cwd.
Native detector names never imply categories: use an explicit category_map,
normalized findings, or native SWC IDs. Capability lists remain configuration.
"""
import copy
import math
import os
from pathlib import Path, PurePosixPath
import re
import signal
import subprocess
import tempfile

from contract_evidence.collection.candidates import _EVIDENCE_FIELDS, _normalize_runs, _sanitize_evidence, _source_files
from contract_evidence.collection.integration import _validate_graph
from contract_evidence.common.schema import digest, strict_json


_FORMATS = {'normalized', 'json', 'slither', 'mythril', 'smartcheck'}


def _configurations(configurations, existing):
    if not isinstance(configurations, list):
        raise ValueError('configurations must be a list')
    identifiers = {run['id'] for run in _normalize_runs(existing)}
    result = []
    for config in configurations:
        required = {'id', 'tool', 'argv', 'supports', 'timeout', 'format'}
        if not isinstance(config, dict) or not required <= set(config):
            raise ValueError('Each configuration requires id, tool, argv, supports, timeout, and format')
        _normalize_runs([dict(config, status='unknown')])
        if config['id'] in identifiers:
            raise ValueError('Tool run IDs must be unique across old and new runs')
        argv, timeout = config['argv'], config['timeout']
        if (not isinstance(argv, list) or not argv
                or any(not isinstance(part, str) or not part or '\0' in part for part in argv)):
            raise ValueError('argv must be a nonempty list of nonempty strings; shell strings are unsupported')
        if (type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0):
            raise ValueError('timeout must be a positive finite number of seconds')
        if not isinstance(config['supports'], list):
            raise ValueError('supports must be an explicit category list')
        if not isinstance(config['format'], str) or config['format'] not in _FORMATS:
            raise ValueError('Unsupported analyzer export format')
        category_map = config.get('category_map', {})
        if (not isinstance(category_map, dict) or any(
                not isinstance(k, str) or not k or not isinstance(v, str) or not v
                for k, v in category_map.items())):
            raise ValueError('category_map must map explicit detector IDs to categories')
        result.append(copy.deepcopy(config))
        identifiers.add(config['id'])
    return result


def _staged_paths(files):
    paths = {}
    for filename in files:
        path = PurePosixPath(filename)
        if (path.is_absolute() or '..' in path.parts or not path.parts
                or '\\' in filename or '\0' in filename):
            raise ValueError('Source filenames must be relative paths inside the staged workspace')
        canonical = path.as_posix()
        if canonical in paths:
            raise ValueError('Source filenames resolve to the same staged path')
        paths[canonical] = filename
    for canonical in paths:
        if any(parent.as_posix() in paths for parent in PurePosixPath(canonical).parents):
            raise ValueError('A staged source file cannot also be a dependency directory')
    return paths


def _execute(argv, workspace, timeout):
    try:
        process = subprocess.Popen(argv, cwd=workspace, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, start_new_session=(os.name == 'posix'))
    except OSError as error:
        return '', dict(status='failed', returncode=None, diagnostics=[str(error)])
    status = 'ok'
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        status = 'timeout'
        # Kill children as well so inherited output pipes cannot stall cleanup.
        try:
            if os.name == 'posix':
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
        except ProcessLookupError:
            pass
        stdout, stderr = process.communicate()
    if status == 'ok' and process.returncode != 0:
        status = 'failed'
    run = dict(status=status, returncode=process.returncode, diagnostics=[])
    if stderr:
        run['stderr'] = stderr.decode('utf-8', errors='replace')
    return stdout.decode('utf-8', errors='replace'), run


def _json_documents(stdout, locations=None, excluded=None):
    if not stdout.strip():
        return [], []
    try:
        document = strict_json(stdout)
        if locations is not None:
            locations.append(1)
        return [document], []
    except (ValueError, TypeError):
        pass
    documents, invalid = [], False
    for line_number, line in enumerate(stdout.splitlines(), 1):
        if not line.strip():
            continue
        try:
            documents.append(strict_json(line))
            if locations is not None:
                locations.append(line_number)
        except (ValueError, TypeError):
            invalid = True
            if excluded is not None:
                excluded.append(dict(document_index=None, input_index=None, output_line=line_number,
                    finding_index=None, disposition='excluded_unparseable_output',
                    raw_finding_sha256=digest(line), reason='Unparseable JSON output line'))
    diagnostics = ['Unparseable output excluded; complete JSON lines retained'] if invalid else []
    return documents, diagnostics


def _smartcheck_text(stdout, locations=None):
    findings, item = [], None
    for line_number, line in enumerate(stdout.splitlines(), 1):
        # The native SmartCheck jar prints its rules resource without a newline.
        # Its first rule therefore follows the resource URI on the same line.
        if line.startswith('jar:file:') and '!/' in line and 'ruleId:' in line:
            line = line[line.index('ruleId:'):]
        match = re.match(r'^\s*(ruleId|patternId|severity|line|column|content|file|filename):\s*(.*)$', line)
        if not match:
            continue
        key, value = match.groups()
        if key == 'ruleId':
            if item is not None:
                findings.append(item)
            item = {}
            if locations is not None:
                locations.append(line_number)
        if item is not None:
            item[key] = value
    if item is not None:
        findings.append(item)
    return findings


def _parse_output(stdout, format_name, audit=None):
    audit = [] if audit is None else audit
    if format_name in {'slither', 'mythril', 'smartcheck'} and not stdout.strip():
        return [], ['Native analyzer emitted no completed export'], True
    locations, excluded = [], []
    documents, diagnostics = _json_documents(stdout, locations, excluded)
    if format_name == 'smartcheck' and not documents and stdout.strip():
        lines = []
        findings = _smartcheck_text(stdout, lines)
        if findings:
            for i, finding in enumerate(findings):
                audit.append(dict(document_index=0, input_index=i, output_line=lines[i],
                    finding_index=i, disposition='parsed', raw_finding_sha256=digest(finding), reason=None))
            return findings, [], False
        # SmartCheck 2.0.1 emits only the source path and its built-in rules URI
        # when analysis succeeds with zero findings. A silent process or an
        # arbitrary path/message does not provide this completion signal.
        if re.fullmatch(r'[^\r\n]+\r?\njar:file:[^\r\n]+\.jar!/solidity-rules\.xml\s*', stdout):
            return [], [], False
    audit.extend(excluded)
    if format_name in {'slither', 'mythril', 'smartcheck'}:
        def completed(document):
            if (not isinstance(document, dict) or document.get('success') is not True
                    or document.get('error') not in (None, '')):
                return False
            if format_name == 'slither':
                results = document.get('results')
                return isinstance(results, dict) and ('detectors' not in results
                                                      or isinstance(results['detectors'], list))
            if format_name == 'mythril':
                return isinstance(document.get('issues'), list)
            return any(isinstance(document.get(key), list) for key in ('results', 'findings', 'evidence'))
        if not documents or not all(completed(document) for document in documents):
            diagnostics.append('Native export lacks a successful ' + format_name + ' completion envelope')
    findings, failed = [], False
    for document_index, document in enumerate(documents):
        origin = dict(document_index=document_index, output_line=locations[document_index])
        rows = None
        if isinstance(document, list):
            rows = document
        elif isinstance(document, dict):
            failed = failed or document.get('success') is False
            if 'findings' in document or 'evidence' in document:
                rows = document.get('findings', document.get('evidence'))
            elif format_name == 'slither' and isinstance(document.get('results'), dict):
                # Slither omits the detectors key entirely when it finds none.
                rows = document['results'].get('detectors', [])
            elif format_name == 'mythril':
                rows = document.get('issues')
            elif format_name == 'smartcheck' and 'results' in document:
                rows = document['results']
            elif any(k in document for k in ('category', 'claim', 'description', 'ruleId', 'check', 'swc-id')):
                rows = [document]
        if not isinstance(rows, list):
            diagnostics.append('Unsupported or malformed analyzer export object')
            audit.append(dict(origin, input_index=None, finding_index=None,
                disposition='excluded_malformed_export', raw_finding_sha256=digest(document),
                reason='Unsupported or malformed analyzer export object'))
            failed = True
            continue
        for input_index, row in enumerate(rows):
            finding_fields = {'category', 'claim', 'description', 'ruleId', 'check',
                              'detector', 'swc-id', 'swc_id', 'title'}
            if isinstance(row, dict) and finding_fields.intersection(row):
                audit.append(dict(origin, input_index=input_index, finding_index=len(findings),
                    disposition='parsed', raw_finding_sha256=digest(row), reason=None))
                findings.append(row)
            else:
                diagnostics.append('Empty or malformed finding excluded')
                audit.append(dict(origin, input_index=input_index, finding_index=None,
                    disposition='excluded_malformed', raw_finding_sha256=digest(row),
                    reason='Empty or malformed finding excluded'))
                failed = True
    return findings, diagnostics, failed or bool(diagnostics)


def _filename(raw, primary, workspace, paths):
    mapping = raw.get('source_mapping') if isinstance(raw.get('source_mapping'), dict) else {}
    names = [raw.get('file'), raw.get('filename'), mapping.get('filename_relative'),
             mapping.get('filename_absolute'), mapping.get('filename_short')]
    names = [name for name in names if isinstance(name, str) and name]
    for name in names:
        path = Path(name)
        if path.is_absolute():
            try:
                name = path.relative_to(workspace).as_posix()
            except ValueError:
                continue
        canonical = PurePosixPath(name).as_posix()
        if canonical in paths:
            return paths[canonical]
    return names[0] if names else primary


def _native_lines(value):
    if type(value) is int:
        return [value]
    if isinstance(value, str) and value.isdigit():
        return [int(value)]
    if isinstance(value, list):
        return [n for n in value if type(n) is int]
    return []


def _category(raw, detector, config):
    if isinstance(raw.get('category'), str) and raw['category']:
        return raw['category']
    swc = raw.get('swc-id', raw.get('swc_id'))
    if type(swc) is int or isinstance(swc, str):
        match = re.fullmatch(r'(?:SWC-)?(\d{3})', str(swc))
        if match:
            return 'SWC-' + match.group(1)
    return config.get('category_map', {}).get(detector, 'unknown')


def _adapt(raw, config, primary, workspace, paths):
    item = {key: copy.deepcopy(value) for key, value in raw.items() if key in _EVIDENCE_FIELDS}
    for field in ('source_byte_range', 'bytecode_location', 'source_point'):
        if field in raw:
            item[field] = copy.deepcopy(raw[field])
    detector = raw.get('check', raw.get('ruleId', raw.get('detector', '')))
    if not isinstance(detector, str):
        detector = ''
    if detector:
        item['detector'] = detector
    item['category'] = _category(raw, detector, config)
    item['file'] = _filename(raw, primary, workspace, paths)
    if config['format'] in {'normalized', 'json'} or 'category' in raw:
        return [item]
    if config['format'] == 'slither':
        item['description'] = raw.get('description', '')
        elements = raw.get('elements', [])
        elements = [e for e in elements if isinstance(e, dict)] if isinstance(elements, list) else []
        nodes = [e for e in elements if e.get('type') == 'node']
        locations = nodes or elements
        by_file, precise = {}, []
        for element in locations:
            mapping = element.get('source_mapping', {})
            if not isinstance(mapping, dict):
                continue
            path = _filename(element, primary, workspace, paths)
            if 'start' in mapping or 'length' in mapping:
                precise.append(dict(item, file=path, lines=_native_lines(mapping.get('lines')),
                    source_byte_range={key: copy.deepcopy(mapping[key]) for key in ('start', 'length') if key in mapping}))
            else:
                by_file.setdefault(path, set()).update(_native_lines(mapping.get('lines')))
        return precise + [dict(item, file=path, lines=sorted(lines)) for path, lines in by_file.items()] or [item]
    if config['format'] == 'mythril':
        # Mythril 0.24.8 Issue.as_dict address is the bytecode instruction PC;
        # SolidityContract.get_source_info resolves it via get_instruction_index.
        # Native JSON does not bind exact SHA256/phase: preserve it unresolved.
        if 'bytecode_location' not in item and 'address' in raw:
            item['bytecode_location'] = dict(pc=copy.deepcopy(raw['address']))
        # Preserve the native module's exact rule identifier; SWC alone does
        # not distinguish e.g. external-call and post-call-state warnings.
        if isinstance(raw.get('title'), str) and raw['title'].strip() and not detector:
            item['detector'] = raw['title']
        description = raw.get('description', '')
        if isinstance(description, dict):
            description = '\n'.join(description[key] for key in ('head', 'tail')
                                    if isinstance(description.get(key), str))
        item['description'] = description or raw.get('title', '')
        item['lines'] = _native_lines(raw.get('lineno', raw.get('line')))
        if isinstance(raw.get('code'), str) and raw['code'].strip():
            item['quotes'] = [raw['code']]
    elif config['format'] == 'smartcheck':
        # Pinned SmartCheck 2.0 Tool prints Token.getCharPositionInLine
        # unchanged; SourceFile uses ANTLR CharStreams (Unicode codepoints).
        if 'column' in raw:
            line, column = raw.get('line'), raw['column']
            if isinstance(line, str) and line.isdigit():
                line = int(line)
            if isinstance(column, str) and column.isdigit():
                column = int(column)
            item['source_point'] = dict(line=line, column=column, column_base=0, column_unit='character')
        item['lines'] = _native_lines(raw.get('line', raw.get('lines')))
        item['description'] = raw.get('description', raw.get('message', raw.get('content', detector)))
    return [item]


def _normalization(raw, item, config):
    """Local audit of native meaning, independent of truth or model judgments."""
    native = raw.get('category', raw.get('swc-id', raw.get('swc_id')))
    if isinstance(raw.get('category'), str) and raw['category']:
        source = 'explicit_category'
    elif re.fullmatch(r'(?:SWC-)?\d{3}', str(raw.get('swc-id', raw.get('swc_id', '')))):
        source = 'native_swc'
    elif item.get('detector') in config.get('category_map', {}):
        source = 'configured_rule'
    else:
        source = 'unmapped'
    return dict(native_category=native, detector=item.get('detector'), mapping_source=source,
                normalized_category=item['category'], raw_finding_sha256=digest(raw))


def collect(record, configurations):
    """Return a copied record with tool_runs and collected warning evidence.

    Existing evidence and explicit upstream model costs are preserved. Fresh
    static-only collections declare zero upstream model calls; imported evidence
    with no cost declaration remains unknown. No analyzers are auto-discovered.
    """
    primary, files = _source_files(record)
    paths = _staged_paths(files)
    existing_runs = record.get('tool_runs', [])
    configs = _configurations(configurations, existing_runs)
    existing_evidence = record.get('evidence', [])
    if not isinstance(existing_evidence, list) or any(not isinstance(e, dict) for e in existing_evidence):
        raise ValueError('evidence must be a list of objects')
    _validate_graph(existing_evidence)
    result = copy.deepcopy(record)
    result['filename'] = primary
    result['snapshot_id'] = files[primary]['snapshot_id']
    result['evidence'] = copy.deepcopy(existing_evidence)
    result['tool_runs'] = copy.deepcopy(existing_runs)
    legacy_cost_fields = {'calls', 'usage', 'model_cost', 'token_usage', 'upstream_calls'}
    if 'upstream_cost' not in result and not existing_evidence and not legacy_cost_fields.intersection(result):
        result['upstream_cost'] = dict(calls=0, usage=dict(input_tokens=0, output_tokens=0))
    used_ids = {e.get('id') for e in existing_evidence if isinstance(e.get('id'), str)}
    with tempfile.TemporaryDirectory(prefix='elsa-analyzers-') as directory:
        workspace = Path(directory)
        for canonical, filename in paths.items():
            target = workspace / canonical
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(files[filename]['source'], encoding='utf-8')
        replacements = {'{source}': str(workspace / PurePosixPath(primary)),
                        '{workspace}': str(workspace), '{filename}': primary}
        for config in configs:
            argv = []
            for argument in config['argv']:
                for placeholder, replacement in replacements.items():
                    argument = argument.replace(placeholder, replacement)
                argv.append(argument)
            stdout, outcome = _execute(argv, workspace, config['timeout'])
            parsed_audit = []
            findings, diagnostics, invalid = _parse_output(stdout, config['format'], parsed_audit)
            run = dict(id=config['id'], tool=config['tool'], supports=copy.deepcopy(config['supports']),
                       scope=copy.deepcopy(config.get('scope')), format=config['format'], **outcome)
            if 'capability_profile' in config:
                run.update(capability_profile=copy.deepcopy(config['capability_profile']),
                           version=copy.deepcopy(config.get('version')), argv=list(argv))
            run['finding_audit'] = [dict(a, report_id=None) for a in parsed_audit if a['disposition'] != 'parsed']
            origins = {a['finding_index']: {k: a[k] for k in ('document_index', 'input_index', 'output_line')}
                       for a in parsed_audit if a['disposition'] == 'parsed'}
            run['diagnostics'].extend(diagnostics)
            if run['status'] == 'ok' and invalid:
                run['status'] = 'failed'
            result['tool_runs'].append(run)
            collected, original_ids = [], {}
            for finding_index, raw in enumerate(findings):
                origin = origins[finding_index]
                for item in _adapt(raw, config, primary, workspace, paths):
                    normalization = _normalization(raw, item, config)
                    local_id = item.get('id')
                    suffix = local_id if isinstance(local_id, str) and local_id else str(len(collected) + 1)
                    identifier = config['id'] + ':' + suffix
                    base, serial = identifier, 2
                    while identifier in used_ids:
                        identifier = base + ':' + str(serial)
                        serial += 1
                    used_ids.add(identifier)
                    if isinstance(local_id, str):
                        original_ids.setdefault(local_id, []).append(identifier)
                    item.update(id=identifier, source=config['tool'], tool_run_id=config['id'], status=run['status'])
                    if item['file'] in files:
                        item.setdefault('snapshot_id', files[item['file']]['snapshot_id'])
                    try:
                        coordinates = {key: copy.deepcopy(item[key]) for key in ('source_byte_range', 'bytecode_location', 'source_point') if key in item}
                        item = _sanitize_evidence(item, primary)
                        item.update(coordinates)
                        _validate_graph([item])
                    except ValueError as error:
                        run['diagnostics'].append('Invalid finding excluded: ' + str(error))
                        run['finding_audit'].append(dict(origin, report_id=identifier,
                            disposition='excluded_invalid', reason=str(error), **normalization))
                        if run['status'] == 'ok':
                            run['status'] = 'failed'
                        continue
                    item['normalization'] = dict(normalization, **origin)
                    run['finding_audit'].append(dict(origin, report_id=identifier,
                        disposition='retained', reason=None, **normalization))
                    collected.append(item)
            run['finding_audit'].sort(key=lambda a: (a['output_line'],
                a['document_index'] if a['document_index'] is not None else -1,
                a['input_index'] if a['input_index'] is not None else -1))
            for item in collected:
                item['status'] = run['status']
                for field in ('parents', 'reused_from'):
                    if isinstance(item.get(field), list):
                        item[field] = [original_ids[p][0] if isinstance(p, str) and len(original_ids.get(p, [])) == 1
                                       else p for p in item[field]]
            result['evidence'].extend(collected)
    return result
