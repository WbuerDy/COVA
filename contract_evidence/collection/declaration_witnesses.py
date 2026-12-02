"""Offline witnesses for Solidity compiler declarations in the supplied build."""
import re

from contract_evidence.collection.candidates import _source_files
from contract_evidence.compiler.compiler_ast import validate_artifact


_VERSION = r'(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)'
_COMPARATOR = re.compile(r'(\^|~|>=|<=|>|<|=)?(' + _VERSION + r')')
_UNBOUNDED = ((0, 0, 0), None)


def _version(text):
    return tuple(map(int, text.split('.')))


def _format(version):
    return '.'.join(map(str, version))


def _next_patch(version):
    return (*version[:2], version[2] + 1)


def _intersect(first, second):
    low = max(first[0], second[0])
    finite = [v for v in (first[1], second[1]) if v is not None]
    high = min(finite) if finite else None
    if high is None or low < high:
        return low, high
    return None


def _bounds(operator, version):
    major, minor, patch = version
    if operator in (None, '='):
        return version, _next_patch(version)
    if operator == '>':
        return _next_patch(version), None
    if operator == '>=':
        return version, None
    if operator in ('<', '<='):
        return _UNBOUNDED[0], version if operator == '<' else _next_patch(version)
    if operator == '~' or (major == 0 and minor > 0):
        return version, (major, minor + 1, 0)
    return version, (major + 1, 0, 0) if major else (0, 0, patch + 1)


def _ranges(expression):
    """Half-open stable release intervals. Abstain on unrecognized syntax."""
    ranges = []
    for branch in expression.split('||'):
        if not branch:
            return None
        interval, pos = _UNBOUNDED, 0
        while pos < len(branch):
            match = _COMPARATOR.match(branch, pos)
            if not match:
                return None
            pos = match.end()
            if interval:
                interval = _intersect(interval, _bounds(match[1], _version(match[2])))
        if interval:
            ranges.append(interval)
    return ranges


def _directives(tree, file, source):
    encoded = source.encode('utf-8')
    source_id = tree['src'].rsplit(':', 1)[-1]
    lines = source.split('\n')
    nodes = tree.get('nodes', tree.get('children', []))
    deployable = False
    directives = []
    for node in nodes:
        kind = node.get('nodeType', node.get('name'))
        fields = node.get('attributes', node)
        if kind == 'ContractDefinition' and fields.get('contractKind') == 'contract':
            deployable |= not fields.get('abstract') and fields.get('fullyImplemented', True)
        if kind != 'PragmaDirective':
            continue
        literals = fields.get('literals', [])
        if not literals or literals[0] != 'solidity':
            continue
        version = ''.join(''.join(literals[1:]).split())
        location = re.fullmatch(r'(\d+):(\d+):(\d+)', node.get('src', ''))
        if not location or location[3] != source_id:
            return None
        start, length = map(int, location.group(1, 2))
        if length == 0 or start + length > len(encoded):
            return None
        snippet = encoded[start:start + length].decode('utf-8')
        uncommented = re.sub(r'/\*.*?\*/|//[^\n]*', '', snippet, flags=re.S)
        if ''.join(uncommented.split()) != 'pragmasolidity' + version + ';':
            return None
        line = encoded.count(b'\n', 0, start) + 1
        anchor = dict(file=file, line=line, quote=lines[line - 1].removesuffix('\r'),
                      version_constraint=version, source_excerpt=snippet,
                      source_byte_range={'start': start, 'length': length})
        directives.append(anchor)
    return deployable, directives


def _slither_reports(raw, files):
    runs = {r['id']:r for r in raw.get('tool_runs', []) if r.get('tool') == 'slither' and
            r.get('id') and r.get('status') == 'ok' and r.get('executed') and r.get('returncode') == 0}
    for evidence in raw.get('evidence', []):
        run = runs.get(evidence.get('tool_run_id'))
        path = evidence.get('file')
        if (not run or evidence.get('source') != 'slither' or evidence.get('detector') != 'solc-version'
                or evidence.get('status') != 'ok' or path not in files
                or evidence.get('snapshot_id') != files[path]['snapshot_id']
                or path not in run.get('scope', {}).get('files', [])):
            continue
        fingerprint = evidence.get('normalization', {}).get('raw_finding_sha256')
        if fingerprint and any(a.get('report_id') == evidence.get('id') and
                               a.get('raw_finding_sha256') == fingerprint and
                               a.get('detector') == 'solc-version' and a.get('disposition') == 'retained'
                               for a in run.get('finding_audit', [])):
            yield evidence


def _outdated(raw, files, anchors, selected):
    for evidence in _slither_reports(raw, files):
        description = evidence.get('description', '').strip()
        local = [a for a in anchors if a['file'] == evidence['file']]
        if not local:
            continue
        reported = re.fullmatch(r'solc-(' + _VERSION + r') is an outdated solc version\. '
                                r'Use a more recent version \(at least (' + _VERSION + r')\), if possible\.',
                                description)
        if reported and _version(reported[1]) == selected:
            threshold = _version(reported[2])
            for anchor in local:
                bounds = _ranges(anchor['version_constraint'])
                if not all(end is not None and end <= threshold for _, end in bounds):
                    continue
                yield dict(anchor, category='SWC-102', basis='slither.solc-version.outdated',
                           tool_report_id=evidence['id'], observation=f'Slither flagged the selected compiler '
                           f'{_format(selected)} as outdated. This pragma excludes its recommended '
                           f'minimum version {reported[2]} and all newer releases.')
            continue
        advisory = re.match(r'Version constraint (' + _VERSION + r') contains known severe issues '
                            r'\([^\n]*\)\n\s*- ([\w]+)', description)
        if not advisory or _version(advisory[1]) != selected:
            continue
        for anchor in local:
            if (anchor['version_constraint'] == advisory[1] and
                    anchor['source_byte_range'] == evidence.get('source_byte_range') and
                    anchor['line'] in evidence.get('lines', [])):
                yield dict(anchor, category='SWC-102', basis='slither.solc-version.known-issues',
                           tool_report_id=evidence['id'], observation=f'The source pins the selected compiler '
                           f'{advisory[1]}. Slither lists known compiler issues for that release, '
                           f'including {advisory[2]}.')
                break


def collect_declaration_witnesses(raw, allowed_swc):
    """Return source-anchored build observations for explicitly enabled SWCs."""
    allowed = {'SWC-102','SWC-103'}.intersection(allowed_swc)
    if not allowed:
        return []
    try:
        primary, files = _source_files(raw)
    except ValueError:
        return []
    verified = validate_artifact(raw.get('compiler_ast'), files, primary)
    if verified['status'] != 'matched' or verified['compiler']['status'] != 'known':
        return []
    selected = tuple(verified['compiler']['version'])
    anchors, deployable_files, ranges = [], set(), [_UNBOUNDED]
    for path, wrapper in verified['files'].items():
        tree = wrapper.get('ast', wrapper.get('AST', {}))
        if not tree.get('src') or tree.get('nodeType',tree.get('name')) != 'SourceUnit':
            return []
        result = _directives(tree, path, files[path]['source'])
        if result is None:
            return []
        deployable, directives = result
        if deployable:
            deployable_files.add(path)
        for anchor in directives:
            permitted = _ranges(anchor['version_constraint'])
            if not permitted:
                return []
            ranges = sorted({both for old in ranges for new in permitted
                             if (both := _intersect(old, new))}, key=lambda pair: pair[0])
            anchors.append(anchor)
    if not any(start <= selected and (end is None or selected < end) for start, end in ranges):
        return []
    witnesses = []
    if 'SWC-103' in allowed:
        examples = {low for low, _ in ranges}
        examples.update(_next_patch(low) for low, high in ranges if high is None or _next_patch(low) < high)
        if len(examples) > 1:
            one, two = sorted(examples)[:2]
            for anchor in anchors:
                if anchor['file'] in deployable_files:
                    witnesses.append(dict(anchor, category='SWC-103', basis='solc.PragmaDirective.range',
                        observation=f'The source declares {anchor["version_constraint"]}. The combined '
                                    f'compiler pragmas allow both {_format(one)} and {_format(two)}.'))
    if 'SWC-102' in allowed:
        witnesses.extend(_outdated(raw, files, anchors, selected))
    by_location = {}
    for witness in witnesses:
        path = witness['file']
        span = witness['source_byte_range']
        key = (witness['category'], path, span['start'], span['length'])
        if key in by_location:
            continue
        witness['snapshot_id'] = files[path]['snapshot_id']
        compilation_id = verified['files'][path]['provenance'].get('compilation_id')
        if compilation_id:
            witness['compilation_id'] = compilation_id
        by_location[key] = witness
    return list(by_location.values())
