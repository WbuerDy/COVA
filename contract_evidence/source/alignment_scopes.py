"""Verified compiler ownership for local alignment context, never evidence credit.

Names constrain an owner selected by coordinates; they never select a function.
All ranges are character offsets in the unchanged source snapshot.
"""
import copy

from contract_evidence.common.schema import digest, source_digest
from contract_evidence.compiler.compiler_ast import validate_artifact
from contract_evidence.compiler.bytecode_locations import byte_range
from contract_evidence.source.source_index import _ast_walk, _mask, _node_kind, _attrs


class ScopeIdentityError(ValueError):
    """A source/compiler identity cannot support verified ownership."""


def verified_ast_context(index, *, snapshot_id=None, source=None):
    """Return checked raw/normalized AST correspondence and compilation identity.

    Duplicate IDs and inconsistent normalized parents/ranges invalidate ownership
    rather than allowing dictionary insertion order to choose a declaration.
    """
    actual_source = index.get('source')
    if not isinstance(actual_source, str) or source is not None and source != actual_source:
        raise ScopeIdentityError('source_snapshot_mismatch')
    snapshot = source_digest(actual_source)
    if index.get('snapshot_id') != snapshot or snapshot_id is not None and snapshot_id != snapshot:
        raise ScopeIdentityError('source_snapshot_mismatch')
    wrapper = index.get('compiler_ast') or {}
    root = wrapper.get('ast', wrapper.get('AST', {}))
    if _node_kind(root) != 'SourceUnit':
        raise ScopeIdentityError('compiler_bound_source_unit_required')
    check = validate_artifact(wrapper, {'source': {'snapshot_id': snapshot}}, 'source')
    if check['status'] != 'matched':
        raise ScopeIdentityError('compiler_bound_source_unit_required')
    raw, parents = {}, {}
    for node, parent in _ast_walk(root):
        ident = node.get('id')
        if type(ident) is int:
            if ident in raw:
                raise ScopeIdentityError('duplicate_compiler_ast_id')
            raw[ident], parents[ident] = node, parent
    # Older source-bound compiler exports use SourceUnit as a structural
    # container only. Its real child nodes retain compiler IDs and byte ranges;
    # do not invent a root ID/range merely to make their ownership verifiable.
    legacy_container = ('nodeType' not in root and root.get('name') == 'SourceUnit'
                        and 'src' not in root and 'id' not in root
                        and isinstance(root.get('children'), list))
    normal = {}
    source_id = root.get('src', '').split(':')[-1]
    if legacy_container:
        child_file_ids, located_child_ids = set(), set()
        for child, _ in _ast_walk(root):
            try:
                offset, length, file_id = map(int, child['src'].split(':'))
                if child['src'] == '-1:-1:-1':
                    # Canonical unlocated compiler metadata is not a source
                    # child. A forged normalized entry still fails byte_range.
                    continue
                # A uniform -1 file slot occurs in old single-source exports
                # with genuine byte spans. The matched wrapper binds the source;
                # negative byte coordinates still cannot create source nodes.
                if offset < 0 or length < 0 or file_id < -1:
                    raise ValueError
                if length:
                    byte_range(actual_source, offset, length)
                    if type(child.get('id')) is int:
                        located_child_ids.add(child['id'])
                else:
                    encoded = actual_source.encode('utf-8')
                    if offset > len(encoded):
                        raise ValueError
                    encoded[:offset].decode('utf-8')
                child_file_ids.add(file_id)
            except (ValueError, TypeError, KeyError, UnicodeError):
                raise ScopeIdentityError('invalid_compiler_ast_range') from None
        if len(child_file_ids) != 1:
            raise ScopeIdentityError('compiler_ast_correspondence_mismatch')
        source_id = str(next(iter(child_file_ids)))
    for node in index.get('ast_nodes', []):
        ident = node.get('id')
        if type(ident) is not int:
            continue
        if ident in normal:
            raise ScopeIdentityError('duplicate_compiler_ast_id')
        original = raw.get(ident)
        if original is None or node.get('kind') != _node_kind(original) or node.get('src') != original.get('src'):
            raise ScopeIdentityError('compiler_ast_correspondence_mismatch')
        try:
            offset, length, file_id = original['src'].split(':')
            start, end = byte_range(actual_source, int(offset), int(length))
        except (ValueError, TypeError, KeyError):
            raise ScopeIdentityError('invalid_compiler_ast_range') from None
        if (file_id != source_id or (node.get('start'), node.get('end')) != (start, end)
                or node.get('parent_id') != parents[ident]):
            raise ScopeIdentityError('compiler_ast_correspondence_mismatch')
        normal[ident] = node
    if not normal or (not legacy_container and root.get('id') not in normal):
        raise ScopeIdentityError('compiler_bound_source_unit_required')
    if legacy_container and not located_child_ids.issubset(normal):
        raise ScopeIdentityError('compiler_ast_correspondence_mismatch')
    for node in normal.values():
        parent = normal.get(node.get('parent_id'))
        if parent and not (parent['start'] <= node['start'] < node['end'] <= parent['end']):
            raise ScopeIdentityError('conflicting_compiler_ast_owner')
    provenance = wrapper.get('provenance', {})
    compilation = provenance.get('compilation_id')
    basis = None
    if not compilation:
        compilation = digest(dict(schema='legacy-source-unit-identity-v1', snapshot_id=snapshot,
            ast=root, compiler=provenance.get('compiler', {}), settings=provenance.get('settings', {})))
        basis = 'legacy_digest'
    return dict(raw=raw, nodes=normal, root=root, compilation_id=compilation,
                compilation_basis=basis, snapshot_id=snapshot)


def _parent_owner(node, nodes, kinds):
    seen = set()
    while node is not None and node['id'] not in seen:
        seen.add(node['id'])
        if node['kind'] in kinds:
            return node
        node = nodes.get(node.get('parent_id'))
    return None


def function_owner_id(node, nodes):
    owner = _parent_owner(node or None, nodes, {'FunctionDefinition', 'ModifierDefinition'})
    return owner['id'] if owner is not None else None


def _hint_matches(hint, function, contract, context):
    if not hint:
        return True
    if not isinstance(hint, str):
        return False
    name = hint.split('(', 1)[0]
    if '.' in name:
        qualifier, name = name.rsplit('.', 1)
        if contract is None or qualifier != _attrs(context['raw'][contract['id']]).get('name'):
            return False
    raw = context['raw'][function['id']]
    attrs = _attrs(raw)
    actual = attrs.get('name') or attrs.get('kind') or '<fallback>'
    if name in {'fallback', '<fallback>'}:
        return actual in {'fallback', '<fallback>', ''} and not attrs.get('isConstructor')
    # The coordinates disambiguate overloads. A signature hint is a consistency
    # check on that owner, never a reason to pick the first same-named function.
    return name == actual


def resolve_report_scope(report, files, location=None):
    """Resolve a report's verified AST owner, or an explicit isolated fallback.

    ``location`` may be the local coordinate audit or a binder result. Returned
    display_range is contextual only (creditable=False). Unresolved scope IDs
    incorporate native report identity so unrelated missing locations cannot
    accidentally deduplicate. The input containers are never modified.
    """
    report = report if isinstance(report, dict) else {}
    location = location if isinstance(location, dict) else {}
    path = report.get('file', location.get('file'))
    if path is None and len(files) == 1:
        path = next(iter(files))
    file = files.get(path, {}) if isinstance(path, str) else {}
    snapshot = file.get('snapshot_id')
    base = dict(file=path, snapshot_id=snapshot, scope_kind='unresolved', function_ast_id=None,
                contract_ast_id=None, verified=False, compilation_id=None)
    base['scope_id'] = digest(dict(kind='unresolved-report-scope-v1', file=path,
        snapshot_id=snapshot, report=report))

    def unresolved(*reasons):
        return dict(base, reasons=list(reasons))

    if not file:
        return unresolved('source_file_not_found')
    if ('file' in location and location['file'] != path
            or 'snapshot_id' in report and report['snapshot_id'] != snapshot
            or 'snapshot_id' in location and location['snapshot_id'] != snapshot):
        return unresolved('source_identity_conflict')
    try:
        context = verified_ast_context(file.get('index', {}), snapshot_id=snapshot, source=file.get('source'))
    except ScopeIdentityError as error:
        return unresolved(str(error))
    base['compilation_id'] = context['compilation_id']
    nodes = context['nodes']
    functions = [n for n in nodes.values() if n['kind'] in {'FunctionDefinition', 'ModifierDefinition'}]
    contracts = [n for n in nodes.values() if n['kind'] == 'ContractDefinition']
    # Always revalidate native coordinates; a supplied owner cannot erase a bad
    # quote, conflicting point, malformed byte interval or snapshot identity.
    from contract_evidence.collection.report_locations import normalize_report_coordinates
    native = copy.deepcopy(location.get('original', report)) if 'coordinates' in location else copy.deepcopy(report)
    native.setdefault('id', '__scope__')
    native.setdefault('file', path)
    _, audits = normalize_report_coordinates([native], files=files,
        compiler_artifact=file['index']['compiler_ast'], primary_file=path)
    audit = audits[native['id']]
    has_coordinates = any(key in native and native[key] not in (None, []) for key in
        ('lines', 'source_point', 'source_byte_range', 'location_range', 'quotes', 'bytecode_location'))
    if has_coordinates and audit['status'] != 'mapped':
        return unresolved(*audit['reasons'])
    source = file['source']
    masked = _mask(source, keep_string_bounds=True)
    precise_groups = [[r] for r in audit['ranges']]
    precise_groups.extend(audit['coordinates'].get('quotes', {}).get('matches', []))
    line_spans = audit['coordinates'].get('lines', {}).get('ranges', [])
    line_groups = []
    for span in line_spans:
        tokens = [p for p in range(span['start'], span['end']) if not masked[p].isspace()]
        # Empty/comment-only lines belong only to their containing source range.
        start, end = (tokens[0], tokens[-1]+1) if tokens else (span['start'], max(span['start']+1, span['end']))
        line_groups.append([dict(start=start, end=end)])
    # A precise coordinate establishes containment. A supplied/derived line is
    # then an overlapping consistency constraint; neighboring code on that
    # same line is not part of the exact report's owner. Line-only coordinates
    # still require complete token containment and cannot pick between owners.
    groups = precise_groups or line_groups

    def contains(owner, span):
        return owner['start'] <= span['start'] < span['end'] <= owner['end']

    def candidates(owners):
        return [n for n in owners if groups and all(any(contains(n, s) for s in choices) for choices in groups)
                and (not precise_groups or all(max(n['start'], s['start']) < min(n['end'], s['end'])
                                               for s in line_spans))]

    matches = candidates(functions)
    supplied_owner = location.get('function_ast_id')
    if type(supplied_owner) is int and location.get('status') in {'mapped', 'expanded'}:
        owner = nodes.get(supplied_owner)
        if owner not in functions or groups and owner not in matches:
            return unresolved('function_coordinate_conflict')
        endpoint_ids = [a.get('ast_id') for a in location.get('anchors', [])]
        if 'ast_id' in location:
            endpoint_ids.append(location['ast_id'])
        if any(ident not in nodes or _parent_owner(nodes[ident], nodes,
                {'FunctionDefinition', 'ModifierDefinition'}) != owner for ident in endpoint_ids):
            return unresolved('function_coordinate_conflict')
        if location.get('compilation_id', context['compilation_id']) != context['compilation_id']:
            return unresolved('compilation_identity_conflict')
        matches = [owner]
    function = matches[0] if len(matches) == 1 else None
    contract = _parent_owner(function, nodes, {'ContractDefinition'}) if function else None
    if function and not _hint_matches(report.get('function'), function, contract, context):
        return unresolved('function_coordinate_conflict')
    if not function:
        possible = candidates(contracts)
        if not possible and len(contracts) == 1:
            possible = contracts  # Explicitly coarse context, never function credit.
        hint = report.get('contract')
        if hint:
            possible = [n for n in possible if _attrs(context['raw'][n['id']]).get('name') == hint]
        contract = possible[0] if len(possible) == 1 else None
    if function is None and contract is None:
        return unresolved('no_unique_compiler_scope')
    if contract and report.get('contract') and _attrs(context['raw'][contract['id']]).get('name') != report['contract']:
        return unresolved('contract_coordinate_conflict')
    owner = function or contract
    kind = ('modifier' if function['kind'] == 'ModifierDefinition' else 'function') if function else 'contract'
    return dict(base, scope_kind=kind, function_ast_id=function['id'] if function else None,
                contract_ast_id=contract['id'] if contract else None, verified=True, reasons=[],
                scope_id=digest(dict(file=path, snapshot_id=snapshot, compilation_id=context['compilation_id'],
                                     scope_kind=kind, ast_id=owner['id'])),
                display_range=dict(start=owner['start'], end=owner['end'], creditable=False))
