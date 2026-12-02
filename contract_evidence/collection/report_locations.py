"""Local report coordinate audit and conservative compiler-operation binding."""
import copy
import re

from contract_evidence.compiler.bytecode_locations import byte_range, map_pc_location
from contract_evidence.source.source_index import _mask, _ast_walk, _attrs, _node_kind, _callee, _ungroup_expression, _call_configuration
from contract_evidence.source.alignment_scopes import verified_ast_context, resolve_report_scope, ScopeIdentityError


def _result(status, *reasons, **values):
    return dict(status=status, reasons=list(reasons), **values)


def normalize_report_coordinates(evidence, *, files, compiler_artifact, primary_file):
    """Return untouched-field copies and local audits, before default file insertion.

    Audit maps report IDs to original/coordinates/ranges. Ranges are character
    intervals; all supplied fields are checked even when a stronger one exists.
    Malformed report containers remain the existing sanitizer's responsibility.
    """
    if not isinstance(evidence, list):
        return copy.deepcopy(evidence), {}
    normalized, audit = copy.deepcopy(evidence), {}
    for item in normalized:
        if not isinstance(item, dict) or not isinstance(item.get('id'), str):
            continue
        original = copy.deepcopy(item)
        coords, reasons, ranges = {}, [], []
        pc = None
        if 'bytecode_location' in item:
            pc = map_pc_location(compiler_artifact, item['bytecode_location'], files, primary_file)
            coords['bytecode_location'] = pc
        path = item.get('file', pc['file'] if pc and pc['status'] == 'mapped' else primary_file)
        if not isinstance(path, str) or path not in files:
            audit[item['id']] = _result('unresolved', 'source_file_not_found', original=original, coordinates=coords, ranges=[])
            continue
        source, snapshot = files[path]['source'], files[path]['snapshot_id']
        if 'snapshot_id' in item and item['snapshot_id'] != snapshot:
            reasons.append('source_snapshot_mismatch')
        if pc and pc['status'] == 'mapped':
            if pc['file'] != path:
                reasons.append('pc_source_file_conflict')
            else:
                ranges.append(dict(start=pc['start'], end=pc['end'], basis='bytecode_location'))
        for field in ('source_byte_range', 'location_range'):
            if field not in item:
                continue
            try:
                value = item[field]
                if not isinstance(value, dict):
                    raise ValueError('invalid_' + field)
                if field == 'source_byte_range':
                    start, end = byte_range(source, value.get('start'), value.get('length'))
                else:
                    start, end = value.get('start'), value.get('end')
                    if type(start) is not int or type(end) is not int or not 0 <= start < end <= len(source):
                        raise ValueError('invalid_location_range')
                    if 'quote' in value and value['quote'] != source[start:end]:
                        raise ValueError('location_range_quote_mismatch')
                ranges.append(dict(start=start, end=end, basis=field))
                coords[field] = _result('mapped', start=start, end=end)
            except ValueError as error:
                reasons.append(str(error))
                coords[field] = _result('unresolved', str(error))
        starts = [0] + [i+1 for i, c in enumerate(source) if c == '\n']
        if 'lines' in item and item['lines'] != []:
            lines = item['lines']
            if not isinstance(lines, list) or not lines or any(type(n) is not int or not 1 <= n <= len(starts) for n in lines):
                reasons.append('invalid_lines')
                coords['lines'] = _result('unresolved', 'invalid_lines')
            else:
                intervals = [dict(start=starts[n-1], end=starts[n] if n < len(starts) else len(source)) for n in sorted(set(lines))]
                coords['lines'] = _result('mapped', ranges=intervals)
        if 'source_point' in item:
            point = item['source_point']
            try:
                if not isinstance(point, dict) or point.get('column_unit') not in ('character', 'utf8', 'utf16'):
                    raise ValueError('invalid_source_point')
                line, column, base = point.get('line'), point.get('column'), point.get('column_base')
                if type(line) is not int or type(column) is not int or type(base) is not int or base not in (0, 1) or not 1 <= line <= len(starts) or column < base:
                    raise ValueError('invalid_source_point')
                text = source[starts[line-1]:starts[line] if line < len(starts) else len(source)].rstrip('\r\n')
                offset = column-base
                if point['column_unit'] == 'utf8':
                    encoded = text.encode('utf-8')
                    if offset >= len(encoded):
                        raise ValueError('source_point_out_of_bounds')
                    offset = len(encoded[:offset].decode('utf-8'))
                elif point['column_unit'] == 'utf16':
                    encoded = text.encode('utf-16-le')
                    if offset*2 >= len(encoded):
                        raise ValueError('source_point_out_of_bounds')
                    offset = len(encoded[:offset*2].decode('utf-16-le'))
                if offset >= len(text):
                    raise ValueError('source_point_out_of_bounds')
                start = starts[line-1]+offset
                ranges.append(dict(start=start, end=start+1, basis='source_point'))
                coords['source_point'] = _result('mapped', start=start, end=start+1)
            except (ValueError, UnicodeError) as error:
                reasons.append('invalid_source_point')
                coords['source_point'] = _result('unresolved', str(error))
        if 'quotes' in item and item['quotes'] != []:
            quotes = item['quotes']
            matches = []
            if not isinstance(quotes, list) or any(not isinstance(q, str) or not q for q in quotes):
                reasons.append('invalid_quotes')
            else:
                for quote in quotes:
                    offsets, cursor = [], 0
                    while True:
                        start = source.find(quote, cursor)
                        if start < 0:
                            break
                        offsets.append(dict(start=start, end=start+len(quote)))
                        cursor = start+1
                    if not offsets:
                        reasons.append('quote_not_found')
                    matches.append(offsets)
            coords['quotes'] = _result('mapped' if matches and all(matches) else 'unresolved', matches=matches)
        conflict = any('conflict' in r for r in reasons)
        for left in ranges:
            for right in ranges:
                if max(left['start'], right['start']) >= min(left['end'], right['end']):
                    conflict = True
            if coords.get('lines', {}).get('status') == 'mapped' and not any(
                    max(left['start'], r['start']) < min(left['end'], r['end']) for r in coords['lines']['ranges']):
                conflict = True
            for choices in coords.get('quotes', {}).get('matches', []):
                if not any(max(left['start'], r['start']) < min(left['end'], r['end']) for r in choices):
                    conflict = True
        if conflict:
            reasons.append('coordinate_conflict')
        status = 'conflict' if conflict else ('unresolved' if reasons else 'mapped')
        if not ranges and not any(c.get('status') == 'mapped' for c in coords.values()):
            status = 'unresolved'
            reasons.append('no_valid_source_coordinate')
        audit[item['id']] = _result(status, *sorted(set(reasons)), original=original, coordinates=coords,
                                    ranges=ranges, file=path, snapshot_id=snapshot)
        # Populate only absent coordinates. A successful PC cannot erase source
        # contradictions or alter a report's explicit native values.
        if status == 'mapped' and ranges:
            chosen = min(ranges, key=lambda r: (r['end']-r['start'], r['start']))
            item.setdefault('file', path)
            item.setdefault('snapshot_id', snapshot)
            item.setdefault('location_range', dict(start=chosen['start'], end=chosen['end'], quote=source[chosen['start']:chosen['end']]))
            if not item.get('lines'):
                item['lines'] = list(range(source.count('\n', 0, chosen['start'])+1, source.count('\n', 0, chosen['end']-1)+2))
    return normalized, audit


def bind_report_locations(evidence, files, coordinate_audit, *, max_ambiguity_sinks=3):
    """Bind unique AST operation/function identities; lexical anchors never prove one."""
    if type(max_ambiguity_sinks) is not int or max_ambiguity_sinks <= 0:
        raise ValueError('max_ambiguity_sinks must be a positive integer')
    result, graphs = {}, {}
    for item in evidence:
        if not isinstance(item, dict) or item.get('id') not in coordinate_audit:
            continue
        audit = coordinate_audit[item['id']]
        base = dict(file=audit.get('file'), snapshot_id=audit.get('snapshot_id'))
        if audit['status'] != 'mapped':
            result[item['id']] = _result(audit['status'], *audit['reasons'], **base)
            continue
        index = files[audit['file']].get('index', {})
        try:
            context = verified_ast_context(index, snapshot_id=base['snapshot_id'],
                                           source=files[audit['file']]['source'])
        except ScopeIdentityError as error:
            result[item['id']] = _result('unresolved', str(error), **base)
            continue
        root, compilation = context['root'], context['compilation_id']
        if context['compilation_basis']:
            base['compilation_basis'] = context['compilation_basis']
        by_ast = {ident: [node] for ident, node in context['nodes'].items()}
        anchors = [a for a in index.get('anchors', []) if a.get('indexing_mode') == 'ast' and
                   type(a.get('ast_id')) is int and len(by_ast.get(a['ast_id'], [])) == 1 and
                   (a['start'], a['end']) == (by_ast[a['ast_id']][0]['start'], by_ast[a['ast_id']][0]['end'])]
        from contract_evidence.source.semantic_dependencies import build_discovery_semantic_graph
        if audit['file'] not in graphs:
            graphs[audit['file']] = build_discovery_semantic_graph(index, audit['file'])
        graph = graphs[audit['file']]
        sink_ast_ids = {graph['nodes'][key]['ast_id'] for key in graph['sinks']}
        owners_by_id = {d['id']: d for d in index['declarations'] if d.get('indexing_mode') == 'ast' and
                        type(d.get('ast_id')) is int and len(by_ast.get(d['ast_id'], [])) == 1 and
                        by_ast[d['ast_id']][0]['kind'] in {'FunctionDefinition', 'ModifierDefinition'} and
                        (d['start'], d['end']) == (by_ast[d['ast_id']][0]['start'], by_ast[d['ast_id']][0]['end'])}
        def anchor_owner_matches(anchor):
            node = context['nodes'].get(anchor['ast_id'])
            while node and node['kind'] not in {'FunctionDefinition', 'ModifierDefinition'}:
                node = context['nodes'].get(node.get('parent_id'))
            declared = owners_by_id.get(anchor.get('declaration_id'))
            return node is not None and declared is not None and node['id'] == declared['ast_id']
        anchors = [a for a in anchors if anchor_owner_matches(a)]
        candidates = anchors
        source = index['source']
        raw_nodes = {n.get('id'): n for n, _ in _ast_walk(root) if type(n.get('id')) is int}
        def uninitialized_statement(node):
            raw = raw_nodes.get(node.get('id'), {})
            if node['kind'] != 'VariableDeclarationStatement':
                return False
            if 'nodeType' in raw:
                return raw.get('initialValue') is None
            return bool(raw.get('children')) and all(_node_kind(c) == 'VariableDeclaration' for c in raw['children'])
        precise = audit['ranges'] or audit['coordinates'].get('quotes', {}).get('matches')
        if precise or any(uninitialized_statement(n) for n in index['ast_nodes']):
            represented = {a['ast_id'] for a in anchors}
            for node in index['ast_nodes']:
                if ((precise and node['kind'] in {'IfStatement', 'BinaryOperation', 'UnaryOperation', 'Return'} or uninitialized_statement(node))
                        and type(node.get('id')) is int and len(by_ast.get(node['id'], [])) == 1 and node['id'] not in represented):
                    owners = [d for d in owners_by_id.values() if d['start'] <= node['start'] and node['end'] <= d['end']]
                    if len(owners) == 1:
                        candidates = candidates + [dict(id=None, ast_id=node['id'], start=node['start'], end=node['end'],
                            declaration_id=owners[0]['id'], kind=node['kind'])]
        def compatible(anchor, span):
            a, b = anchor['start'], anchor['end']
            s, e = span['start'], span['end']
            if a <= s and e <= b:
                return True
            # Source statements often include the punctuation after an AST expression.
            return s <= a and b <= e and not _mask(source[s:a] + source[b:e]).strip(' \t\r\n;')
        for span in audit['ranges']:
            candidates = [a for a in candidates if compatible(a, span)]
        coords = audit['coordinates']
        if coords.get('quotes', {}).get('matches'):
            for choices in coords['quotes']['matches']:
                candidates = [a for a in candidates if any(compatible(a, span) for span in choices)]
        if coords.get('lines', {}).get('status') == 'mapped':
            spans = coords.get('lines', {}).get('ranges', [])
            candidates = [a for a in candidates if spans and all(max(a['start'], s['start']) < min(a['end'], s['end']) for s in spans)]
        # Choose the tightest enclosure for each concrete occurrence. Separate
        # quote matches are alternatives, so one short call cannot erase a
        # longer disjoint call before the complete sink set reaches its cap.
        precise_groups = [[span] for span in audit['ranges']]
        precise_groups.extend(coords.get('quotes', {}).get('matches', []))
        for choices in precise_groups:
            retained = set()
            for span in choices:
                matching = [a for a in candidates if compatible(a, span)]
                if matching:
                    width = min(a['end']-a['start'] for a in matching)
                    retained.update(a['ast_id'] for a in matching if a['end']-a['start'] == width)
            candidates = [a for a in candidates if a['ast_id'] in retained]
        selection_basis = None
        if len(candidates) > 1 and len({a['declaration_id'] for a in candidates}) == 1:
            owner = owners_by_id.get(candidates[0]['declaration_id'])
            if owner and _function_matches(item.get('function'), owner, raw_nodes):
                eligible = _eligible_sinks(item.get('category'), candidates, root, sink_ast_ids)
                if eligible:
                    gap = _sink_inventory_gap(graph, owner, compilation, base, audit)
                    if gap is not None:
                        result[item['id']] = gap
                        continue
                if len(eligible) > 1:
                    result[item['id']] = _bounded_expansion(eligible, owner, by_ast, compilation, base, audit,
                        'ambiguous_line_expansion', 'same_line_category_sink_alternatives', max_ambiguity_sinks, graph=graph)
                    continue
                candidates, selection_basis = _category_preference(
                    item.get('category'), candidates, root, index, sink_ast_ids)
        if not candidates:
            expanded = _function_refinement(item, audit, index, anchors, owners_by_id, by_ast, root,
                compilation, base, sink_ast_ids, max_ambiguity_sinks, graph)
            if expanded is not None:
                result[item['id']] = expanded
                continue
            snapped = _neutral_line_snap(item, audit, files, index, anchors, owners_by_id, by_ast,
                root, compilation, base, sink_ast_ids, max_ambiguity_sinks, graph)
            if snapped is not None:
                result[item['id']] = snapped
                continue
        if len(candidates) != 1:
            result[item['id']] = _result('ambiguous' if len(candidates)>1 or audit['ranges'] else 'unresolved',
                'no_unique_compiler_operation', candidate_ast_ids=sorted({a['ast_id'] for a in candidates}), **base)
            continue
        anchor = candidates[0]
        owners = [d for d in owners_by_id.values() if d.get('indexing_mode') == 'ast' and
                  d['start'] <= anchor['start'] and anchor['end'] <= d['end'] and
                  type(d.get('ast_id')) is int and len(by_ast.get(d['ast_id'], [])) == 1]
        if len(owners) != 1:
            result[item['id']] = _result('ambiguous', 'no_unique_compiler_function', **base)
            continue
        owner = owners[0]
        if not _function_matches(item.get('function'), owner, raw_nodes):
            result[item['id']] = _result('conflict', 'function_coordinate_conflict', **base)
            continue
        result[item['id']] = _result('mapped', **base, compilation_id=compilation,
            ast_id=anchor['ast_id'], function_ast_id=owner['ast_id'], declaration_id=owner['id'],
            start=anchor['start'], end=anchor['end'], anchor_ids=[anchor['id']] if anchor['id'] else [], basis='compiler_ast_operation',
            src=by_ast[anchor['ast_id']][0]['src'], kind=anchor['kind'],
            sink_capability=anchor['ast_id'] in sink_ast_ids, association_precision='native_exact',
            is_ambiguous_expansion=False)
        if selection_basis:
            result[item['id']]['selection_basis'] = selection_basis
    # Routing context depends on completed coordinate binding. Keep this pass
    # separate from category-specific selection: an association is never a
    # detector-category match, a native location, or a consensus vote.
    for item in evidence:
        if not isinstance(item, dict) or item.get('id') not in result:
            continue
        location = result[item['id']]
        audit = coordinate_audit[item['id']]
        # Canonical analyzer reports carry their source; coordinate-only probes
        # do not have the native metadata required by the routing policy.
        if (not isinstance(item.get('source'), str) or not item['source']
                or location['status'] not in {'unresolved', 'ambiguous'}
                or audit['status'] != 'mapped' or 'bytecode_location' in audit['original']
                or location.get('association_precision')):
            continue
        expanded = _category_agnostic_refinement(item, audit, location, files, graphs, max_ambiguity_sinks)
        if expanded is not None:
            result[item['id']] = expanded
    return result


def _category_agnostic_refinement(item, audit, location, files, graphs, cap):
    """Associate the complete verified HIGH function inventory, or no sites."""
    line_spans = audit['coordinates'].get('lines', {}).get('ranges', [])
    for choices in audit['coordinates'].get('quotes', {}).get('matches', []):
        if line_spans and not any(all(max(span['start'], line['start']) < min(span['end'], line['end'])
                                     for line in line_spans) for span in choices):
            return _result('conflict', 'quote_line_coordinate_conflict',
                file=audit.get('file'), snapshot_id=audit.get('snapshot_id'))
    from .alignment_context import report_context
    routed = report_context(item, files, location, graphs)
    scope = routed['scope']
    if (routed['tier'] != 'HIGH' or not scope.get('verified')
            or scope.get('scope_kind') != 'function' or scope.get('function_ast_id') is None):
        return None
    path = scope['file']
    index = files[path]['index']
    try:
        context = verified_ast_context(index, snapshot_id=scope['snapshot_id'], source=files[path]['source'])
    except ScopeIdentityError:
        return None
    # Graph construction consumes normalized nodes. Require every located raw
    # compiler node before trusting that the graph enumerated the whole scope;
    # otherwise a missing normalized sink could silently shrink the cap input.
    for ident, raw in context['raw'].items():
        try:
            offset, length, _ = map(int, raw['src'].split(':'))
        except (KeyError, TypeError, ValueError):
            return None
        if offset >= 0 and length > 0 and ident not in context['nodes']:
            return None
    function_id = scope['function_ast_id']
    owner_node = context['nodes'][function_id]
    owners = [d for d in index.get('declarations', []) if d.get('indexing_mode') == 'ast'
              and d.get('ast_id') == function_id
              and (d.get('start'), d.get('end')) == (owner_node['start'], owner_node['end'])]
    if len(owners) != 1:
        return None
    owner = owners[0]
    graph = graphs.get(path, {})
    base = dict(file=path, snapshot_id=scope['snapshot_id'])
    if context['compilation_basis']:
        base['compilation_basis'] = context['compilation_basis']
    gap = _sink_inventory_gap(graph, owner, context['compilation_id'], base, audit)
    if gap is not None:
        return gap
    risks = routed['risk_nodes']
    if not risks or {n['id'] for n in risks} != {
            key for key in graph.get('sinks', [])
            if graph.get('nodes', {}).get(key, {}).get('function_ast_id') == function_id}:
        return None
    selected, seen = [], set()
    for risk in risks:
        ident = risk.get('ast_id')
        node = context['nodes'].get(ident)
        if (node is None or ident in seen or graph.get('node_by_ast', {}).get(ident) != risk['id']
                or risk.get('file') != path or risk.get('snapshot_id') != scope['snapshot_id']
                or risk.get('declaration_id') != owner['id']
                or (risk.get('start'), risk.get('end')) != (node['start'], node['end'])):
            return None  # Incomplete/conflicting inventories never become subsets.
        parent = node
        while parent and parent['kind'] not in {'FunctionDefinition', 'ModifierDefinition'}:
            parent = context['nodes'].get(parent.get('parent_id'))
        if parent is None or parent['id'] != function_id:
            return None
        seen.add(ident)
        anchors = [a for a in index.get('anchors', []) if a.get('indexing_mode') == 'ast'
                   and a.get('ast_id') == ident and a.get('declaration_id') == owner['id']
                   and (a.get('start'), a.get('end')) == (node['start'], node['end'])]
        selected.append(dict(id=anchors[0]['id'] if len(anchors) == 1 else None,
            ast_id=ident, start=node['start'], end=node['end'], kind=risk['sink_kind']))
    selected.sort(key=lambda a: (a['start'], a['end'], a['ast_id']))
    return _bounded_expansion(selected, owner, {i: [n] for i, n in context['nodes'].items()},
        context['compilation_id'], base, audit, 'category_agnostic_expansion',
        'verified_high_function_sink_inventory', cap, graph=graph, is_expanded=True, category_agnostic=True)



def _function_matches(hint, owner, raw):
    if not hint:
        return True
    node = raw.get(owner['ast_id'], {})
    attrs = _attrs(node)
    special_fallback = (_node_kind(node) == 'FunctionDefinition' and
        (attrs.get('kind') == 'fallback' if 'kind' in attrs else
         attrs.get('name') == '' and not attrs.get('isConstructor')))
    if hint in {'fallback', 'fallback()', '<fallback>'} and special_fallback:
        return True
    if hint == '<fallback>':
        return False
    return hint.split('(', 1)[0] == owner['name']


def _function_refinement(item, audit, index, anchors, owners, by_ast, root, compilation, base, sink_ast_ids, max_ambiguity_sinks, graph):
    """Explicit coarse function coordinates expand a known sink category.

    This retains plural sites; it does not assert any site was the unique report
    location. An unknown category is never a wildcard.
    """
    if any(r['basis'] == 'bytecode_location' for r in audit['ranges']):
        return None  # Broad compiler scaffolding is not a native function warning.
    category = str(item.get('category', '')).upper()
    allowed = {'SWC-107': {'external_call'}, 'SWC-104': {'external_call'},
               'SWC-105': {'external_call', 'destruction'}, 'SWC-106': {'destruction'},
               'SWC-112': {'external_call'}}.get(category)
    if not allowed:
        return None
    source = index['source']
    raw = {n.get('id'): n for n, _ in _ast_walk(root) if type(n.get('id')) is int}
    matches = []
    for owner in owners.values():
        blocks = [n for n in index['ast_nodes'] if n['parent_id'] == owner['ast_id'] and n['kind'] == 'Block']
        if len(blocks) != 1:
            continue
        header_end = blocks[0]['start'] + 1
        def coarse(span):
            start, end = span['start'], span['end']
            full = (start <= owner['start'] and owner['end'] <= end and
                    not _mask(source[start:owner['start']] + source[owner['end']:end]).strip())
            header = owner['start'] <= start < header_end and end <= header_end
            return full or header
        spans = audit['ranges']
        if spans:
            located = all(coarse(span) for span in spans)
        else:
            line_spans = audit['coordinates'].get('lines', {}).get('ranges', [])
            located = bool(line_spans) and all(max(s['start'], owner['start']) < min(s['end'], header_end) for s in line_spans)
        for choices in audit['coordinates'].get('quotes', {}).get('matches', []):
            located = located and any(coarse(span) for span in choices)
        if not _function_matches(item.get('function'), owner, raw):
            located = False
        if located:
            matches.append(owner)
    if len(matches) != 1:
        return None
    owner = matches[0]
    selected = _eligible_sinks(category, [a for a in anchors if a['declaration_id'] == owner['id']], root, sink_ast_ids)
    if not selected:
        return None
    return _bounded_expansion(selected, owner, by_ast, compilation, base, audit,
        'coarse_function_refinement', 'function_category_sink_refinement', max_ambiguity_sinks, graph=graph)


def _native_delegatecall(anchor, raw):
    """Recognize the native address operation, not an external method's name."""
    node = raw[anchor['ast_id']]
    if _node_kind(node) != 'FunctionCall':
        return False
    callee = _ungroup_expression(_callee(node))
    while _node_kind(callee) == 'FunctionCallOptions' or _call_configuration(callee):
        callee = _ungroup_expression(_callee(callee))
        if (_node_kind(callee) == 'MemberAccess'
                and _attrs(callee).get('memberName', _attrs(callee).get('member_name')) in {'gas', 'value'}):
            callee = _ungroup_expression(_callee(callee))
    attrs = _attrs(callee)
    receiver = _attrs(_ungroup_expression(_callee(callee)))
    receiver_type = receiver.get('type', receiver.get('typeDescriptions', {}).get('typeString', ''))
    return (_node_kind(callee) == 'MemberAccess'
            and attrs.get('memberName', attrs.get('member_name')) == 'delegatecall'
            and attrs.get('referencedDeclaration') in (None, -1)
            and receiver_type in {'address', 'address payable'})


def _asset_exit(anchor, raw):
    if anchor['kind'] == 'destruction':
        return True
    node = raw[anchor['ast_id']]
    def arguments(call):
        return call.get('arguments', call.get('children', [])[1:])
    def nonzero(value):
        attrs = _attrs(_ungroup_expression(value))
        # Unknown amounts remain potential exits; a literal zero cannot
        # transfer assets. This is sink selection, not a value-flow proof.
        if _node_kind(value) == 'Literal':
            text = attrs.get('value')
            if isinstance(text, str):
                try:
                    return int(text, 16 if text.startswith('0x') else 10) != 0
                except ValueError:
                    pass
        return True
    callee = _ungroup_expression(_callee(node))
    attrs = _attrs(callee)
    member = attrs.get('memberName', attrs.get('member_name'))
    if member in ('send', 'transfer') and attrs.get('referencedDeclaration') in (None, -1):
        values = arguments(node)
        return len(values) == 1 and nonzero(values[0])
    # Walk only the callee/options chain. Calls in a gas expression are
    # distinct operations and cannot imply an outer value transfer.
    while _node_kind(callee) in {'FunctionCallOptions', 'FunctionCall'}:
        if _node_kind(callee) == 'FunctionCallOptions':
            names, values = callee.get('names', []), callee.get('options', [])
            if 'value' in names and len(names) == len(values):
                return nonzero(values[names.index('value')])
            callee = _ungroup_expression(_callee(callee))
        elif _call_configuration(callee):
            setter = _ungroup_expression(_callee(callee))
            attrs = _attrs(setter)
            if attrs.get('memberName', attrs.get('member_name')) == 'value':
                values = arguments(callee)
                return len(values) == 1 and nonzero(values[0])
            callee = _ungroup_expression(_callee(setter))
        else:
            break
    return False


def _category_preference(category, candidates, root, index, sink_ast_ids):
    """Break coordinate/owner-constrained ties, never infer a detector verdict.

    Keep the original candidate set when no unique category operation exists;
    in particular, upstream data/control sites are not globally sink-filtered.
    """
    raw = {n.get('id'): n for n, _ in _ast_walk(root) if type(n.get('id')) is int}
    allowed = {'SWC-107': {'external_call'}, 'SWC-104': {'external_call'},
               'SWC-105': {'external_call', 'destruction'}, 'SWC-106': {'destruction'},
               'SWC-112': {'external_call'}}.get(category)
    if allowed:
        preferred = [a for a in candidates if a['ast_id'] in sink_ast_ids and a['kind'] in allowed
                     and (category != 'SWC-105' or _asset_exit(a, raw))
                     and (category != 'SWC-112' or _native_delegatecall(a, raw))]
        basis = 'category_verified_sink'
    elif category == 'SWC-120':
        from contract_evidence.compiler.compiler_builtins import hash_builtin_role, _legacy_hash_reference
        def native_hash(anchor):
            node = raw[anchor['ast_id']]
            if _node_kind(node) != 'FunctionCall':
                return False
            callee = _ungroup_expression(_callee(node))
            attrs = _attrs(callee)
            ref = attrs.get('referencedDeclaration')
            if hash_builtin_role(callee, target=raw.get(ref), index=index) == 'keccak256':
                return True
            if _node_kind(callee) != 'Identifier' or attrs.get('name', attrs.get('value')) != 'keccak256' or ref in raw:
                return False
            description = attrs.get('typeDescriptions', {})
            identifier = description.get('typeIdentifier', '')
            if identifier:
                return identifier.startswith(('t_function_keccak256_', 't_function_sha3_'))
            signature = attrs.get('type', description.get('typeString'))
            return signature in ('function () pure returns (bytes32)', 'function () returns (bytes32)',
                                  'function (bytes memory) pure returns (bytes32)') and (
                type(ref) is int and ref < 0 or _legacy_hash_reference(index, ref, name='keccak256'))
        preferred = [a for a in candidates if native_hash(a)]
        basis = 'category_verified_hash'
        if not preferred:
            # A report may locate the range-reduction expression downstream of
            # hashing. This identifies only the builtin numeric operation; it
            # neither establishes random input nor promotes a custom operator.
            def numeric_modulo(anchor):
                node = raw[anchor['ast_id']]
                attrs = _attrs(node)
                description = attrs.get('typeDescriptions', {})
                signature = attrs.get('type', description.get('typeString', ''))
                identifier = description.get('typeIdentifier')
                return (_node_kind(node) == 'BinaryOperation' and attrs.get('operator') == '%'
                        and node.get('function') is None and attrs.get('function') is None
                        and re.fullmatch(r'u?int(?:[0-9]+)?', signature) is not None
                        and (identifier is None or re.fullmatch(r't_u?int[0-9]+', identifier) is not None))
            preferred = [a for a in candidates if numeric_modulo(a)]
            basis = 'category_numeric_modulo_location'
    else:
        return candidates, None
    return (preferred, basis) if len(preferred) == 1 else (candidates, None)


def _eligible_sinks(category, candidates, root, sink_ast_ids):
    """All admissible typed sinks; unknown native categories are never wildcards."""
    category = str(category or '').upper()
    allowed = {'SWC-107': {'external_call'}, 'SWC-104': {'external_call'},
               'SWC-105': {'external_call', 'destruction'}, 'SWC-106': {'destruction'},
               'SWC-112': {'external_call'}}.get(category)
    if not allowed:
        return []
    raw = {n.get('id'): n for n, _ in _ast_walk(root) if type(n.get('id')) is int}
    selected = [a for a in candidates if a['ast_id'] in sink_ast_ids and a['kind'] in allowed
                and (category != 'SWC-105' or _asset_exit(a, raw))
                and (category != 'SWC-112' or _native_delegatecall(a, raw))]
    return sorted(selected, key=lambda a: (a['start'], a['end'], a['ast_id']))


def _sink_inventory_gap(graph, owner, compilation, base, audit):
    # Ordinary partial dependence graphs still inventory sinks. The node cap
    # actually drops operations, so its retained sink count cannot prove a cap.
    if 'node_limit_4096' not in graph.get('limitations', []):
        return None
    return _result('unresolved', 'incomplete_sink_inventory', **base, compilation_id=compilation,
        function_ast_id=owner['ast_id'], declaration_id=owner['id'], anchors=[],
        graph_limitations=copy.deepcopy(graph['limitations']), original_ranges=copy.deepcopy(audit['ranges']))


def _bounded_expansion(selected, owner, by_ast, compilation, base, audit, precision, basis, cap, *, graph, **metadata):
    """The complete candidate set passes the cap, or emits zero endpoints."""
    gap = _sink_inventory_gap(graph, owner, compilation, base, audit)
    if gap is not None:
        return gap
    ids = sorted({a['ast_id'] for a in selected})
    if len(ids) > cap:
        return _result('unresolved', 'expansion_sink_limit_exceeded', **base, compilation_id=compilation,
            function_ast_id=owner['ast_id'], declaration_id=owner['id'], candidate_sink_count=len(ids),
            candidate_ast_ids=ids, association_precision=precision, is_ambiguous_expansion=True,
            original_ranges=copy.deepcopy(audit['ranges']), **metadata)
    count = len(ids)
    flags = dict(association_precision=precision, is_ambiguous_expansion=True,
                 alternative_count=count, is_plural_expansion=count > 1)
    sites = []
    for anchor in selected:
        site = dict(**base, compilation_id=compilation, ast_id=anchor['ast_id'],
            function_ast_id=owner['ast_id'], declaration_id=owner['id'], start=anchor['start'], end=anchor['end'],
            anchor_ids=[anchor['id']] if anchor.get('id') else [], basis=basis,
            src=by_ast[anchor['ast_id']][0]['src'], kind=anchor['kind'], sink_capability=True, **flags, **metadata)
        if 'target_line' in anchor:
            site['target_line'] = anchor['target_line']
            site['snap_delta'] = anchor['snap_delta']
        sites.append(site)
    reason = 'coarse_function_coordinate' if precision == 'coarse_function_refinement' else basis
    return _result('expanded', reason, **base, compilation_id=compilation,
        function_ast_id=owner['ast_id'], declaration_id=owner['id'], anchors=sites,
        basis=basis, original_ranges=copy.deepcopy(audit['ranges']), **flags, **metadata)


def _neutral_line_snap(item, audit, files, index, anchors, owners, by_ast, root, compilation, base,
                       sink_ast_ids, cap, graph):
    """Original neutral syntax permits one adjacent-line search in its AST owner."""
    original = audit['original']
    if 'bytecode_location' in original or original.get('quotes'):
        return None
    source = index['source']
    starts = [0] + [p+1 for p, c in enumerate(source) if c == '\n']
    masked = _mask(source, keep_string_bounds=True)
    precise_fields = {'source_point', 'source_byte_range', 'location_range'} & original.keys()
    structural = bool(precise_fields)
    if structural:
        # A point/one-token interval on a compiler Block brace is a structural
        # coordinate. A Block interval containing executable code is not.
        if not audit['ranges']:
            return None
        brace_positions = []
        for span in audit['ranges']:
            positions = [p for p in range(span['start'], span['end']) if not masked[p].isspace()]
            if len(positions) != 1 or masked[positions[0]] not in '{}':
                return None
            pos = positions[0]
            blocks = [n for n in index['ast_nodes'] if n['kind'] == 'Block'
                      and pos in {n['start'], n['end']-1}]
            if len(blocks) != 1:
                return None
            brace_positions.append(pos)
        original_lines = {source.count('\n', 0, p)+1 for p in brace_positions}
    else:
        lines = original.get('lines')
        if not isinstance(lines, list) or len(set(lines)) != 1:
            return None
        original_lines = set(lines)
    if len(original_lines) != 1:
        return None
    line = next(iter(original_lines))
    if type(line) is not int or not 1 <= line <= len(starts):
        return None
    begin, end = starts[line-1], starts[line] if line < len(starts) else len(source)
    syntax = masked[begin:end].strip()
    if syntax and set(syntax) - {'{', '}'}:
        return None
    scope = resolve_report_scope(original, files, audit)
    if not scope['verified'] or scope['scope_kind'] not in {'function', 'modifier'}:
        return None
    matches = [d for d in owners.values() if d['ast_id'] == scope['function_ast_id']]
    if len(matches) != 1:
        return None
    owner = matches[0]
    selected = _eligible_sinks(item.get('category'),
        [a for a in anchors if a['declaration_id'] == owner['id']], root, sink_ast_ids)
    adjacent = []
    for anchor in selected:
        target = source.count('\n', 0, anchor['start'])+1
        if abs(target-line) == 1 and owner['start'] <= anchor['start'] < anchor['end'] <= owner['end']:
            adjacent.append(dict(anchor, target_line=target, snap_delta=target-line))
    if not adjacent:
        return None
    kind = 'ast_block' if structural else ('brace_only' if syntax else 'blank_or_comment')
    return _bounded_expansion(adjacent, owner, by_ast, compilation, base, audit,
        'adjacent_line_snap', 'adjacent_neutral_line_category_sink', cap, graph=graph,
        snapped_from_line=line, original_location_kind=kind)
