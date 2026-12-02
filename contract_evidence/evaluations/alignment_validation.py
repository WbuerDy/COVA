"""Offline candidate-alignment audits, never vulnerability decisions.

Only whitelisted source/tool inputs reach generation. Raw annotations and coarse
truth are read in a separate pass after every candidate inventory is generated.
All spans are half-open Python character offsets; exact-site coverage uses the
union of independently checked operation nodes, never a function or envelope.
"""
from collections import Counter
from bisect import bisect_right
import copy
import hashlib
import inspect
from itertools import combinations
import json
from pathlib import Path
import re

_INPUT_FIELDS = ('id', 'source', 'filename', 'snapshot_id', 'dependencies',
                 'evidence', 'tool_runs', 'compiler_ast')
_TOKEN = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\[\s\S]|[^"\\])*"|\'(?:\\[\s\S]|[^\'\\])*\'|[A-Za-z_$][\w$]*|\d+(?:\.\d+)?|[^\s]')
_COARSE = {'FunctionDefinition', 'ModifierDefinition', 'ContractDefinition',
           'SourceUnit', 'Block', 'UncheckedBlock', 'function', 'modifier'}
_EXPRESSIONS = {'Assignment', 'BinaryOperation', 'UnaryOperation', 'FunctionCall',
                'FunctionCallOptions', 'MemberAccess', 'IndexAccess', 'IndexRangeAccess',
                'Conditional', 'TupleExpression', 'NewExpression', 'Identifier', 'Literal',
                'ElementaryTypeNameExpression'}


def _hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                    separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def _tokens(source):
    return [(m.group(), m.start(), m.end()) for m in _TOKEN.finditer(source)
            if not m.group().startswith(('//', '/*'))]


def _annotation(record, manifest_row):
    if manifest_row is None:
        return dict(status='unavailable', reasons=['raw_manifest_entry_missing'], sites=[], raw_sources=[])
    if manifest_row.get('snapshot_id') not in (None, record.get('snapshot_id')):
        return dict(status='unavailable', reasons=['manifest_snapshot_mismatch'], sites=[], raw_sources=[])
    prepared = _tokens(record.get('source', ''))
    alternatives, raw_sources, reasons = [], [], []
    matches = manifest_row.get('raw_matches', [])
    for match in matches:
        path = Path(match['path'])
        try:
            content = path.read_bytes()
            fingerprint = hashlib.sha256(content).hexdigest()
            raw_sources.append(dict(path=str(path), sha256=fingerprint))
            if match.get('sha256') not in (None, fingerprint):
                reasons.append('raw_source_hash_mismatch'); continue
            raw = content.decode('utf-8')
        except (OSError, UnicodeError):
            reasons.append('raw_source_unavailable'); continue
        comments = '\n'.join(m.group() for m in _TOKEN.finditer(raw)
                             if m.group().startswith(('//', '/*')))
        headers = re.findall(r'@vulnerable_at_lines\s*:\s*([^\r\n]*)', comments)
        if not headers:
            reasons.append('annotation_header_missing'); continue
        lines = sorted({int(n) for header in headers for n in re.findall(r'\b\d+\b', header)})
        if not lines:
            reasons.append('annotation_lines_missing'); continue
        tokens = _tokens(raw)
        raw_lines = [0] + [m.end() for m in re.finditer('\n', raw)]
        equal = [t[0] for t in tokens] == [t[0] for t in prepared]
        sites = []
        for line in lines:
            site = dict(raw_path=str(path), raw_line=line, prepared_lines=[], ranges=[],
                        coverage='unmapped', reason=None)
            positions = [i for i, token in enumerate(tokens)
                         if bisect_right(raw_lines, token[1]) <= line <= bisect_right(raw_lines, token[2]-1)]
            if not equal:
                site['reason'] = 'source_code_mismatch'
            elif not positions:
                site['reason'] = 'annotation_line_has_no_code'
            else:
                site['ranges'] = [dict(start=prepared[i][1], end=prepared[i][2]) for i in positions]
                site['prepared_lines'] = sorted({record['source'].count('\n', 0, prepared[i][1])+1 for i in positions})
                site.update(coverage='pending', reason='exact_code_token_sequence')
            sites.append(site)
        alternatives.append(sites)
    if not alternatives:
        return dict(status='unavailable', reasons=sorted(set(reasons or ['raw_match_missing'])), sites=[], raw_sources=raw_sources)
    signatures = [{tuple((r['start'], r['end']) for r in site['ranges']) for site in sites} for sites in alternatives]
    ambiguous = len(signatures) > 1 and any(s != signatures[0] for s in signatures[1:])
    # Equal raw copies supply one gold annotation set, never duplicate the denominator.
    sites = alternatives[0]
    if ambiguous:
        unique = {}
        for group in alternatives:
            for site in group:
                key = tuple((r['start'], r['end']) for r in site['ranges']) or (site['raw_path'],site['raw_line'])
                unique[key] = dict(site, coverage='unmapped', reason='conflicting_raw_annotations')
        sites = list(unique.values())
    return dict(status='ambiguous' if ambiguous else 'mapped' if all(s['ranges'] for s in sites) else 'unmapped',
                reasons=sorted(set(reasons + (['conflicting_raw_annotations'] if ambiguous else []))),
                sites=sites, raw_sources=raw_sources)


def _structure(result, record, k, trusted_validator=None):
    semantic = result.get('semantic_alignment') or {}
    files, graphs = result.get('files', {}), semantic.get('graphs', {})
    issues, ranges, slices, categories = [], [], [], set()
    groups = semantic.get('groups', [])
    report_ids = {e.get('id') for e in record.get('evidence', []) if isinstance(e, dict)}
    location_statuses = Counter(loc.get('status', 'unknown') for loc in semantic.get('report_locations', {}).values())
    valid_nodes = {}
    unavailable_graph_nodes, verified_sink_nodes = set(), set()
    expected_sources = dict(record.get('dependencies') or {})
    expected_sources[record.get('filename', 'contract.sol')] = record.get('source')
    for group in groups:
        gid = group.get('id')
        group_eligible = True
        categories.update(group.get('categories', []))
        for rid in group.get('record_ids', []):
            if rid not in report_ids:
                issues.append(dict(group_id=gid, reason='unknown_report_id', report_id=rid))
        group_nodes = {}
        for node in group.get('anchor_nodes', []):
            reason = None
            path, start, end = node.get('file'), node.get('start'), node.get('end')
            file = files.get(path, {}); source = file.get('source', '')
            index = file.get('index', {})
            ast = next((n for n in index.get('ast_nodes', []) if n.get('id') == node.get('ast_id')), None)
            function = next((d for d in index.get('declarations', [])
                             if d.get('ast_id') == node.get('function_ast_id')), None)
            graph_node = graphs.get(path, {}).get('nodes', {}).get(node.get('id'))
            trusted_ast = None
            if trusted_validator is not None:
                trusted_ast = next((n for n in trusted_validator.files.get(path, {}).get('index', {}).get('ast_nodes', [])
                                    if n.get('id') == node.get('ast_id')), None)
            actual_digest = hashlib.sha256(source.encode()).hexdigest()
            if (path not in expected_sources or source != expected_sources[path]
                    or file.get('snapshot_id') != actual_digest
                    or index.get('source') != source or index.get('snapshot_id') != actual_digest
                    or index.get('source_sha256', actual_digest) != actual_digest):
                reason = 'input_source_binding_mismatch'
            elif trusted_validator is not None and (trusted_ast is None
                    or (trusted_ast.get('start'),trusted_ast.get('end')) != (start,end)
                    or trusted_ast.get('kind') != (ast or {}).get('kind')):
                reason = 'independent_input_ast_binding_mismatch'
            elif node.get('kind') in _COARSE or ast is not None and ast.get('kind') in _COARSE:
                reason = 'coarse_anchor_not_exact_site'
            elif not file or node.get('snapshot_id') != file.get('snapshot_id'):
                reason = 'source_snapshot_mismatch'
            elif type(start) is not int or type(end) is not int or not 0 <= start < end <= len(source):
                reason = 'invalid_source_range'
            elif ast is None or (ast.get('start'), ast.get('end')) != (start, end):
                reason = 'ast_node_binding_mismatch'
            elif not (ast.get('kind') in _EXPRESSIONS or ast.get('kind') in {'Return', 'Throw', 'InlineAssembly'}
                      or str(ast.get('kind')).endswith('Statement')):
                reason = 'ast_node_is_not_operation'
            elif function is None or not function['start'] <= start < end <= function['end']:
                reason = 'function_binding_mismatch'
            elif graph_node is not None and any(graph_node.get(key) != node.get(key) for key in
                    ('ast_id', 'file', 'snapshot_id', 'function_ast_id', 'start', 'end', 'sink_kind')):
                reason = 'graph_node_binding_mismatch'
            elif path in graphs and graph_node is None and not (
                    node.get('basis') == 'compiler_ast_location' and str(node.get('id')).startswith('site')
                    and node.get('sink_kind') is None):
                reason = 'graph_node_missing'
            if reason:
                issues.append(dict(group_id=gid, node_id=node.get('id'), reason=reason)); continue
            group_nodes[node['id']] = node
            if graph_node is None:
                unavailable_graph_nodes.add(node['id'])
            elif graph_node.get('sink_kind'):
                verified_sink_nodes.add(node['id'])
        # Validate every directed path, including separately retained downstream
        # sink paths when the pairwise target is an intermediate operation.
        graph_edges = {edge['id']: edge for graph in graphs.values() for edge in graph.get('edges', [])}
        graph_nodes = {key: node for graph in graphs.values() for key,node in graph.get('nodes', {}).items()}
        initial_bindings = {}
        for initial in group.get('initial_sites', []):
            rid, nid = initial.get('report_id'), initial.get('node_id')
            node = group_nodes.get(nid)
            if rid not in group.get('record_ids', []) or node is None:
                continue
            location = semantic.get('report_locations', {}).get(rid, {})
            sites = location.get('anchors', []) if location.get('status') == 'expanded' else [location] if location.get('status') == 'mapped' else []
            graph = graphs.get(node['file'], {})
            for site in sites:
                alias = graph.get('statement_aliases', {}).get(site.get('ast_id'), {})
                exact = (site.get('ast_id') == node.get('ast_id')
                         and site.get('start') == node.get('start') and site.get('end') == node.get('end'))
                if ((exact or alias.get('node_id') == nid)
                        and site.get('file') == node.get('file')
                        and site.get('snapshot_id') == node.get('snapshot_id')
                        and site.get('function_ast_id') == node.get('function_ast_id')):
                    initial_bindings.setdefault(rid, set()).add(nid)
        def binds_pair(witness, first, second):
            members = witness.get('record_ids', [])
            if len(members) == 1:
                return first in initial_bindings.get(members[0], set()) and second in initial_bindings.get(members[0], set())
            if len(members) != 2 or len(set(members)) != 2:
                return False
            left, right = members
            return (first in initial_bindings.get(left, set()) and second in initial_bindings.get(right, set())
                    or first in initial_bindings.get(right, set()) and second in initial_bindings.get(left, set()))
        def valid_path(witness, source=None, target=None, require_sink=False):
            ids, edges = witness.get('node_ids', []), witness.get('edge_ids', [])
            if not (type(witness.get('hops')) is int and len(edges) == witness['hops'] <= k
                    and len(ids) == len(edges)+1 and ids and all(n in graph_nodes for n in ids)):
                return False
            if source is not None and ids[0] != source or target is not None and ids[-1] != target:
                return False
            if require_sink and not graph_nodes[ids[-1]].get('sink_kind'):
                return False
            identities = {(graph_nodes[n].get('file'), graph_nodes[n].get('snapshot_id'),
                           graph_nodes[n].get('function_ast_id')) for n in ids}
            if len(identities) != 1:
                return False
            if trusted_validator is not None:
                trusted_graphs = trusted_validator.graphs_for(group.get('evidence_slice') or {})
                trusted_edges = {e['id']:e for graph in trusted_graphs.values() for e in graph.get('edges', [])}
                if any(graph_edges.get(e) != trusted_edges.get(e) for e in edges):
                    return False
            return all(graph_edges.get(e, {}).get('source') == ids[i]
                       and graph_edges.get(e, {}).get('target') == ids[i+1]
                       and graph_edges.get(e, {}).get('kind') in {'data','control','effect'}
                       for i,e in enumerate(edges))
        supported_pairs = set()
        for witness in group.get('matches', []):
            basis = witness.get('basis')
            valid = False
            if basis == 'same_sink':
                sink_id = witness.get('sink_id')
                valid = (witness.get('source_id') == sink_id
                         and witness.get('node_ids') == [sink_id] and witness.get('edge_ids') == []
                         and witness.get('hops') == 0 and bool(graph_nodes.get(sink_id, {}).get('sink_kind'))
                         and binds_pair(witness, sink_id, sink_id))
                if graphs and not valid:
                    issues.append(dict(group_id=gid, reason='same_sink_witness_missing'))
            elif basis == 'dependency_path':
                target = witness.get('target_id', witness.get('sink_id'))
                valid = (k > 0 and type(witness.get('hops')) is int and witness['hops'] > 0
                         and witness.get('source_id') != target
                         and binds_pair(witness, witness.get('source_id'), target)
                         and valid_path(witness, witness.get('source_id'), target,
                                        require_sink='sink_path' not in witness))
                if 'sink_path' in witness:
                    valid &= valid_path(witness['sink_path'], target, witness.get('sink_id'), True)
                if not valid:
                    issues.append(dict(group_id=gid, reason='invalid_dependency_witness'))
            elif basis == 'unique_sink_convergence':
                paths = witness.get('paths', [])
                valid = (k > 0 and len(paths) == 2
                         and all(valid_path(p, target=witness.get('sink_id'), require_sink=True) for p in paths)
                         and sorted(p.get('report_id', '') for p in paths) == sorted(witness.get('record_ids', []))
                         and all(p['node_ids'][0] in initial_bindings.get(p.get('report_id'), set()) for p in paths)
                         and (len({p['node_ids'][0] for p in paths}) == 2 or all(p['hops'] > 0 for p in paths))
                         and binds_pair(witness, paths[0]['node_ids'][0], paths[1]['node_ids'][0]))
                if not valid:
                    issues.append(dict(group_id=gid, reason='invalid_dependency_witness'))
            else:
                issues.append(dict(group_id=gid, reason='unknown_match_basis'))
            if not valid:
                group_eligible = False
            pair = witness.get('record_ids', [])
            if valid and len(pair) == 2 and len(set(pair)) == 2 and set(pair) <= set(group.get('record_ids', [])):
                supported_pairs.add(tuple(sorted(pair)))
        member_ids = sorted(set(group.get('record_ids', [])))
        needs_semantic_proof = len(member_ids) > 1 and (bool(group_nodes)
                                  or group.get('alignment_status') in {'CONSENSUS', 'CONFLICT', 'SINGLE_TOOL'})
        has_sink = any(graph_nodes.get(nid, {}).get('sink_kind') for nid in group_nodes)
        if needs_semantic_proof and (not has_sink or set(combinations(member_ids, 2)) - supported_pairs):
            issues.append(dict(group_id=gid, reason='unwitnessed_semantic_group'))
            group_eligible = False
        for core_range in group.get('core_anchor', {}).get('ranges', []):
            node_ids = core_range.get('node_ids', [])
            members = [group_nodes[n] for n in node_ids if n in group_nodes]
            intervals = sorted((n['start'], n['end']) for n in members)
            union = []
            for start, end in intervals:
                if union and start <= union[-1][1]:
                    union[-1][1] = max(union[-1][1], end)
                else:
                    union.append([start, end])
            if (not node_ids or len(members) != len(node_ids)
                    or union != [[core_range.get('start'), core_range.get('end')]]
                    or any(n['file'] != core_range.get('file') or n['snapshot_id'] != core_range.get('snapshot_id')
                           for n in members)):
                issues.append(dict(group_id=gid, reason='invalid_core_anchor_union'))
        valid_nodes.update(group_nodes)
        for node in group_nodes.values():
            if group_eligible:
                ranges.append(dict(file=node['file'], start=node['start'], end=node['end'], categories=group.get('categories', []), group_id=gid))
            source = files[node['file']]['source']
            slices.append(dict(group_id=gid, file=node['file'], ast_id=node['ast_id'],
                function_ast_id=node['function_ast_id'], sink_kind=node.get('sink_kind'),
                start=node['start'], end=node['end'], eligible_for_site_coverage=group_eligible,
                lines=[source.count('\n',0,node['start'])+1,
                source.count('\n',0,node['end']-1)+1], quote=source[node['start']:node['end']]))
    categories.update(c.get('category') for c in result.get('candidates', []) if c.get('category'))
    return dict(issues=issues, valid_anchor_count=len(valid_nodes), anchors=slices,
                verified_sink_anchor_count=len(verified_sink_nodes),
                graph_binding_unavailable=sorted(unavailable_graph_nodes),
                location_statuses=dict(sorted(location_statuses.items()))), ranges, sorted(categories)


def _routed(group):
    plan = group.get('routing_policy', group.get('routing_plan', group.get('routing', {}))) or {}
    excluded = {'ARCHIVE_ONLY', 'COVERAGE_MARKER_ONLY'}
    return (group.get('opaque_tier') != 'NOISE' and group.get('route_status') not in excluded
            and plan.get('status') not in excluded and plan.get('samples', 1) != 0)


def _uncertain(group, semantic):
    def flagged(value):
        return bool(value.get('is_ambiguous_expansion') or value.get('snapped_from_line') is not None
                    or value.get('is_snapped'))
    return (flagged(group) or any(flagged(n) for n in group.get('anchor_nodes', []))
            or any(flagged(semantic.get('report_locations', {}).get(rid, {})) for rid in group.get('record_ids', [])))


def _trusted_files(record):
    from contract_evidence.compiler.compiler_ast import validate_artifact
    sources = dict(record.get('dependencies') or {})
    primary = record.get('filename', 'contract.sol')
    sources[primary] = record.get('source', '')
    files = {path:dict(source=source, snapshot_id=hashlib.sha256(source.encode()).hexdigest())
             for path,source in sources.items()}
    selected = validate_artifact(record.get('compiler_ast'), files, primary)['files']
    for path,file in files.items():
        file['index'] = dict(compiler_ast=selected.get(path))
    return files


def _risk_seeds_bound(group, record, validator):
    """Context-only risk nodes need a real sink in an independently bound scope."""
    from contract_evidence.source.alignment_scopes import resolve_report_scope
    reports = [r for r in record.get('evidence', []) if r.get('id') in group.get('record_ids', [])]
    scopes = [resolve_report_scope(r, validator.files) for r in reports]
    scopes = [scope for scope in scopes if scope.get('verified')]
    graphs = validator.graphs_for(group.get('evidence_slice') or {})
    for seed in group.get('slice_seed_nodes', []):
        graph = graphs.get(seed.get('file'), {})
        node = graph.get('nodes', {}).get(seed.get('id'))
        if not node or not node.get('sink_kind') or any(seed.get(k) != node.get(k) for k in
                ('ast_id','file','snapshot_id','function_ast_id','start','end','sink_kind')):
            return False
        asts = validator.files[seed['file']]['index'].get('ast_nodes', [])
        if not any(scope['file'] == seed['file'] and scope['snapshot_id'] == seed['snapshot_id']
                   and (scope.get('function_ast_id') == seed['function_ast_id']
                        or scope.get('function_ast_id') is None and any(n.get('id') == scope.get('contract_ast_id')
                           and n['start'] <= seed['start'] < seed['end'] <= n['end'] for n in asts)) for scope in scopes):
            return False
    return True


def _slice_audit(result, record):
    from contract_evidence.source.evidence_slices import EvidenceSliceValidator
    semantic = result.get('semantic_alignment') or {}
    validator = EvidenceSliceValidator(_trusted_files(record))
    audited = []
    for group in semantic.get('groups', []):
        value = group.get('evidence_slice')
        noise = group.get('opaque_tier') == 'NOISE'
        if noise:
            validation = dict(valid=value is None, status='unavailable', ranges=[],
                              issues=['archive_noise_has_slice'] if value is not None else [])
        elif value is None:
            validation = dict(valid=True, status='unavailable', ranges=[], issues=[])
        else:
            anchors = group.get('anchor_nodes', [])
            alternate = group.get('slice_seed_nodes', [])
            if anchors:
                # Ordinary slices derive from this group's anchors. An explicit
                # alternate inventory must match; never silently fall back from
                # a substituted seed to an otherwise valid anchor inventory.
                identity_fields = ('id', 'ast_id', 'kind', 'file', 'snapshot_id',
                                   'function_ast_id', 'start', 'end', 'sink_kind')
                def inventory(nodes):
                    return Counter(_hash({key:node.get(key) for key in identity_fields}) for node in nodes)
                if 'slice_seed_nodes' in group and inventory(alternate) != inventory(anchors):
                    validation = dict(valid=False, status='unavailable', ranges=[],
                                      issues=['slice_seed_inventory_differs_from_group_anchors'])
                else:
                    validation = validator.validate(value, anchors)
            elif (group.get('opaque_tier') == 'HIGH' and alternate
                  and _risk_seeds_bound(group,record,validator)):
                validation = validator.validate(value, alternate)
            else:
                validation = dict(valid=False, status='unavailable', ranges=[],
                                  issues=['risk_seed_outside_verified_report_scope'])
        audited.append(dict(group_id=group.get('id'), routed=_routed(group), noise=noise,
            uncertain=_uncertain(group,semantic), categories=group.get('categories', []), **validation))
    return audited, validator


def _contains_tokens(ranges, tokens, primary):
    """Every gold token, including punctuation, must be in the segment union."""
    union = []
    for start,end in sorted((r['start'],r['end']) for r in ranges if r['file']==primary):
        if union and start <= union[-1][1]:
            union[-1][1] = max(union[-1][1],end)
        else:
            union.append([start,end])
    return bool(tokens) and all(any(start <= t['start'] and t['end'] <= end for start,end in union) for t in tokens)


def _atomic_audit(result, validator, structure):
    """Reconstruct full envelopes from trusted input indexes before truth access.

    The coordinate policy is shared with generation; producer indexes, claimed
    witnesses and metadata never supply the independently rebuilt expectation.
    """
    from contract_evidence.source.atomic_spans import group_atomic_statement_spans
    invalid_groups = {issue.get('group_id') for issue in structure['issues']}
    audited = []
    for group in (result.get('semantic_alignment') or {}).get('groups', []):
        expected = group_atomic_statement_spans(validator.files, group.get('anchor_nodes', []))
        emitted = group.get('atomic_statement_spans')
        issues = []
        if emitted is None:
            issues.append('atomic_statement_metadata_missing')
        elif emitted != expected:
            issues.append('atomic_statements_do_not_match_independent_reconstruction')
        if group.get('id') in invalid_groups:
            issues.append('invalid_group_structure')
        origin_binding_invalid = any(item['reason'] not in {
            'unsupported_origin_kind', 'unsupported_or_invalid_atomic_boundary'}
            for item in expected['unavailable'])
        if origin_binding_invalid:
            issues.append('atomic_origin_not_bound_to_trusted_ast')
        eligible = (group.get('id') not in invalid_groups
                    and not origin_binding_invalid
                    and group.get('opaque_tier') not in {'NOISE', 'BOUNDARY'})
        audited.append(dict(group_id=group.get('id'), valid=not issues,
            eligible=eligible, routed=_routed(group), issues=issues,
            emitted_span_count=len(emitted.get('spans', [])) if isinstance(emitted, dict) and isinstance(emitted.get('spans'), list) else 0,
            unavailable=expected['unavailable'],
            ranges=[dict(file=s['file'], start=s['start'], end=s['end'], origin_node_id=s['origin_node_id'])
                    for s in expected['spans']] if eligible and not issues else []))
    return audited


def validate_alignment_records(records, *, raw_manifest=None, raw_manifest_loader=None, alignment_k_hop=3, max_ambiguity_sinks=3, aligner=None):
    """Generate candidates then audit localization on every supplied record.

    ``aligner`` is a testing/baseline seam. The default is imported at execution
    time. No model, analyzer, compiler, transport or service is invoked here.
    """
    from .category_compatibility import category_compatible, registry_metadata
    from contract_evidence.source.evidence_slices import policy_metadata
    from contract_evidence.source.atomic_spans import policy_metadata as atomic_policy_metadata
    registry, policy = registry_metadata(), policy_metadata()
    if raw_manifest is not None and raw_manifest_loader is not None:
        raise ValueError('provide raw_manifest or raw_manifest_loader, not both')
    if type(alignment_k_hop) is not int or alignment_k_hop < 0:
        raise ValueError('alignment_k_hop must be a nonnegative integer')
    if type(max_ambiguity_sinks) is not int or max_ambiguity_sinks < 1:
        raise ValueError('max_ambiguity_sinks must be a positive integer')
    if aligner is None:
        from contract_evidence.collection.candidates import align_candidates
        aligner = align_candidates
    parameters = inspect.signature(aligner).parameters
    accepts_limit = ('max_ambiguity_sinks' in parameters or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in parameters.values()))
    if not accepts_limit and max_ambiguity_sinks != 3:
        raise ValueError('custom aligner does not accept max_ambiguity_sinks')
    generation_options = dict(alignment_k_hop=alignment_k_hop)
    if 'max_ambiguity_sinks' in parameters or max_ambiguity_sinks != 3:
        generation_options['max_ambiguity_sinks'] = max_ambiguity_sinks
    records = list(records)
    inputs = [copy.deepcopy({key: row[key] for key in _INPUT_FIELDS if key in row}) for row in records]
    if len({row.get('id') for row in inputs}) != len(inputs):
        raise ValueError('record IDs must be unique')
    generation_hash = _hash(inputs)
    generated = []
    for row in inputs:
        try:
            generated.append((aligner(copy.deepcopy(row), **generation_options), None))
        except Exception as error:
            generated.append(({}, dict(type=type(error).__name__, message=str(error))))
    # Freeze detached inventories and hashes before calling any annotation loader.
    generated = copy.deepcopy(generated)
    inventories = [dict(id=row.get('id'), groups=(result.get('semantic_alignment') or {}).get('groups', []),
                        candidates=result.get('candidates', [])) for row,(result,error) in zip(inputs,generated)]
    inventory_hash = _hash(inventories)
    slice_hash = _hash([dict(id=i['id'], slices=[dict(group_id=g.get('id'), evidence_slice=g.get('evidence_slice'))
                        for g in i['groups']]) for i in inventories])
    slice_audits = [_slice_audit(result,row) for row,(result,error) in zip(inputs,generated)]
    atomic_hash = _hash([dict(id=i['id'], groups=[dict(group_id=g.get('id'),
        atomic_statement_spans=g.get('atomic_statement_spans')) for g in i['groups']]) for i in inventories])
    # Structural eligibility and atomic reconstruction are source-only. Complete
    # both before the annotation loader can inspect or mutate external objects.
    structure_audits = [_structure(result, row, alignment_k_hop,
        validator if row.get('compiler_ast') is not None else None)
        for row,(result,error),(_,validator) in zip(inputs,generated,slice_audits)]
    atomic_audits = [_atomic_audit(result,validator,structure)
        for (result,error),(_,validator),(structure,_,_) in zip(generated,slice_audits,structure_audits)]
    # Evaluation-only boundary: raw sources and truth are first accessed here.
    if raw_manifest_loader is not None:
        raw_manifest = raw_manifest_loader()
    manifest = {row['id']: row for row in (raw_manifest or {}).get('records', [])}
    counts = Counter(dict(cases=len(records), groups=0, verifier_questions=0, generation_errors=0,
        no_candidate_cases=0, category_truth_cases=0, category_covered_cases=0,
        annotation_unavailable_cases=0, annotation_ambiguous_cases=0, annotated_sites=0,
        mapped_sites=0, unmapped_sites=0, covered_sites=0, missed_sites=0,
        category_covered_sites=0, structural_issues=0,
        routed_groups=0, archived_noise_groups=0, uncertain_association_groups=0,
        precise_anchor_covered_sites=0, routed_covered_sites=0, routed_precise_anchor_covered_sites=0,
        slice_code_covered_sites=0, routed_slice_code_covered_sites=0,
        evidence_slice_covered_sites=0, routed_evidence_slice_covered_sites=0,
        complete_slice_groups=0, partial_slice_groups=0, unavailable_slice_groups=0, invalid_slice_groups=0,
        slice_partial_sites=0, slice_unavailable_sites=0,
        compatible_category_covered_cases=0, routed_category_covered_cases=0, routed_compatible_category_covered_cases=0,
        compatible_category_covered_sites=0, routed_category_covered_sites=0, routed_compatible_category_covered_sites=0,
        slice_category_covered_sites=0, slice_compatible_category_covered_sites=0,
        routed_slice_category_covered_sites=0, routed_slice_compatible_category_covered_sites=0))
    counts.update(atomic_statement_covered_sites=0, routed_atomic_statement_covered_sites=0,
                  atomic_span_count=0, valid_atomic_span_count=0, unavailable_atomic_span_count=0,
                  invalid_atomic_groups=0, unavailable_atomic_groups=0)
    channels, locations, cases = Counter(), Counter(), []
    for record, input_row, (result,error), (slice_groups,validator), (structure,anchors,categories), atomic_groups in zip(
            records, inputs, generated, slice_audits, structure_audits, atomic_audits):
        semantic = result.get('semantic_alignment') or {}
        groups = semantic.get('groups', [])
        invalid_groups = {issue.get('group_id') for issue in structure['issues']}
        for group in slice_groups:
            if group['group_id'] in invalid_groups:
                group.update(valid=False, status='unavailable', ranges=[])
                group['issues'].append('invalid_group_structure')
        structure['evidence_slices'] = slice_groups
        structure['atomic_statements'] = atomic_groups
        atomic_info = {g['group_id']:g for g in atomic_groups}
        for g in atomic_groups:
            counts['atomic_span_count'] += g['emitted_span_count']
            counts['valid_atomic_span_count'] += len(g['ranges'])
            counts['unavailable_atomic_span_count'] += len(g['unavailable'])
            counts['invalid_atomic_groups'] += not g['valid']
            counts['unavailable_atomic_groups'] += not g['ranges']
        group_info = {g['group_id']:g for g in slice_groups}
        for g in slice_groups:
            counts['routed_groups'] += g['routed']
            counts['archived_noise_groups'] += g['noise']
            counts['uncertain_association_groups'] += g['uncertain']
            counts[g['status']+'_slice_groups'] += 1
            counts['invalid_slice_groups'] += not g['valid']
            structure['issues'].extend(dict(group_id=g['group_id'],reason=reason) for reason in g['issues'])
        annotation = _annotation(record, manifest.get(record.get('id')))
        truth = record.get('truth')
        truths = [truth] if isinstance(truth,str) and truth else truth if isinstance(truth,list) else []
        truths = [value for value in truths if isinstance(value,str) and value and value != 'unknown']
        category_hit = bool(set(truths) & set(categories))
        compatible = lambda cats: any(category_compatible(c,t) for c in cats for t in truths)
        routed_categories = {c for g in slice_groups if g['routed'] for c in g['categories']}
        counts['compatible_category_covered_cases'] += compatible(categories)
        counts['routed_category_covered_cases'] += bool(routed_categories & set(truths))
        counts['routed_compatible_category_covered_cases'] += compatible(routed_categories)
        primary = record.get('filename', 'contract.sol')
        for site in annotation['sites']:
            if site['coverage'] == 'unmapped':
                counts['unmapped_sites'] += 1; continue
            overlaps = [a for a in anchors if a['file'] == primary and any(
                a['start'] < span['end'] and span['start'] < a['end'] for span in site['ranges'])]
            site['coverage'] = 'covered' if overlaps else 'missed'
            site['group_ids'] = sorted({a['group_id'] for a in overlaps})
            site['category_covered'] = any(set(a['categories']) & set(truths) for a in overlaps)
            counts['mapped_sites'] += 1
            counts['covered_sites' if overlaps else 'missed_sites'] += 1
            counts['category_covered_sites'] += site['category_covered']
            precise = [a for a in overlaps if not group_info[a['group_id']]['uncertain']]
            routed = [a for a in overlaps if group_info[a['group_id']]['routed']]
            atomic_ids = {a['group_id'] for a in overlaps if atomic_info[a['group_id']]['eligible']}
            atomic_ids.update(g['group_id'] for g in atomic_groups if any(
                a['file'] == primary and any(a['start'] < span['end'] and span['start'] < a['end']
                    for span in site['ranges']) for a in g['ranges']))
            routed_atomic = any(atomic_info[gid]['routed'] for gid in atomic_ids)
            site.update(atomic_statement_covered=bool(atomic_ids),
                        atomic_statement_group_ids=sorted(atomic_ids),
                        routed_atomic_statement_covered=routed_atomic)
            counts['atomic_statement_covered_sites'] += bool(atomic_ids)
            counts['routed_atomic_statement_covered_sites'] += routed_atomic
            containing = [g for g in slice_groups if g['valid'] and not g['noise']
                          and _contains_tokens(g['ranges'],site['ranges'],primary)]
            site.update(precise_anchor_covered=bool(precise), routed_covered=bool(routed),
                        slice_group_ids=sorted(g['group_id'] for g in containing),
                        slice_code_covered=bool(containing),
                        evidence_slice_covered=any(g['status']=='complete' for g in containing))
            counts['precise_anchor_covered_sites'] += bool(precise)
            counts['routed_covered_sites'] += bool(routed)
            counts['routed_precise_anchor_covered_sites'] += any(group_info[a['group_id']]['routed'] for a in precise)
            counts['compatible_category_covered_sites'] += any(compatible(a['categories']) for a in overlaps)
            counts['routed_category_covered_sites'] += any(set(a['categories']) & set(truths) for a in routed)
            counts['routed_compatible_category_covered_sites'] += any(compatible(a['categories']) for a in routed)
            counts['slice_partial_sites'] += any(g['status']=='partial' for g in containing)
            counts['slice_unavailable_sites'] += not any(g['valid'] and g['status']!='unavailable' for g in slice_groups)
            for prefix, population in (('',containing), ('routed_', [g for g in containing if g['routed']])):
                counts[prefix+'slice_code_covered_sites'] += bool(population)
                counts[prefix+'evidence_slice_covered_sites'] += any(g['status']=='complete' for g in population)
                counts[prefix+'slice_category_covered_sites'] += any(set(g['categories']) & set(truths) for g in population)
                counts[prefix+'slice_compatible_category_covered_sites'] += any(compatible(g['categories']) for g in population)
        counts.update(groups=len(groups), verifier_questions=len(result.get('candidates', [])),
                      generation_errors=int(error is not None), no_candidate_cases=int(not groups),
                      category_truth_cases=int(bool(truths)), category_covered_cases=int(category_hit),
                      annotation_unavailable_cases=int(annotation['status']=='unavailable'),
                      annotation_ambiguous_cases=int(annotation['status']=='ambiguous'),
                      annotated_sites=len(annotation['sites']), structural_issues=len(structure['issues']))
        channels.update(group.get('alignment_status', 'UNKNOWN') for group in groups)
        locations.update(structure['location_statuses'])
        cases.append(dict(id=record.get('id'), source_sha256=hashlib.sha256(record.get('source','').encode()).hexdigest(),
            generation_error=error, group_count=len(groups), verifier_question_count=len(result.get('candidates', [])),
            channels=dict(Counter(g.get('alignment_status','UNKNOWN') for g in groups)),
            candidate_categories=categories, evaluation_truth=truths, category_covered=category_hit,
            structure=structure, annotation=annotation))
    return dict(schema='elsa-alignment-validation-v1', scope='candidate_alignment_only',
        alignment_k_hop=alignment_k_hop, max_ambiguity_sinks=max_ambiguity_sinks, generation_input_fields=list(_INPUT_FIELDS),
        generation_input_sha256=generation_hash, candidate_inventory_sha256=inventory_hash,
        slice_inventory_sha256=slice_hash, slice_policy=policy, category_compatibility_registry=registry,
        atomic_statement_inventory_sha256=atomic_hash, atomic_statement_policy=atomic_policy_metadata(),
        coverage_metrics={name:dict(covered=counts[field], annotated_sites=counts['annotated_sites'],
                              mapped_sites=counts['mapped_sites']) for name,field in {
            'strict_anchor_site_recall':'covered_sites', 'routed_strict_anchor_site_recall':'routed_covered_sites',
            'atomic_statement_site_recall':'atomic_statement_covered_sites',
            'routed_atomic_statement_site_recall':'routed_atomic_statement_covered_sites',
            'precise_anchor_site_recall':'precise_anchor_covered_sites',
            'routed_precise_anchor_site_recall':'routed_precise_anchor_covered_sites',
            'slice_code_site_recall':'slice_code_covered_sites', 'routed_slice_code_site_recall':'routed_slice_code_covered_sites',
            'evidence_slice_site_recall':'evidence_slice_covered_sites',
            'routed_evidence_slice_site_recall':'routed_evidence_slice_covered_sites'}.items()},
        counts=dict(counts), channels=dict(sorted(channels.items())),
        report_location_statuses=dict(sorted(locations.items())), cases=cases,
        limitations=['Candidate-site coverage is not a vulnerability verdict or detector accuracy.',
          'Coarse category truth is separate from independently annotated code sites.',
          'Cached reports cannot demonstrate coordinates absent from their original artifacts.',
          'Legacy covered_sites means any gold code token overlaps a valid core operation; its historical comparison baseline is 135/221, not a required current numerator.',
          'Precise-anchor coverage excludes groups with ambiguous or snapped report associations; uncertainty is conservatively group-wide.',
          'Slice code recall requires every annotated code token, including punctuation, inside one validated group segment union.',
          'Atomic statement recall includes valid strict hits or any gold-token overlap with an independently reconstructed bounded statement/header; archived noise and boundaries receive no atomic credit.',
          'Invalid or missing atomic metadata supplies no expanded context; all annotated-site denominators remain unchanged.',
          'Guard-complete recall is relative to the finite structural-intraprocedural-v1 policy, not semantic protection completeness.',
          'Missing, invalid, partial and archived slices remain in all annotated-site denominators.',
          'The records JSON may already contain truth; only generation inputs and deferred annotation loaders are separated operationally.',
          'Exact-site hits require actual source-bound operation anchors; functions and envelopes are excluded.'])
