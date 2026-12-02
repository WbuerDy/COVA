"""Additive, source-bound neural hypotheses over immutable native partitions."""
import copy

from contract_evidence.common.schema import digest, source_digest
from contract_evidence.learning.neural_anchor_schema import ALLOWED_SWC_IDS, CONTEXT_KINDS, freeze_query, parse_anchor_prediction
from contract_evidence.learning.small_model_schema import strip_comments
from contract_evidence.source.alignment_scopes import function_owner_id, verified_ast_context, resolve_report_scope, ScopeIdentityError
from contract_evidence.source.semantic_dependencies import find_dependency_path
from contract_evidence.runtime.neural_anchor_inference import validate_identity
from .alignment_context import STYLE_RULES, native_rule
from .semantic_alignment import compatible, _neural_origin as _is_neural, _origin_tools

_OPERATION_KINDS = {'FunctionCall', 'Assignment', 'BinaryOperation', 'UnaryOperation', 'Return',
                    'EmitStatement', 'InlineAssembly', 'VariableDeclarationStatement', 'IndexAccess',
                    'IndexRangeAccess', 'MemberAccess', 'Conditional', 'NewExpression', 'Throw',
                    'RevertStatement'}
_FUNDS_STATE_SINKS = {'external_call', 'destruction', 'storage_write'}


def _options(options):
    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {'max_nodes', 'max_code_chars'}:
        raise ValueError('unsupported neural query options')
    result = dict(max_nodes=24, max_code_chars=6500); result.update(options)
    for key, cap in [('max_nodes', 24), ('max_code_chars', 6500)]:
        if type(result[key]) is not int or not 0 < result[key] <= cap:
            raise ValueError(key + ' exceeds protocol bounds')
    return result


def _source_check(record, aligned):
    primary = record.get('filename', 'contract.sol')
    expected = {primary: record.get('source'), **record.get('dependencies', {})}
    if set(expected) != set(aligned['files']):
        raise ValueError('aligned file inventory differs from source')
    for path, source in expected.items():
        file = aligned['files'][path]
        if not isinstance(source, str) or source != file.get('source') or source_digest(source) != file.get('snapshot_id'):
            raise ValueError('aligned source snapshot mismatch')
    if record.get('snapshot_id', source_digest(expected[primary])) != source_digest(expected[primary]):
        raise ValueError('record source snapshot mismatch')
    from contract_evidence.compiler.compiler_ast import validate_artifact
    from .candidates import _sanitize_evidence, _normalize_runs
    checked = validate_artifact(record.get('compiler_ast'), aligned['files'], primary)
    for path, file in aligned['files'].items():
        if checked['files'].get(path) != file['index'].get('compiler_ast'):
            raise ValueError('aligned compiler identity mismatch')
    originals = [{k:v for k,v in _sanitize_evidence(raw, primary).items() if k in raw}
                 for raw in record.get('evidence', [])]
    if originals != aligned['original_evidence']:
        raise ValueError('aligned native reports mismatch')
    aligned_runs = {r['id']:r for r in aligned['tool_runs']}
    if any(aligned_runs.get(r['id']) != r for r in _normalize_runs(record.get('tool_runs', []))):
        raise ValueError('aligned native tool runs mismatch')


def _inventory(aligned):
    inventory, errors = {}, {}
    graphs = aligned['semantic_alignment']['graphs']
    for path, file in sorted(aligned['files'].items()):
        try:
            context = verified_ast_context(file['index'], source=file['source'], snapshot_id=file['snapshot_id'])
        except ScopeIdentityError as error:
            errors[path] = str(error); continue
        graph = graphs.get(path, {})
        nodes = []
        for ident, node in context['nodes'].items():
            if node['kind'] not in _OPERATION_KINDS | CONTEXT_KINDS:
                continue
            by_ast = graph.get('node_by_ast', {})
            graph_id = by_ast.get(ident, by_ast.get(str(ident)))
            graph_node = graph.get('nodes', {}).get(graph_id, {})
            binding = dict(file=path, snapshot_id=file['snapshot_id'], start=node['start'], end=node['end'],
                           kind=node['kind'], function_ast_id=function_owner_id(node, context['nodes']), graph_node_id=graph_id)
            public = dict(ast_node_id=ident, kind=node['kind'], code=strip_comments(file['source'][node['start']:node['end']]),
                          sink_kind=graph_node.get('sink_kind'), context_only=node['kind'] in CONTEXT_KINDS)
            nodes.append(dict(public=public, binding=binding))
        inventory[path] = dict(nodes=nodes, context=context)
    return inventory, errors


def _style(report):
    return (report.get('source'), native_rule(report)) in STYLE_RULES and report.get('category') not in ALLOWED_SWC_IDS


def _query(path, scope_id, nodes, aligned, options, *, task, tool, rule_id, description, parent_ids, uncertainty):
    # Priority is source-owned only; labels and native category never choose IDs.
    ordered = sorted(nodes, key=lambda n: (not bool(n['public']['sink_kind']), n['public']['context_only'],
                                          n['binding']['start'], n['binding']['end'], n['public']['ast_node_id']))
    selected, lower, upper = [], None, None
    for node in ordered:
        start, end = node['binding']['start'], node['binding']['end']
        lo, hi = min(lower if lower is not None else start, start), max(upper if upper is not None else end, end)
        if len(selected) < options['max_nodes'] and hi-lo <= options['max_code_chars']:
            selected.append(node); lower, upper = lo, hi
    if not selected:
        return None
    selected.sort(key=lambda n: (n['binding']['start'], n['binding']['end'], n['public']['ast_node_id']))
    file = aligned['files'][path]
    return freeze_query(dict(task=task, tool=tool, rule_id=rule_id, description=description,
        code=strip_comments(file['source'][lower:upper]), allowed_swc_ids=list(ALLOWED_SWC_IDS),
        allowed_nodes=[n['public'] for n in selected], file=path, snapshot_id=file['snapshot_id'],
        scope_ast_id=scope_id, parent_report_ids=sorted(parent_ids),
        bindings={str(n['public']['ast_node_id']): n['binding'] for n in selected},
        builder_options=options, scope_uncertainty=uncertainty, code_start=lower, code_end=upper,
        excluded_node_count=len(nodes)-len(selected), truncated_node_count=len(nodes)-len(selected)))


def _silence(path, function, record, aligned, *, scope_resolver=None):
    required = {'slither', 'mythril', 'smartcheck'}
    runs = [r for r in record.get('tool_runs', []) if not _is_neural(r)
            and str(r.get('tool', '')).lower() in required]
    aliases = {'ok', 'success', 'completed'}
    scoped = [r for r in runs if path in (r.get('scope') or {}).get('files', [])]
    healthy = required <= {str(r.get('tool', '')).lower() for r in scoped if r.get('status') in aliases}
    healthy = healthy and all(r.get('status') in aliases and path in (r.get('scope') or {}).get('files', [])
                              and r.get('snapshot_id', aligned['files'][path]['snapshot_id']) == aligned['files'][path]['snapshot_id']
                              for r in runs)
    strict, no_security, blockers = healthy, healthy, []
    if not healthy: blockers.append('three_healthy_source_scoped_native_tools_required')
    files = aligned['files']; locations = aligned['semantic_alignment']['report_locations']
    for raw in record.get('evidence', []):
        if _is_neural(raw): continue
        report = dict(raw); report.setdefault('file', record.get('filename', 'contract.sol'))
        if report['file'] != path:
            if report['file'] not in files:
                strict = no_security = False; blockers.append('unlocated_native_report')
            continue
        scope = (scope_resolver(report) if scope_resolver is not None else
                 resolve_report_scope(report, files, locations.get(report['id'], {})))
        other_function = scope.get('verified') and scope.get('function_ast_id') is not None and scope['function_ast_id'] != function['id']
        # A declaration/style report is harmless to strict silence only when its
        # actual native coordinates prove that it lies outside this function.
        audit = aligned.get('coordinate_audit', {}).get(report['id'], {})
        spans = list(audit.get('ranges', []))
        if not spans:
            spans = audit.get('coordinates', {}).get('lines', {}).get('ranges', [])
        outside = audit.get('status') == 'mapped' and bool(spans) and all(s['end'] <= function['start'] or s['start'] >= function['end'] for s in spans)
        if other_function or (_style(report) and outside): continue
        strict = False
        if not _style(report): no_security = False
        blockers.append('native_report:' + report['id'])
    return dict(strict_silence=strict, no_security_alerts=no_security, healthy_tools=healthy, blockers=sorted(set(blockers)))


def build_neural_queries(record, aligned, *, max_nodes=24, max_code_chars=6500):
    options = _options(dict(max_nodes=max_nodes, max_code_chars=max_code_chars))
    _source_check(record, aligned)
    inventory, errors = _inventory(aligned)
    queries, rejected, considered, blind_audit = [], [], [], []
    files = aligned['files']; locations = aligned['semantic_alignment']['report_locations']
    native_categories = {r['id']: r.get('category') for r in aligned['normalized_evidence']}
    # Source ownership is pure for these immutable local inputs. Reuse it only
    # during this build; later calls independently revalidate source and reports.
    scope_cache = {}
    def scope_for(report):
        location = locations.get(report['id'], {})
        key = digest([report, location])
        if key not in scope_cache:
            scope_cache[key] = resolve_report_scope(report, files, location)
        return scope_cache[key]
    for raw in sorted(record.get('evidence', []), key=lambda r: r['id']):
        if _is_neural(raw) or _style(dict(raw, category=native_categories.get(raw['id']))) or native_categories.get(raw['id']) in ALLOWED_SWC_IDS:
            continue
        considered.append(raw['id'])
        report = dict(raw); report.setdefault('file', record.get('filename', 'contract.sol'))
        path = report['file']; audit = aligned.get('coordinate_audit', {}).get(report['id'], {})
        scope = scope_for(report)
        has_coordinates = any(k in report and report[k] not in (None, []) for k in
                              ('lines', 'source_point', 'source_byte_range', 'location_range', 'quotes', 'bytecode_location'))
        reason = None
        if path not in inventory: reason = errors.get(path, 'source_file_not_found')
        elif report.get('snapshot_id', files[path]['snapshot_id']) != files[path]['snapshot_id']: reason = 'source_snapshot_mismatch'
        elif has_coordinates and audit.get('status') != 'mapped': reason = 'native_coordinate_conflict'
        elif any('conflict' in r or 'mismatch' in r for r in scope.get('reasons', [])): reason = 'native_scope_conflict'
        if reason:
            rejected.append(dict(report_id=report['id'], reason=reason)); continue
        owner = scope.get('function_ast_id') if scope.get('verified') else None
        contract = scope.get('contract_ast_id') if scope.get('verified') else None
        candidates = inventory[path]['nodes']
        if owner is not None:
            candidates = [n for n in candidates if n['binding']['function_ast_id'] == owner]
        elif contract is not None:
            bounds = inventory[path]['context']['nodes'][contract]
            candidates = [n for n in candidates if bounds['start'] <= n['binding']['start'] < n['binding']['end'] <= bounds['end']]
        query = _query(path, owner or contract, candidates, aligned, options, task='map_report',
                       tool=report.get('source', ''), rule_id=native_rule(report),
                       description=report.get('description', report.get('claim', '')),
                       parent_ids=[report['id']], uncertainty='verified_function' if owner is not None else 'coarse_source_scope')
        if query: queries.append(query)
        else: rejected.append(dict(report_id=report['id'], reason='no_source_nodes_within_budget'))
    for path, data in sorted(inventory.items()):
        for function in sorted((n for n in data['context']['nodes'].values() if n['kind'] in {'FunctionDefinition', 'ModifierDefinition'}), key=lambda n: n['id']):
            sinks = [n for n in data['nodes'] if n['binding']['function_ast_id'] == function['id'] and n['public']['sink_kind'] in _FUNDS_STATE_SINKS]
            if not sinks: continue
            silence = _silence(path, function, record, aligned, scope_resolver=scope_for)
            blind_audit.append(dict(file=path, function_ast_id=function['id'], **silence))
            if not silence['strict_silence']: continue
            query = _query(path, function['id'], sinks, aligned, options, task='propose_blind_spot', tool='', rule_id='', description='', parent_ids=[], uncertainty='strict_three_tool_silence')
            if query: queries.append(query)
    # Dedup identical source/rule requests, retaining every native parent.
    dedup = {}
    for query in queries:
        key = digest({k:v for k,v in query.items() if k not in {'id','query_sha256','parent_report_ids'}})
        if key in dedup:
            old = dedup[key]; old['parent_report_ids'] = sorted(set(old['parent_report_ids'] + query['parent_report_ids']))
            dedup[key] = freeze_query(old)
        else: dedup[key] = query
    queries = sorted(dedup.values(), key=lambda q:q['id'])
    return dict(queries=queries, audit=dict(considered_report_ids=considered, considered_report_count=len(considered),
        rejected=rejected, query_count=len(queries), blind_functions=blind_audit, source_errors=errors,
        builder_options=options, excluded_node_count=sum(q['excluded_node_count'] for q in queries)))


def _static_votes(group, aligned):
    originals = {r['id']:r for r in aligned['original_evidence']}
    normalized = {r['id']:r for r in aligned['normalized_evidence']}
    origin = _origin_tools(list(normalized.values()), aligned['tool_runs'])
    votes = {}
    for site in group.get('initial_sites', []):
        report = originals.get(site['report_id'], {})
        category = normalized.get(site['report_id'], {}).get('category')
        if (category not in ALLOWED_SWC_IDS or not site.get('node_id') or site.get('association_precision') != 'native_exact'
                or site.get('is_ambiguous_expansion') or report.get('parents') or report.get('reused_from') or _is_neural(report)):
            continue
        votes.setdefault(category, set()).update(origin.get(site['report_id'], set()))
    return {category:sorted(tools) for category,tools in sorted(votes.items()) if tools}


def _relation(binding, category, group, graphs):
    graph = graphs.get(binding['file'], {}); ident = binding['graph_node_id']
    if not ident or ident not in graph.get('nodes', {}): return []
    links = []
    for anchor in group.get('anchor_nodes', []):
        other = anchor.get('id')
        if (anchor.get('file'), anchor.get('snapshot_id'), anchor.get('function_ast_id')) != (binding['file'], binding['snapshot_id'], binding['function_ast_id']): continue
        if ident == other and ident in graph.get('sinks', []):
            links.append(dict(basis='same_sink', source_id=ident, sink_id=ident, node_ids=[ident], edge_ids=[], hops=0))
            continue
        if not any(compatible(category, c) for c in group.get('categories', [])): continue
        for source, target in ((ident, other), (other, ident)):
            path = find_dependency_path(graph, source, target, 3)
            if path and 0 < path['hops'] <= 3:
                links.append(dict(basis='dependency_path', source_id=source, target_id=target, **path)); break
    return links


def augment_candidate_pool(record, aligned, signals, *, query_options=None, paging_options=None, recovery_context=None):
    options = _options(query_options)
    if recovery_context is not None:
        from .neural_recovery_queries import build_recovery_from_context
        built = build_recovery_from_context(record, aligned, recovery_context, query_options=options, paging_options=paging_options)
    elif paging_options is None:
        built = build_neural_queries(record, aligned, **options)
    else:
        from .neural_query_pages import build_neural_paged_queries
        built = build_neural_paged_queries(record, aligned, **options, paging_options=paging_options)
    queries = {q['id']:q for q in built['queries']}
    groups = aligned['semantic_alignment']['groups']; graphs = aligned['semantic_alignment']['graphs']
    entries = [dict(id=g['id'],native_group_id=g['id'],native_snapshot=copy.deepcopy(g),
        original_classification=g['classification'],record_ids=list(g['record_ids']),
        categories=list(g['categories']),native_anchors=copy.deepcopy(g['anchor_nodes']),
        static_swc_votes=_static_votes(g,aligned),neural_anchors=[],neural_hypotheses=[],witnessed_links=[],
        review_routing=copy.deepcopy(g['routing_policy'])) for g in groups]
    accepted, rejected, seen = [], [], {}
    for position, wire in enumerate(signals):
        def reject(reason): rejected.append(dict(signal_index=position, query_id=wire.get('query_id') if isinstance(wire,dict) else None, reason=reason))
        if not isinstance(wire,dict) or set(wire) != {'query_id','query_sha256','model_identity','raw_response'}:
            reject('signal_wire_fields'); continue
        if not isinstance(wire['query_id'], str) or not isinstance(wire['query_sha256'], str):
            reject('invalid_query_identity'); continue
        query = queries.get(wire['query_id'])
        if query is None or wire['query_sha256'] != query['query_sha256']:
            reject('unknown_or_stale_query_binding'); continue
        identity = wire['model_identity']
        try:
            validate_identity(identity)
        except ValueError:
            reject('invalid_model_identity'); continue
        parsed = parse_anchor_prediction(wire['raw_response'],query)
        if not parsed['valid']: reject(parsed['error']); continue
        if parsed['proposal'] is None:
            accepted.append(dict(**copy.deepcopy(wire),neural_signal=True,proposal=None,status='abstained',static_vote=False)); continue
        proposal = parsed['proposal']; binding = query['bindings'][str(proposal['ast_node_id'])]
        public = next(n for n in query['allowed_nodes'] if n['ast_node_id']==proposal['ast_node_id'])
        key = digest([identity['base_revision'],identity['adapter_sha256'],binding,proposal])
        if key in seen:
            seen[key]['duplicate_query_ids'] = sorted(set(seen[key]['duplicate_query_ids'] + [query['id']]))
            seen[key]['model_runs'] = sorted(set(seen[key]['model_runs'] + [identity['run_id']]))
            seen[key]['parent_report_ids'] = sorted(set(seen[key]['parent_report_ids'] + query['parent_report_ids']))
            continue
        signal = dict(id='N'+key[:24],**copy.deepcopy(wire),neural_signal=True,source='neural_model',
            proposal=proposal,binding=copy.deepcopy(binding),context_only=public['context_only'],sink_kind=public['sink_kind'],
            core_credit=not public['context_only'],static_vote=False,parent_report_ids=list(query['parent_report_ids']),
            duplicate_query_ids=[],model_runs=[identity['run_id']],status='pending')
        accepted.append(signal); seen[key]=signal
        attached = False
        for entry, group in zip(entries,groups):
            links = [] if public['context_only'] else _relation(binding,proposal['swc_id'],group,graphs)
            if not links: continue
            attached = True
            entry['neural_anchors'].append(dict(signal_id=signal['id'],**copy.deepcopy(binding),ast_node_id=proposal['ast_node_id'],context_only=False,sink_kind=public['sink_kind'],neural_signal=True))
            entry['neural_hypotheses'].append(dict(signal_id=signal['id'],swc_id=proposal['swc_id'],neural_signal=True))
            entry['witnessed_links'].extend(dict(signal_id=signal['id'],native_group_id=group['id'],**link) for link in links)
        if not attached:
            entries.append(dict(id=signal['id'],native_group_id=None,native_snapshot=None,original_classification=None,
                record_ids=[],categories=[],native_anchors=[],static_swc_votes={},
                neural_anchors=[dict(signal_id=signal['id'],**copy.deepcopy(binding),ast_node_id=proposal['ast_node_id'],context_only=public['context_only'],sink_kind=public['sink_kind'],neural_signal=True)],
                neural_hypotheses=[dict(signal_id=signal['id'],swc_id=proposal['swc_id'],neural_signal=True)],
                witnessed_links=[],review_routing=dict(status='pending',reason='unmatched_neural_hypothesis')))
    native_votes = {e['id']:e['static_swc_votes'] for e in entries if e['native_group_id']}
    return dict(entries=entries,signals=accepted,rejected=rejected,audit=dict(query_audit=built['audit'],
        native_group_ids=[g['id'] for g in groups],native_group_snapshot_sha256=digest(groups),
        native_candidate_ids=[c['id'] for c in aligned['candidates']+aligned['archived_candidates']],
        native_static_vote_snapshot=copy.deepcopy(native_votes),native_static_vote_sha256=digest(native_votes),
        native_partitions_unchanged=True,neural_static_vote_count=0,query_options=options))
