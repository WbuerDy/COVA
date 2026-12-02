"""Opt-in source-owned query pages without changing legacy query identities.

Pages expose operations for model review. Neither a page, its atomic group nor
its function scope is a native observation or a causal alignment witness.
"""
import copy
import json
from collections import defaultdict

from contract_evidence.common.schema import digest, source_digest
from contract_evidence.learning.neural_anchor_schema import ALLOWED_SWC_IDS, freeze_query
from contract_evidence.learning.small_model_schema import strip_comments
from contract_evidence.source.alignment_scopes import resolve_report_scope
from contract_evidence.source.semantic_dependencies import find_dependency_path, build_discovery_semantic_graph
from . import neural_candidates as legacy
from .neural_target_groups import source_target_groups

_DEFAULTS = dict(max_targets_per_page=8, max_risk_targets_per_page=4,
                 max_pages_per_function=32, max_risk_functions_per_scope=32,
                 max_pages_per_record=256)


def _paging_options(value):
    if not isinstance(value, dict) or set(value) - set(_DEFAULTS):
        raise ValueError('unsupported neural paging options')
    result = dict(_DEFAULTS, **value)
    for key, cap in _DEFAULTS.items():
        if type(result[key]) is not int or not 0 < result[key] <= cap:
            raise ValueError(key + ' exceeds protocol bounds')
    return result


def _source_risk(function, data):
    """Structural risk qualifies fanout, without categories or report prose."""
    for node in data['nodes']:
        if node['binding']['function_ast_id'] != function:
            continue
        public = node['public']; raw = data['context']['raw'][public['ast_node_id']]
        attrs = raw if 'nodeType' in raw else raw.get('attributes', {})
        if public['sink_kind'] in legacy._FUNDS_STATE_SINKS or public['kind'] in {'InlineAssembly', 'IndexAccess', 'IndexRangeAccess', 'NewExpression'}:
            return True
        if public['kind'] in {'BinaryOperation', 'UnaryOperation', 'Assignment'} and attrs.get('operator') in {
                '+', '-', '*', '/', '%', '**', '++', '--', '+=', '-=', '*=', '/=', '%=', '<<', '>>', 'delete'}:
            return True
        if public['kind'] == 'MemberAccess':
            expression = raw.get('expression', {})
            if (attrs.get('memberName') in {'origin', 'value', 'timestamp', 'number', 'difficulty', 'prevrandao', 'coinbase', 'gaslimit'}
                    and expression.get('nodeType') == 'Identifier'
                    and expression.get('name') in {'msg', 'tx', 'block'}
                    and expression.get('referencedDeclaration', 0) < 0):
                return True
    return False


def _catalog(path, data, source, index):
    grouped = source_target_groups(source=source, index=index, file_path=path)
    groups, unavailable = {}, []
    for node in data['nodes']:
        ident = str(node['public']['ast_node_id']); entry = grouped[ident]
        if not entry['eligible']:
            unavailable.append(dict(ast_node_id=int(ident), reason=entry['reason'],
                                    function_ast_id=node['binding']['function_ast_id']))
            continue
        group_id = entry['group_id']
        group = groups.setdefault(group_id, dict(group_id=group_id, boundary=entry['boundary'], nodes=[]))
        group['nodes'].append(node)
    for group in groups.values():
        # A real sink remains preferable to an enclosing non-sink expression.
        group['nodes'].sort(key=lambda n:(not bool(n['public']['sink_kind']),
            -(n['binding']['end']-n['binding']['start']), n['binding']['start'],
            n['binding']['end'], n['public']['ast_node_id']))
    return groups, unavailable


def _group_order(group):
    boundary = group['boundary']
    return boundary['start'], boundary['end'], boundary['boundary_ast_id'], group['group_id']


def _risk_targets(path, function, data, catalog, graph):
    """Only actual same-sink or positive directed <=3-hop neighbors qualify."""
    inventory = {n['public']['ast_node_id']:n for n in data['nodes']
                 if n['binding']['function_ast_id'] == function}
    by_ast = {n['public']['ast_node_id']:g['group_id'] for g in catalog.values() for n in g['nodes']}
    nodes = graph.get('nodes', {})
    sinks = [n for n in nodes.values() if n.get('function_ast_id') == function
             and n.get('file') == path and n.get('sink_kind') in legacy._FUNDS_STATE_SINKS]
    result = defaultdict(list)
    for sink in sorted(sinks, key=lambda n:n['id']):
        for graph_node in sorted(nodes.values(), key=lambda n:n['id']):
            ident = graph_node.get('ast_id')
            if ident not in inventory or ident not in by_ast or graph_node.get('function_ast_id') != function:
                continue
            witness = None
            if graph_node['id'] == sink['id']:
                witness = dict(basis='same_sink', source_id=sink['id'], target_id=sink['id'],
                               node_ids=[sink['id']], edge_ids=[], hops=0)
            else:
                for source_id, target_id in ((graph_node['id'],sink['id']), (sink['id'],graph_node['id'])):
                    actual = find_dependency_path(graph,source_id,target_id,3)
                    if actual and 0 < actual['hops'] <= 3:
                        witness = dict(basis='dependency_path', source_id=source_id,target_id=target_id,**actual)
                        break
            if witness:
                result[by_ast[ident]].append(dict(ast_node_id=ident, sink_id=sink['id'], **witness))
    return dict(result)


def build_neural_paged_queries(record, aligned, *, max_nodes=24, max_code_chars=6500, paging_options=None):
    """Return old queries verbatim plus bounded independently frozen source pages.

    ``None`` preserves the complete old return value. An explicit dict enables
    the versioned source-complexity bounds; no caller-supplied AST inventory is
    accepted. Invalid native locations may motivate an explicitly uncertain
    source-gap query, but never establish a native owner or analyzer silence.
    """
    old = legacy.build_neural_queries(record, aligned,max_nodes=max_nodes,max_code_chars=max_code_chars)
    if paging_options is None:
        return old
    options = _paging_options(paging_options)
    inventory, source_errors = legacy._inventory(aligned)
    files = aligned['files']; locations = aligned['semantic_alignment']['report_locations']
    graphs = {}
    for path in inventory:
        graph = build_discovery_semantic_graph(files[path]['index'], path)
        # Persisted graph maps have decimal string keys instead of integer AST
        # keys. Normalize that serialization boundary before identity checking.
        expected_graph = aligned['semantic_alignment']['graphs'].get(path)
        if json.loads(json.dumps(graph)) != json.loads(json.dumps(expected_graph)):
            raise ValueError('aligned semantic graph differs from verified source')
        graphs[path] = graph
    catalogs, unavailable = {}, []
    for path, data in sorted(inventory.items()):
        catalogs[path], missing = _catalog(path,data,files[path]['source'],files[path]['index'])
        unavailable.extend(dict(file=path,**item) for item in missing)
    # These inventories depend only on the already verified, immutable source
    # graph/catalog for this build. Native reports cannot alter their contents.
    function_groups, function_ids_by_path, risk_functions = {}, {}, {}
    for path, catalog in catalogs.items():
        by_function = defaultdict(set)
        for ident, group in catalog.items():
            by_function[group['boundary']['function_ast_id']].add(ident)
        function_groups[path] = dict(by_function)
        function_ids_by_path[path] = sorted(by_function,
            key=lambda ident:(inventory[path]['context']['nodes'][ident]['start'],ident))
        risk_functions[path] = {ident for ident in by_function if _source_risk(ident,inventory[path])}
    risk_target_cache = {}

    def risk_targets_for(path, function):
        key = (path,function)
        if key not in risk_target_cache:
            risk_target_cache[key] = _risk_targets(path,function,inventory[path],catalogs[path],graphs.get(path,{}))
        return risk_target_cache[key]

    # Original queries remain untouched. A supported atomic group already in
    # their whitelist consumes no additional report-page budget, regardless of
    # which nested operation represented it or how many native parents deduped.
    ast_groups = {path:{str(node['public']['ast_node_id']):ident
                       for ident,group in catalog.items() for node in group['nodes']}
                  for path,catalog in catalogs.items()}
    represented_by_report = defaultdict(set)
    for query in old['queries']:
        represented = {ast_groups.get(query['file'],{}).get(str(node['ast_node_id']))
                       for node in query['allowed_nodes'] if not node['context_only']}
        represented.discard(None)
        for parent in query['parent_report_ids']:
            represented_by_report[parent].update(represented)

    categories = {r['id']:r.get('category') for r in aligned['normalized_evidence']}
    opaque = {ident for g in aligned['semantic_alignment']['groups']
              if g.get('classification') == 'opaque' and g.get('opaque_tier') == 'HIGH'
              for ident in g.get('record_ids', [])}
    requests, omitted, considered, rejected = {}, [], set(), []
    scope_cache = {}

    def scope_for(report):
        location = locations.get(report['id'], {})
        key = digest([report,location])
        if key not in scope_cache:
            scope_cache[key] = resolve_report_scope(report,files,location)
        return scope_cache[key]

    def add_request(path, function, lane, selected, report, scope, witnesses=None):
        if not selected:
            return
        ids = tuple(sorted(selected, key=lambda i:_group_order(catalogs[path][i])))
        key = (path,function,lane,ids)
        request = requests.setdefault(key,dict(file=path,function_ast_id=function,lane=lane,
            group_ids=list(ids), parent_report_ids=set(), provenance=[], witnesses={}))
        request['parent_report_ids'].add(report['id'])
        request['provenance'].append(dict(report_id=report['id'],native_scope=copy.deepcopy(scope)))
        for group_id, paths in (witnesses or {}).items():
            request['witnesses'].setdefault(group_id,[]).extend(paths)
        considered.update(ids)

    for raw in sorted(record.get('evidence',[]), key=lambda r:r['id']):
        if legacy._is_neural(raw) or legacy._style(dict(raw,category=categories.get(raw['id']))):
            continue
        report = dict(raw); report.setdefault('file',record.get('filename','contract.sol'))
        path = report['file']
        if path not in inventory:
            rejected.append(dict(report_id=report['id'],reason=source_errors.get(path,'source_file_not_found')))
            continue
        if report.get('snapshot_id',files[path]['snapshot_id']) != files[path]['snapshot_id']:
            rejected.append(dict(report_id=report['id'],reason='source_snapshot_mismatch'))
            continue
        scope = scope_for(report)
        has_coordinates = any(report.get(k) not in (None,[]) for k in
            ('lines','source_point','source_byte_range','location_range','quotes','bytecode_location') if k in report)
        coordinate_ok = not has_coordinates or aligned.get('coordinate_audit',{}).get(report['id'],{}).get('status') == 'mapped'
        scope_ok = not any('conflict' in r or 'mismatch' in r for r in scope.get('reasons',[]))
        owner = scope.get('function_ast_id') if scope.get('verified') else None
        function_ids = function_ids_by_path[path]
        if owner is not None:
            functions = [owner]
        else:
            contract = scope.get('contract_ast_id') if scope.get('verified') else None
            bounds = inventory[path]['context']['nodes'].get(contract)
            functions = [ident for ident in function_ids if ident in risk_functions[path]
                and (not bounds or bounds['start'] <= inventory[path]['context']['nodes'][ident]['start']
                     < inventory[path]['context']['nodes'][ident]['end'] <= bounds['end'])]
        eligible_map = categories.get(report['id']) not in ALLOWED_SWC_IDS and coordinate_ok and scope_ok
        unresolved = (categories.get(report['id']) not in ALLOWED_SWC_IDS or report['id'] in opaque
                      or locations.get(report['id'],{}).get('status') not in {'mapped','expanded'})
        if owner is None and eligible_map:
            # A coarse alarm does not authorize every harmless source function.
            # Keep explicit omission accounting rather than dropping its groups.
            for function in function_ids:
                if function in functions:
                    continue
                actual = inventory[path]['context']['nodes'][function]
                if bounds and not bounds['start'] <= actual['start'] < actual['end'] <= bounds['end']:
                    continue
                excluded = function_groups[path].get(function,set())
                considered.update(excluded)
                omitted.extend(dict(group_id=ident,file=path,function_ast_id=function,lane='report_scope_page',
                                    parent_report_ids=[report['id']],reason='no_risk_function') for ident in sorted(excluded))
        for index,function in enumerate(functions):
            all_groups = function_groups[path].get(function,set())
            risk = risk_targets_for(path,function) if unresolved else {}
            report_groups = all_groups - represented_by_report[report['id']] if eligible_map else set()
            if eligible_map:
                represented = all_groups & represented_by_report[report['id']]
                considered.update(represented)
                omitted.extend(dict(group_id=ident,file=path,function_ast_id=function,lane='report_scope_page',
                    parent_report_ids=[report['id']],reason='already_represented_by_original_query')
                    for ident in sorted(represented))
            for lane,selected in [('report_scope_page',report_groups),
                                  ('source_evidence_gap',set(risk))]:
                if not selected:
                    continue
                considered.update(selected)
                if owner is None and index >= options['max_risk_functions_per_scope']:
                    omitted.extend(dict(group_id=ident,file=path,function_ast_id=function,lane=lane,
                                        parent_report_ids=[report['id']],reason='scope_fanout_limit')
                                   for ident in sorted(selected))
                else:
                    add_request(path,function,lane,selected,report,scope,risk if lane=='source_evidence_gap' else None)
        if not coordinate_ok or not scope_ok:
            rejected.append(dict(report_id=report['id'],lane='report_scope_page',reason='native_coordinate_or_scope_conflict',
                                 source_gap_scope='explicitly_uncertain_source_scope'))
    # Strict blind pages retain the old admission predicate and expose only
    # verified funds/state sink groups omitted by the original bounded query.
    for original in old['queries']:
        if original['task'] != 'propose_blind_spot':
            continue
        path=original['file'];function=original['scope_ast_id']
        actual=inventory.get(path,{}).get('context',{}).get('nodes',{}).get(function)
        if not actual or actual['kind'] not in {'FunctionDefinition','ModifierDefinition'}:
            continue
        if not legacy._silence(path,actual,record,aligned,scope_resolver=scope_for)['strict_silence']:
            continue
        catalog=catalogs[path]
        represented={ident for ident,g in catalog.items() for node in g['nodes']
                     if str(node['public']['ast_node_id']) in original['bindings']}
        sink_members={ident:{n['public']['ast_node_id'] for n in g['nodes']
                            if n['public']['sink_kind'] in legacy._FUNDS_STATE_SINKS}
                      for ident,g in catalog.items() if g['boundary']['function_ast_id']==function}
        selected={ident for ident,members in sink_members.items() if members}-represented
        if not selected:
            continue
        considered.update(selected)
        ids=tuple(sorted(selected,key=lambda ident:_group_order(catalog[ident])))
        requests[(path,function,'strict_blind_page',ids)]=dict(file=path,function_ast_id=function,
            lane='strict_blind_page',group_ids=list(ids),parent_report_ids=set(),provenance=[],
            witnesses={},member_ids=set().union(*(sink_members[ident] for ident in selected)),
            strict_silence_query_ids=[original['id']])
    # Requests sharing source/function/groups have one real parent union, even
    # when native tools/rules differ. Native scope records remain untouched.
    pending = []
    for key,request in sorted(requests.items(),key=lambda item:item[0]):
        path = request['file']; catalog = catalogs[path]
        cap = min(max_nodes,options['max_risk_targets_per_page'] if request['lane']=='source_evidence_gap'
                  else options['max_targets_per_page'])
        chunk, lower, upper = [], None, None
        chunks = []
        for group_id in request['group_ids']:
            group = catalog[group_id]
            candidates = group['nodes']
            if 'member_ids' in request:
                candidates = [n for n in candidates if n['public']['ast_node_id'] in request['member_ids']]
            if request['lane'] == 'source_evidence_gap':
                witnessed = {p['ast_node_id'] for p in request['witnesses'].get(group_id,[])}
                candidates = [n for n in candidates if n['public']['ast_node_id'] in witnessed]
            fitting = [n for n in candidates if n['binding']['end']-n['binding']['start']<=max_code_chars]
            if not fitting:
                omitted.append(dict(group_id=group_id,file=path,function_ast_id=request['function_ast_id'],
                    lane=request['lane'],parent_report_ids=sorted(request['parent_report_ids']),reason='oversize_target'))
                continue
            node = fitting[0]
            start,end=node['binding']['start'],node['binding']['end']
            lo,hi=min(lower if lower is not None else start,start),max(upper if upper is not None else end,end)
            if chunk and (len(chunk)>=cap or hi-lo>max_code_chars):
                chunks.append(chunk);chunk=[];lower=upper=None
            chunk.append((group_id,node));lower=min(lower if lower is not None else start,start);upper=max(upper if upper is not None else end,end)
        if chunk:
            chunks.append(chunk)
        for page_index,chunk in enumerate(chunks):
            pending.append(dict(request=request,page_index=page_index,chunk=chunk))
    # Round-robin functions before consuming the global record budget.
    pending.sort(key=lambda p:(p['page_index'],p['request']['file'],p['request']['function_ast_id'],p['request']['lane']))
    pages, emitted = [], set()
    function_pages=defaultdict(int)
    for item in pending:
        request=item['request'];path=request['file'];function=request['function_ast_id']
        reason = ('function_page_limit' if function_pages[(path,function)]>=options['max_pages_per_function']
                  else 'record_page_limit' if len(pages)>=options['max_pages_per_record'] else None)
        if reason:
            omitted.extend(dict(group_id=ident,file=path,function_ast_id=function,lane=request['lane'],
                                parent_report_ids=sorted(request['parent_report_ids']),reason=reason) for ident,_ in item['chunk'])
            continue
        nodes=[node for _,node in item['chunk']]
        lower=min(n['binding']['start'] for n in nodes);upper=max(n['binding']['end'] for n in nodes)
        group_ids=[ident for ident,_ in item['chunk']]
        provenance=sorted({digest(p):p for p in request['provenance']}.values(),key=lambda p:p['report_id'])
        gap=request['lane']=='source_evidence_gap'
        blind=request['lane']=='strict_blind_page'
        uncertain=any(p['native_scope'].get('function_ast_id') is None for p in provenance)
        proofs = {ident:sorted({digest(p):p for p in request['witnesses'].get(ident,[])}.values(),key=digest)
                  for ident in group_ids} if gap else {}
        query=freeze_query(dict(task='propose_source_evidence_gap' if gap else 'propose_blind_spot' if blind else 'map_report',
            tool='',rule_id='',description='Assess these source-owned operations as uncertain vulnerability hypotheses.',
            code=strip_comments(files[path]['source'][lower:upper]),allowed_swc_ids=list(ALLOWED_SWC_IDS),
            allowed_nodes=[copy.deepcopy(n['public']) for n in nodes],file=path,snapshot_id=files[path]['snapshot_id'],
            scope_ast_id=function,parent_report_ids=sorted(request['parent_report_ids']),
            bindings={str(n['public']['ast_node_id']):copy.deepcopy(n['binding']) for n in nodes},
            builder_options=dict(max_nodes=max_nodes,max_code_chars=max_code_chars),paging_options=options,
            page_lane=request['lane'],page_index=item['page_index'],page_provenance=provenance,
            scope_uncertainty='source_evidence_gap_under_native_alarm' if gap else 'strict_three_tool_silence' if blind else
                'coarse_report_risk_function_fanout' if uncertain else 'verified_function',
            atomic_group_ids=group_ids,atomic_group_bindings_sha256=digest({str(n['public']['ast_node_id']):ident for ident,n in item['chunk']}),
            source_gap_witnesses=proofs,strict_silence_query_ids=request.get('strict_silence_query_ids',[]),code_start=lower,code_end=upper,
            source_window_sha256=source_digest(files[path]['source'][lower:upper]),
            excluded_node_count=0,truncated_node_count=0))
        pages.append(query);emitted.update(group_ids);function_pages[(path,function)]+=1
    audit=dict(old['audit'])
    audit['page_audit']=dict(schema='neural-query-pages-v1',paging_options=options,
        original_query_ids=[q['id'] for q in old['queries']],new_query_ids=[q['id'] for q in pages],
        original_query_count=len(old['queries']),new_query_count=len(pages),
        considered_group_ids=sorted(considered),emitted_group_ids=sorted(emitted),
        represented_atomic_group_ids_by_report={ident:sorted(groups) for ident,groups in sorted(represented_by_report.items())},
        omitted_groups=sorted(omitted,key=digest),unavailable_nodes=unavailable,rejected=rejected,
        source_errors=source_errors,request_count=len(requests),
        report_page_count=sum(q['page_lane']=='report_scope_page' for q in pages),
        source_gap_page_count=sum(q['page_lane']=='source_evidence_gap' for q in pages),
        strict_blind_page_count=sum(q['page_lane']=='strict_blind_page' for q in pages))
    return dict(queries=old['queries']+pages,audit=audit)
