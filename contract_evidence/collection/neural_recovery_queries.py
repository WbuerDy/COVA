"""Bounded recovery of offered atomic groups absent from frozen model geometry.

Only verified parent query membership supplies targets. Source/function grouping
is contextual and never supplies native ownership, silence, an edge or a vote.
"""
import copy
from collections import defaultdict

from contract_evidence.common.schema import digest, source_digest
from contract_evidence.learning.neural_anchor_schema import ALLOWED_SWC_IDS, freeze_query
from contract_evidence.learning.small_model_schema import strip_comments
from contract_evidence.evaluations.neural_recall_validation import build_pool_geometry
from .neural_query_pages import build_neural_paged_queries, _paging_options
from .neural_target_groups import build_neural_target_sidecar

_DEFAULTS = dict(max_targets_per_page=4, max_pages_per_function=32, max_pages_per_record=256)
_PARENT_KEYS = {'parent_queries', 'parent_target_groups', 'parent_signals', 'parent_pool', 'parent_atomic'}
_CONTEXT_OPTIONS = {'query_options', 'paging_options', 'recovery_options'}


def _options(value):
    value = {} if value is None else value
    if not isinstance(value, dict) or set(value)-set(_DEFAULTS):
        raise ValueError('unsupported recovery options')
    result = dict(_DEFAULTS, **value)
    for key, cap in _DEFAULTS.items():
        if type(result[key]) is not int or not 0 < result[key] <= cap:
            raise ValueError(key + ' exceeds recovery protocol bounds')
    return result


def _coverage_union(atomic):
    by_scope = defaultdict(list)
    for span in atomic['spans']:
        by_scope[(span['file'], span['snapshot_id'], span['function_ast_id'])].append((span['start'], span['end']))
    result = {}
    for scope, ranges in by_scope.items():
        merged = []
        for start, end in sorted(ranges):
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        result[scope] = merged
    return result


def _covered(boundary, union):
    scope = (boundary['file'], boundary['snapshot_id'], boundary['function_ast_id'])
    return any(start <= boundary['start'] < boundary['end'] <= end for start,end in union.get(scope, []))


def _catalog(queries, sidecar):
    """Membership comes exclusively from the independently rebuilt parent list."""
    groups = {}
    for query in queries:
        for public in query['allowed_nodes']:
            ident = str(public['ast_node_id'])
            entry = sidecar['queries'][query['id']]['nodes'][ident]
            if not entry['eligible']:
                continue
            group = groups.setdefault(entry['group_id'], dict(group_id=entry['group_id'],
                boundary=copy.deepcopy(entry['boundary']), members={}, parent_query_ids=set(), parent_report_ids=set()))
            group['members'][public['ast_node_id']] = dict(public=copy.deepcopy(public),
                                                          binding=copy.deepcopy(query['bindings'][ident]))
            group['parent_query_ids'].add(query['id'])
            group['parent_report_ids'].update(query['parent_report_ids'])
    return groups


def build_neural_recovery_queries(record, native, *, parent_queries, parent_target_groups,
        parent_signals, parent_pool, parent_atomic, query_options=None, paging_options=None,
        recovery_options=None):
    """Rebuild the complete frozen parent before proposing source-only residuals.

    Caller-supplied queries, groups, pools and geometry are comparison inputs,
    never whitelist authorities. Full raw parent wires make pool reconstruction
    exact even when the stored pool merged model runs and duplicate queries.
    """
    from .neural_candidates import _options as query_bounds, augment_candidate_pool
    options = query_bounds(query_options)
    recovery = _options(recovery_options)
    if not isinstance(parent_queries,list) or not isinstance(parent_signals,list):
        raise ValueError('complete parent query/signal inventories required')
    built = build_neural_paged_queries(record,native,**options,paging_options=paging_options)
    if parent_queries != built['queries']:
        raise ValueError('parent query inventory differs from independently rebuilt source')
    sidecar = build_neural_target_sidecar(record,native,built['queries'])
    if sidecar['audit']['errors'] or parent_target_groups != sidecar:
        raise ValueError('parent target sidecar differs from independently rebuilt source')
    actual_pool = augment_candidate_pool(record,native,parent_signals,query_options=options,paging_options=paging_options)
    if parent_pool != actual_pool:
        raise ValueError('parent pool differs from independently rebuilt raw signals')
    baseline = augment_candidate_pool(record,native,[],query_options=options,paging_options=paging_options)
    geometry = build_pool_geometry(record,native,actual_pool,baseline)
    if parent_atomic != geometry['atomic']:
        raise ValueError('parent atomic geometry differs from independently validated source/pool')
    parent_binding = dict(query_sha256=digest(parent_queries),target_groups_sha256=digest(sidecar),
        signals_sha256=digest(parent_signals),pool_sha256=digest(actual_pool),atomic_sha256=digest(parent_atomic))
    parent_hash = digest(parent_binding)
    groups = _catalog(built['queries'],sidecar)
    union = _coverage_union(geometry['atomic'])
    covered = {ident for ident,group in groups.items() if _covered(group['boundary'],union)}
    residual = set(groups)-covered
    by_scope = defaultdict(list)
    for ident in residual:
        boundary = groups[ident]['boundary']
        by_scope[(boundary['file'],boundary['snapshot_id'],boundary['function_ast_id'])].append(ident)
    pending, omitted = [], []
    for scope, ids in sorted(by_scope.items()):
        ids.sort(key=lambda ident:(groups[ident]['boundary']['start'],groups[ident]['boundary']['end'],ident))
        chunk, lower, upper, chunks = [], None, None, []
        for ident in ids:
            members = sorted(groups[ident]['members'].values(),key=lambda n:(
                not bool(n['public']['sink_kind']), -(n['binding']['end']-n['binding']['start']),
                n['binding']['start'],n['binding']['end'],n['public']['ast_node_id']))
            fitting = [n for n in members if n['binding']['end']-n['binding']['start']<=options['max_code_chars']]
            if not fitting:
                omitted.append(dict(group_id=ident,file=scope[0],function_ast_id=scope[2],reason='oversize_offered_target'))
                continue
            node = fitting[0];start,end = node['binding']['start'],node['binding']['end']
            lo,hi = min(lower if lower is not None else start,start),max(upper if upper is not None else end,end)
            if chunk and (len(chunk)>=min(options['max_nodes'],recovery['max_targets_per_page']) or hi-lo>options['max_code_chars']):
                chunks.append(chunk);chunk=[];lower=upper=None
            chunk.append((ident,node));lower=min(lower if lower is not None else start,start);upper=max(upper if upper is not None else end,end)
        if chunk:chunks.append(chunk)
        for page_index,chunk in enumerate(chunks):pending.append(dict(scope=scope,page_index=page_index,chunk=chunk))
    pending.sort(key=lambda p:(p['page_index'],p['scope']))
    pages, emitted = [], set()
    function_pages = defaultdict(int)
    for page in pending:
        scope = page['scope'];path,snapshot,function = scope
        reason = ('function_page_limit' if function_pages[scope]>=recovery['max_pages_per_function'] else
                  'record_page_limit' if len(pages)>=recovery['max_pages_per_record'] else None)
        if reason:
            omitted.extend(dict(group_id=ident,file=path,function_ast_id=function,reason=reason) for ident,_ in page['chunk'])
            continue
        nodes=[node for _,node in page['chunk']]
        lower=min(n['binding']['start'] for n in nodes);upper=max(n['binding']['end'] for n in nodes)
        ids=[ident for ident,_ in page['chunk']]
        provenance=[dict(group_id=ident,parent_query_ids=sorted(groups[ident]['parent_query_ids']),
                         parent_report_ids=sorted(groups[ident]['parent_report_ids'])) for ident in ids]
        parents=sorted({parent for ident in ids for parent in groups[ident]['parent_report_ids']})
        query=freeze_query(dict(task='propose_source_coverage_recovery',tool='',rule_id='',
            description='Review these previously offered source operations as uncertain vulnerability hypotheses.',
            code=strip_comments(native['files'][path]['source'][lower:upper]),
            allowed_swc_ids=list(ALLOWED_SWC_IDS),allowed_nodes=[n['public'] for n in nodes],
            file=path,snapshot_id=snapshot,scope_ast_id=function,parent_report_ids=parents,
            bindings={str(n['public']['ast_node_id']):n['binding'] for n in nodes},
            builder_options=options,recovery_options=recovery,page_lane='source_coverage_recovery',
            page_index=page['page_index'],scope_uncertainty='source_owned_model_coverage_gap',
            recovery_parent_sha256=parent_hash,recovery_provenance=provenance,
            parent_query_ids=sorted({qid for ident in ids for qid in groups[ident]['parent_query_ids']}),
            atomic_group_ids=ids,atomic_group_bindings_sha256=digest({str(n['public']['ast_node_id']):ident for ident,n in page['chunk']}),
            code_start=lower,code_end=upper,source_window_sha256=source_digest(native['files'][path]['source'][lower:upper]),
            excluded_node_count=0,truncated_node_count=0))
        pages.append(query);emitted.update(ids);function_pages[scope]+=1
    audit=copy.deepcopy(built['audit'])
    audit['recovery_audit']=dict(schema='neural-recovery-queries-v1',recovery_options=recovery,
        parent_binding=parent_binding,parent_binding_sha256=parent_hash,
        parent_query_ids=[q['id'] for q in parent_queries],new_query_ids=[q['id'] for q in pages],
        parent_query_count=len(parent_queries),new_query_count=len(pages),
        eligible_group_count=len(groups),covered_group_count=len(covered),residual_group_count=len(residual),
        eligible_group_ids=sorted(groups),covered_group_ids=sorted(covered),residual_group_ids=sorted(residual),
        emitted_group_ids=sorted(emitted),omitted_groups=sorted(omitted,key=digest),
        source_scope_count=len(by_scope),selection='offered_groups_outside_complete_parent_atomic_union',
        native_static_votes_added=0,silence_claimed=False)
    return dict(queries=copy.deepcopy(parent_queries)+pages,audit=audit)


def build_recovery_from_context(record, native, context, *, query_options=None, paging_options=None):
    """Closed optional pool hook; no callback, custom query builder or whitelist."""
    from .neural_candidates import _options as query_bounds
    if not isinstance(context,dict) or not _PARENT_KEYS<=set(context) or set(context)-_PARENT_KEYS-_CONTEXT_OPTIONS:
        raise ValueError('invalid closed recovery context fields')
    if ('query_options' in context and query_bounds(context['query_options']) != query_bounds(query_options)
            or 'paging_options' in context and
            (None if context['paging_options'] is None else _paging_options(context['paging_options'])) !=
            (None if paging_options is None else _paging_options(paging_options))):
        raise ValueError('recovery parent options differ from pool inventory options')
    return build_neural_recovery_queries(record,native,
        **{key:context[key] for key in _PARENT_KEYS},query_options=query_options,paging_options=paging_options,
        recovery_options=context.get('recovery_options'))
