"""Deterministic defensive candidate selection from aligned source and original tool evidence."""
from collections import defaultdict
import re

from contract_evidence.common.taxonomy import SMARTBUGS_FAMILIES
from contract_evidence.source.alignment_scopes import ScopeIdentityError, function_owner_id, verified_ast_context
from contract_evidence.source.semantic_dependencies import _children
from contract_evidence.source.source_index import _attrs, _node_kind

from .category_candidates import build_category_candidates
from .native_review import concrete_operation, native_review_sites, reserve_native_operations
from .operation_ranking import top_operations
from .review_evidence import relation_review_chains
from .semantic_alignment import _neural_origin

MODE = 'static-stage1-v6'
RESTORED = {'access_control', 'denial_of_service'}


def _node_key(p):
    return p['file'], p['snapshot_id'], p['compilation_id'], p['ast_id']


def _site(record, ctx, source):
    node = ctx['nodes'][record['ast_id']]
    start, end = node['start'], node['end']
    owner = function_owner_id(node, ctx['nodes'])
    expected = (ctx['snapshot_id'],ctx['compilation_id'],start,end,node['lines'],source[start:end],owner)
    if tuple(record[k] for k in ('snapshot_id','compilation_id','start','end','lines','quote','function_ast_id')) != expected:
        raise ValueError('Review site differs from the verified compiler AST')
    return dict(record,line=node['lines'][0],concrete=concrete_operation(ctx['raw'][node['id']]))


def _chain(record,ctx,source):
    point=_site(record,ctx,source)
    related=[_site(s,ctx,source) for s in record.get('related_evidence',record.get('related',[]))]
    return dict(point,related_evidence=related,
                rationale=record.get('rationale') or record.get('mechanism') or 'Source-bound review observation.',
                evidence_role='review_hypothesis',static_vote=False)


def _state_lvalue(lhs, raw):
    while _node_kind(lhs) in {'MemberAccess','IndexAccess','IndexRangeAccess'}:
        lhs=lhs.get('baseExpression') or lhs.get('expression') or next(iter(_children(lhs)),{})
    return bool(_attrs(raw.get(_attrs(lhs).get('referencedDeclaration'),{})).get('stateVariable'))


def _arithmetic_sites(index,ctx,path):
    provenance=index['compiler_ast']['provenance']
    version=re.match(r'^(\d+)\.(\d+)',provenance.get('compiler',{}).get('version') or '')
    if version is None:
        return
    checked=tuple(map(int,version.groups()))>=(0,8)
    raw,nodes=ctx['raw'],ctx['nodes']
    for i,node in nodes.items():
        attrs=_attrs(raw[i])
        if attrs.get('operator') not in {'+','-','*','**','+=','-=','*=','++','--'}:
            continue
        typ=node['type']
        if isinstance(typ,dict):
            typ=typ.get('typeString')
        if not re.fullmatch(r'u?int(?:\d+)?',typ or ''):
            continue
        ancestors=[]
        child=node
        while child.get('parent_id') in nodes and child['kind']!='FunctionDefinition':
            child=nodes[child['parent_id']]
            ancestors.append(child)
        if checked and not any(p['kind']=='UncheckedBlock' for p in ancestors):
            continue
        writes_directly=(node['kind']=='Assignment' or node['kind']=='UnaryOperation'
                         and attrs.get('operator') in {'++','--'})
        sink=node if writes_directly else next((p for p in ancestors if p['kind']=='Assignment'),None)
        if sink is None:
            continue
        expr=raw[sink['id']]
        lhs=expr.get('leftHandSide') or expr.get('subExpression') or next(iter(_children(expr)),{})
        owner=function_owner_id(node,nodes)
        if owner is None or not _state_lvalue(lhs,raw):
            continue
        lo,hi=node['start'],node['end']
        yield dict(ast_id=i,file=path,snapshot_id=ctx['snapshot_id'],compilation_id=ctx['compilation_id'],
                   function_ast_id=owner,owner=owner,start=lo,end=hi,lines=node['lines'],line=node['lines'][0],
                   quote=index['source'][lo:hi],category='arithmetic',rule='typed_wrapping_integer_state_update',
                   concrete=True,related_evidence=[],static_vote=False)


def validate_static_input(record):
    """Reject explicitly model-derived evidence before alignment can retain it as risk evidence."""
    model_origins = ('source_first_14b', 'function_slice_14b')
    for key in ('evidence','normalized_evidence','original_evidence','tool_runs'):
        for row in record.get(key,[]):
            if isinstance(row,dict) and (_neural_origin(row) or row.get('stage_source') in model_origins
                                         or row.get('source') in model_origins):
                raise ValueError('Static Stage 1 only accepts original static evidence, not model-derived receipts')


def static_report_boundary(aligned):
    """A static report needs a successful originating tool within its stated scope."""
    validate_static_input(aligned)
    live={r['id']:r for r in aligned.get('tool_runs',[]) if r['status']=='ok'}
    excluded=set(aligned.get('excluded_category_report_ids',[]))
    for point in aligned.get('normalized_evidence',[]):
        run=live.get(point.get('tool_run_id'))
        scope=(run or {}).get('scope') or {}
        supports=(run or {}).get('supports')
        if (not run or point.get('source') not in {run['id'],run['tool']}
                or ('files' in scope and point.get('file') not in scope['files'])
                or (supports is not None and point.get('category') not in supports)):
            excluded.add(point['id'])
    return dict(aligned,excluded_category_report_ids=sorted(excluded))


def prepare_static_stage1(aligned, *, supplements=True, modern=False):
    """Build the pure-structure core and ranked candidate additions, with no model input."""
    from .universal_op_index import build_universal_op_index

    aligned=static_report_boundary(aligned)
    raw_categories=build_category_candidates(aligned,shortlist=True,profile='evidence-operations-v4')
    core={c['family']:c for c in raw_categories if c['family'] in SMARTBUGS_FAMILIES and c['family']!='front_running'}
    if any(c.get('neural_sites') for c in raw_categories):
        raise ValueError('Expected model-free static core')
    contexts={}
    for path,file in sorted(aligned['files'].items()):
        try:
            contexts[path]=verified_ast_context(file['index'],source=file['source'],snapshot_id=file['snapshot_id'])
        except ScopeIdentityError:
            continue
    native=native_review_sites(aligned,contexts=contexts)
    base=defaultdict(list)
    for cat in core.values():
        for s in top_operations(cat):
            ctx=contexts[s['file']]
            source=aligned['files'][s['file']]['source']
            base[cat['family']].append(_chain(s,ctx,source) if s.get('related_evidence') else _site(s,ctx,source))
    restored,extras=defaultdict(list),defaultdict(list)
    context=[]
    location_review=[]
    for path,ctx in contexts.items():
        index=aligned['files'][path]['index'];source=index['source']
        base['arithmetic'].extend(_arithmetic_sites(index,ctx,path))
        if modern:
            from .modern_arithmetic_review import arithmetic_review_chains
            extras['arithmetic'].extend(_chain(p,ctx,source) for p in arithmetic_review_chains(index,ctx,path))
        for rel in relation_review_chains(index,ctx,path):
            f=rel['family']
            if (f=='denial_of_service' or f=='access_control' and rel['strength']>=.55
                    and rel.get('guard_status')!='caller_guard_observed'):
                restored[f].append(_chain(rel,ctx,source))
        if supplements:
            from .static_availability_review import one_hop_availability_chains
            from .static_authority_review import authority_review_chains, authority_context_points
            from .static_ordering_review import ordering_review_chains
            operations=build_universal_op_index(index,ctx,path)
            extras['access_control'].extend(_chain(p,ctx,source)
                                             for p in authority_review_chains(index,ctx,path,operations=operations)
                                             if _eligible_authority(p))
            extras['front_running'].extend(_chain(p,ctx,source)
                                            for p in ordering_review_chains(index,ctx,path,operations=operations))
            extras['denial_of_service'].extend(_chain(p,ctx,source)
                                               for p in one_hop_availability_chains(index,ctx,path))
            context.extend(authority_context_points(index,ctx,path,operations=operations))
            if modern:
                from .static_authority_locations import authority_location_evidence
                location_review.extend(_chain(p,ctx,source) for p in
                                       authority_location_evidence(index,ctx,path,operations=operations))

    # Keep original category metadata for exact native front-running reports when there are any.
    original={c['family']:c for c in raw_categories}
    for f in set(native)|{f for f,p in base.items() if p}:
        core.setdefault(f,original.get(f,dict(family=f,categories=[f],entry_ids=[],report_ids=[])))
    book = dict(core=core,base=dict(base),native=native,restored=dict(restored),extras=dict(extras),context=context)
    if modern:
        book['authority_locations'] = location_review
    return book


def _eligible_authority(site):
    return (site.get('strength',0)>=.55 and site.get('guard_status')=='no_caller_guard_observed_in_scanned_scope')


def valid_families(book, *, phase='selected'):
    core=set(book['core'])|set(book['native'])
    if phase=='core':
        return core
    core.update(f for f,ops in book['restored'].items() if f in RESTORED and any(_strength(p)>=.55 for p in ops))
    if phase=='selected':
        core.update(f for f in ('front_running','denial_of_service','arithmetic') if book['extras'].get(f))
        # A confirmed authority writer/reader relation can establish a family even
        # when no original report supplied one. Ordinary inferred configurations only rank locations.
        if any(p.get('rule')=='authority_state_write' and p.get('strength',0)>=.9
               for p in book['extras'].get('access_control',[])):
            core.add('access_control')
    return core


def _strength(s):
    return s.get('strength',0)


def allocate_static_stage1(books, *, phase='selected'):
    """Allocate at most 12/5 families per contract on average over the batch."""
    cap=12*len(books)//5
    priority=[]
    for uid,book in books.items():
        for f in valid_families(book,phase=phase):
            original=book['core'].get(f) or {}
            if book['native'].get(f):
                level=0
            elif f in book['core']:
                level=1 if original.get('report_ids') else 2
            elif f in book['restored'] and f in RESTORED:
                level=3
            else:
                level=4
            references=[] if phase=='core' else book['restored'].get(f,[])
            extra=book['extras'].get(f,[]) if phase=='selected' and level==4 else []
            signal=max((_strength(s) for s in [*references,*extra]),default=0)
            priority.append((level,-signal,uid,f))
    if sum(p[0]==0 for p in priority)>cap:
        raise ValueError('Exact native families exceed the static workload budget')
    output={uid:[] for uid in books}
    for _,__,uid,f in sorted(priority)[:cap]:
        output[uid].append(f)
    return output


def _ranked_sites(book,f,phase):
    old=book['base'].get(f,[])
    relations=book['restored'].get(f,[]) if phase!='core' else []
    supplemental=book['extras'].get(f,[]) if phase=='selected' else []
    if f=='denial_of_service':
        strong=[s for s in relations if _strength(s)>=.55]
        weak=[s for s in relations if _strength(s)<.55]
        by_priority=(strong,supplemental,old,weak)
    elif f=='access_control' and phase=='selected' and book.get('authority_locations'):
        by_priority=(supplemental,relations,book['authority_locations'],old)
    else:
        by_priority=(supplemental,relations,old)
    ranked=[(tier,s) for tier,sites in enumerate(by_priority) for s in sites]
    ranked.sort(key=lambda x:(x[0],-x[1].get('retrieval_priority',_strength(x[1])),
                              x[1]['file'],x[1]['start'],x[1]['end'],x[1]['ast_id']))
    primary,repeat=[],[]
    seen=set()
    for _,s in ranked:
        k=(s['file'],s['snapshot_id'],s['line'])
        (repeat if k in seen else primary).append(s)
        seen.add(k)
    return primary+repeat


def static_stage1_rows(book,families,*,phase='selected'):
    """Export bounded evidence with the existing candidate, judgment and cluster schemas."""
    rows=[]
    permitted=valid_families(book,phase=phase)
    for f in families:
        if f not in permitted:
            raise ValueError('Family lacks evidence allowed by this static profile')
        old=book['core'].get(f) or {}
        ranked=_ranked_sites(book,f,phase)
        native=book['native'].get(f,[])
        choices=reserve_native_operations(ranked,native)
        if native:
            keys={_node_key(p) for p in native}
            choices.sort(key=lambda s:_node_key(s) not in keys)
            if not choices or _node_key(choices[0]) not in keys:
                raise ValueError('Static native floor missing')
        sites=[]
        for j,s in enumerate(choices,1):
            stage='native_tool_coordinate' if s.get('native') else 'structure'
            links=s.get('related_evidence',[])
            p=dict(s,slot=j,stage_source=stage,related_evidence=links,related=links)
            sites.append(p)
        cats={f,*old.get('categories',[]),*(s['category'] for s in sites)}
        rows.append(dict(family=f,categories=sorted(cats),entry_ids=old.get('entry_ids',[]),report_ids=old.get('report_ids',[]),
                         neural_sites=[],source_sites=sites,source_snap_operations=sites,
                         operation_shortlist=[{k:p[k] for k in ('file','snapshot_id','ast_id')} for p in sites]))
    return rows
