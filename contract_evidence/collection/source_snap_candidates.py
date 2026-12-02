"""Opt-in source-first candidate production with fixed cores and a batch workload cap."""
from collections import defaultdict

from contract_evidence.common.taxonomy import SMARTBUGS_FAMILIES
from contract_evidence.source.alignment_scopes import ScopeIdentityError, verified_ast_context

from .ast_snapper import ORIGIN, snap_proposals
from .category_candidates import build_category_candidates
from .native_review import concrete_operation, native_review_sites
from .operation_ranking import top_operations
from .review_evidence import relation_review_chains, source_snap_slots


def _identity(s):
    return {k:s[k] for k in ('file','snapshot_id','ast_id')}


def _site(s, ctx, source, category):
    node=ctx['nodes'][s['ast_id']]
    if (s['snapshot_id'],s['compilation_id'],s['start'],s['end'],s['lines'],s['quote'])!=(
            ctx['snapshot_id'],ctx['compilation_id'],node['start'],node['end'],node['lines'],source[node['start']:node['end']]):
        raise ValueError('Existing candidate evidence is inconsistent with the compiler AST')
    return dict(s,category=category,concrete=concrete_operation(ctx['raw'][s['ast_id']]),line=node['lines'][0])


def _rank(site):
    return (-site.get('strength',0),site['file'],site['start'],site['end'],site['ast_id'])


def _relation_allowed(site):
    if site['family']=='access_control' and site.get('guard_status')=='caller_guard_observed':
        return False
    if site['family']=='front_running' and site.get('counterevidence'):
        return False
    return site['strength']>=.55


def prepare_source_snap(aligned, receipt, *, pool=None, profile='evidence-operations-v4', operations=None):
    """Return rankable v5 inputs. Bind existing category members before allowing new ones."""
    files=aligned['files']
    baseline=build_category_candidates(aligned,pool,shortlist=True,profile=profile,reserve_tool_coordinates=True)
    core={p['family']:p for p in baseline}
    graphs=aligned.get('semantic_alignment',{}).get('graphs',{})
    model,rejected=snap_proposals(files,receipt,operations=operations,graphs=graphs)
    contexts={}
    relations=defaultdict(list)
    for path,file in sorted(files.items()):
        try:
            ctx=verified_ast_context(file['index'],source=file['source'],snapshot_id=file['snapshot_id'])
        except ScopeIdentityError:
            continue
        contexts[path]=ctx
        for s in relation_review_chains(file['index'],ctx,path):
            if not _relation_allowed(s):
                continue
            relations[s['family']].append(dict(s,evidence_role='review_hypothesis',rationale=s['mechanism'],
                                               related_evidence=s['related']))
    native=native_review_sites(aligned,contexts=contexts)
    for family, receipts in native.items():
        if family not in core:
            # The qualifying receipt is itself an existing successful native family.
            core[family]=dict(family=family,categories=sorted({s['category'] for s in receipts}),
                              entry_ids=[],report_ids=[],source_sites=[],neural_sites=[],native_sites=receipts)

    old={}
    for f,item in core.items():
        old[f]=[]
        for s in top_operations(item):
            x=_site(s,contexts[s['file']],files[s['file']]['source'],s['category'])
            x['related_evidence']=[_site(r,contexts[r['file']],files[r['file']]['source'],s['category'])
                                   for r in s.get('related_evidence',[])]
            old[f].append(x)
        for s in item.get('source_sites',[]):
            if s.get('evidence_role')=='review_hypothesis':
                x=_site(s,contexts[s['file']],files[s['file']]['source'],s['category'])
                x['related_evidence']=[_site(r,contexts[r['file']],files[r['file']]['source'],s['category'])
                                       for r in s.get('related_evidence',[])]
                relations[f].append(x)

    by_model=defaultdict(list)
    for s in model:
        by_model[s['family']].append(s)
    return dict(core=core,previous=old,native=native,structure={f:sorted(v,key=_rank) for f,v in relations.items()},
                semantic=dict(by_model),rejected=rejected)


def source_snap_rows(book, families, *, use_model=True):
    """Project selected operations through the existing judgment material and cluster shapes."""
    output=[]
    for f in families:
        old=book['core'].get(f)
        if not old and (not use_model or f not in book['semantic']):
            raise ValueError('A new family requires a bound source-first proposal')
        baseline=book['previous'].get(f,[])
        structures=book['structure'].get(f,[])
        model=book['semantic'].get(f,[]) if use_model else []
        native=book['native'].get(f,[])
        sites=source_snap_slots(native,structures,model,baseline)
        cats=sorted({f,*((old or {}).get('categories',[])),*(p['category'] for p in sites)})
        output.append(dict(family=f,categories=cats,entry_ids=(old or {}).get('entry_ids',[]),
            report_ids=(old or {}).get('report_ids',[]),source_sites=[p for p in sites if p['stage_source']!=ORIGIN],
            neural_sites=[p for p in sites if p['stage_source']==ORIGIN],
            source_snap_operations=sites,operation_shortlist=[_identity(p) for p in sites]))
    return output


def allocate_source_snap(books, *, budget=None):
    """Keep verified existing families. Admit only snapped proposals, within a batch-wide mean of 3."""
    selected={uid:list(b['core']) for uid,b in books.items()}
    limit=3*len(books)
    if budget is not None:
        if type(budget) is not int or not 0<=budget<=limit:
            raise ValueError('Invalid workload budget')
        limit=budget
    if sum(map(len,selected.values()))>limit:
        # Preserve exact-tool families before other archived candidates when a new inventory itself exceeds capacity.
        existing=sorted((not bool(b['native'].get(f)),not bool(b['core'][f].get('report_ids')),uid,f)
                        for uid,b in books.items() for f in b['core'])
        if sum(not e[0] for e in existing)>limit:
            raise ValueError('Exact-tool families exceed this batch workload budget')
        included={(uid,f) for _,__,uid,f in existing[:limit]}
        return {uid:[f for f in fs if (uid,f) in included] for uid,fs in selected.items()}
    pending=[]
    for uid,b in books.items():
        for f,sites in b['semantic'].items():
            if f in b['core']:
                continue
            first=sites[0]
            agreed=any(s['ast_id']==first['ast_id'] and (s['file'],s['snapshot_id'])==(first['file'],first['snapshot_id'])
                       for s in b['structure'].get(f,()))
            pending.append((not agreed,first['snap_level'],first['proposal_rank'],len(b['core']),uid,f))
    for *_,uid,f in sorted(pending)[:limit-sum(map(len,selected.values()))]:
        selected[uid].append(f)
    return selected
