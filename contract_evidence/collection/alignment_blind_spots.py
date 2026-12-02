"""Definite native coverage and complete-link structural rule grouping."""
from contract_evidence.source.semantic_dependencies import find_dependency_path


def uncovered_partitions(hits, groups, graphs, k):
    """No source proximity or uncertain associations erase an unexamined hit."""
    definite = [g for g in groups if g['classification'] in {'consensus','conflict','single_tool'}
                and g.get('opaque_tier') not in {'NOISE','BOUNDARY'} and g['independent_tools']]
    covered, remaining = [], []
    for hit in hits:
        graph=graphs[hit['file']]
        found=False
        for group in definite:
            for anchor in group.get('native_precise_anchor', {}).get('ranges', []):
                for node in anchor['node_ids']:
                    witnesses=[find_dependency_path(graph,a,b,1) for a,b in
                               ((node,hit['sink_id']),(hit['sink_id'],node))]
                    if node == hit['sink_id'] or any(w and w['hops']==1 for w in witnesses):
                        found=True
        (covered if found else remaining).append(hit)
    def related(a,b):
        if any(a.get(key)!=b.get(key) for key in ('file','snapshot_id','function_ast_id')):
            return False
        if a['sink_id']==b['sink_id']:
            return True
        if a['rule_id'] != b['rule_id']:
            return False
        graph=graphs[a['file']]
        return any((w:=find_dependency_path(graph,x,y,k)) is not None and 0<w['hops']<=k
                   for x,y in ((a['sink_id'],b['sink_id']),(b['sink_id'],a['sink_id'])))
    partitions=[]
    for hit in sorted(remaining,key=lambda h:(h['file'],h['function_ast_id'],h['rule_id'],h['sink_id'],h['feature_id'])):
        part=next((part for part in partitions if all(related(hit,other) for other in part)),None)
        if part is None:partitions.append([hit])
        else:part.append(hit)
    return partitions,covered
