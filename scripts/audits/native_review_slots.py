"""Reserve an exact, caller-verified static-tool primary within a three-operation queue."""


def reserve_review_slots(ranked, native):
    """Inputs must share one verified source, compilation and family; keep input tie order."""
    tools = {}
    for p in native:
        tools.setdefault(p['ast_id'], p)
    source = {}
    for p in ranked:
        source.setdefault(p['ast_id'], p)
    ids = list(source)[:3]
    if tools and len(ids) == 3 and not any(i in tools for i in ids):
        ids = [next(iter(tools)), *ids[:2]]
    for i in tools:
        if len(ids) == 3:
            break
        if i not in ids:
            ids.append(i)
    result = []
    for i in ids:
        p = dict(source[i] if i in source else tools[i])
        if i in tools:
            receipt = tools[i]
            p['native'] = {k:receipt[k] for k in ('report_id','tool','basis','source_ast_id') if k in receipt}
        result.append(p)
    return result
