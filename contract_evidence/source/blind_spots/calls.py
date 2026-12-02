"""BS1: discarded native success results in a completely inspected use scope."""
from ..source_index import _node_kind, _ungroup_expression
from .builtins import part


def detect(ctx,scope,flow):
    if not scope['complete']:
        ctx.refuse('BS1',scope); return
    used={token[1] for guard in flow.guards for token in guard['tokens'] if token[0]=='success'}
    for aid,role in sorted(flow.calls.items()):
        if role['role'] not in {'call','send','delegatecall','callcode'} or aid in used or aid in flow.returned:
            continue
        raw=ctx.view.raw[aid]; sink=ctx.node_id(raw)
        parents=list(ctx.ancestors(raw))
        if any(_node_kind(p) in {'TryStatement','Return'} for p in parents): continue
        statement=next((p for p in parents if _node_kind(p) in {'ExpressionStatement','VariableDeclarationStatement'}),None)
        discarded=statement and _node_kind(statement)=='ExpressionStatement' and _ungroup_expression(part(statement,'expression')).get('id')==aid
        # A success token is followed only when actually bound as a scalar bool.
        bound=any(('success',aid) in values for key,values in flow.values.items()
            if _node_kind(ctx.view.raw.get(key,{})) in {'VariableDeclarationStatement','Assignment'})
        if not discarded and not bound:
            ctx.refuse('BS1',scope,'unsupported_success_result_binding'); continue
        ctx.emit('BS1','discarded_success' if discarded else 'unused_success',raw,sink,['SWC-104'],
            [dict(kind='native_success_result',ast_id=aid,node_id=sink,role=role['role']),
             dict(kind='complete_result_use_scan',scope_ast_id=scope['function']['id'],guard_ast_ids=sorted({g['ast_id'] for g in flow.guards}))],scope)
