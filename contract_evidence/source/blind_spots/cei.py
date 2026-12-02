"""BS2: strong same-storage CEI effects and absent direct sender guards."""
from ..source_index import _ast_walk, _attrs, _node_kind
from ..semantic_dependencies import _type
from .flow import Flow
from .builtins import args, asset_exit, magic, native_call, part


def guards(ctx,scope):
    found=[]
    for owner in [scope['function'],*scope['modifiers']]:
        for node,_ in _ast_walk(ctx.body(owner)):
            if _node_kind(node)=='IfStatement': found.append(part(node,'condition'))
            elif _node_kind(node)=='FunctionCall':
                role=native_call(ctx,node)
                if role and role['role'] in {'require','assert'} and args(node): found.append(args(node)[0])
    return found


def detect(ctx,scope,flow):
    if not scope['complete']:
        ctx.refuse('BS2',scope); return
    conditions=guards(ctx,scope)
    flows=[flow,*[Flow(ctx,dict(scope,function=m)) for m in scope['modifiers']]]
    if any(f.uncertainties for f in flows):
        ctx.refuse('BS2',scope,'unresolved_branch_join_provenance'); return
    sender_guard=any(_node_kind(g)=='BinaryOperation' and _attrs(g).get('operator') in {'==','!='}
        and any(magic(ctx,n)=='msg.sender' for n,_ in _ast_walk(g)) for g in conditions)
    sender_guard=sender_guard or any(token[0]=='sender' for f in flows for g in f.guards for token in g['tokens'])
    # Any boolean storage guard can be a lock gate. Conservatively decline CEI
    # absence in that case, without asserting it is a verified effective mutex.
    boolean_gate=any(_node_kind(n)=='Identifier' and _type(n)=='bool'
        and ctx.is_state(ctx.view.raw.get(ctx.reference(n),{}))
        for g in conditions for n,_ in _ast_walk(g))
    boolean_gate=boolean_gate or any(token[0]=='boolean_storage' for f in flows for g in f.guards for token in g['tokens'])
    for aid in sorted(flow.calls):
        raw=ctx.view.raw[aid]; exit=asset_exit(ctx,raw); sink=ctx.node_id(raw)
        if not exit or not sink: continue
        if not boolean_gate:
            for edge in ctx.graph['edges']:
                if edge['source']==sink and edge['kind']=='effect' and edge.get('witness')=='storage_value_call_then_write':
                    ctx.emit('BS2','cei_same_storage',raw,sink,['SWC-107'],
                        [dict(kind='same_storage_read_exit_write',node_id=sink,edge_ids=[edge['id']],
                            storage_access_id=edge['storage_access_id'],write_node_id=edge['target']),
                         dict(kind='no_boolean_storage_guard_observed',guard_ast_ids=[g['id'] for g in conditions])],scope)
        recipient=exit.get('recipient')
        dynamic=recipient and _node_kind(recipient)!='Literal' and any(_node_kind(n)=='Identifier'
            and _node_kind(ctx.view.raw.get(ctx.reference(n),{}))=='VariableDeclaration'
            or magic(ctx,n)=='msg.sender' for n,_ in _ast_walk(recipient))
        if _attrs(scope['function']).get('visibility') in {'public','external'} and dynamic and not sender_guard:
            ctx.emit('BS2','dynamic_exit_no_direct_sender_guard',raw,sink,['SWC-105'],
                [dict(kind='native_dynamic_asset_exit',node_id=sink,recipient_ast_id=recipient['id'],role=exit['role']),
                 dict(kind='no_direct_sender_comparison_observed',guard_ast_ids=[g['id'] for g in conditions])],scope)
