"""BS3: builtin origin guards and environmental influence on actual effects."""
from ..source_index import _ast_walk, _attrs, _node_kind
from .builtins import asset_exit, magic


def detect(ctx,scope,flow):
    if not scope['complete']:
        ctx.refuse('BS3',scope); return
    for sid in ctx.graph['sinks']:
        sink=ctx.graph['nodes'][sid]
        if sink['function_ast_id']!=scope['function']['id']: continue
        raw=ctx.view.raw[sink['ast_id']]
        if sink['sink_kind']!='storage_write' and not asset_exit(ctx,raw): continue
        for guard in flow.controls.get(raw['id'],[]):
            condition=ctx.view.raw[guard['ast_id']]
            comparisons=[n for n,_ in _ast_walk(condition) if _node_kind(n)=='BinaryOperation'
                         and _attrs(n).get('operator') in {'==','!=','<','<=','>','>='}]
            origin=next((n for n in comparisons if _attrs(n).get('operator') in {'==','!='}
                and any(magic(ctx,child)=='tx.origin' for child,_ in _ast_walk(n))),None)
            witness=dict(kind='structured_guard_controls_sink',guard_ast_id=condition['id'],sink_ast_id=raw['id'],
                node_id=ctx.node_id(condition),arm=guard['arm'],guard_kind=guard['kind'])
            if origin:
                ctx.emit('BS3','origin_authorization_guard',origin,sid,['SWC-115'],[witness],scope)
            env=[(key,path) for key,path in guard['tokens'].items() if key[0]=='environment']
            if env and comparisons:
                kinds={magic(ctx,ctx.view.raw[token[1]]) for token,_ in env}
                swcs=['SWC-116'] if kinds<={'block.timestamp'} else ['SWC-120']
                ctx.emit('BS3','environment_controls_effect',condition,sid,swcs,
                    [witness,*[flow.witness('environment_dataflow',token,path) for token,path in env]],scope)
