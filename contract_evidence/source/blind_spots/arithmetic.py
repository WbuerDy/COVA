"""BS4: wrapping primitive integer arithmetic with externally controlled input."""
import re
from ..source_index import _ast_walk, _attrs, _node_kind
from ..semantic_dependencies import _type
from .builtins import part, asset_exit


def fingerprint(raw, ctx=None):
    kind,attrs=_node_kind(raw),_attrs(raw)
    if kind=='Identifier':
        ref=ctx.reference(raw) if ctx else attrs.get('referencedDeclaration')
        return ('symbol',ref) if type(ref) is int else None
    if kind=='Literal':
        value, unit = attrs.get('value'), attrs.get('subdenomination')
        if not isinstance(value, str): return None
        if unit is not None and (not isinstance(unit, str)
                or unit and attrs.get('kind', attrs.get('token')) != 'number'): return None
        # Equal coefficients with different denominations are unequal operands.
        if unit: return ('literal',value,unit)
        return ('literal',value)
    return None


def guarded(ctx,flow,operation,target):
    """Recognize immutable operand/result comparisons; refuse unknown numeric guards."""
    if not _type(operation).startswith('uint'): return False
    attrs=_attrs(operation); op=attrs['operator'].rstrip('=')
    left=part(operation,'leftExpression' if _node_kind(operation)=='BinaryOperation' else 'leftHandSide')
    right=part(operation,'rightExpression' if _node_kind(operation)=='BinaryOperation' else 'rightHandSide',1)
    operands=[fingerprint(left,ctx),fingerprint(right,ctx)]
    if any(value is None for value in operands): return False
    for guard in flow.controls.get(target['id'],[]):
        condition=ctx.view.raw[guard['ast_id']]
        if guard['arm']!='true' or _node_kind(condition)!='BinaryOperation': continue
        comparison=_attrs(condition).get('operator')
        a,b=part(condition,'leftExpression'),part(condition,'rightExpression',1)
        fa,fb=fingerprint(a,ctx),fingerprint(b,ctx)
        if op=='-' and comparison in {'>=','>'} and fa==operands[0] and fb==operands[1]:
            # Operand identities must also refer to the same reaching definitions.
            if flow.values.get(a['id'],{}).keys()==flow.values.get(left['id'],{}).keys(): return True
        if op=='-' and comparison in {'<=','<'} and fb==operands[0] and fa==operands[1]:
            if flow.values.get(b['id'],{}).keys()==flow.values.get(left['id'],{}).keys(): return True
        if op=='+' and comparison in {'>=','>'} and ('operation',operation['id']) in flow.values.get(a['id'],{}) and fb in operands:
            return True
        if op=='+' and comparison in {'<=','<'} and ('operation',operation['id']) in flow.values.get(b['id'],{}) and fa in operands:
            return True
    return False


def detect(ctx,scope,flow):
    if not scope['complete']:
        ctx.refuse('BS4',scope); return
    if scope['modifiers']:
        # A source-complete modifier is not a modeled execution wrapper. Its
        # pre/postconditions can constrain inputs or roll back body writes.
        ctx.refuse('BS4',scope,'unresolved_modifier_guard_semantics'); return
    if ctx.version is None:
        ctx.refuse('BS4',scope,'compiler_version_unknown'); return
    for aid,tokens in sorted(flow.values.items()):
        raw=ctx.view.raw[aid]; attrs=_attrs(raw)
        if (_node_kind(raw) not in {'BinaryOperation','Assignment'} or attrs.get('operator') not in {'+','-','*','+=','-=','*='}
                or attrs.get('function') is not None or not re.fullmatch(r'u?int\d+',_type(raw))): continue
        unchecked=any(_node_kind(p)=='UncheckedBlock' for p in ctx.ancestors(raw))
        if ctx.version>=(0,8,0) and not unchecked: continue
        inputs=[(key,path) for key,path in tokens.items() if key[0]=='input']
        if not inputs: continue
        for sid in ctx.graph['sinks']:
            sink=ctx.graph['nodes'][sid]
            if sink['function_ast_id']!=scope['function']['id']: continue
            target=ctx.view.raw[sink['ast_id']]
            balance_guard=None
            path=flow.values.get(target['id'],{}).get(('operation',aid)) if sink['sink_kind']=='storage_write' else None
            if not path and asset_exit(ctx,target):
                for guard in flow.controls.get(target["id"],[]):
                    condition=ctx.view.raw[guard['ast_id']]
                    if (_node_kind(condition)!='BinaryOperation' or _attrs(condition).get('operator') not in {'<','<=','>','>='}
                            or ('operation',aid) not in guard['tokens']): continue
                    left,right=part(condition,'leftExpression'),part(condition,'rightExpression',1)
                    other=right if ('operation',aid) in flow.values.get(left['id'],{}) else left
                    if any(ctx.is_state(ctx.view.raw.get(ctx.reference(n),{}))
                           for n,_ in _ast_walk(other)):
                        path=guard['tokens'][('operation',aid)]; balance_guard=condition['id']; break
            if not path or guarded(ctx,flow,raw,target): continue
            relevant={key for key,_ in inputs}|{('operation',aid)}
            unknown_guard=any(relevant.intersection(g['tokens']) and g['ast_id']!=balance_guard
                for g in flow.guards)
            if unknown_guard:
                ctx.refuse('BS4',scope,'unresolved_numeric_guard_semantics'); continue
            output=flow.witness('arithmetic_result_to_balance_guard' if balance_guard else 'arithmetic_result_to_storage',('operation',aid),path)
            if balance_guard:
                output.update(guard_ast_id=balance_guard,sink_ast_id=target['id'])
            ctx.emit('BS4','unchecked_input_arithmetic',raw,sid,['SWC-101'],
                [dict(kind='wrapping_primitive_arithmetic',ast_id=aid,node_id=ctx.node_id(raw),compiler_version=list(ctx.version),unchecked=unchecked),
                 *[flow.witness('external_input_dataflow',token,trace) for token,trace in inputs],output],scope)
