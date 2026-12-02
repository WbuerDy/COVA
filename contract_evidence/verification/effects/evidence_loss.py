"""Candidate-bound clock counterfactuals, never automatic exploit certificates.

Flow supplies possible clock-dependent effects, overapproximating paths. The
model must establish feasible scenarios and harm. Missing effects are unknown.
"""
import jsonschema
from contract_evidence.evidence.protocol.evidence_reasoning import _facts


def _key(value):
    if not isinstance(value,dict):return None
    kind=value.get('kind')
    if kind=='symbol':return ('symbol',value['id'])
    if kind=='builtin':return ('builtin',value.get('role'))
    if kind=='literal':return ('literal',value.get('literal_kind'),value.get('value'))
    if kind=='member':return ('member',_key(value.get('base')),value.get('member_id',value.get('role')))
    if kind=='index':return ('index',_key(value.get('base')),_key(value.get('index')))
    return None


def _clock(value):
    if isinstance(value,dict):
        return value.get('kind')=='builtin' and value.get('role')=='block_timestamp' or any(_clock(v) for v in value.values())
    return isinstance(value,list) and any(_clock(v) for v in value)


def clock_effects(facts):
    """Field-sensitive, forward possible data/control flow in one invocation.

    Aggregate construction with unresolved field bindings and prior-transaction
    state are unknown; neither is an established changed-value dependency.
    """
    tainted=set();guards=set();functions=set();returns=set();calls=set()
    writes = []
    for f in facts:
        expression = f.get("expression", {})
        operands = expression.get("operands", [])
        if expression.get("kind") == "assignment" and len(operands) == 2 and _key(operands[0]) is not None:
            writes.append((_key(operands[0]), f))
    state_keys = {key for key, f in writes if f.get('operation') == 'state_write'}
    by_id={f['id']:f for f in facts}
    exits=[f for f in facts if f.get('kind')=='control_transfer'
           and f.get('effect') in ('function_return','transaction_revert')]
    def compatible(left,right):
        branches={x['guard_id']:x['branch'] for x in left}
        return all(branches.get(x['guard_id'],x['branch'])==x['branch'] for x in right)
    def continuation(f):
        # A clock-dependent terminating branch can decide whether a later
        # effect executes, even though that effect is outside the branch.
        # These are possible dependencies, not dominance/reachability proofs.
        path=f.get('control_path',[])
        for gid in guards:
            guard=by_id[gid]
            if (guard.get('function_id')!=f.get('function_id')
                    or guard.get('order',0)>=f.get('order',0)
                    or not compatible(guard.get('control_path',[]),path)):
                continue
            if guard.get('guard_kind') in ('require','assert'):
                return True
            for end in exits:
                end_path=end.get('control_path',[])
                if (end.get('function_id')==f.get('function_id')
                        and end.get('order',0)<f.get('order',0)
                        and any(x['guard_id']==gid for x in end_path)
                        and compatible([x for x in end_path if x['guard_id']!=gid],path)):
                    return True
        return False
    def reaches(origin, use):
        if origin.get('function_id') != use.get('function_id'): return False
        if origin.get('order', -1) >= use.get('order', -1): return False
        if not compatible(origin.get('control_path', []), use.get('control_path', [])): return False
        return True
    def key_depends(key, use):
        if key is None: return False
        for bound_key, origin_id in tainted:
            if bound_key != key: continue
            origin = by_id[origin_id]
            if not reaches(origin, use): continue
            # A definitely executed replacement kills an earlier definition.
            # Conditional sibling writes do not establish a kill.
            killed = any(k == key and f.get('expression', {}).get('operator') == '='
                and f.get('function_id') == use.get('function_id')
                and origin.get('order', -1) < f.get('order', -1) < use.get('order', -1)
                and use.get('control_path', [])[:len(f.get('control_path', []))] == f.get('control_path', [])
                for k, f in writes)
            if not killed: return True
        return False
    def selector_depends(value, use):
        # A varying index selects a different cell; an aggregate's tainted
        # contents do not imply that an unrelated member value varies.
        if not isinstance(value, dict): return False
        if value.get('kind') == 'index':
            return depends(value.get('index'), use) or selector_depends(value.get('base'), use)
        if value.get('kind') == 'member': return selector_depends(value.get('base'), use)
        return False
    def depends(value, use):
        if isinstance(value, dict):
            if key_depends(_key(value), use): return True
            if value.get('kind') == 'builtin': return value.get('role') == 'block_timestamp'
            if value.get('kind') == 'member' and 'member_id' in value:
                return selector_depends(value.get('base'), use)
            if value.get('kind') == 'index':
                return selector_depends(value, use)
            return any(depends(v, use) for v in value.values())
        return isinstance(value, list) and any(depends(v, use) for v in value)
    def controlled(f):
        return (f.get('function_id') in functions
                or any(x['guard_id'] in guards for x in f.get('control_path',[]))
                or continuation(f))
    def expression_depends(f):
        return depends(f.get('expression',{}), f) or (f.get('function_id'),f.get('order')) in calls
    # Each pass adds a bound LHS, guard, function or call position. No concrete
    # branch feasibility, actual scheduling or adverse entitlement is inferred.
    for _ in range(4*len(facts)+1):
        before=(len(tainted),len(guards),len(functions),len(returns),len(calls))
        for f in facts:
            if f.get('kind')=='guard' and (depends(f.get('condition',{}), f) or controlled(f)):guards.add(f['id'])
            if f.get('kind')=='control_transfer' and f.get('effect')=='function_return':
                if expression_depends(f) or controlled(f):returns.add(f['function_id'])
            expr=f.get('expression',{})
            if expr.get('kind')=='assignment':
                operands=expr.get('operands',[])
                if len(operands)==2 and (depends(operands[1], f) or controlled(f)
                        or (f.get('function_id'),f.get('order')) in calls):
                    key=_key(operands[0])
                    if key is not None:tainted.add((key, f['id']))
            if f.get('kind')=='call_relation' and f.get('binding_basis')=='compiler_ast':
                for alt in f.get('alternatives',[]):
                    if alt.get('binding_status')!='bound_syntax':continue
                    target=alt['target_function_id']
                    if target in returns:calls.add((f['function_id'],f['order']))
                    if controlled(f):functions.add(target)
                    # Transfer exact storage cells only along this bound call.
                    # Caller writes after the call cannot become callee inputs;
                    # callee writes become visible at this call's continuation.
                    endpoint = dict(function_id=target, control_path=[], order=1+max(
                        (x.get('order', -1) for x in facts if x.get('function_id') == target), default=-1))
                    for key in state_keys:
                        for direction, use, destination, order in (
                            ('in', f, target, -1),
                            ('out', endpoint, f['function_id'], f['order']),
                        ):
                            if key_depends(key, use):
                                origin_id = f['id'] + ':' + direction + ':' + str(key)
                                by_id[origin_id] = dict(function_id=destination, order=order,
                                    control_path=[] if direction == 'in' else f.get('control_path', []))
                                tainted.add((key, origin_id))
                    for binding in alt.get('argument_bindings',[]):
                        if depends(binding['argument'], f):
                            key=_key(binding['parameter'])
                            if key is not None:
                                entry_id = f['id'] + ':' + target + ':' + str(key)
                                by_id[entry_id] = dict(function_id=target, order=-1, control_path=[])
                                tainted.add((key, entry_id))
        if before==(len(tainted),len(guards),len(functions),len(returns),len(calls)):break
    effects=[]
    for f in facts:
        op=f.get('operation');expr=f.get('expression',{})
        if op in ('external_call','destruction') and (controlled(f) or expression_depends(f)):effects.append(f['id'])
        elif op=='state_write' and controlled(f):effects.append(f['id'])
        elif f.get('effect')=='function_return' and (expression_depends(f) or controlled(f)) and (
                expr.get('type_family')=='boolean' or expr.get('literal_kind')=='boolean'
                or expr.get('operator') in ('==','!=','<','>','<=','>=','&&','||','!')):
            effects.append(f['id'])
    return sorted(set(effects))


def policy(packet,candidate):
    # Ordering claims failed positive semantic controls and are not enabled.
    # Keep SWC-114 on its established verification path.
    if candidate['category']!='SWC-116':return None
    facts=_facts(packet,candidate)
    entries=sorted(f['id'] for f in facts if f.get('kind')=='function'
        and f.get('function_kind') in ('function','fallback','receive')
        and f.get('visibility') in ('public','external','unknown'))
    result=dict(category=candidate['category'],entry_ids=entries,
        report_ids=sorted(f['id'] for f in facts if f.get('kind')=='report'),
        evidence_scope='possible_dependency_not_exploit_proof')
    result.update(source_ids=sorted(f['id'] for f in facts if _clock(f.get('expression',f.get('condition',{})))),
                  effect_ids=clock_effects(facts))
    # Entry, effect and state choices are correlated, not independent ID sets.
    # Edges remain possible bound calls, never certified execution paths.
    edges={}
    for f in facts:
        if f.get('kind')=='call_relation' and f.get('binding_basis')=='compiler_ast':
            edges.setdefault(f['function_id'],set()).update(a['target_function_id'] for a in f.get('alternatives',[])
                if a.get('binding_status')=='bound_syntax')
    reachable={}
    for entry in entries:
        seen={entry};todo=[entry]
        while todo:
            for target in edges.get(todo.pop(),set())-seen:seen.add(target);todo.append(target)
        reachable[entry]=seen
    by_id={f['id']:f for f in facts};cases=[]
    if result['source_ids']:
        for entry in entries:
            for effect in result['effect_ids']:
                if by_id[effect].get('function_id') in reachable[entry]:
                    cases.append(dict(entry_ids=[entry],effect_ids=[effect]))
    result['bound_cases']=cases
    result['witness_available']=bool(cases)
    return result


def claim_schema(p,risk):
    from contract_evidence.evidence.runtime.evidence_inference import _object,REASON_PATTERN
    if risk!='met':return _object(dict(mechanism=dict(type='string',enum=['unestablished'])))
    if not p['witness_available']:return None
    def fixed(ids):
        return dict(type='array',minItems=len(ids),maxItems=len(ids),items=False,
                    prefixItems=[dict(type='string',enum=[x]) for x in ids])
    text=dict(type='string',pattern=REASON_PATTERN.replace('48','80'))
    choices=[]
    for case in p['bound_cases']:
        fields=dict(mechanism=dict(type='string',enum=['timestamp_outcome_change']),
            entry_ids=fixed(case['entry_ids']),effect_ids=fixed(case['effect_ids']),
            reference_scenario=text,changed_scenario=text,loss=text)
        choices.append(_object(fields))
    return dict(anyOf=choices)


def validate(packet,candidate,review):
    p=policy(packet,candidate);claim=review.get('loss_claim')
    if p is None:
        if claim is not None:raise ValueError('loss_claim_without_binding')
        return
    schema=claim_schema(p,review.get('risk_status'))
    if schema is None or not jsonschema.Draft202012Validator(schema).is_valid(claim):
        raise ValueError('loss_claim_binding')
