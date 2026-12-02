"""Possible constructor-seed to later native-payment dependencies, not exploits."""
from contract_evidence.common.trees import walk_dicts as _walk


def _noninterfering_calls(facts, function, candidate, before=None):
    local = [f for f in facts.values() if f.get('function_id') == function]
    # Modifier code executes outside this function's operation inventory,
    # including after the constructor placeholder. Its effects are unresolved.
    if (facts.get(function, {}).get('modifier_count', 0) != 0
            or any(f.get('guard_kind') == 'modifier_application' for f in local)):
        return False
    operations = [f for f in local if f.get('kind') == 'operation']
    counts = [r['indexed_operation_count'] for r in candidate.get('operation_inventory', [])
              if r['function_id'] == function]
    if counts != [len(operations)] or any(f.get('indexing_mode') != 'ast' for f in operations):
        return False
    pure = {'require', 'assert', 'revert', 'blockhash', 'keccak256', 'sha256',
            'sha3', 'ripemd160', 'ecrecover', 'addmod', 'mulmod', 'gasleft'}
    for fact in local:
        if before is not None and (type(fact.get('order')) is not int or fact['order'] > before):
            continue
        for expr in _walk(fact.get('expression', fact.get('condition', {}))):
            if expr.get('kind') == 'call':
                callee = expr.get('callee', {})
                if callee.get('kind') != 'builtin' or callee.get('role') not in pure:
                    return False
            if expr.get('kind') == 'unknown_expression':
                return False
    return True


def persistent_cases(packet, candidate, facts, local_cases):
    cases = []
    for case in local_cases:
        if case['outcome_kind'] != 'random_state_value':
            continue
        writer = facts[case['outcome_id']]; expr = writer.get('expression', {})
        args = expr.get('operands', [])
        if (facts.get(writer.get('function_id'), {}).get('function_kind') != 'constructor'
                or writer.get('control_path') != [] or expr.get('kind') != 'assignment'
                or expr.get('operator') != '=' or len(args) != 2
                or args[0].get('kind') != 'symbol' or args[0].get('role') != 'state'):
            continue
        symbol = args[0]
        if not _noninterfering_calls(facts, writer['function_id'], candidate):
            continue
        relations = [f for f in facts.values() if f.get('kind') == 'state_relation'
                     and f.get('state_id') == symbol['id']]
        if len(relations) != 1:
            continue
        relation = relations[0]; lifecycle = relation.get('state_lifecycle', {})
        if (lifecycle.get('binding_basis') != 'compiler_ast'
                or set(lifecycle.get('unknown_effects', [])) & {'inheritance', 'storage_alias', 'inline_assembly', 'inventory_limit'}):
            continue
        writes = [(w.get('function_id'), a) for w in relation.get('writers', []) for a in w.get('accesses', [])]
        if (len(writes) != 1 or writes[0][0] != writer.get('function_id')
                or writes[0][1].get('order') != writer.get('order')
                or writes[0][1].get('binding_basis') != 'compiler_ast'
                or writes[0][1].get('access_basis') != 'direct_syntax'
                or len(lifecycle.get('writes', [])) != 1
                or lifecycle['writes'][0].get('phase') != 'construction'
                or lifecycle['writes'][0].get('expression') != expr):
            continue
        readers = {r['function_id'] for r in relation.get('readers', [])
                   if r.get('accesses') and all(a.get('binding_basis') == 'compiler_ast'
                      and a.get('access_basis') == 'direct_syntax' for a in r['accesses'])}
        for function in sorted(readers - {writer['function_id']}):
            local = [f for f in facts.values() if f.get('function_id') == function]
            operations = [f for f in local if f.get('kind') == 'operation']
            counts = [r['indexed_operation_count'] for r in candidate.get('operation_inventory', [])
                      if r['function_id'] == function]
            if counts != [len(operations)] or any(f.get('indexing_mode') != 'ast' for f in operations):
                continue
            guards = [g for g in local if g.get('kind') == 'guard' and g.get('guard_kind') == 'if'
                      and symbol in list(_walk(g.get('condition', {})))
                      and not any(n.get('kind') in ('unknown_expression', 'call', 'assignment')
                                  for n in _walk(g.get('condition', {})))]
            for outcome in operations:
                callee = outcome.get('expression', {}).get('callee', {})
                if (outcome.get('operation') != 'external_call' or callee.get('kind') != 'member'
                        or callee.get('role') not in ('send', 'transfer')):
                    continue
                path = outcome.get('control_path', [])
                for guard in guards:
                    if not _noninterfering_calls(facts, function, candidate, before=guard.get('order')):
                        continue
                    if not any(step.get('guard_id') == guard['id'] and step.get('branch') in ('true_branch', 'false_branch')
                               for step in path):
                        continue
                    trace = list(dict.fromkeys(case['dependency_ids'] + [relation['id'], guard['id'], outcome['id']]))
                    if len(trace) <= 12:
                        cases.append(dict(source_id=case['source_id'], outcome_id=outcome['id'],
                            outcome_kind='persistent_random_decision', dependency_ids=trace))
    return cases
