"""Conditional causal relationships, not reachability or vulnerability proofs.

These small cards join compiler-bound expressions already supplied to the model.
They never interpret detector prose or source text. A possible sequence remains
conditional: authorization, funding, entry reachability and other protections
must still be assessed. Only witnesses that cannot establish the stated
blocking claim are excluded; missing facts never become evidence of safety.
"""
from contract_evidence.evidence.protocol.evidence_reasoning import _facts, _unknown_expression
from contract_evidence.evidence.model.evidence_packet import _Projection
from contract_evidence.evidence.model.evidence_groups import references

SENDER = dict(kind='builtin', role='message_sender')


def _assignment(op):
    expr = op.get('expression', {})
    operands = expr.get('operands', [])
    if (op.get('indexing_mode') == 'ast' and expr.get('kind') == 'assignment'
            and expr.get('operator') == '=' and len(operands) == 2
            and not _unknown_expression(expr)):
        return operands
    return None


def _symbol(expr):
    return expr.get('id') if expr.get('kind') == 'symbol' else None


def _sender_credit(expr):
    return (expr.get('kind') == 'index' and expr.get('index') == SENDER
            and expr.get('base', {}).get('role') == 'state'
            and expr.get('type_family') == 'unsigned_integer')


def _pure(expr):
    """A deliberately small expression subset without hidden evaluation effects."""
    kind = expr.get('kind')
    if kind in ('literal', 'symbol', 'builtin'): return True
    if kind == 'member': return _pure(expr.get('base', {}))
    if kind == 'index': return _pure(expr.get('base', {})) and _pure(expr.get('index', {}))
    if kind == 'binary': return all(_pure(e) for e in expr.get('operands', []))
    if kind == 'unary' and expr.get('operator') not in ('++', '--', 'delete'):
        return _pure(expr.get('operand', {}))
    return False


def _value(op):
    expr = op.get('expression', {})
    configured = expr.get('callee', {})
    member = configured.get('callee', {})
    target = member.get('base', {})
    args = configured.get('arguments', [])
    if (op.get('indexing_mode') == 'ast' and op.get('operation') == 'external_call'
            and expr.get('kind') == 'call' and configured.get('kind') == 'call'
            and member.get('role') == 'call_value' and target.get('role') == 'call'
            and target.get('base') == SENDER and len(args) == 1
            and all(_pure(a) for a in expr.get('arguments', []))):
        return args[0]
    return {}


def _authority_preserved(facts, op, write, state):
    """Do not assume a two-call identity across unmodeled effects or writers."""
    functions = {op['function_id'], write['function_id']}
    while True:
        added = set()
        for f in facts.values():
            if f.get('function_id') not in functions or f.get('guard_kind') != 'modifier_application': continue
            alternatives = f.get('alternatives', [])
            if (f.get('resolution') != 'resolved' or f.get('binding_basis') != 'compiler_ast'
                    or not alternatives or any(a.get('binding_status') != 'bound_syntax'
                        or a.get('placeholder_count') != 1 for a in alternatives)):
                return False
            added.update(a['target_function_id'] for a in alternatives)
        added -= functions
        if not added: break
        functions.update(added)
    # Receiver/arguments are evaluated before the payout. Even a helper in an
    # argument can replace authority while the textual call anchor comes first.
    if not all(_pure(a) for a in op.get('expression', {}).get('arguments', [])): return False
    for f in facts.values():
        if f.get('function_id') not in functions: continue
        if f.get('kind') == 'guard' and 'condition' in f and not _pure(f['condition']): return False
        if f.get('kind') != 'operation' or f['id'] in (op['id'], write['id']): continue
        expr = f.get('expression', {})
        if (_unknown_expression(expr) or state in _Projection.written_symbols(expr)
                or f.get('operation') in ('external_call', 'destruction')): return False
        if f.get('operation') == 'call':
            if (expr.get('callee') not in (dict(kind='builtin', role='require'), dict(kind='builtin', role='assert'))
                    or not all(_pure(a) for a in expr.get('arguments', []))): return False
        elif f.get('operation') in ('write', 'state_write'):
            pair = _assignment(f)
            if not pair or not all(_pure(e) for e in pair): return False
        elif not _pure(expr): return False
    return True


def _authority(facts, ops):
    traces = []
    for op in ops:
        expr = op.get('expression', {}); callee = expr.get('callee', {})
        state = callee.get('base', {})
        if (op.get('indexing_mode') != 'ast' or op.get('operation') != 'external_call'
                or callee.get('role') not in ('transfer', 'send') or state.get('role') != 'state'
                or not _symbol(state)):
            continue
        roots = {op['function_id']}
        applications = {}
        for fact in facts.values():
            if (fact.get('function_id') == op['function_id']
                    and fact.get('guard_kind') == 'modifier_application'
                    and fact.get('resolution') == 'resolved' and fact.get('binding_basis') == 'compiler_ast'):
                for alternative in fact.get('alternatives', []):
                    if alternative.get('binding_status') == 'bound_syntax' and alternative.get('placeholder_count') == 1:
                        target = alternative['target_function_id']
                        roots.add(target); applications.setdefault(target, []).append(fact['id'])
        for guard in facts.values():
            cond = guard.get('condition', {}); operands = cond.get('operands', [])
            if (guard.get('guard_kind') != 'require' or guard.get('function_id') not in roots
                    or cond.get('operator') != '==' or len(operands) != 2
                    or not any(x == SENDER for x in operands)
                    or not any(_symbol(x) == _symbol(state) for x in operands)):
                continue
            # The condition must also occur in a compiler-indexed operation;
            # a lexical state-relation edge alone cannot establish identity.
            if not any(f.get('indexing_mode') == 'ast' and f.get('function_id') == guard['function_id']
                       and f.get('expression', {}).get('arguments') == [cond] for f in facts.values()):
                continue
            for write in facts.values():
                assignment = _assignment(write)
                entry = facts.get(write.get('function_id'), {})
                if (write.get('operation') != 'state_write' or not assignment
                        or _symbol(assignment[0]) != _symbol(state) or assignment[1] != SENDER
                        or entry.get('function_kind') != 'function'
                        or entry.get('visibility') not in ('public', 'external')):
                    continue
                if not _authority_preserved(facts, op, write, state['id']): continue
                traces.append(dict(rule='sender_controls_authority_after_setter',
                    operation_id=op['id'], state_id=state['id'], setter_id=entry['id'],
                    write_id=write['id'], guard_id=guard['id'],
                    guard_binding=dict(guard_function_id=guard['function_id'], entry_function_id=op['function_id'],
                                       application_ids=sorted(applications.get(guard['function_id'], []))),
                    payout_receiver=dict(kind='state_symbol', symbol_id=state['id']),
                    setter_guard_ids=sorted(f['id'] for f in facts.values()
                        if f.get('kind') == 'guard' and f.get('function_id') == entry['id']),
                    preconditions=['Attacker can execute this setter assignment and complete the entry.',
                                   'The same attacker calls the payout; authority is preserved through the comparison and receiver evaluation.'],
                    consequence='The authority comparison is true for that sender and the payout receiver is that sender; '
                                'an exact address literal is unnecessary. Evaluate setter access, other guards and funding separately.'))
    return traces


def _cached_credit(facts, op):
    amount = _value(op)
    if not _symbol(amount) or op.get('control_path') != []: return None
    local = [f for f in facts.values() if f.get('function_id') == op['function_id']]
    reads = []
    for read in local:
        pair = _assignment(read)
        if (read.get('operation') == 'write' and pair and _symbol(pair[0]) == _symbol(amount)
                and _sender_credit(pair[1]) and read.get('order', 0) < op['order']
                and read.get('control_path') == []): reads.append((read, pair[1]))
    if len(reads) != 1: return None
    read, credit = reads[0]
    for write in local:
        pair = _assignment(write)
        if (write.get('operation') != 'state_write' or not pair or pair[0] != credit
                or pair[1].get('kind') != 'literal' or type(pair[1].get('value')) is not int
                or pair[1]['value'] != 0 or write.get('order', 0) <= op['order']
                or write.get('control_path') != []): continue
        # No inference across intervening assignments, unknown expressions or
        # helper effects. The outer result assignment is an AST parent of the
        # reported call, not an earlier credit write.
        unsafe = False
        for f in local:
            if f.get('kind') != 'operation' or not read['order'] < f.get('order', 0) < write['order'] or f['id'] == op['id']:
                continue
            e = f.get('expression', {}); pair2 = _assignment(f)
            outer_result = pair2 and pair2[1] == op.get('expression')
            success_require = (e.get('callee') == dict(kind='builtin', role='require')
                               and len(e.get('arguments', [])) == 1
                               and _symbol(e['arguments'][0]) in op.get('result_binding', {}).get('symbol_ids', []))
            if outer_result or success_require: continue
            if (_unknown_expression(e) or f.get('operation') in ('call', 'external_call', 'destruction')
                    or _Projection.written_symbols(e) & references([credit, amount])):
                unsafe = True; break
        if unsafe: continue
        return dict(rule='cached_credit_callback_before_clear', operation_id=op['id'],
            read_id=read['id'], clear_id=write['id'], credit_state_id=credit['base']['id'],
            amount_symbol_id=amount['id'], return_symbol_ids=op.get('result_binding', {}).get('symbol_ids', []),
            preconditions=['Positive sender credit at entry and sufficient contract funds.',
                           'An attacker receiver can reenter; nested entry guards and payout success must be assessed.'],
            consequence='The callback occurs inside the call, before its return flag exists and before continuation clearing. '
                        'Reentry may reread the old credit. Clearing later and checking a successful return alone do not block this mechanism. '
                        'These are conditional states, not proof that positive credit is reachable from deployment.')
    return None


def causal_constraints(packet, candidate):
    result = dict(traces=[], nonblocking_ids=[])
    if candidate['category'] not in ('SWC-105', 'SWC-107') or candidate.get('deferred_evidence_ids'):
        return result
    facts = {f['id']: f for f in _facts(packet, candidate)}
    if any(f['kind'] == 'missing_fact' for f in facts.values()): return result
    ops = [facts[k] for k in sorted({k for f in facts.values() if f['kind'] == 'report'
                                    for k in f.get('operation_ids', [])}) if k in facts]
    if candidate['category'] == 'SWC-105':
        result['traces'] = _authority(facts, ops)
        from contract_evidence.verification.effects.evidence_authority import settled_authority
        evaluated=settled_authority(packet,facts,result['traces'])
        if evaluated['conditional_evaluations']:result.update(evaluated)
        return result
    excluded = set()
    for op in ops:
        trace = _cached_credit(facts, op)
        if trace:
            result['traces'].append(trace)
            excluded.update((trace['read_id'], trace['clear_id']))
            # A native mutex/accounting proof on the call remains admissible.
            if not op.get('reentry_check'): excluded.add(op['id'])
            excluded.update(f['id'] for f in facts.values() if f.get('function_id') == op['function_id']
                            and _assignment(f) and _assignment(f)[1] == op['expression'])
        if op.get('operation') != 'external_call' or op.get('indexing_mode') != 'ast': continue
        returned = op.get('result_binding', {}).get('symbol_ids', [])
        for guard in facts.values():
            if (guard.get('guard_kind') != 'require' or guard.get('function_id') != op['function_id']
                    or _symbol(guard.get('condition', {})) not in returned): continue
            relations = [r for r in guard.get('operation_relations', []) if r.get('operation_id') == op['id']
                         and r.get('value_relation') == 'symbol_identity_only'
                         and r.get('source_order') == 'after' and not r.get('intervening_write_ids')]
            if not relations: continue
            ids = [guard['id']] + [f['id'] for f in facts.values() if f.get('indexing_mode') == 'ast'
                and f.get('function_id') == guard['function_id'] and f.get('order') == guard.get('order')
                and f.get('expression', {}).get('callee') == dict(kind='builtin', role='require')
                and f.get('expression', {}).get('arguments') == [guard['condition']]]
            result['traces'].append(dict(rule='return_check_follows_callback', operation_id=op['id'],
                guard_id=guard['id'], return_symbol_ids=returned,
                consequence='A true call-result require permits a successful callback. Its false-result revert '
                            'addresses SWC-104, not protection against successful reentrant execution.'))
            excluded.update(ids)
    result['nonblocking_ids'] = sorted(excluded)
    return result
