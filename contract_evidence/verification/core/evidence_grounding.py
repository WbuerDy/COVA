"""Conservative conditional triggers and citation scopes from typed facts only.

A conditional trigger is not a vulnerability verdict: actual protections,
reachability and unresolved prerequisites still need separate assessment.
"""
from contract_evidence.evidence.protocol.evidence_reasoning import _facts, _unknown_expression
from contract_evidence.evidence.model.evidence_groups import references
from contract_evidence.evidence.model.evidence_packet import _Projection


def bindings(packet, candidate):
    facts = {f['id']: f for f in _facts(packet, candidate)}
    operations = sorted({key for f in facts.values() if f['kind'] == 'report'
                         for key in f.get('operation_ids', []) if key in facts})
    roots = {facts[key]['function_id'] for key in operations}
    functions = set(roots)
    from contract_evidence.verification.execution.evidence_failure_context import failure_contexts
    completed_contexts = failure_contexts(packet, candidate)
    # Seed only certified invocation ancestors. Their modifiers are added by
    # forward traversal below; seeding a shared modifier here would incorrectly
    # connect every unrelated entry that applies the same modifier.
    functions.update(key for row in completed_contexts for key in row['function_ids']
                     if facts[key].get('function_kind') != 'modifier')
    if candidate['category'] == 'SWC-114':
        from contract_evidence.verification.core.evidence_ordering import ordering_context
        # The other transaction's access conditions may decide the ordering
        # question. Citation permission does not prove that those guards block.
        functions.update(f['function_id'] for f in ordering_context(packet, candidate).get('functions', []))
    if candidate['category'] == 'SWC-105':
        from contract_evidence.verification.core.evidence_causality import causal_constraints
        # A two-entry authority hypothesis can be blocked at the setter. Its
        # access guards and resolved modifiers must remain legal witnesses.
        functions.update(t['setter_id'] for t in causal_constraints(packet, candidate)['traces']
                         if t['rule'] == 'sender_controls_authority_after_setter')
    edges = [(f['function_id'], {a['target_function_id'] for a in f.get('alternatives', [])
                                if a.get('binding_status') == 'bound_syntax'})
             for f in facts.values() if f.get('function_id')
             and (f['kind'] == 'call_relation' or f.get('guard_kind') == 'modifier_application')
             and f.get('resolution') in ('resolved', 'lexical_candidate')]
    # First find actual ancestors of the reported operation. Internal helper
    # and modifier roots need their callers/continuations. A callee visited
    # later as context must not connect this invocation to its other callers.
    while True:
        extra = {caller for caller, targets in edges
                 if any(t in functions and facts.get(t, {}).get('visibility') not in ('public', 'external')
                        for t in targets)}
        extra -= functions
        if not extra: break
        functions.update(extra)
    # Forward context includes the actual ancestors' helpers and modifiers,
    # but sharing one of these is not a caller path between sibling entries.
    while True:
        extra = {target for caller, targets in edges if caller in functions for target in targets}
        extra -= functions
        if not extra: break
        functions.update(extra)
    protections = sorted(f['id'] for f in facts.values()
                         if f.get('function_id') in functions and
                         f['kind'] in ('guard', 'control_transfer', 'library_summary', 'operation'))
    exclusions = _protection_path_exclusions(facts, candidate, operations, protections)
    # For a mixed report, a witness may still concern another reported operation.
    # The union remains citation permission, never proof that all operations are safe.
    rejected = set(protections) if operations else set()
    by_operation = {row['operation_id']: set(row['evidence_ids']) for row in exclusions}
    # These are citation scopes, not certificates of effective protection.
    # Keep each known incompatibility even when the union admits the witness
    # for a different reported operation. Missing path metadata excludes none.
    operation_scopes = {operation: [key for key in protections
                                   if key not in by_operation.get(operation, set())]
                        for operation in operations}
    for operation in operations:
        rejected &= by_operation.get(operation, set())
    result = dict(reported_operations=operations, root_functions=sorted(roots),
                protection_scope=protections, function_scope=sorted(functions),
                blocking_protection_scope=[key for key in protections if key not in rejected],
                operation_protection_scopes=operation_scopes,
                protection_path_exclusions=exclusions,
                assessment_scope=sorted(f['id'] for f in facts.values()
                    if not roots or not f.get('function_id') or f['function_id'] in functions))
    from contract_evidence.verification.execution.evidence_failure_scope import failure_scope
    failure = failure_scope(packet, candidate, result)['operation_exclusions']
    if completed_contexts:
        by_operation = {row['operation_id']: row for row in failure}
        for context in completed_contexts:
            row = by_operation.setdefault(context['operation_id'], dict(operation_id=context['operation_id'],
                evidence_ids=[], relationships=[]))
            row['evidence_ids'] = sorted(set(row['evidence_ids']) | (set(context['evidence_ids']) & set(protections)))
            row['relationships'].extend(context['relationships'])
        failure = list(by_operation.values())
    if failure:
        result['failure_protection_exclusions'] = failure
        for row in failure:
            operation_scopes[row['operation_id']] = [key for key in operation_scopes[row['operation_id']]
                                                     if key not in row['evidence_ids']]
        result['blocking_protection_scope'] = sorted(set().union(*map(set, operation_scopes.values())))
    return result


def _protection_path_exclusions(facts, candidate, operations, protections):
    """Identify incompatible local branches, not dominance or a safety proof.

    Different source order alone proves nothing: a later require may roll back
    an effect. Repeated bodies/call contexts and incomplete inventories stay
    unresolved, as a check in another iteration/invocation may be relevant.
    """
    # These properties concern a particular local expression/call. Ordering and
    # reentry explicitly compare invocations and must keep opposite-branch facts.
    if candidate['category'] not in ('SWC-101', 'SWC-104', 'SWC-112'):
        return []

    def invocation_local(value):
        """Fail closed on persistent reads, local aliases and opaque values.

        A plain scalar assignment target is a write, not a read. Compound or
        indexed assignments still need their input values and remain unresolved.
        This deliberately avoids guessing reaching definitions for local aliases.
        """
        if isinstance(value, list):
            return all(invocation_local(v) for v in value)
        if not isinstance(value, dict):
            return True
        kind = value.get('kind')
        if kind in ('unknown_expression', 'lexical_features'):
            return False
        if kind == 'symbol':
            return value.get('role') == 'parameter'
        if kind == 'type_conversion':
            return isinstance(value.get('arguments'), list) and all(
                invocation_local(argument) for argument in value['arguments'])
        if kind == 'builtin':
            return value.get('role') in ('message_sender', 'message_value', 'message_data',
                                        'message_selector', 'transaction_origin',
                                        'require', 'assert', 'revert')
        if kind == 'member' and value.get('role') not in (
                'call', 'send', 'transfer', 'delegatecall', 'staticcall', 'callcode', 'call_value', 'call_gas'):
            return False
        if kind == 'assignment' and value.get('operator') == '=':
            operands = value.get('operands', [])
            if (len(operands) == 2 and operands[0].get('kind') == 'symbol'
                    and operands[0].get('role') in ('state', 'local')):
                return invocation_local(operands[1])
        return all(invocation_local(v) for v in value.values())

    result = []
    for oid in operations:
        operation = facts[oid]
        entry = facts.get(operation.get('function_id'), {})
        local = [f for f in facts.values() if f.get('function_id') == entry.get('id')]
        if (operation.get('indexing_mode') != 'ast' or entry.get('function_kind') != 'function'
                or entry.get('visibility') not in ('public', 'external') or entry.get('modifier_count') != 0
                or [r['indexed_operation_count'] for r in candidate.get('operation_inventory', [])
                    if r['function_id'] == entry.get('id')]
                != [sum(f['kind'] == 'operation' for f in local)]):
            continue
        if any(f.get('missing_kind') in ('unresolved_control_flow', 'expression_structure_unknown')
               and entry['id'] in f.get('related_ids', []) for f in facts.values()):
            continue
        if any(a.get('target_function_id') == entry['id']
               for f in facts.values() for a in f.get('alternatives', [])):
            continue
        if any(f['kind'] == 'operation' and (f.get('indexing_mode') != 'ast'
                   or not isinstance(f.get('expression'), dict)) for f in local):
            continue
        if any(f['kind'] == 'call_relation' and f.get('resolution') != 'external_boundary'
               for f in local):
            continue
        if any(not invocation_local(f.get(key)) for f in local
               for key in ('expression', 'condition', 'value')):
            continue
        if any(f['kind'] == 'state_relation' and any(r.get('function_id') == entry['id']
                   for r in f.get('readers', [])) for f in facts.values()):
            continue

        def path(fact):
            value = fact.get('control_path')
            if not isinstance(value, list):
                return None
            found = {}
            for step in value:
                guard = facts.get(step.get('guard_id'), {})
                if (guard.get('guard_kind') != 'if' or guard.get('function_id') != entry['id']
                        or step.get('branch') not in ('true_branch', 'false_branch')
                        or step['guard_id'] in found):
                    return None
                found[step['guard_id']] = step['branch']
            return found

        operation_path = path(operation)
        if operation_path is None:
            continue
        excluded, branch_ids = [], set()
        for key in protections:
            witness = facts[key]
            if witness.get('function_id') != entry['id']:
                continue
            if witness['kind'] == 'operation' and witness.get('indexing_mode') != 'ast':
                continue
            witness_path = path(witness)
            if witness_path is None:
                continue
            conflicts = {guard for guard in operation_path.keys() & witness_path.keys()
                         if operation_path[guard] != witness_path[guard]}
            if conflicts:
                excluded.append(key)
                branch_ids.update(conflicts)
        if excluded:
            result.append(dict(operation_id=oid, evidence_ids=excluded,
                               branch_guard_ids=sorted(branch_ids),
                               reason='opposite_if_branch_in_same_entry',
                               scope='invocation_local_inputs_without_state_reads'))
    return result


def _uint(expr, types):
    typ = types.get(expr.get('id'), {}) if expr.get('kind') == 'symbol' else expr
    return typ.get('type_family') == 'unsigned_integer' and type(typ.get('bits')) is int


def _subtraction(expr, types):
    if (expr.get('operator') not in ('-', '-=') or len(expr.get('operands', [])) != 2
            or not _uint(expr, types)):
        return False
    left, right = expr['operands']
    # Distinct symbolic operands establish only the conditional x<y question.
    # Equal expressions, constants, and untyped element values do not.
    if left == right or left.get('kind') not in ('symbol', 'index') or not _uint(left, types):
        return False
    return (right.get('kind') in ('symbol', 'index') and _uint(right, types)
            or right.get('kind') == 'literal' and type(right.get('value')) is int and right['value'] > 0)


def _contains(value, target):
    if value == target: return True
    if isinstance(value, dict): return any(_contains(v, target) for v in value.values())
    if isinstance(value, list): return any(_contains(v, target) for v in value)
    return False


def _prior_operand_write(facts, operation):
    symbols = references(operation.get('expression', {}))
    for fact in facts.values():
        if (fact.get('function_id') != operation.get('function_id')
                or fact.get('operation') not in ('write', 'state_write')
                or fact.get('order', 0) >= operation.get('order', 0)):
            continue
        expr = fact.get('expression', {})
        if (_unknown_expression(expr) or _Projection.written_symbols(expr) & symbols):
            return True
    return False


def _callback(facts, operation):
    """Exact sender.call.value(amount), admitted balance, later same debit."""
    expr = operation.get('expression', {})
    value_call = expr.get('callee', {})
    value_member = value_call.get('callee', {})
    call_member = value_member.get('base', {})
    sender = dict(kind='builtin', role='message_sender')
    if (expr.get('kind') != 'call' or value_call.get('kind') != 'call'
            or value_member.get('role') != 'call_value' or call_member.get('role') != 'call'
            or call_member.get('base') != sender or len(value_call.get('arguments', [])) != 1):
        return []
    amount = value_call['arguments'][0]
    if amount.get('kind') != 'symbol': return []
    function = operation['function_id']
    if any(f.get('missing_kind') == 'unresolved_control_flow' for f in facts.values()): return []
    path = operation.get('control_path', [])
    if not path or any(x.get('branch') != 'true_branch' for x in path): return []
    for write in facts.values():
        e = write.get('expression', {})
        if (write.get('operation') != 'state_write' or write.get('function_id') != function
                or write['order'] <= operation['order'] or e.get('operator') != '-='
                or len(e.get('operands', [])) != 2): continue
        debit_path=write.get('control_path')
        if not isinstance(debit_path,list) or debit_path[:len(path)]!=path:continue
        # A later debit can sit behind the successful result of this exact call.
        # Other branch predicates are not a proven continuation of that call.
        if any(x.get('branch')!='true_branch' or facts.get(x['guard_id'],{}).get('condition')!=expr
               for x in debit_path[len(path):]):continue
        balance, debit = e['operands']
        slot=balance
        while slot.get('kind')=='member' and 'member_id' in slot:slot=slot.get('base',{})
        if (debit != amount or slot.get('kind') != 'index' or slot.get('index') != sender
                or slot.get('base', {}).get('role') != 'state'): continue
        guard_ids = [x['guard_id'] for x in path]
        condition = dict(kind='binary', operator='>=', operands=[balance, amount], type_family='boolean')
        if any(_contains(facts.get(g, {}).get('condition'), condition) for g in guard_ids):
            return [operation['id'], write['id'], *guard_ids]
    return []


def _precallback_debit(facts,operation):
    """A relevant update to assess, not a blocker or dominance certificate."""
    expr=operation.get('expression',{});value_call=expr.get('callee',{})
    member=value_call.get('callee',{});call=member.get('base',{})
    sender=dict(kind='builtin',role='message_sender')
    if (expr.get('kind')!='call' or member.get('role')!='call_value'
            or call.get('role')!='call' or call.get('base')!=sender
            or len(value_call.get('arguments',[]))!=1):return []
    amount=value_call['arguments'][0];result=[]
    for write in facts.values():
        e=write.get('expression',{})
        if (write.get('operation')!='state_write' or write.get('function_id')!=operation.get('function_id')
                or write['order']>=operation['order'] or write.get('control_path')!=operation.get('control_path')
                or e.get('operator')!='-=' or len(e.get('operands',[]))!=2):continue
        balance,debit=e['operands'];slot=balance
        while slot.get('kind')=='member' and 'member_id' in slot:slot=slot.get('base',{})
        if (debit==amount and slot.get('kind')=='index' and slot.get('index')==sender
                and slot.get('base',{}).get('role')=='state'):
            condition=dict(kind='binary',operator='>=',operands=[balance,amount],type_family='boolean')
            path=operation.get('control_path',[])
            enclosing={x['guard_id'] for x in path if x.get('branch')=='true_branch'}
            guards=[f for f in facts.values() if f.get('kind')=='guard'
                and f.get('function_id')==operation.get('function_id')
                and (f['id'] in enclosing or f.get('guard_kind') in ('require','assert')
                     and f['order']<write['order'] and path[:len(f.get('control_path',[]))]==f.get('control_path',[]))
                and _contains(f.get('condition'),condition)]
            if guards:result.extend([write['id'],*[g['id'] for g in guards]])
    return [operation['id'],*result] if result else []


def _constant_integer(expr, facts, operation, seen=()):
    """Small exact evaluator; unresolved values never become safety evidence."""
    kind = expr.get('kind')
    if kind == 'literal' and type(expr.get('value')) is int:
        return expr['value']
    if kind == 'symbol' and expr.get('id') not in seen:
        symbol = expr['id']
        writes = [f for f in facts.values() if f.get('function_id') == operation.get('function_id')
                  and f.get('order', -1) < operation.get('order', -1)
                  and symbol in _Projection.written_symbols(f.get('expression', {}))]
        if not writes: return None
        write = max(writes, key=lambda f: f['order'])
        value = write.get('expression', {}); operands = value.get('operands', [])
        if (write.get('indexing_mode') != 'ast' or write.get('control_path') != []
                or value.get('operator') != '=' or len(operands) != 2
                or operands[0].get('kind') != 'symbol' or operands[0].get('role') != 'local'):
            return None
        return _constant_integer(operands[1], facts, write, (*seen, symbol))
    if kind == 'binary' and expr.get('operator') in ('+', '-', '*'):
        operands = expr.get('operands', [])
        if len(operands) != 2: return None
        left, right = [_constant_integer(x, facts, operation, seen) for x in operands]
        if left is None or right is None: return None
        value = {'+': lambda: left + right, '-': lambda: left - right, '*': lambda: left * right}[expr['operator']]()
        bits = expr.get('bits'); family = expr.get('type_family')
        if type(bits) is not int or not 0 < bits <= 256: return None
        low, high = (0, 2**bits-1) if family == 'unsigned_integer' else (-2**(bits-1), 2**(bits-1)-1)
        if family not in ('unsigned_integer', 'signed_integer') or not low <= value <= high: return None
        return value
    return None


def counterevidence(packet, candidate, facts, bound):
    """Return only operation IDs with a checked contrary source relation.

    A warning, an operation citation, and absence of a trigger are not proofs.
    This deliberately bounded evaluator leaves other shapes unresolved.
    """
    from contract_evidence.verification.effects.evidence_value_flow import current_call_value_counterevidence
    from contract_evidence.verification.effects.evidence_storage_counterevidence import local_reference_counterevidence
    proved = current_call_value_counterevidence(packet, candidate)
    proved.extend(local_reference_counterevidence(packet, candidate, facts, bound))
    for oid in bound['reported_operations']:
        operation = facts[oid]; expr = operation.get('expression', {})
        local = [f for f in facts.values() if f.get('function_id') == operation.get('function_id')]
        if candidate['category'] == 'SWC-101':
            # Cycles, calls and missing control invalidate straight-line local
            # reaching definitions. Literal-only expressions need no bindings.
            if (operation.get('indexing_mode') != 'ast' or operation.get('control_path') != []
                    or any(f.get('kind') == 'call_relation' or f.get('guard_kind') in ('for', 'while', 'do_while')
                           for f in local)
                    or any(f.get('missing_kind') == 'unresolved_control_flow' for f in facts.values())):
                return []
            if expr.get('kind') == 'binary' and _constant_integer(expr, facts, operation) is not None:
                proved.append(oid)
        elif candidate['category'] == 'SWC-105':
            # A compiler-bound native zero-value send cannot withdraw Ether.
            channels = [f for f in local if f.get('kind') == 'call_relation'
                        and f.get('order') == operation.get('order')]
            if (expr.get('kind') == 'call' and expr.get('callee', {}).get('role') in ('send', 'transfer')
                    and len(expr.get('arguments', [])) == 1
                    and expr['arguments'][0].get('kind') == 'literal'
                    and type(expr['arguments'][0].get('value')) is int and expr['arguments'][0]['value'] == 0
                    and any(f.get('binding_basis') == 'compiler_ast' and f.get('resolution') == 'external_boundary'
                            and f.get('external_boundary', {}).get('operation') in ('send', 'transfer') for f in channels)):
                proved.append(oid)
    return proved if proved and set(proved) == set(bound['reported_operations']) else []


def _reversed_credit_guards(candidate, facts, bound):
    """A lower bound on payout does not exclude payout exceeding sender credit."""
    if candidate['category'] != 'SWC-105': return []
    from contract_evidence.verification.effects.evidence_loss import _key
    excluded = set()
    for oid in bound['reported_operations']:
        op = facts[oid]; expression = op.get('expression', {})
        if expression.get('kind') != 'call': continue
        member = expression.get('callee', {})
        if member.get('role') in ('send', 'transfer'):
            amounts = expression.get('arguments', [])
        elif member.get('kind') == 'call' and member.get('callee', {}).get('role') == 'call_value':
            amounts = member.get('arguments', [])
        else: continue
        if len(amounts) != 1 or _key(amounts[0]) is None: continue
        amount = _key(amounts[0])
        for guard in facts.values():
            condition = guard.get('condition', {}); operands = condition.get('operands', [])
            if (guard.get('kind') != 'guard' or guard.get('function_id') != op.get('function_id')
                    or len(operands) != 2): continue
            left, right = operands; comparator = condition.get('operator')
            credit = right if _key(left) == amount and comparator in ('>', '>=') else (
                left if _key(right) == amount and comparator in ('<', '<=') else {})
            slot = credit
            while slot.get('kind') == 'member' and 'member_id' in slot: slot = slot.get('base', {})
            if (slot.get('kind') != 'index' or slot.get('index') != dict(kind='builtin', role='message_sender')
                    or slot.get('base', {}).get('role') != 'state'): continue
            # A false branch reverses the condition and may be protective.
            paths = [x for x in op.get('control_path', []) if x['guard_id'] == guard['id']]
            if paths and any(x.get('branch') != 'true_branch' for x in paths): continue
            if not paths and not (guard.get('guard_kind') in ('require', 'assert')
                                  and guard.get('order', -1) < op.get('order', -1)): continue
            excluded.update((guard['id'], oid))  # The payout itself cannot make this lower bound protective.
            excluded.update(f['id'] for f in facts.values() if f.get('kind') == 'operation'
                            and (f.get('function_id'), f.get('order')) == (guard.get('function_id'), guard.get('order')))
    return sorted(excluded)


def _native_authority(candidate, facts, bound):
    """Bind sensitive native effects to an entry, without deciding authorization.

    A caller parameter identifies an input origin, not unrestricted reachability.
    Entry guards and target restrictions remain admissible protection witnesses.
    """
    triggers, excluded = [], set()
    if candidate['category'] not in ('SWC-106', 'SWC-112'): return triggers, excluded
    for oid in bound['reported_operations']:
        op = facts[oid]; entry = facts.get(op.get('function_id'), {})
        expr = op.get('expression', {}); callee = expr.get('callee', {})
        if (op.get('indexing_mode') != 'ast' or expr.get('kind') != 'call'
                or entry.get('function_kind') != 'function'
                or entry.get('visibility') not in ('public', 'external')): continue
        if candidate['category'] == 'SWC-106':
            if (op.get('operation') == 'destruction'
                    and callee in (dict(kind='builtin', role='selfdestruct'), dict(kind='builtin', role='suicide'))
                    and len(expr.get('arguments', [])) == 1):
                triggers.append(dict(rule='native_selfdestruct_entry', evidence=[oid, entry['id']],
                    condition='Assume an unauthorized caller reaches this native balance-exit operation. '
                              'Assess entry authorization and reachability separately; code removal is not assumed.'))
            continue
        target = callee.get('base', {})
        if (op.get('operation') != 'external_call' or callee.get('role') != 'delegatecall'
                or target.get('kind') != 'symbol' or target.get('role') != 'parameter'
                or _prior_operand_write(facts, op)): continue
        # An AST reference still names the parameter after unmodeled assembly
        # overwrites it. Missing mutation coverage cannot establish its value.
        if any(f.get('missing_kind') == 'unresolved_control_flow' for f in facts.values()): continue
        inventory = [r['indexed_operation_count'] for r in candidate.get('operation_inventory', [])
                     if r.get('function_id') == op['function_id']]
        available = sum(f.get('kind') == 'operation' and f.get('function_id') == op['function_id']
                        for f in facts.values())
        if inventory != [available]: continue
        channels = [f['id'] for f in facts.values() if f.get('kind') == 'call_relation'
                    and (f.get('function_id'), f.get('order')) == (op['function_id'], op['order'])
                    and f.get('binding_basis') == 'compiler_ast' and f.get('resolution') == 'external_boundary'
                    and f.get('external_boundary', {}).get('operation') == 'delegatecall'
                    and f.get('external_boundary', {}).get('execution_context') == 'caller_context']
        if not channels: continue
        triggers.append(dict(rule='caller_parameter_delegatecall', evidence=[oid, entry['id'], *channels],
            condition='The unchanged entry parameter supplies the delegatecall target. Assume caller-chosen code '
                      'executes successfully in this contract context; assess caller authorization and target restrictions separately.'))
        # A direct require of success does not authorize the chosen code.
        # Composite predicates and separately bound authority checks stay legal.
        excluded.add(oid)
        for guard in facts.values():
            if (guard.get('guard_kind') not in ('require', 'assert')
                    or guard.get('function_id') != op['function_id'] or guard.get('condition') != expr): continue
            excluded.add(guard['id'])
            excluded.update(f['id'] for f in facts.values() if f.get('kind') == 'operation'
                and f.get('indexing_mode') == 'ast' and f.get('function_id') == op['function_id']
                and f.get('order') == guard.get('order')
                and f.get('expression', {}).get('callee') == dict(kind='builtin', role=guard['guard_kind'])
                and f.get('expression', {}).get('arguments', [])[:1] == [expr])
    return triggers, excluded


def _resolved_native_locations(facts, triggers):
    """Resolve a report's native call plus its enclosing success-check wrapper.

    Preserve the raw alignment. Different call sites, unrelated expressions and
    unbound reports remain ambiguous, even if they have identical expressions.
    """
    ops = [facts[t['evidence'][0]] for t in triggers if t['rule']=='caller_parameter_delegatecall']
    if len(ops) != 1: return []
    op = ops[0]; equivalent = {op['id']}
    for guard in facts.values():
        if (guard.get('function_id') != op['function_id'] or guard.get('condition') != op['expression']
                or guard.get('guard_kind') not in ('require', 'assert')
                or not any(r.get('operation_id')==op['id'] and r.get('source_order')=='overlaps'
                           and r.get('scope_relation')=='encloses_risk_syntax'
                           for r in guard.get('operation_relations', []))): continue
        equivalent.update(f['id'] for f in facts.values() if f.get('indexing_mode')=='ast'
            and f.get('function_id')==op['function_id'] and f.get('order')==guard['order']
            and f.get('expression', {}).get('callee')==dict(kind='builtin', role=guard['guard_kind'])
            and f.get('expression', {}).get('arguments', [])[:1]==[op['expression']])
    return sorted(f['id'] for f in facts.values() if f.get('kind')=='report' and f.get('alignment')=='ambiguous'
                  and op['id'] in f.get('operation_ids', []) and set(f['operation_ids']) <= equivalent)


def _invoked_success_operation(expression):
    """Identify the invoked native member, not a configured function value.

    Native receiver identity still comes from the matching call relation. This
    structural check prevents a stale boundary from turning .value(n) or
    .gas(n), without a final invocation, into an observed boolean result.
    """
    def ungroup(value):
        while value.get('kind') == 'tuple' and len(value.get('operands', [])) == 1:
            value = value['operands'][0]
        return value
    expression = ungroup(expression)
    if expression.get('kind') != 'call':
        return None
    callee = ungroup(expression.get('callee', {}))
    if callee.get('kind') == 'call_options':
        callee = ungroup(callee.get('callee', {}))
    while callee.get('kind') == 'call':
        option = ungroup(callee.get('callee', {}))
        if (option.get('kind') != 'member' or option.get('role') not in ('call_value', 'call_gas')
                or len(callee.get('arguments', [])) != 1):
            return None
        callee = ungroup(option.get('base', {}))
    if callee.get('kind') == 'member' and callee.get('role') in (
            'call', 'send', 'delegatecall', 'staticcall', 'callcode'):
        return callee['role']
    return None


def constraints(packet, candidate):
    facts = {f['id']: f for f in _facts(packet, candidate)}
    bound = bindings(packet, candidate)
    triggers, authority_excluded = _native_authority(candidate, facts, bound)
    obligations = []
    for trigger in triggers:
        op = facts[trigger['evidence'][0]]
        target = op.get('expression', {}).get('callee', {}).get('base')
        for guard in facts.values():
            condition = guard.get('condition', {})
            path = guard.get('control_path')
            if (guard.get('guard_kind') not in ('require', 'assert')
                    or guard.get('function_id') != op['function_id']
                    or guard.get('order', -1) >= op['order'] or not isinstance(path, list)
                    or op.get('control_path', [])[:len(path)] != path
                    or guard['id'] in authority_excluded): continue
            if not (_contains(condition, dict(kind='builtin', role='message_sender'))
                    or target and _contains(condition, target)): continue
            if not any(f.get('indexing_mode') == 'ast' and f.get('function_id') == op['function_id']
                       and f.get('order') == guard['order']
                       and f.get('expression', {}).get('callee') == dict(kind='builtin', role=guard['guard_kind'])
                       and f.get('expression', {}).get('arguments', [])[:1] == [condition] for f in facts.values()): continue
            obligations.append(dict(rule='native_entry_authority_guard', guard_id=guard['id'],
                evidence=[guard['id'], op['id']], condition='Assess this actual caller/target restriction under the '
                'unauthorized-caller trigger. Cite it when claiming blocks or does_not_block; it is not absent. '
                'Evaluate applicability and possible bypass separately.'))
    types = {s['id']: s for s in packet.get('symbol_types', [])}
    compiler = packet.get('compiler', {})
    old = compiler.get('status') == 'known' and [0, 0, 0] < compiler.get('version', []) < [0, 8, 0]
    for oid in bound['reported_operations']:
        op = facts[oid]
        if candidate['category'] == 'SWC-104' and op.get('operation') == 'external_call':
            invoked = _invoked_success_operation(op.get('expression', {}))
            channels = [f['id'] for f in facts.values() if f['kind'] == 'call_relation'
                        and (f.get('function_id'), f.get('order')) == (op['function_id'], op['order'])
                        and invoked is not None and f.get('external_boundary', {}).get('operation') == invoked
                        and f.get('external_boundary', {}).get('failure_reporting') == 'success_flag']
            if channels:
                triggers.append(dict(rule='reported_success_flag', evidence=[oid, *channels],
                                     condition='Assume this reported call executes and returns false.'))
                for guard in facts.values():
                    if (op.get('indexing_mode')=='ast' and guard.get('function_id')==op['function_id']
                            and guard.get('guard_kind') in ('if','require','assert')
                            and guard.get('condition')==op.get('expression')
                            and any(r.get('operation_id')==oid and r.get('source_order')=='overlaps'
                                and r.get('scope_relation')=='encloses_risk_syntax'
                                for r in guard.get('operation_relations',[]))):
                        obligations.append(dict(rule='reported_result_guard',guard_id=guard['id'],
                            evidence=[oid,guard['id']],condition='This exact call result is tested here. '
                            'Assess the false branch and continuation; do not claim the return is ignored. '
                            'A false result may safely skip success-only effects without reverting.'))
        if (candidate['category'] == 'SWC-101' and old and _subtraction(op.get('expression', {}), types)
                and not _prior_operand_write(facts, op)):
            triggers.append(dict(rule='unsigned_subtraction', evidence=[oid],
                                 condition='Assume left operand < right operand; old unsigned arithmetic wraps.'))
        if candidate['category'] == 'SWC-107':
            ids = _callback(facts, op)
            if ids:
                triggers.append(dict(rule='callback_before_same_balance_debit', evidence=ids,
                                     condition='Assume callback before this debit; evaluate entry guards and locks separately.'))
            earlier=_precallback_debit(facts,op)
            if earlier:
                obligations.append(dict(rule='same_slot_debit_precedes_callback',evidence=earlier,
                    condition='Assess this earlier debit, its path and intervening writes; it is not an automatic blocker.'))
    from contract_evidence.verification.core.evidence_semantics import failure_checks, arithmetic_proofs, reentry_checks,native_guard_counterexamples,state_guard_proofs,state_guard_counterexamples,resolved_state_guard_protection,state_initialization_proofs,state_initialization_evaluations
    from contract_evidence.verification.effects.evidence_authority import native_entry_proofs, credit_constraints
    from contract_evidence.verification.execution.evidence_result_guards import result_guard_constraints
    from contract_evidence.verification.execution.evidence_callback_guards import callback_guard_constraints
    from contract_evidence.verification.arithmetic.evidence_postconditions import arithmetic_postconditions
    from contract_evidence.verification.effects.evidence_payout import payout_constraints
    result_guards=result_guard_constraints(packet,candidate)
    callback_guards=callback_guard_constraints(packet,candidate)
    payout=payout_constraints(packet,candidate)
    for obligation in (result_guards['protection_obligations']+payout['protection_obligations']
                       +callback_guards['protection_obligations']):
        if not any((o['rule'],o.get('guard_id'))==(obligation['rule'],obligation.get('guard_id')) for o in obligations):
            obligations.append(obligation)
    credit=credit_constraints(packet,candidate)
    execution=failure_checks(packet,candidate)
    initial_proofs=state_initialization_proofs(packet,candidate)
    from contract_evidence.verification.execution.evidence_failure_paths import private_failure_proofs
    result=dict(conditional_risk=triggers,blocking_proofs=execution['blocking_proofs']+arithmetic_proofs(packet,candidate)+native_entry_proofs(packet,candidate)+state_guard_proofs(packet,candidate)+initial_proofs,
                failure_check_evaluations=execution['evaluations'])
    result['blocking_proofs'].extend(private_failure_proofs(packet,candidate))
    reports = [f for f in facts.values() if f['kind'] == 'report']
    if (candidate['category'] == 'SWC-104' and not bound['reported_operations'] and reports
            and all(f.get('alignment') == 'unlocated' for f in reports)):
        result['unlocated_call_report_ids'] = sorted(f['id'] for f in reports)
    from contract_evidence.verification.arithmetic.evidence_arithmetic_witness import arithmetic_relations
    arithmetic=arithmetic_relations(packet,candidate)
    arithmetic_witnesses=arithmetic['execution_witnesses']
    if not arithmetic_witnesses and not result['blocking_proofs']:
        from contract_evidence.verification.arithmetic.evidence_arithmetic_effects import addition_effect_witnesses
        arithmetic_witnesses=addition_effect_witnesses(packet,candidate)
    if arithmetic_witnesses:
        result['arithmetic_execution_witnesses']=arithmetic_witnesses
    if not result['blocking_proofs']:
        result['blocking_proofs'].extend(arithmetic['blocking_proofs'])
    for proof in result_guards['blocking_proofs']+arithmetic_postconditions(packet,candidate):
        if proof not in result['blocking_proofs']:result['blocking_proofs'].append(proof)
    if not result['blocking_proofs']:
        from contract_evidence.verification.arithmetic.evidence_arithmetic_ranges import arithmetic_range_proofs
        result['blocking_proofs'].extend(arithmetic_range_proofs(packet,candidate))
    if result_guards['evaluations']:result['result_guard_evaluations']=result_guards['evaluations']
    if result_guards['unresolved_guard_ids'] and not result['blocking_proofs']:
        unresolved=[r for r in result_guards['evaluations'] if r['global_protection']=='unresolved'
                    and r['guard_id'] in result_guards['unresolved_guard_ids']]
        result['unresolved_result_guard_operations']=[dict(operation_id=r['operation_id'],guard_id=r['guard_id'])
                                                     for r in unresolved]
        eligible=sorted(set(bound['reported_operations'])-{r['operation_id'] for r in unresolved})
        if eligible:result['result_guard_support_operation_ids']=eligible
        else:result['unresolved_result_guard_ids']=result_guards['unresolved_guard_ids']
    if payout['payout_context']:result['payout_context']=payout['payout_context']
    if callback_guards['required_context']:result['callback_guard_context_required']=True
    fixed=state_initialization_evaluations(packet,candidate)
    if fixed:
        result['fixed_state_arithmetic_evaluations']=fixed
        result['resolved_risk_state_ids']=sorted({k for row in fixed for k in row['state_evidence_ids']})
        for row in fixed:
            if row['out_of_range']:
                triggers.append(dict(rule='invariant_state_arithmetic_wrap',evidence=[row['operation_id'],*row['state_evidence_ids']],
                    condition='If this reported operation executes, its certified fixed operands produce unsigned wrap. '
                              'Evaluate actual guards, rollback and path reachability separately.'))
    result['counterevidence_ids'] = counterevidence(packet, candidate, facts, bound)
    if bound.get('failure_protection_exclusions'):
        result['failure_scope_relations'] = [relation for row in bound['failure_protection_exclusions']
                                            for relation in row['relationships']]
    from contract_evidence.verification.execution.evidence_predicate_completion import completed_predicate_relations
    from contract_evidence.verification.execution.evidence_failure_context import failure_contexts
    completed_predicates = completed_predicate_relations(packet, candidate)
    if completed_predicates:
        result['completed_predicate_relations'] = completed_predicates
    contexts = failure_contexts(packet, candidate)
    # A mixed candidate retains a query unless every reported operation has the
    # same certified nondependency. One site's certificate cannot settle another.
    closures = []
    for operation_id in bound['reported_operations']:
        closures.append({(g['kind'], g['evidence_id'], g['affects'])
            for row in [*contexts, *completed_predicates] if row['operation_id'] == operation_id
            for g in row.get('closed_gaps', [])})
    if closures:
        common = set.intersection(*closures)
        if common:
            result['completed_assessment_gaps'] = [dict(kind=k, evidence_id=e, affects=a)
                for k, e, a in sorted(common)]
    from contract_evidence.verification.core.evidence_mechanisms import absence_proofs
    absent = absence_proofs(candidate, facts, bound)
    if absent:
        result['mechanism_absence_proofs'] = absent
        result['counterevidence_ids'] = sorted(set(result['counterevidence_ids']) |
                                              {p['operation_id'] for p in absent})
    from contract_evidence.verification.effects.evidence_storage_counterevidence import local_reference_relations
    storage_relations = local_reference_relations(packet, candidate, facts, bound)
    if storage_relations: result['storage_reference_relations'] = storage_relations
    resolved = _resolved_native_locations(facts, triggers)
    if resolved: result['resolved_location_report_ids'] = resolved
    result['nonblocking_protection_ids'] = sorted(authority_excluded | set(_reversed_credit_guards(candidate, facts, bound)) | set(credit['nonblocking_ids']))
    # A conditional valuation outside a certified invariant is not a possible
    # operand for this report. Keep the older conditional API unchanged.
    state_examples=[] if initial_proofs else state_guard_counterexamples(packet,candidate)
    if state_examples:
        result['state_guard_counterexamples']=state_examples
        # The local SAT valuation does not establish that a stored operand is
        # reachable. Preserve an actionable risk gap, even with a native
        # conditional arithmetic trigger that usually fixes risk_status=met.
        from contract_evidence.verification.core.evidence_semantics import _symbols
        read_states={s['id'] for r in state_examples for s in _symbols(facts[r['operation_id']]['expression'])
                     if s.get('role')=='state'}
        result['state_guard_risk_state_ids']=sorted(f['id'] for f in facts.values()
            if f['kind']=='state_relation' and f.get('state_id') in read_states
            and f['id'] not in result.get('resolved_risk_state_ids',[]))
        closed=resolved_state_guard_protection(packet,candidate,state_examples)
        if closed:
            result['resolved_protection_state_ids']=closed
            # The closed inventory contains only this operation/write and guards
            # necessarily passing under its risk. None is an independent blocker.
            result['nonblocking_protection_ids']=sorted(set(result['nonblocking_protection_ids'])
                                                        | set(bound['blocking_protection_scope']))
    bypasses=native_guard_counterexamples(packet,candidate)
    if bypasses:
        result['guard_counterexamples']=bypasses
        rejected={k for row in bypasses for k in row['evidence_ids']} | set(result['nonblocking_protection_ids'])
        # Counterexample cases need an independent actual guard, not an address
        # conversion or another operation padded alongside a disproved gate.
        result['guard_counterexample_blocking_ids']=[k for k in bound['blocking_protection_scope']
            if facts[k]['kind']=='guard' and k not in rejected]
    if credit['relations']:result['credit_relations']=credit['relations']
    from contract_evidence.verification.effects.evidence_randomness import randomness_relations
    randomness = randomness_relations(packet, candidate)
    if randomness: result['randomness_relations'] = randomness
    if obligations:result['protection_obligations']=obligations
    if candidate['category'] == 'SWC-114':
        from contract_evidence.verification.core.evidence_ordering import ordering_context
        ordering = ordering_context(packet, candidate)
        if ordering: result['ordering_context'] = ordering
    native=reentry_checks(packet,candidate)
    if native:result['reentry_check_evaluations']=native
    from contract_evidence.verification.execution.evidence_reentry_claims import policy
    claim_policy=policy(packet,candidate)
    if claim_policy is not None:result['reentry_claim_policy']=claim_policy
    from contract_evidence.verification.core.evidence_causality import causal_constraints
    causal = causal_constraints(packet, candidate)
    if causal['traces']: result['causal_relations'] = causal
    from contract_evidence.verification.effects.evidence_loss import policy
    loss=policy(packet,candidate)
    if loss is not None:result['loss_policy']=loss
    return result


def required_protection_witnesses(rules, protection):
    """One shared citation policy for parser and grammar, including independent proofs."""
    if protection=='blocks' and rules['blocking_proofs']:
        return sorted({p['evidence_ids'][-1] for p in rules['blocking_proofs']})
    required={o['guard_id'] for o in rules.get('protection_obligations',[])
              if o['rule'] in ('native_entry_authority_guard','reported_result_guard','payout_authority_guard',
                               'reported_callback_guard')}
    if protection=='blocks' and rules.get('guard_counterexamples'):
        return list(rules['guard_counterexample_blocking_ids'])
    if required and protection=='does_not_block':
        required.update(k for row in rules.get('result_guard_evaluations',[])
                        for k in row['intervening_write_ids'])
    if required and protection=='blocks' and any(o['rule']=='payout_authority_guard'
                                                for o in rules.get('protection_obligations',[])):
        # A separately guarded authority-changing setter can block an otherwise
        # valid local payout path. Preserve its independently bound witness.
        required.update(k for trace in rules.get('causal_relations',{}).get('traces',[])
                        for k in trace.get('setter_guard_ids',[]))
    return sorted(required)


def arithmetic_reachability_unresolved(candidate, rules):
    return (candidate['category'] == 'SWC-101' and not rules.get('arithmetic_execution_witnesses') and not any(
        trigger['rule'] == 'invariant_state_arithmetic_wrap' for trigger in rules['conditional_risk']))


def validate_assessment(packet, candidate, review):
    from contract_evidence.verification.core.evidence_gap_dependencies import gap_assessment_sides
    if any(r.get('affects') not in gap_assessment_sides(r['kind'])
           for r in review.get('missing', [])):
        raise ValueError('grounded_gap_assessment_dependency')
    from contract_evidence.verification.execution.evidence_reentry_claims import validate
    validate(packet,candidate,review)
    from contract_evidence.verification.effects.evidence_loss import validate as validate_loss
    validate_loss(packet,candidate,review)
    bound = bindings(packet, candidate)
    rules=constraints(packet,candidate)
    if any(r in rules.get('completed_assessment_gaps', []) for r in review.get('missing', [])):
        raise ValueError('grounded_completed_assessment_gap')
    if rules.get('unlocated_call_report_ids') and (
            review['risk_status'] != 'unknown' or review['verdict'] != 'insufficient'
            or not review.get('missing') or any(
                r.get('kind') != 'source_location' or r.get('affects') != 'risk'
                or r.get('evidence_id') not in rules['unlocated_call_report_ids'] for r in review['missing'])):
        raise ValueError('grounded_call_location_required')
    if rules.get('mechanism_absence_proofs'):
        if candidate.get('deferred_evidence_ids'):
            if (review['verdict'] != 'insufficient' or not any(
                    r['kind'] == 'candidate_context' for r in review.get('missing', []))):
                raise ValueError('grounded_context_required')
        elif review['risk_status'] != 'not_met' or review['verdict'] != 'refuted':
            raise ValueError('grounded_counterevidence_required')
    if rules.get('callback_guard_context_required'):
        affects=('risk' if review['risk_status']=='unknown' else
                 'protection' if review['protection_status']=='unknown' else None)
        if (review['verdict']!='insufficient' or affects is None or not review.get('missing')
                or any(r['kind']!='candidate_context' or r.get('affects')!=affects
                       for r in review['missing'])):
            raise ValueError('grounded_callback_context_required')
    state_disproved={k for row in rules.get('state_guard_counterexamples',[]) for k in row['evidence_ids']}
    if review['protection_status']=='blocks' and state_disproved.intersection(review['protection_evidence']):
        raise ValueError('grounded_state_guard_counterexample')
    if any(r['kind']=='state_binding' and r.get('affects')=='protection'
           and r['evidence_id'] in rules.get('resolved_protection_state_ids',[]) for r in review.get('missing',[])):
        raise ValueError('grounded_state_protection_resolved')
    if any(r['kind']=='state_binding' and r.get('affects')=='risk'
           and r['evidence_id'] in rules.get('resolved_risk_state_ids',[]) for r in review.get('missing',[])):
        raise ValueError('grounded_state_risk_resolved')
    disproved={k for row in rules.get('guard_counterexamples',[]) for k in row['evidence_ids']}
    if review['protection_status']=='blocks' and disproved.intersection(review['protection_evidence']):
        raise ValueError('grounded_guard_counterexample')
    if (review['protection_status']=='blocks' and rules.get('guard_counterexamples')
            and not set(review['protection_evidence'])<=set(rules['guard_counterexample_blocking_ids'])):
        raise ValueError('grounded_guard_counterexample')
    reported=set(bound['reported_operations'])
    if reported and review['risk_status']=='met' and not reported.intersection(review['risk_evidence']):
        raise ValueError('grounded_risk_binding')
    if reported and review['verdict']=='supported' and not reported.intersection(review['evidence']):
        raise ValueError('grounded_supported_binding')
    state_risk=(review['risk_status']=='unknown' and review['verdict']=='insufficient'
        and bool(review.get('missing')) and all(r['kind']=='state_binding' and r.get('affects')=='risk'
        and r['evidence_id'] in rules.get('state_guard_risk_state_ids',[]) for r in review['missing']))
    arithmetic_reachability = (arithmetic_reachability_unresolved(candidate, rules) and review['risk_status'] == 'unknown'
        and review['verdict'] == 'insufficient' and bool(review.get('missing'))
        and all(r['kind'] == 'risk_relation' and r.get('affects') == 'risk' for r in review['missing']))
    if rules['conditional_risk'] and review['risk_status'] != 'met' and not state_risk and not arithmetic_reachability:
        raise ValueError('grounded_risk_contradiction')
    if rules.get('unresolved_result_guard_ids') and (
            review['protection_status']!='unknown' or review['verdict']!='insufficient'
            or not any(r['kind']=='control_flow' and r.get('affects')=='protection'
                       and r['evidence_id'] in rules['unresolved_result_guard_ids'] for r in review.get('missing',[]))):
        raise ValueError('grounded_result_guard_unresolved')
    if rules.get('result_guard_support_operation_ids'):
        eligible=set(rules['result_guard_support_operation_ids'])
        if (review['verdict']=='refuted' or review['verdict']=='supported' and
                (not eligible.intersection(review['risk_evidence']) or not eligible.intersection(review['evidence']))):
            raise ValueError('grounded_result_guard_unresolved')
    entry_guards = set(required_protection_witnesses(rules,review['protection_status']))
    if entry_guards and review['risk_status'] == 'met':
        if review['protection_status'] == 'not_applicable':
            raise ValueError('grounded_entry_guard_ignored')
        if (review['protection_status'] in ('blocks', 'does_not_block')
                and not entry_guards.intersection(review['protection_evidence'])):
            raise ValueError('grounded_entry_guard_citation')
    if (review['risk_status']=='met' and review['protection_status']=='not_applicable'
            and rules.get('causal_relations',{}).get('conditional_evaluations')):
        raise ValueError('grounded_authority_applied_guard')
    if rules['blocking_proofs']:
        expanding=(bool(candidate.get('deferred_evidence_ids')) and review['verdict']=='insufficient'
                   and any(r['kind']=='candidate_context' for r in review['missing']))
        if not expanding and (review['protection_status']!='blocks' or review['verdict']!='refuted'
                or not any(p['evidence_ids'][-1] in review['protection_evidence'] for p in rules['blocking_proofs'])):
            raise ValueError('grounded_protection_contradiction')
    if review['verdict'] == 'refuted' and candidate.get('deferred_evidence_ids'):
        raise ValueError('grounded_context_required')
    scope = (bound['protection_scope'] if review['protection_status'] in ('blocks', 'does_not_block')
             else bound['assessment_scope'])
    if not set(review['protection_evidence']) <= set(scope):
        raise ValueError('grounded_protection_scope')
    if (review['protection_status'] == 'blocks'
            and not set(review['protection_evidence']) <= set(bound['blocking_protection_scope'])):
        raise ValueError('grounded_protection_path')
    if (review['protection_status'] == 'blocks' and any(
            not set(review['protection_evidence']).intersection(scope)
            for scope in bound['operation_protection_scopes'].values())):
        # A refutation covers the candidate, including operations omitted from
        # risk_evidence. Distinct compatible witnesses may cover distinct sites.
        raise ValueError('grounded_protection_path')
    excluded = set(rules.get('causal_relations', {}).get('nonblocking_ids', [])) | set(rules.get('nonblocking_protection_ids', []))
    if (excluded and review['protection_status'] == 'blocks'
            and not set(review['protection_evidence']) - excluded):
        raise ValueError('grounded_causal_protection_contradiction')
    if review['risk_status'] == 'not_met':
        # IDs are permission, not proof; schema and parser share these checks.
        if not set(rules['counterevidence_ids']).intersection(review['risk_evidence']):
            raise ValueError('grounded_counterevidence_required')

    from contract_evidence.evidence.protocol.evidence_grounded import state_gap_dependencies
    dependencies = state_gap_dependencies(packet, candidate)
    if dependencies is not None and any(r['kind'] == 'state_binding' and r['evidence_id'] not in dependencies
                                        for r in review.get('missing', [])):
        raise ValueError('grounded_state_gap_dependency')
    if rules.get('arithmetic_execution_witnesses'):
        witnessed={row['operation_id'] for row in rules['arithmetic_execution_witnesses']}
        if (review['risk_status']!='met' or review['verdict']!='supported'
                or review['protection_status'] not in ('does_not_block','not_applicable')
                or review.get('missing') or not witnessed.intersection(review['risk_evidence'])
                or not witnessed.intersection(review['evidence'])):
            raise ValueError('grounded_arithmetic_execution_witness')
