"""Bind payout context and applicable caller checks without certifying entitlement."""
from contract_evidence.evidence.protocol.evidence_reasoning import _facts, _unknown_expression
from contract_evidence.verification.core.evidence_grounding import bindings


def _payout(expression):
    if expression.get('kind') != 'call':
        return None
    callee = expression.get('callee', {})
    args = expression.get('arguments', [])
    if callee.get('kind') == 'member' and callee.get('role') in ('send', 'transfer') and len(args) == 1:
        return callee.get('base'), args[0]
    # Modern address.call{value: amount, gas: limit}(data). Options describe
    # this exact callee, and duplicate/unknown values cannot bind an amount.
    if callee.get('kind') == 'call_options' and len(args) == 1:
        call = callee.get('callee', {})
        values = [option.get('operand') for option in callee.get('options', [])
                  if option.get('role') == 'call_value']
        receiver = call.get('base')
        if (call.get('kind') == 'member' and call.get('role') == 'call'
                and len(values) == 1
                and all(isinstance(value, dict) and value.get('kind') not in (None, 'omitted')
                        and not _unknown_expression(value) for value in (receiver, values[0]))):
            return receiver, values[0]
    # Legacy address.call.value(amount)(data), with exact typed receiver/amount.
    if callee.get('kind') == 'call' and len(callee.get('arguments', [])) == 1:
        value = callee.get('callee', {})
        call = value.get('base', {})
        if (value.get('kind') == 'member' and value.get('role') == 'call_value'
                and call.get('kind') == 'member' and call.get('role') == 'call'):
            return call.get('base'), callee['arguments'][0]
    return None


def _caller(value):
    if isinstance(value, dict):
        if value.get('kind') == 'call':
            return False
        return (value.get('kind') == 'builtin' and value.get('role') in ('message_sender', 'transaction_origin')
                or any(_caller(v) for v in value.values()))
    return isinstance(value, list) and any(_caller(v) for v in value)


def _restriction(value):
    if not isinstance(value, dict):
        return False
    if value.get('kind') == 'binary':
        if value.get('operator') in ('&&', '||'):
            return any(_restriction(v) for v in value.get('operands', []))
        if value.get('operator') in ('==', '!=', '<', '<=', '>', '>='):
            return _caller(value)
    if value.get('kind') == 'unary' and value.get('operator') == '!':
        return _restriction(value.get('operand'))
    # A caller-indexed membership/credit check; never a call-success predicate.
    return value.get('kind') == 'index' and _caller(value)


def _address_cast(value):
    return (value.get('kind') == 'type_conversion'
            and value.get('callee') == dict(kind='builtin', role='address')
            and len(value.get('arguments', [])) == 1
            and _bound_address(value['arguments'][0]))


def _bound_address(value):
    """Only direct address values and pure compiler casts, never evaluated calls."""
    return (isinstance(value, dict) and (
        value.get('kind') == 'symbol' and value.get('role') in ('state', 'parameter', 'local')
        or value.get('kind') == 'builtin' and value.get('role') in (
            'current_contract', 'message_sender', 'transaction_origin')
        or _address_cast(value)))


def _self_address(value):
    if _address_cast(value):
        return _self_address(value['arguments'][0])
    return value == dict(kind='builtin', role='current_contract')


def _native_full_balance_transfer(facts, operation):
    """Bind an exact native transfer and its self-balance read, not its success."""
    expression = operation.get('expression', {})
    payout = _payout(expression)
    if (operation.get('operation') != 'external_call' or operation.get('indexing_mode') != 'ast'
            or expression.get('callee', {}).get('role') != 'transfer' or not payout):
        return None
    receiver, amount = payout
    if (not _bound_address(receiver) or _self_address(receiver)
            or amount.get('kind') != 'member' or amount.get('role') != 'balance'
            or not _self_address(amount.get('base', {}))):
        return None
    relations = [f for f in facts.values() if f.get('kind') == 'call_relation'
                 and f.get('function_id') == operation.get('function_id')
                 and f.get('order') == operation.get('order')]
    if len(relations) != 1:
        return None
    relation = relations[0]
    boundary = relation.get('external_boundary', {})
    if (relation.get('binding_basis') != 'compiler_ast' or relation.get('resolution') != 'external_boundary'
            or relation.get('control_path') != operation.get('control_path')
            or relation.get('target_function_ids') != [] or relation.get('alternatives') != []
            or boundary.get('operation') != 'transfer' or boundary.get('failure_reporting') != 'revert_on_failure'
            or boundary.get('execution_context') != 'callee_context'
            or boundary.get('receiver_basis') not in ('builtin_address', 'explicit_address_cast',
                                                      'address_declaration', 'address_state_declaration')):
        return None
    return relation


def _preceding_balance_exit(packet, candidate, facts, operation):
    """A narrow conditional balance transition within one inventoried AST entry.

    This does not prove the external recipient cannot refill the contract,
    including by callback or by being the contract itself at runtime. It never
    supplies a blocking proof, changes a verdict or establishes entitlement.
    """
    if packet.get('compiler', {}).get('status') != 'known':
        return None
    entry = facts.get(operation.get('function_id'), {})
    local = [f for f in facts.values() if f.get('function_id') == entry.get('id')]
    operations = [f for f in local if f.get('kind') == 'operation']
    if (entry.get('function_kind') != 'function' or entry.get('visibility') not in ('public', 'external')
            or [r.get('indexed_operation_count') for r in candidate.get('operation_inventory', [])
                if r.get('function_id') == entry.get('id')] != [len(operations)]
            or any(f.get('indexing_mode') != 'ast' or type(f.get('order')) is not int
                   or _unknown_expression(f.get('expression')) for f in operations)):
        return None
    local_ids = {entry['id'], *(f['id'] for f in local)}
    if any(f.get('missing_kind') in ('unresolved_control_flow', 'expression_structure_unknown')
           and local_ids.intersection(f.get('related_ids', [])) for f in facts.values()):
        return None
    if any(f.get('kind') == 'control_transfer'
           or f.get('guard_kind') in ('while', 'for', 'modifier_application')
           or f.get('kind') == 'call_relation' and f.get('resolution') != 'external_boundary'
           for f in local):
        return None

    def path_is_bound(value):
        path = value.get('control_path')
        if not isinstance(path, list):
            return False
        seen = set()
        for index, step in enumerate(path):
            guard = facts.get(step.get('guard_id'), {})
            if (guard.get('guard_kind') != 'if' or guard.get('function_id') != entry['id']
                    or step.get('branch') not in ('true_branch', 'false_branch')
                    or guard.get('control_path') != path[:index]
                    or type(guard.get('order')) is not int or guard['order'] >= value['order']
                    or guard.get('id') in seen or _unknown_expression(guard.get('condition'))):
                return False
            seen.add(guard['id'])
        return True

    current = _native_full_balance_transfer(facts, operation)
    if not current or not path_is_bound(operation):
        return None
    for prior in sorted(operations, key=lambda f: f['order'], reverse=True):
        if (prior['order'] >= operation['order'] or prior.get('control_path') != operation['control_path']
                or not path_is_bound(prior)):
            continue
        boundary = _native_full_balance_transfer(facts, prior)
        if not boundary:
            continue
        interval = [f for f in operations if f['id'] not in (prior['id'], operation['id'])
                    and prior['order'] <= f['order'] <= operation['order']]
        # AST projection also indexes pure address casts inside the two calls.
        # Every other intervening operation stays outside this bounded rule.
        if any(not _address_cast(f.get('expression', {})) for f in interval):
            continue
        receiver, amount = _payout(prior['expression'])
        evidence = {entry['id'], prior['id'], operation['id'], boundary['id'], current['id'],
                    *(step['guard_id'] for step in operation['control_path']),
                    *(f['id'] for f in interval)}
        return dict(rule='preceding_full_native_balance_transfer', function_id=entry['id'],
            prior_operation_id=prior['id'], prior_call_relation_id=boundary['id'],
            call_relation_id=current['id'], prior_receiver=receiver, prior_amount=amount,
            prior_order=prior['order'], operation_order=operation['order'],
            control_path=operation['control_path'], evidence_ids=sorted(evidence),
            prior_failure_behavior='revert_on_failure',
            intervening_balance_effects='none_in_bound_local_operations',
            prerequisites=dict(prior_transfer_success='required_for_later_operation_to_execute',
                prior_receiver_differs_from_current_contract='not_proven',
                no_replenishment_during_prior_call_or_before_later_balance_read='not_proven'),
            balance_if_prerequisites_hold=0)
    return None


def _receiver_entry_context(candidate, facts, operation, native_id=None):
    """Bound local operations and supplied checks, not a guard inventory proof."""
    from contract_evidence.verification.core.evidence_causality import _pure
    entry = facts.get(operation.get('function_id'), {})
    local = [f for f in facts.values() if f.get('function_id') == entry.get('id')]
    operations = [f for f in local if f.get('kind') == 'operation']
    guards = [f for f in local if f.get('kind') == 'guard']
    if (entry.get('function_kind') != 'function' or entry.get('visibility') not in ('public', 'external')
            or entry.get('modifier_count', 0) != 0 or operation.get('control_path') != []
            or [r.get('indexed_operation_count') for r in candidate.get('operation_inventory', [])
                if r.get('function_id') == entry.get('id')] != [len(operations)]
            or any(f.get('indexing_mode') != 'ast' or f.get('control_path') != []
                   or type(f.get('order')) is not int or _unknown_expression(f.get('expression'))
                   for f in operations)
            or any(f.get('kind') in ('control_transfer', 'library_summary')
                   or f.get('kind') == 'call_relation' and f['id'] != native_id for f in local)):
        return None
    local_ids = {entry['id'], *(f['id'] for f in local)}
    if any(f.get('kind') == 'missing_fact' and local_ids.intersection(f.get('related_ids', []))
           for f in facts.values()):
        return None
    for guard in guards:
        if (guard.get('guard_kind') not in ('require', 'assert') or guard.get('control_path') != []
                or guard.get('rollback_check') != 'compiler_builtin'
                or not _pure(guard.get('condition', {}))
                or not any(f.get('order') == guard.get('order')
                           and f.get('expression', {}).get('callee') == dict(kind='builtin', role=guard['guard_kind'])
                           and f.get('expression', {}).get('arguments', [])[:1] == [guard['condition']]
                           for f in operations)):
            return None
    for other in operations:
        if other['id'] == operation['id'] or _address_cast(other.get('expression', {})):
            continue
        expression = other.get('expression', {})
        if (other.get('operation') != 'call' or expression.get('kind') != 'call'
                or not any(other.get('order') == guard.get('order')
                           and expression.get('callee') == dict(kind='builtin', role=guard['guard_kind'])
                           for guard in guards)
                or not all(_pure(arg) for arg in expression.get('arguments', []))):
            return None
    return entry, guards, operations


def _receiver_assignments(packet, candidate, facts, operation, receiver):
    """Connect a direct runtime assignment to a later native receiver read.

    Lifecycle unknowns still describe the whole contract. They do not change
    what an exact compiler-bound assignment does if it executes and commits.
    No actual storage value, entry accessibility or unauthorized loss follows.
    """
    if (packet.get('compiler', {}).get('status') != 'known' or candidate.get('deferred_evidence_ids')
            or receiver.get('kind') != 'symbol' or receiver.get('role') != 'state'):
        return []
    native = _native_full_balance_transfer(facts, operation)
    payout_context = _receiver_entry_context(candidate, facts, operation, native['id']) if native else None
    if not payout_context:
        return []
    states = [f for f in facts.values() if f.get('kind') == 'state_relation'
              and f.get('state_id') == receiver.get('id')]
    if len(states) != 1:
        return []
    state = states[0]
    lifecycle = state.get('state_lifecycle', {})
    if (lifecycle.get('binding_basis') != 'compiler_ast' or lifecycle.get('scope_kind') != 'single_contract'
            or set(lifecycle.get('unknown_effects', [])) & {
                'inheritance', 'storage_alias', 'inline_assembly', 'unsupported_write', 'inventory_limit'}):
        return []

    def direct_access(group, op):
        return any(row.get('function_id') == op['function_id']
                   and any(a.get('order') == op['order'] and a.get('binding_basis') == 'compiler_ast'
                           and a.get('access_basis') == 'direct_syntax'
                           and a.get('control_path') == op['control_path'] for a in row.get('accesses', []))
                   for row in state.get(group, []))

    if not direct_access('readers', operation):
        return []
    sender = dict(kind='builtin', role='message_sender')
    result = []
    for write in facts.values():
        expression = write.get('expression', {})
        if (write.get('operation') != 'state_write' or write.get('function_id') == operation['function_id']
                or expression.get('kind') != 'assignment' or expression.get('operator') != '='
                or expression.get('operands') != [receiver, sender]
                or not any(w.get('phase') == 'runtime' and w.get('expression') == expression
                           for w in lifecycle.get('writes', []))):
            continue
        setter_context = _receiver_entry_context(candidate, facts, write)
        if not setter_context or not direct_access('writers', write):
            continue
        setter, setter_guards, setter_ops = setter_context
        payout_entry, payout_guards, payout_ops = payout_context
        evidence = {state['id'], native['id'], setter['id'], payout_entry['id'],
                    *(f['id'] for f in setter_guards + payout_guards + setter_ops + payout_ops)}
        result.append(dict(rule='receiver_equals_setter_sender_after_assignment', state_id=receiver['id'],
            state_relation_id=state['id'], write_id=write['id'], setter_entry_id=setter['id'],
            operation_id=operation['id'], payout_entry_id=payout_entry['id'], call_relation_id=native['id'],
            setter_control_path=write['control_path'], payout_control_path=operation['control_path'],
            setter_guard_ids=[f['id'] for f in setter_guards], payout_guard_ids=[f['id'] for f in payout_guards],
            entry_guard_scope='supplied_facts_only', evidence_ids=sorted(evidence),
            receiver_if_prerequisites_hold=dict(expression=sender, evaluation_function_id=setter['id']),
            current_value_status=lifecycle.get('value_status'),
            lifecycle_unknown_effects=list(lifecycle.get('unknown_effects', [])),
            prerequisites=dict(setter_assignment_executes_and_entry_commits='not_proven',
                payout_entry_subsequently_reaches_receiver_read='not_proven',
                receiver_state_preserved_between_assignment_and_payout_read='not_proven',
                entry_guard_completeness='not_proven', entry_guards_funding_and_entitlement='not_evaluated')))
    return result


def payout_constraints(packet, candidate):
    result = dict(payout_context=[], protection_obligations=[])
    if candidate.get('category') != 'SWC-105':
        return result
    facts = {f['id']: f for f in _facts(packet, candidate)}
    for oid in bindings(packet, candidate)['reported_operations']:
        operation = facts[oid]
        expression = operation.get('expression', {})
        payout = _payout(expression)
        if not payout:
            continue
        if expression.get('callee', {}).get('kind') == 'call_options':
            # Lexical member spelling alone cannot distinguish an address
            # call from a contract method named call. Use the matching native
            # boundary, retaining uncertainty when dispatch is unresolved.
            relations = [f for f in facts.values() if f.get('kind') == 'call_relation'
                         and f.get('function_id') == operation['function_id']
                         and f.get('order') == operation.get('order')]
            if not relations or any(f.get('resolution') != 'external_boundary'
                    or f.get('external_boundary', {}).get('operation') != 'call' for f in relations):
                continue
        receiver, amount = payout
        result['payout_context'].append(dict(operation_id=oid, function_id=operation['function_id'],
            receiver=receiver, amount=amount,
            current_call_value_refund=(receiver == dict(kind='builtin', role='message_sender')
                                       and amount == dict(kind='builtin', role='message_value'))))
        balance_exit = _preceding_balance_exit(packet, candidate, facts, operation)
        if balance_exit:
            result['payout_context'][-1]['preceding_native_balance_exit'] = balance_exit
        assignments = _receiver_assignments(packet, candidate, facts, operation, receiver)
        if assignments:
            result['payout_context'][-1]['receiver_assignments'] = assignments
        path = operation.get('control_path')
        if not isinstance(path, list):
            continue
        for guard in facts.values():
            if (guard.get('kind') != 'guard' or guard.get('function_id') != operation['function_id']
                    or not _restriction(guard.get('condition'))):
                continue
            kind = guard.get('guard_kind')
            guard_path = guard.get('control_path')
            enclosed = kind == 'if' and any(step.get('guard_id') == guard['id'] for step in path)
            prior = (kind in ('require', 'assert') and isinstance(guard_path, list)
                     and guard.get('order', -1) < operation.get('order', -1)
                     and path[:len(guard_path)] == guard_path)
            if enclosed or prior:
                result['protection_obligations'].append(dict(rule='payout_authority_guard',
                    guard_id=guard['id'], evidence=[oid, guard['id']],
                    condition='Assess this actual caller restriction on the reported payout path, including '
                              'branch polarity and possible bypass. Cite it for blocks or does_not_block. '
                              'Call failure handling cannot replace authorization. Its presence alone '
                              'does not prove entitlement, reachability or protection.'))
    return result
