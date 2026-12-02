"""Bounded current-invocation funding counterevidence, never entitlement.

The compiler/source certificate establishes a sole stateless payable entry.
Each invocation receives v and can send only v. Failure sends zero or reverts;
callbacks into the same entry preserve this bound inductively. Thus the exit
cannot reduce a pre-entry native balance. No business or asset claim follows.
"""
from contract_evidence.verification.effects.evidence_payout import _payout


def current_call_value_counterevidence(packet, candidate):
    """Return all reported exits only when the entire narrow proof is present."""
    if (candidate.get('category') != 'SWC-105' or candidate.get('alignment') != 'aligned'
            or candidate.get('deferred_evidence_ids') or packet.get('compiler', {}).get('status') != 'known'):
        return []
    coverage = packet.get('coverage', {})
    if (coverage.get('selected_function_count') != 1 or coverage.get('total_function_count') != 1
            or coverage.get('omitted_context_function_count') != 0
            or coverage.get('omitted_context_operation_count') != 0):
        return []
    all_facts = packet.get('evidence', [])
    by_id = {f['id']: f for f in all_facts}
    own = candidate.get('evidence_ids', [])
    if len(by_id) != len(all_facts) or any(key not in by_id for key in own):
        return []
    facts = [by_id[key] for key in own]
    entries = [f for f in facts if f.get('kind') == 'function']
    if len(entries) != 1:
        return []
    entry = entries[0]
    if (entry.get('current_call_value_shape') != 'single_entry_exact_forward'
            or entry.get('function_kind') != 'function' or entry.get('visibility') not in ('public', 'external')
            or any(f.get('kind') in ('missing_fact', 'state_relation', 'control_transfer', 'library_summary') for f in facts)):
        return []
    operations = [f for f in facts if f.get('kind') == 'operation']
    if (candidate.get('operation_inventory') != [dict(function_id=entry['id'], indexed_operation_count=len(operations))]
            or any(f.get('function_id') != entry['id'] or f.get('indexing_mode') != 'ast'
                   or f.get('control_path') != [] for f in operations)):
        return []
    exits = [f for f in operations if f.get('operation') == 'external_call']
    if len(exits) != 1:
        return []
    exit = exits[0]
    expression = exit.get('expression', {})
    payout = _payout(expression)
    if not payout or payout[1] != dict(kind='builtin', role='message_value'):
        return []
    receiver, amount = payout
    types = {row['id']: row for row in packet.get('symbol_types', [])}
    if (receiver.get('kind') != 'symbol' or receiver.get('role') != 'parameter'
            or types.get(receiver.get('id'), {}).get('type_family') != 'address'
            or types.get(receiver.get('id'), {}).get('type_basis') != 'compiler_ast'
            or expression.get('callee') != dict(kind='call_options',
                callee=dict(kind='member', base=receiver, role='call'),
                options=[dict(role='call_value', operand=amount)])
            or expression.get('arguments') != [dict(kind='literal', literal_kind='string_literal')]):
        return []
    relations = [f for f in facts if f.get('kind') == 'call_relation']
    if len(relations) != 1:
        return []
    relation = relations[0]
    if (relation.get('function_id') != entry['id'] or relation.get('order') != exit.get('order')
            or relation.get('binding_basis') != 'compiler_ast' or relation.get('resolution') != 'external_boundary'
            or relation.get('control_path') != [] or relation.get('target_function_ids') != []
            or relation.get('external_boundary', {}).get('operation') != 'call'
            or relation.get('external_boundary', {}).get('execution_context') != 'callee_context'):
        return []
    others = [f for f in operations if f['id'] != exit['id']]
    guards = [f for f in facts if f.get('kind') == 'guard']
    if others:
        result = exit.get('result_binding', {})
        symbols = result.get('symbol_ids', [])
        if (len(others) != 2 or len(symbols) != 1 or result.get('status') != 'assigned'
                or result.get('slots') != [dict(index=0, symbol_id=symbols[0])] or len(guards) != 1):
            return []
        symbol = symbols[0]
        writes = [f for f in others if f.get('operation') == 'write']
        checks = [f for f in others if f.get('operation') == 'call']
        if len(writes) != 1 or len(checks) != 1:
            return []
        lhs = dict(kind='tuple', operands=[dict(kind='symbol', id=symbol, role='local'), dict(kind='omitted')])
        check = checks[0].get('expression', {})
        args = check.get('arguments', [])
        guard = guards[0]
        if (writes[0].get('expression') != dict(kind='assignment', operator='=', operands=[lhs, expression])
                or check.get('kind') != 'call' or check.get('callee') != dict(kind='builtin', role='require')
                or len(args) not in (1, 2) or args[0].get('kind') != 'symbol' or args[0].get('id') != symbol
                or len(args) == 2 and args[1] != dict(kind='literal', literal_kind='string_literal')
                or guard.get('function_id') != entry['id'] or guard.get('order') != checks[0].get('order')
                or guard.get('guard_kind') != 'require' or guard.get('rollback_check') != 'compiler_builtin'
                or guard.get('control_path') != [] or guard.get('condition') != args[0]):
            return []
    elif guards:
        return []
    reports = [f for f in facts if f.get('kind') == 'report']
    if (not reports or any(f.get('category') != 'SWC-105' or f.get('alignment') != 'aligned'
            or f.get('operation_ids') != [exit['id']] for f in reports)):
        return []
    return [exit['id']]
