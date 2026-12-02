"""Require assessment of a source-bound callback mutex, without proving safety.

Only the simple require(!state); state=true; _; state=false shape is recognized.
Its presence says neither that every callback entry is protected nor that the
state remains locked through foreign/internal calls. Those remain assessments.
"""
from contract_evidence.evidence.protocol.evidence_reasoning import _facts
from contract_evidence.evidence.model.evidence_packet import _Projection


def _boolean_write(operation, symbol, value):
    expression = operation.get('expression', {})
    operands = expression.get('operands', [])
    return (operation.get('operation') == 'state_write'
            and expression.get('kind') == 'assignment' and expression.get('operator') == '='
            and len(operands) == 2 and operands[0] == symbol
            and operands[1].get('kind') == 'literal'
            and operands[1].get('literal_kind') == 'boolean'
            and operands[1].get('value') is value)


def _mutex(facts, types, application, candidate):
    """Return actual witnesses only for one unconditional, fully supplied shape."""
    alternatives = application.get('alternatives', [])
    if (application.get('resolution') not in ('resolved', 'lexical_candidate')
            or application.get('binding_basis') not in ('compiler_ast', 'lexical_declaration')
            or application.get('control_path') != [] or len(alternatives) != 1
            or application.get('continuation_function_id') != application.get('function_id')
            or application.get('continuation_guard_id')):
        return None
    alternative = alternatives[0]
    target = alternative.get('target_function_id')
    placeholders = alternative.get('placeholders', [])
    segments = alternative.get('segments', [])
    if (facts.get(target, {}).get('function_kind') != 'modifier'
            or alternative.get('binding_status') != 'bound_syntax'
            or alternative.get('placeholder_count') != 1 or len(placeholders) != 1
            or placeholders[0].get('control_path') != []
            or len(segments) != 2
            or [s.get('phase') for s in segments] != ['before_placeholder', 'after_placeholder']):
        return None
    before, after = segments
    prefix, suffix = before.get('operation_ids', []), after.get('operation_ids', [])
    if len(prefix) != 2 or len(suffix) != 1 or len(set(prefix + suffix)) != 3:
        return None
    check, acquire, release = [facts.get(key, {}) for key in prefix + suffix]
    local = [f for f in facts.values() if f.get('function_id') == target]
    operations = [f for f in local if f.get('kind') == 'operation']
    guards = [f for f in local if f.get('kind') == 'guard']
    # Segments cannot hide an extra operation, optional branch or early transfer.
    if (set(prefix + suffix) != {f['id'] for f in operations}
            or [r['indexed_operation_count'] for r in candidate.get('operation_inventory', [])
                if r.get('function_id') == target] != [3]
            or any(f.get('kind') == 'control_transfer' for f in local)
            or len(guards) != 1 or guards[0].get('guard_kind') != 'require'
            or any(f.get('function_id') != target or f.get('control_path') != []
                   for f in (check, acquire, release, guards[0]))):
        return None
    guard = guards[0]
    order = placeholders[0].get('order')
    orders = [f.get('order') for f in (check, acquire, release)]
    boundaries = [s.get(key) for s in segments for key in ('start_order', 'end_order')]
    if (any(type(n) is not int for n in [order, *orders, *boundaries])
            or not before['start_order'] <= orders[0] < orders[1] < order <= before['end_order']
            or not order < after['start_order'] <= orders[2] < after['end_order']
            or guard.get('order') != orders[0]):
        return None
    condition = guard.get('condition', {})
    symbol = condition.get('operand', {})
    if (condition.get('kind') != 'unary' or condition.get('operator') != '!'
            or symbol.get('kind') != 'symbol' or symbol.get('role') != 'state'
            or types.get(symbol.get('id'), {}).get('type_family') != 'boolean'
            or types[symbol['id']].get('type_basis') not in ('compiler_ast', 'lexical_declaration')
            or not _boolean_write(acquire, symbol, True)
            or not _boolean_write(release, symbol, False)):
        return None
    expression = check.get('expression', {})
    arguments = expression.get('arguments', [])
    if (expression.get('kind') != 'call'
            or expression.get('callee') != dict(kind='builtin', role='require')
            or arguments[:1] != [condition]
            or any(arg.get('kind') != 'literal' for arg in arguments[1:])):
        return None
    return symbol['id'], [guard['id'], check['id'], acquire['id'], release['id']]


def callback_guard_constraints(packet, candidate):
    result = dict(protection_obligations=[], required_context=False)
    if candidate.get('category') != 'SWC-107':
        return result
    facts = {f['id']: f for f in _facts(packet, candidate)}
    types = {t['id']: t for t in packet.get('symbol_types', [])}
    reported = sorted({oid for f in facts.values() if f.get('kind') == 'report'
                       for oid in f.get('operation_ids', [])})
    for oid in reported:
        operation = facts.get(oid, {})
        if operation.get('kind') != 'operation' or operation.get('operation') != 'external_call':
            continue
        for application in facts.values():
            if (application.get('kind') != 'guard'
                    or application.get('guard_kind') != 'modifier_application'
                    or application.get('function_id') != operation.get('function_id')):
                continue
            mutex = _mutex(facts, types, application, candidate)
            if not mutex:
                continue
            symbol, witnesses = mutex
            # Even a conditional local rewrite before the callback defeats this
            # narrow shape. Calls/aliases and other entry points are not proved.
            if any(f.get('kind') == 'operation' and f.get('function_id') == operation['function_id']
                   and f.get('order', -1) <= operation.get('order', -1)
                   and symbol in _Projection.written_symbols(f.get('expression')) for f in facts.values()):
                continue
            result['protection_obligations'].append(dict(rule='reported_callback_guard',
                guard_id=application['id'], evidence=[oid, application['id'], *witnesses],
                condition='Assess this actual applied modifier under the reported callback, including '
                          'the same boolean state check, acquisition, continuation and release. '
                          'Cite the applied modifier for blocks or does_not_block; do not declare it absent. '
                          'Evaluate callback-time writes, other entry points and possible bypass separately. '
                          'This observed structure is not a global protection or safety proof.'))
    result['required_context'] = bool(result['protection_obligations'] and candidate.get('deferred_evidence_ids'))
    return result
