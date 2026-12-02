"""Exact native-randomness dependencies, not feasibility or exploit proofs.

Only join already retained compiler expressions. A source-dependent comparison
and a syntactically controlled payout do not establish reachable execution,
attacker knowledge, profit, absence of protection, or a vulnerability verdict.
"""
import copy

from contract_evidence.common.trees import walk_dicts as _walk
from contract_evidence.evidence.protocol.evidence_reasoning import _facts, _unknown_expression
from contract_evidence.evidence.model.evidence_packet import _Projection


def _pure(value):
    if not isinstance(value, dict):
        return False
    kind = value.get('kind')
    if kind in ('literal', 'symbol', 'builtin'):
        return True
    if kind == 'member' and 'member_id' in value:
        return _pure(value.get('base'))
    if kind == 'index':
        return _pure(value.get('base')) and _pure(value.get('index'))
    if kind == 'binary' and len(value.get('operands', [])) == 2:
        return all(_pure(x) for x in value['operands'])
    if kind == 'type_conversion' and len(value.get('arguments', [])) == 1:
        return value.get('callee', {}).get('kind') == 'builtin' and _pure(value['arguments'][0])
    return False


def _native_hash(value):
    return (value.get('kind') == 'call'
        and value.get('callee') == dict(kind='builtin', role='blockhash')
        and len(value.get('arguments', [])) == 1 and _pure(value['arguments'][0]))


def _draw_source(value):
    """No arbitrary algebra: reject cancellation, masking and nested effects."""
    if _native_hash(value):
        return value
    if (value.get('kind') == 'type_conversion'
            and value.get('callee', {}).get('role') == 'unsigned_integer'
            and len(value.get('arguments', [])) == 1):
        return _draw_source(value['arguments'][0])
    operands = value.get('operands', [])
    if (value.get('kind') == 'binary' and value.get('operator') == '%' and len(operands) == 2
            and operands[1].get('kind') == 'literal'
            and type(operands[1].get('value')) is int and operands[1]['value'] > 1):
        return _draw_source(operands[0])
    return None


def _native_payout(facts, operation):
    expr = operation.get('expression', {})
    callee, args = expr.get('callee', {}), expr.get('arguments', [])
    if (operation.get('operation') != 'external_call' or expr.get('kind') != 'call'
            or callee.get('kind') != 'member' or callee.get('role') not in ('send', 'transfer')
            or len(args) != 1 or not _pure(callee.get('base')) or not _pure(args[0])
            or args[0].get('kind') == 'literal' and args[0].get('value') == 0):
        return None
    channels = [f for f in facts.values() if f.get('kind') == 'call_relation'
        and (f.get('function_id'), f.get('order')) == (operation['function_id'], operation['order'])]
    if len(channels) != 1:
        return None
    channel = channels[0]
    if (channel.get('binding_basis') != 'compiler_ast' or channel.get('resolution') != 'external_boundary'
            or channel.get('control_path') != operation.get('control_path')
            or channel.get('external_boundary', {}).get('operation') != callee['role']):
        return None
    return channel['id'], callee['base'], args[0]


def _state_path(value):
    if not _pure(value):
        return False
    while value.get('kind') in ('member', 'index'):
        value = value['base']
    return value.get('kind') == 'symbol' and value.get('role') == 'state'


def _source_binding(facts, reported, source, call, write):
    function = write['function_id']
    if any(facts[oid].get('indexing_mode') != 'ast' or facts[oid].get('function_id') != function
           for oid in reported):
        return None
    source_ids = [oid for oid in reported if facts[oid].get('order') == call['order']
                  and facts[oid].get('expression') in (source, source['callee'])]
    if source_ids and all(facts[oid].get('expression') in list(_walk(source)) for oid in reported):
        return dict(source_binding='reported_native_hash', reported_source_ids=sorted(source_ids))
    return None


def randomness_relations(packet, candidate):
    if (candidate.get('category') != 'SWC-120' or candidate.get('deferred_evidence_ids')
            or candidate.get('alignment') not in ('aligned', 'ambiguous')):
        return []
    facts = {f['id']: f for f in _facts(packet, candidate)}
    reports = [f for f in facts.values() if f.get('kind') == 'report']
    if not reports or any(f.get('alignment') not in ('aligned', 'ambiguous') or f.get('category') != 'SWC-120'
            or not f.get('operation_ids') or not set(f['operation_ids']) <= facts.keys() for f in reports):
        return []
    reported = {oid for report in reports for oid in report['operation_ids']}
    types = {s['id']: s for s in packet.get('symbol_types', [])}
    if (len(types) != len(packet.get('symbol_types', []))
            or any('status' in row or 'types' in row for row in types.values())):
        return []
    result = []
    for write in facts.values():
        expr = write.get('expression', {})
        pair = expr.get('operands', [])
        if (write.get('kind') != 'operation' or write.get('indexing_mode') != 'ast'
                or expr.get('kind') != 'assignment' or expr.get('operator') != '=' or len(pair) != 2
                or pair[0].get('kind') != 'symbol' or pair[0].get('role') not in ('local', 'referenced_symbol')):
            continue
        symbol = pair[0]['id']
        typ = types.get(symbol, {})
        source = _draw_source(pair[1])
        if (source is None or typ.get('type_basis') != 'compiler_ast'
                or typ.get('type_family') not in ('unsigned_integer', 'bytes')):
            continue
        function = write.get('function_id')
        local = [f for f in facts.values() if f.get('function_id') == function]
        operations = [f for f in local if f.get('kind') == 'operation']
        if ([r.get('indexed_operation_count') for r in candidate.get('operation_inventory', [])
             if r.get('function_id') == function] != [len(operations)]
                or any(o.get('indexing_mode') != 'ast' or type(o.get('order')) is not int
                       or _unknown_expression(o.get('expression')) for o in operations)
                or any(f.get('kind') == 'missing_fact' for f in facts.values())):
            continue
        calls = [o for o in operations if o.get('expression') == source]
        if len(calls) != 1:
            continue
        call = calls[0]
        if call['order'] < write['order']:
            continue
        source_binding = _source_binding(facts, reported, source, call, write)
        if source_binding is None:
            continue
        for guard in local:
            cond = guard.get('condition', {})
            operands = cond.get('operands', [])
            if (guard.get('kind') != 'guard' or guard.get('guard_kind') != 'if'
                    or cond.get('kind') != 'binary' or cond.get('operator') != '==' or len(operands) != 2
                    or type(guard.get('order')) is not int or write['order'] >= guard['order']
                    or write.get('control_path') != guard.get('control_path')):
                continue
            left, right = operands
            if left.get('kind') == 'symbol' and left.get('id') == symbol:
                guess = right
            elif right.get('kind') == 'symbol' and right.get('id') == symbol:
                guess = left
            else:
                continue
            parameter = guess.get('kind') == 'symbol' and guess.get('role') == 'parameter'
            if not parameter and not _state_path(guess):
                continue
            if parameter and any(o['order'] < guard['order'] and guess['id'] in
                   _Projection.written_symbols(o.get('expression', {})) for o in operations):
                continue
            if any(write['order'] < o['order'] < guard['order']
                   and symbol in _Projection.written_symbols(o.get('expression', {})) for o in operations):
                continue
            for payout in operations:
                branch = [p['branch'] for p in payout.get('control_path', []) if p.get('guard_id') == guard['id']]
                native = _native_payout(facts, payout)
                if len(branch) != 1 or branch[0] not in ('true_branch', 'false_branch') or native is None:
                    continue
                channel, receiver, amount = native
                trace = dict(rule='native_hash_local_comparison_payout', scope='conditional_dependency_only',
                    function_id=function, source_operation_id=call['id'], **source_binding,
                    assignment_id=write['id'], local_symbol_id=symbol, comparison_expression=copy.deepcopy(guess),
                    guard_id=guard['id'], branch=branch[0], payout_operation_id=payout['id'],
                    payout_boundary_id=channel, receiver=copy.deepcopy(receiver), amount=copy.deepcopy(amount),
                    extractor_scope=dict(established='typed_value_and_branch_dependency',
                        not_assessed=['reachability', 'attacker_control', 'economic_effect', 'protection']),
                    model_assessment=dict(basis='supplied_facts_and_category_trigger',
                        scope_note='Extractor limits do not determine model assessments or imply missing evidence.',
                        tasks=[
                            dict(property='reachability',
                                check='Evaluate entry guards, modifiers and the actual payout branch.'),
                            dict(property='attacker_control',
                                check='Apply the category trigger and assess comparison value control and timing.'),
                            dict(property='economic_effect',
                                check='Assess payout, required payments and state effects; dependency alone does not establish profit or loss.'),
                            dict(property='protection',
                                check='Evaluate applicable restrictions and safeguards under that trigger.')]))
                if parameter:
                    trace['guess_parameter_id'] = guess['id']
                result.append(trace)
    return result
