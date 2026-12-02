"""Replay a bounded private-return failure trace over candidate-owned facts.

The compiler producer certifies complete syntax and the closed caller inventory.
This layer independently checks the projected identities, Boolean flow, branch
effects and modifier continuations before granting a local protection proof.
"""
import json
import re

from contract_evidence.evidence.protocol.evidence_reasoning import _facts

HELPER = 'assigned_bool_events_terminal_return'
CALLER = 'pure_checks_final_if'
MODIFIER = 'pure_checks_single_placeholder'


def validate_trace(operation, facts):
    """Validate typed structural observations, not the semantic conclusion."""
    trace = operation.get('failure_path')
    if not isinstance(trace, dict):
        raise ValueError('Invalid failure continuation trace')
    def ids(values, kind, function=None):
        return (isinstance(values, list) and len(values) == len(set(values))
                and all(isinstance(k, str) and facts.get(k, {}).get('kind') == kind
                        and (function is None or facts[k].get('function_id') == function) for k in values))
    required = {'backend', 'scope', 'helper_shape', 'result_symbol_id', 'return_id', 'helper_guard_id',
                'event_operation_ids', 'helper_operation_ids', 'caller_reference_count', 'callers'}
    if (set(trace) != required or operation.get('operation') != 'external_call'
            or trace['backend'] != 'compiler_ast' or trace['scope'] != 'private_return_failure'
            or trace['helper_shape'] != HELPER or not isinstance(trace['result_symbol_id'], str)
            or not re.fullmatch(r'V\d+', trace['result_symbol_id'])
            or not ids(trace['helper_operation_ids'], 'operation', operation.get('function_id'))
            or not ids(trace['event_operation_ids'], 'operation', operation.get('function_id'))
            or operation['id'] not in trace['helper_operation_ids']
            or not set(trace['event_operation_ids']) < set(trace['helper_operation_ids'])
            or facts.get(trace['return_id'], {}).get('kind') != 'control_transfer'
            or facts.get(trace['helper_guard_id'], {}).get('guard_kind') != 'if'
            or type(trace['caller_reference_count']) is not int or not isinstance(trace['callers'], list)
            or not 0 < trace['caller_reference_count'] == len(trace['callers']) <= 32):
        raise ValueError('Invalid failure continuation trace')
    seen = set()
    for row in trace['callers']:
        if (not isinstance(row, dict) or set(row) != {'function_id', 'operation_id', 'call_relation_id',
                'guard_id', 'caller_shape', 'success_effect_ids', 'modifiers', 'operation_ids'}
                or row['caller_shape'] != CALLER or facts.get(row['function_id'], {}).get('kind') != 'function'
                or not ids(row['operation_ids'], 'operation', row['function_id'])
                or not ids(row['success_effect_ids'], 'operation', row['function_id'])
                or not row['success_effect_ids'] or not set(row['success_effect_ids']) < set(row['operation_ids'])
                or row['operation_id'] not in row['operation_ids']
                or facts.get(row['call_relation_id'], {}).get('kind') != 'call_relation'
                or facts.get(row['guard_id'], {}).get('guard_kind') != 'if'
                or not isinstance(row['modifiers'], list) or row['call_relation_id'] in seen):
            raise ValueError('Invalid failure continuation caller')
        seen.add(row['call_relation_id'])
        for modifier in row['modifiers']:
            if (not isinstance(modifier, dict) or set(modifier) != {'guard_id', 'function_id', 'modifier_shape', 'operation_ids'}
                    or modifier['modifier_shape'] != MODIFIER
                    or facts.get(modifier['guard_id'], {}).get('guard_kind') != 'modifier_application'
                    or facts.get(modifier['function_id'], {}).get('function_kind') != 'modifier'
                    or not ids(modifier['operation_ids'], 'operation', modifier['function_id'])):
                raise ValueError('Invalid failure continuation modifier')


def _pure(expression):
    if not isinstance(expression, dict):return False
    kind = expression.get('kind')
    if kind in ('symbol', 'literal', 'builtin'):return True
    if kind == 'member':return _pure(expression.get('base'))
    if kind == 'index':return _pure(expression.get('base')) and _pure(expression.get('index'))
    if kind in ('binary', 'tuple'):
        return bool(expression.get('operands')) and all(_pure(x) for x in expression['operands'])
    if kind == 'unary' and expression.get('operator') in ('!', '~', '+', '-'):
        return _pure(expression.get('operand'))
    if kind == 'type_conversion' and expression.get('callee', {}).get('kind') == 'builtin':
        return all(_pure(x) for x in expression.get('arguments', []))
    return False


def _prefix(expression):
    return (_pure(expression) or expression.get('kind') == 'call'
            and expression.get('callee') in (dict(kind='builtin', role='require'), dict(kind='builtin', role='assert'))
            and bool(expression.get('arguments')) and all(_pure(a) for a in expression['arguments']))


def _inventory(facts, candidate, fid, ids):
    actual = {f['id'] for f in facts.values() if f.get('kind') == 'operation' and f.get('function_id') == fid}
    return (actual == set(ids) and all(facts[k].get('indexing_mode') == 'ast' for k in actual)
            and [r['indexed_operation_count'] for r in candidate.get('operation_inventory', [])
                 if r['function_id'] == fid] == [len(actual)])


def _same_symbol(expression, symbol):
    return expression.get('kind') == 'symbol' and expression.get('id') == symbol


def _replay(packet, candidate, facts, operation):
    from contract_evidence.verification.core.evidence_grounding import _invoked_success_operation
    trace = operation.get('failure_path')
    try:validate_trace(operation, facts)
    except (ValueError, TypeError, KeyError):return None
    helper = facts.get(operation.get('function_id'), {})
    fid = helper.get('id');symbol = trace['result_symbol_id']
    returned = facts[trace['return_id']];guard = facts[trace['helper_guard_id']]
    types = {r['id']:r for r in packet.get('symbol_types', [])}
    binding = operation.get('result_binding', {})
    if (helper.get('visibility') != 'private' or helper.get('function_kind') != 'function'
            or operation.get('indexing_mode') != 'ast' or operation.get('control_path') != []
            or _invoked_success_operation(operation.get('expression', {})) != 'send'
            or binding.get('status') != 'assigned' or binding.get('symbol_ids') != [symbol]
            or binding.get('slots') != [dict(index=0, symbol_id=symbol)]
            or types.get(symbol, {}).get('type_family') != 'boolean' or types[symbol].get('type_basis') != 'compiler_ast'
            or not _inventory(facts, candidate, fid, trace['helper_operation_ids'])
            or returned.get('function_id') != fid or returned.get('effect') != 'function_return'
            or returned.get('control_path') != [] or not _same_symbol(returned.get('expression', {}), symbol)
            or guard.get('function_id') != fid or guard.get('control_path') != []
            or not _same_symbol(guard.get('condition', {}), symbol)
            or not operation['order'] < guard.get('order', -1) < returned.get('order', -1)):
        return None
    channels = [f for f in facts.values() if f.get('kind') == 'call_relation'
                and (f.get('function_id'), f.get('order')) == (fid, operation['order'])
                and f.get('binding_basis') == 'compiler_ast' and f.get('resolution') == 'external_boundary'
                and f.get('external_boundary', {}).get('operation') == 'send'
                and f.get('external_boundary', {}).get('failure_reporting') == 'success_flag']
    if len(channels) != 1:return None
    assignments = set(trace['helper_operation_ids']) - {operation['id'], *trace['event_operation_ids']}
    if len(assignments) != 1:return None
    assignment = facts[next(iter(assignments))];expr = assignment.get('expression', {})
    operands = expr.get('operands', [])
    if (expr.get('kind') != 'assignment' or expr.get('operator') != '=' or len(operands) != 2
            or not _same_symbol(operands[0], symbol) or operands[0].get('role') != 'local'
            or operands[1] != operation['expression'] or assignment.get('control_path') != []
            or assignment['order'] >= operation['order']):return None
    for oid in trace['event_operation_ids']:
        event = facts[oid];expression = event.get('expression', {})
        if (event.get('event_binding') != 'compiler_event' or expression.get('kind') != 'call'
                or not all(_pure(a) for a in expression.get('arguments', []))
                or event.get('control_path') not in ([dict(guard_id=guard['id'], branch='true_branch')],
                                                     [dict(guard_id=guard['id'], branch='false_branch')])
                or not guard['order'] < event.get('order', -1) < returned['order']):return None
    local = [f for f in facts.values() if f.get('function_id') == fid]
    if ({f['id'] for f in local if f['kind'] == 'guard'} != {guard['id']}
            or {f['id'] for f in local if f['kind'] == 'control_transfer'} != {returned['id']}
            or {f['id'] for f in local if f['kind'] == 'call_relation'} != {channels[0]['id']}):return None
    actual_callers = {f['id'] for f in facts.values() if f.get('kind') == 'call_relation'
                      and fid in f.get('target_function_ids', [])}
    if actual_callers != {row['call_relation_id'] for row in trace['callers']}:return None
    witnesses = [fid, operation['id'], guard['id']]
    for row in trace['callers']:
        caller = facts[row['function_id']];cid = caller['id']
        call = facts[row['operation_id']];edge = facts[row['call_relation_id']];check = facts[row['guard_id']]
        alternatives = edge.get('alternatives', [])
        if (caller.get('function_kind') != 'function' or caller.get('visibility') not in ('public', 'external')
                or not _inventory(facts, candidate, cid, row['operation_ids'])
                or call.get('function_id') != cid or call.get('operation') != 'call'
                or call.get('control_path') != [] or call.get('expression', {}).get('kind') != 'call'
                or check.get('function_id') != cid or check.get('control_path') != []
                or check.get('condition') != call['expression'] or edge['id'] not in check.get('condition_dependency_ids', [])
                or edge.get('binding_basis') != 'compiler_ast' or edge.get('resolution') != 'resolved'
                or (edge.get('function_id'), edge.get('order'), edge.get('control_path')) != (cid, call['order'], [])
                or edge.get('target_function_ids') != [fid] or len(alternatives) != 1):return None
        alternative = alternatives[0];bindings = alternative.get('argument_bindings', [])
        canonical = lambda x:json.dumps(x, sort_keys=True)
        if (alternative.get('target_function_id') != fid or alternative.get('binding_status') != 'bound_syntax'
                or alternative.get('return_ids') != [returned['id']]
                or not bindings or len({r.get('parameter', {}).get('id') for r in bindings}) != len(bindings)
                or not all(_pure(r.get('argument')) for r in bindings)
                or sorted(canonical(r['argument']) for r in bindings) !=
                   sorted(canonical(a) for a in call['expression'].get('arguments', []))):return None
        success = [dict(guard_id=check['id'], branch='true_branch')]
        success_expressions = [facts[k].get('expression') for k in row['success_effect_ids']]
        for oid in row['operation_ids']:
            if oid == call['id']:continue
            op = facts[oid]
            if oid in row['success_effect_ids'] or op.get('expression') in success_expressions:
                if op.get('control_path') != success:return None
            elif not (op.get('control_path') == [] and op['order'] < check['order'] and _prefix(op.get('expression', {}))):
                return None
        local = [f for f in facts.values() if f.get('function_id') == cid]
        if any(f['kind'] == 'control_transfer' or f['kind'] == 'call_relation' and f['id'] != edge['id'] for f in local):return None
        applications = sorted([f for f in local if f.get('guard_kind') == 'modifier_application'],
                              key=lambda f:f.get('application_order', -1))
        if [f['id'] for f in applications] != [m['guard_id'] for m in row['modifiers']]:return None
        for index, modifier in enumerate(row['modifiers']):
            application = facts[modifier['guard_id']];target = modifier['function_id']
            alternatives = application.get('alternatives', [])
            if (application.get('binding_basis') != 'compiler_ast' or application.get('resolution') != 'resolved'
                    or len(alternatives) != 1 or not _inventory(facts, candidate, target, modifier['operation_ids'])):return None
            alt = alternatives[0];places = alt.get('placeholders', [])
            if (alt.get('binding_status') != 'bound_syntax' or alt.get('target_function_id') != target
                    or alt.get('placeholder_count') != 1 or len(places) != 1 or places[0].get('control_path') != []):return None
            if index+1 < len(applications):
                if application.get('continuation_guard_id') != applications[index+1]['id']:return None
            elif application.get('continuation_function_id') != cid:return None
            segments = alt.get('segments', [])
            if ([s.get('phase') for s in segments] != ['before_placeholder', 'after_placeholder']
                    or segments[1].get('operation_ids') != []
                    or set(segments[0].get('operation_ids', [])) != set(modifier['operation_ids'])):return None
            for f in facts.values():
                if f.get('function_id') != target:continue
                if f['kind'] in ('control_transfer', 'call_relation'):return None
                if f['kind'] == 'operation' and (not _prefix(f.get('expression', {})) or f.get('control_path') != []
                                               or f['order'] >= places[0]['order']):return None
                if f['kind'] == 'guard' and (f.get('guard_kind') not in ('require', 'assert')
                                           or f.get('control_path') != [] or not _pure(f.get('condition', {}))):return None
            witnesses.append(application['id'])
        for f in local:
            if f['kind'] == 'guard' and f['id'] != check['id'] and f not in applications:
                if f.get('guard_kind') not in ('require', 'assert') or f.get('control_path') != [] or not _pure(f.get('condition', {})):return None
        witnesses.extend([cid, call['id'], edge['id'], check['id']])
    return dict(rule='private_failure_return_skips_effects', operation_id=operation['id'],
        evidence_ids=list(dict.fromkeys([*witnesses, returned['id']])),
        condition='The exact native send returns false into a local Boolean. The unchanged Boolean is returned '
                  'on the complete helper body; only compiler-bound logs occur on its false branch. Every '
                  'private-helper reference is an exact supplied caller invocation, and those caller entries '
                  'have no in-unit references or escapes. Each false result skips '
                  'all caller success effects, with complete single-placeholder modifiers and empty suffixes. '
                  'This is local failure handling, not reentrancy, authorization or whole-contract safety.')


def private_failure_proofs(packet, candidate):
    if candidate.get('category') != 'SWC-104' or candidate.get('deferred_evidence_ids'):return []
    facts = {f['id']:f for f in _facts(packet, candidate)}
    reports = [f for f in facts.values() if f['kind'] == 'report']
    operations = sorted({oid for r in reports for oid in r.get('operation_ids', [])})
    if (not reports or not operations or any(not r.get('operation_ids') or
            not set(r['operation_ids']) <= set(r.get('direct_operation_ids', [])) for r in reports)):return []
    proofs = []
    for oid in operations:
        if 'failure_path' not in facts.get(oid, {}):return []
        try:proof = _replay(packet, candidate, facts, facts[oid])
        except (ValueError, TypeError, KeyError, IndexError):return []
        if proof is None:return []
        proofs.append(proof)
    return proofs
