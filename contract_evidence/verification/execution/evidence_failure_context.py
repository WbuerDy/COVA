"""Replay complete terminal caller contexts before excluding failure witnesses.

Source completeness is supplied by the compiler producer. This consumer checks
the candidate-owned operation, call, branch and modifier relationships again;
it certifies completed prefixes, never a vulnerability or a protection verdict.
"""
import re

from contract_evidence.evidence.protocol.evidence_reasoning import _facts, _unknown_expression
from contract_evidence.verification.execution.evidence_failure_paths import _inventory, _pure
from contract_evidence.verification.execution.evidence_failure_scope import _if_path, _guard_operation_ids, _call_constituents


def validate_context(operation, facts):
    trace = operation.get('failure_context')
    if (not isinstance(trace, dict) or set(trace) != {
            'backend', 'scope', 'context_shape', 'scope_functions', 'caller_reference_count',
            'callers', 'modifiers', 'precondition_ids', 'argument_operation_ids'}
            or operation.get('kind') != 'operation' or operation.get('operation') != 'external_call'
            or trace.get('backend') != 'compiler_ast' or trace.get('scope') != 'terminal_failure_context'
            or trace.get('context_shape') != 'single_base_terminal_callers'):
        raise ValueError('Invalid terminal failure context')

    def ids(values, kind, function=None):
        return (isinstance(values, list) and all(isinstance(k, str) for k in values)
                and len(values) == len(set(values))
                and all(facts.get(k, {}).get('kind') == kind
                        and (function is None or facts[k].get('function_id') == function) for k in values))

    if (not isinstance(trace['scope_functions'], list) or not 1 <= len(trace['scope_functions']) <= 64
            or not isinstance(trace['callers'], list) or type(trace['caller_reference_count']) is not int
            or not 0 < trace['caller_reference_count'] == len(trace['callers']) <= 32
            or not isinstance(trace['modifiers'], list) or len(trace['modifiers']) > 64
            or not ids(trace['precondition_ids'], 'guard', operation.get('function_id'))
            or not ids(trace['argument_operation_ids'], 'operation', operation.get('function_id'))):
        raise ValueError('Invalid terminal context inventory')
    for row in trace['scope_functions']:
        if (not isinstance(row, dict) or set(row) != {'function_id', 'operation_ids'}
                or facts.get(row['function_id'], {}).get('kind') != 'function'
                or not ids(row['operation_ids'], 'operation', row['function_id'])):
            raise ValueError('Invalid terminal context function')
    if len({r['function_id'] for r in trace['scope_functions']}) != len(trace['scope_functions']):
        raise ValueError('Repeated terminal context function')
    for row in trace['callers']:
        if (not isinstance(row, dict) or set(row) != {'function_id', 'target_function_id',
                'operation_id', 'call_relation_id', 'precondition_ids', 'prefix_effect_ids',
                'target_symbol_id', 'parameter_symbol_ids'}
                or facts.get(row['function_id'], {}).get('kind') != 'function'
                or facts.get(row['target_function_id'], {}).get('kind') != 'function'
                or facts.get(row['operation_id'], {}).get('kind') != 'operation'
                or facts.get(row['operation_id'], {}).get('function_id') != row['function_id']
                or facts.get(row['call_relation_id'], {}).get('kind') != 'call_relation'
                or not isinstance(row['target_symbol_id'], str) or not re.fullmatch(r'V\d+', row['target_symbol_id'])
                or not isinstance(row['parameter_symbol_ids'], list)
                or any(not isinstance(k, str) or not re.fullmatch(r'V\d+', k) for k in row['parameter_symbol_ids'])
                or len(set(row['parameter_symbol_ids'])) != len(row['parameter_symbol_ids'])
                or not ids(row['precondition_ids'], 'guard', row['function_id'])
                or not ids(row['prefix_effect_ids'], 'operation', row['function_id'])):
            raise ValueError('Invalid terminal context caller')
    if len({r['function_id'] for r in trace['callers']}) != len(trace['callers']):
        raise ValueError('Repeated terminal context caller')
    for row in trace['modifiers']:
        if (not isinstance(row, dict) or set(row) != {'applied_function_id', 'guard_id', 'function_id', 'precondition_ids'}
                or facts.get(row['applied_function_id'], {}).get('kind') != 'function'
                or facts.get(row['function_id'], {}).get('function_kind') != 'modifier'
                or facts.get(row['guard_id'], {}).get('guard_kind') != 'modifier_application'
                or facts.get(row['guard_id'], {}).get('function_id') != row['applied_function_id']
                or not ids(row['precondition_ids'], 'guard', row['function_id'])):
            raise ValueError('Invalid terminal context modifier')
    if len({r['guard_id'] for r in trace['modifiers']}) != len(trace['modifiers']):
        raise ValueError('Repeated terminal context modifier')


def _pure_value(expression):
    if _pure(expression):
        return True
    if not isinstance(expression, dict):
        return False
    if (expression.get('kind') == 'call' and expression.get('callee') == dict(kind='builtin', role='keccak256')
            and len(expression.get('arguments', [])) == 1):
        return _pure(expression['arguments'][0])
    if expression.get('kind') == 'type_conversion' and expression.get('callee', {}).get('kind') == 'builtin':
        return all(_pure_value(a) for a in expression.get('arguments', []))
    return False


def _completed_prefix(facts, function, terminal, preconditions, effects, arguments):
    local = [f for f in facts.values() if f.get('function_id') == function]
    guards = [f for f in local if f.get('kind') == 'guard' and f.get('guard_kind') != 'modifier_application']
    if ({g['id'] for g in guards} != set(preconditions)
            or any(f.get('kind') == 'control_transfer' for f in local)
            or type(terminal.get('order')) is not int or _if_path(terminal, facts, function) is None):
        return None
    excluded = set()
    wrappers = set()
    for guard in guards:
        path = _if_path(guard, facts, function)
        if (guard.get('guard_kind') not in ('if', 'require', 'assert')
                or not _pure(guard.get('condition')) or path is None
                or type(guard.get('order')) is not int or guard['order'] >= terminal['order']
                or terminal['control_path'][:len(path)] != path
                or guard['guard_kind'] == 'if' and dict(guard_id=guard['id'], branch='true_branch') not in terminal['control_path']):
            return None
        wrapped = _guard_operation_ids(guard, facts)
        if guard['guard_kind'] in ('require', 'assert') and len(wrapped) != 1:
            return None
        excluded.update([guard['id'], *wrapped]); wrappers.update(wrapped)
    actual_operations = {f['id'] for f in local if f.get('kind') == 'operation'}
    if actual_operations != {terminal.get('id'), *effects, *arguments, *wrappers} - {None}:
        return None
    for identifier in effects:
        effect = facts[identifier]; expression = effect.get('expression', {})
        operands = expression.get('operands', [])
        path = _if_path(effect, facts, function)
        if (expression.get('kind') != 'assignment' or expression.get('operator') != '='
                or len(operands) != 2 or not all(_pure(a) for a in operands)
                or type(effect.get('order')) is not int or effect['order'] >= terminal['order']
                or path is None or terminal['control_path'][:len(path)] != path):
            return None
        excluded.add(identifier)
    for identifier in arguments:
        if identifier not in _call_constituents(terminal, facts) or not _pure_value(facts[identifier].get('expression')):
            return None
        excluded.add(identifier)
    return excluded


def _replay(packet, candidate, facts, operation):
    from contract_evidence.verification.core.evidence_grounding import _invoked_success_operation
    try:
        validate_context(operation, facts)
    except (ValueError, TypeError, KeyError):
        return None
    trace = operation['failure_context']; root = operation.get('function_id')
    scope = {row['function_id'] for row in trace['scope_functions']}
    functions = {root, *(row['function_id'] for row in trace['callers'])}
    modifiers = {row['function_id'] for row in trace['modifiers']}
    if (scope != functions | modifiers or root in {row['function_id'] for row in trace['callers']}
            or operation.get('result_binding', {}).get('status') != 'discarded'
            or operation.get('failure_check', {}).get('status') == 'all_failure_paths_revert'
            or operation.get('indexing_mode') != 'ast'
            or any(facts[f].get('function_kind') != 'function' or facts[f].get('visibility') not in ('public', 'external') for f in functions)
            or any(not _inventory(facts, candidate, r['function_id'], r['operation_ids']) for r in trace['scope_functions'])
            or any(_unknown_expression(f.get('expression', {})) for f in facts.values()
                   if f.get('kind') == 'operation' and f.get('function_id') in scope)
            or any(f.get('kind') == 'missing_fact' and (not f.get('related_ids') or scope.intersection(f['related_ids']))
                   for f in facts.values())):
        return None
    invoked = _invoked_success_operation(operation.get('expression', {}))
    channels = [f for f in facts.values() if f.get('kind') == 'call_relation'
                and f.get('function_id') == root and f.get('order') == operation.get('order')
                and f.get('control_path') == operation.get('control_path')
                and f.get('binding_basis') == 'compiler_ast' and f.get('resolution') == 'external_boundary'
                and invoked in ('call', 'send') and f.get('external_boundary', {}).get('operation') == invoked
                and f.get('external_boundary', {}).get('failure_reporting') == 'success_flag']
    if len(channels) != 1:
        return None
    excluded = _completed_prefix(facts, root, operation, trace['precondition_ids'], [], trace['argument_operation_ids'])
    if excluded is None:
        return None
    excluded.add(operation['id'])
    edges = {row['function_id']: row['target_function_id'] for row in trace['callers']}
    for caller in edges:
        visited = set(); target = caller
        while target != root:
            if target in visited or target not in edges:
                return None
            visited.add(target); target = edges[target]
    relation_ids = {r['call_relation_id'] for r in trace['callers']}
    actual_relations = {f['id'] for f in facts.values() if f.get('kind') == 'call_relation'
                        and (f.get('function_id') in scope or functions.intersection(f.get('target_function_ids', [])))}
    if actual_relations != relation_ids | {channels[0]['id']}:
        return None
    for row in trace['callers']:
        call, edge = facts[row['operation_id']], facts[row['call_relation_id']]
        alternatives = edge.get('alternatives', [])
        args = call.get('expression', {}).get('arguments', [])
        if (call.get('operation') != 'call' or call.get('expression', {}).get('kind') != 'call'
                or call.get('expression', {}).get('callee') != dict(kind='symbol',
                    id=row['target_symbol_id'], role='referenced_symbol')
                or edge.get('function_id') != row['function_id'] or edge.get('order') != call.get('order')
                or edge.get('control_path') != call.get('control_path')
                or edge.get('binding_basis') != 'compiler_ast' or edge.get('resolution') != 'resolved'
                or edge.get('target_function_ids') != [row['target_function_id']] or len(alternatives) != 1):
            return None
        alternative = alternatives[0]; bindings = alternative.get('argument_bindings', [])
        types = {r['id']: r for r in packet.get('symbol_types', [])}
        if (alternative.get('target_function_id') != row['target_function_id']
                or alternative.get('binding_status') != 'bound_syntax' or alternative.get('return_ids')
                or [b.get('argument') for b in bindings] != args
                or [b.get('parameter') for b in bindings] != [dict(kind='symbol', id=k, role='parameter')
                    for k in row['parameter_symbol_ids']]
                or any(types.get(k, {}).get('type_basis') != 'compiler_ast' for k in row['parameter_symbol_ids'])
                or any(not _pure(b.get('argument')) for b in bindings)
                or len({b['parameter'].get('id') for b in bindings}) != len(bindings)):
            return None
        prefix = _completed_prefix(facts, row['function_id'], call, row['precondition_ids'], row['prefix_effect_ids'], [])
        if prefix is None:
            return None
        excluded.update(prefix)
        # The completed direct call is a transition to the reported operation;
        # this grammar proves there is no caller code after it to check failure.
        excluded.add(call['id'])
    actual_modifiers = {f['id'] for f in facts.values() if f.get('function_id') in functions
                        and f.get('guard_kind') == 'modifier_application'}
    if actual_modifiers != {r['guard_id'] for r in trace['modifiers']}:
        return None
    if any('modifier_count' in facts[f] and facts[f]['modifier_count'] != sum(
            r['applied_function_id'] == f for r in trace['modifiers']) for f in functions):
        return None
    for row in trace['modifiers']:
        application = facts[row['guard_id']]; alternatives = application.get('alternatives', [])
        if (application.get('resolution') != 'resolved' or application.get('binding_basis') != 'compiler_ast'
                or len(alternatives) != 1 or application.get('arguments')
                or application.get('continuation_guard_id')
                or application.get('continuation_function_id') != row['applied_function_id']):
            return None
        alternative = alternatives[0]; placeholders = alternative.get('placeholders', [])
        if (alternative.get('target_function_id') != row['function_id']
                or alternative.get('binding_status') != 'bound_syntax' or alternative.get('argument_bindings')
                or alternative.get('placeholder_count') != 1 or len(placeholders) != 1):
            return None
        point = placeholders[0]
        prefix = _completed_prefix(facts, row['function_id'], point, row['precondition_ids'], [], [])
        segments = alternative.get('segments', [])
        if (prefix is None or len(segments) != 2
                or [s.get('phase') for s in segments] != ['before_placeholder', 'after_placeholder']
                or any(type(s.get(k)) is not int for s in segments for k in ('start_order', 'end_order'))
                or not segments[0]['start_order'] <= segments[0]['end_order'] <= point['order']
                or not point['order'] < segments[1]['start_order'] <= segments[1]['end_order']
                or segments[1].get('operation_ids')
                or set(segments[0].get('operation_ids', [])) != {f['id'] for f in facts.values()
                    if f.get('kind') == 'operation' and f.get('function_id') == row['function_id']}):
            return None
        excluded.update(prefix); excluded.add(application['id'])
    from contract_evidence.evidence.model.evidence_groups import references
    evidence = sorted({operation['id'], channels[0]['id'], *(k for k in references(trace) if k in facts)})
    return dict(operation_id=operation['id'], function_ids=sorted(scope), evidence_ids=sorted(excluded),
        relationships=[dict(rule='completed_terminal_failure_prefixes', protection_ids=sorted(excluded),
            evidence_ids=evidence, condition='Under the exact call-executed-and-failed premise, the complete '
            'nonrepeating caller and modifier prefixes have finished. Terminal caller continuations and '
            'single-placeholder modifier suffixes are empty; these facts do not check the false result.')],
        closed_gaps=[dict(kind='call_target', evidence_id=k, affects='protection') for k in sorted(relation_ids)])


def failure_contexts(packet, candidate):
    if candidate.get('category') != 'SWC-104' or candidate.get('deferred_evidence_ids'):
        return []
    facts = {f['id']: f for f in _facts(packet, candidate)}
    result = []
    operations = {key for f in facts.values() if f.get('kind') == 'report' for key in f.get('operation_ids', [])}
    for identifier in sorted(operations):
        operation = facts.get(identifier, {})
        reports = [f for f in facts.values() if f.get('kind') == 'report' and identifier in f.get('operation_ids', [])]
        if ('failure_context' not in operation or not reports
                or any(r.get('alignment') not in ('aligned', 'ambiguous') or identifier not in r.get('direct_operation_ids', []) for r in reports)):
            continue
        row = _replay(packet, candidate, facts, operation)
        if row:
            result.append(row)
    return result
