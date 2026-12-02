"""Independently replay completed predicate queries for protection gap scope.

The source certificate is necessary but insufficient: its exact query, consuming
predicate, return-use confinement and inventories must also match owned facts.
"""
import re

from contract_evidence.evidence.protocol.evidence_reasoning import _facts, _unknown_expression
from contract_evidence.verification.execution.evidence_failure_scope import _if_path, _modifier_chain


_FIELDS = frozenset(('backend', 'scope', 'entry_function_id', 'query_operation_id', 'call_relation_id', 'native_call_relation_id',
    'helper_function_id', 'helper_symbol_id', 'predicate_guard_id', 'predicate_operation_id', 'helper_return_ids',
    'entry_operation_ids', 'helper_operation_ids', 'modifiers', 'entry_shape', 'query_shape', 'helper_shape'))


def _reject(condition):
    if condition:
        raise ValueError('invalid_completed_predicate_query')


def _ids(values):
    return (isinstance(values, list) and all(isinstance(value, str) for value in values)
            and len(values) == len(set(values)))


def _occurrences(tree, expression):
    if isinstance(tree, dict):
        return int(tree == expression) + sum(_occurrences(v, expression) for v in tree.values())
    if isinstance(tree, list):
        return sum(_occurrences(v, expression) for v in tree)
    return 0


def _pure(value):
    if isinstance(value, list):
        return all(_pure(v) for v in value)
    if not isinstance(value, dict):
        return True
    kind = value.get('kind')
    if kind in ('unknown_expression', 'lexical_features', 'assignment', 'call'):
        return False
    if kind == 'unary' and value.get('operator') not in ('!', '~', '+', '-'):
        return False
    if kind == 'type_conversion':
        return value.get('callee', {}).get('kind') == 'builtin' and _pure(value.get('arguments', []))
    return all(_pure(v) for v in value.values())


def _predicate_only(value, query):
    if value == query:
        return True
    if not _occurrences(value, query):
        return _pure(value)
    kind = value.get('kind') if isinstance(value, dict) else None
    if kind == 'binary':
        operands = value.get('operands', [])
        return (len(operands) == 2 and value.get('operator') in ('>=', '>', '<=', '<', '==', '!=', '+', '-', '*', '/')
                and all(_predicate_only(v, query) for v in operands))
    if kind == 'unary':
        return value.get('operator') in ('!', '~', '+', '-') and _predicate_only(value.get('operand'), query)
    if kind == 'tuple':
        operands = value.get('operands', [])
        return len(operands) == 1 and _predicate_only(operands[0], query)
    return False


def _row(operation, row, facts):
    from contract_evidence.verification.core.evidence_grounding import _invoked_success_operation
    _reject(not isinstance(row, dict) or set(row) != _FIELDS)
    _reject((row['backend'], row['scope'], row['entry_shape'], row['query_shape'], row['helper_shape']) !=
            ('compiler_ast', 'completed_entry_predicate', 'flat_nonrepeating_body',
             'direct_predicate_only_return', 'pure_scalar_return'))
    scalar_ids = ('entry_function_id', 'query_operation_id', 'call_relation_id', 'helper_function_id',
                  'predicate_guard_id', 'predicate_operation_id', 'native_call_relation_id')
    _reject(any(not isinstance(row[k], str) for k in scalar_ids))
    _reject(not isinstance(row['helper_symbol_id'], str) or not re.fullmatch(r'V[0-9]+', row['helper_symbol_id']))
    _reject(any(not _ids(row[k]) for k in ('helper_return_ids', 'entry_operation_ids', 'helper_operation_ids')))
    _reject(not isinstance(row['modifiers'], list))
    required = {operation['id'], *(row[k] for k in scalar_ids), *row['helper_return_ids'],
                *row['entry_operation_ids'], *row['helper_operation_ids']}
    inventories = {row['entry_function_id']: row['entry_operation_ids'], row['helper_function_id']: row['helper_operation_ids']}
    for mod in row['modifiers']:
        _reject(not isinstance(mod, dict) or set(mod) != {'guard_id', 'function_id', 'operation_ids'}
                or not isinstance(mod['guard_id'], str) or not isinstance(mod['function_id'], str)
                or not _ids(mod['operation_ids']) or mod['function_id'] in inventories)
        required.update((mod['guard_id'], mod['function_id'], *mod['operation_ids']))
        inventories[mod['function_id']] = mod['operation_ids']
    _reject(not required <= facts.keys())
    entry, helper = facts[row['entry_function_id']], facts[row['helper_function_id']]
    query, relation = facts[row['query_operation_id']], facts[row['call_relation_id']]
    guard, predicate = facts[row['predicate_guard_id']], facts[row['predicate_operation_id']]
    _reject(entry.get('kind') != 'function' or entry.get('function_kind') != 'function'
            or entry.get('visibility') not in ('public', 'external') or entry['id'] == helper['id']
            or helper.get('kind') != 'function' or helper.get('function_kind') != 'function'
            or type(helper.get('modifier_count', 0)) is not int or helper.get('modifier_count', 0) != 0)
    _reject(operation.get('kind') != 'operation' or operation.get('operation') != 'external_call'
            or operation.get('indexing_mode') != 'ast' or operation.get('function_id') != entry['id']
            or _invoked_success_operation(operation.get('expression', {})) not in ('call', 'send')
            or operation.get('result_binding', {}).get('status') != 'discarded'
            or type(operation.get('order')) is not int or operation.get('control_path') != [])
    channels = [f for f in facts.values() if f.get('kind') == 'call_relation'
                and f.get('binding_basis') == 'compiler_ast' and f.get('resolution') == 'external_boundary'
                and (f.get('function_id'), f.get('order'), f.get('control_path')) ==
                    (entry['id'], operation['order'], [])
                and f.get('external_boundary', {}).get('operation') == _invoked_success_operation(operation['expression'])
                and f.get('external_boundary', {}).get('failure_reporting') == 'success_flag']
    _reject([channel['id'] for channel in channels] != [row['native_call_relation_id']])
    _reject(query.get('kind') != 'operation' or query.get('operation') != 'call'
            or query.get('indexing_mode') != 'ast' or query.get('function_id') != entry['id']
            or query.get('control_path') != [] or type(query.get('order')) is not int)
    expression = query.get('expression', {})
    _reject(expression.get('kind') != 'call' or expression.get('arguments') != []
            or expression.get('callee') != dict(kind='symbol', id=row['helper_symbol_id'], role='referenced_symbol')
            or query.get('result_binding'))
    alternatives = relation.get('alternatives', [])
    _reject(relation.get('kind') != 'call_relation' or relation.get('binding_basis') != 'compiler_ast'
            or relation.get('resolution') != 'resolved' or relation.get('target_function_ids') != [helper['id']]
            or (relation.get('function_id'), relation.get('order'), relation.get('control_path')) !=
                (entry['id'], query['order'], []) or len(alternatives) != 1)
    alternative = alternatives[0]
    _reject(alternative.get('target_function_id') != helper['id'] or alternative.get('binding_status') != 'bound_syntax'
            or alternative.get('argument_bindings') != []
            or set(alternative.get('return_ids', [])) != set(row['helper_return_ids']))
    _reject(guard.get('kind') != 'guard' or guard.get('guard_kind') not in ('require', 'assert')
            or guard.get('function_id') != entry['id'] or guard.get('control_path') != []
            or guard.get('rollback_check') != 'compiler_builtin' or type(guard.get('order')) is not int
            or not guard['order'] < query['order'] < operation['order']
            or guard.get('condition_dependency_ids') != [relation['id']]
            or _occurrences(guard.get('condition'), expression) != 1
            or not _predicate_only(guard.get('condition'), expression))
    _reject(predicate.get('kind') != 'operation' or predicate.get('indexing_mode') != 'ast'
            or predicate.get('operation') != 'call'
            or (predicate.get('function_id'), predicate.get('order'), predicate.get('control_path')) !=
                (entry['id'], guard['order'], [])
            or predicate.get('expression', {}).get('callee') != dict(kind='builtin', role=guard['guard_kind'])
            or predicate['expression'].get('arguments', [])[:1] != [guard.get('condition')]
            or _occurrences(predicate.get('expression'), expression) != 1)
    _reject(not any(r.get('operation_id') == operation['id'] and r.get('source_order') == 'before'
                    and r.get('scope_relation') == 'encloses_risk_syntax' for r in guard.get('operation_relations', [])))
    for function_id, identifiers in inventories.items():
        actual = [f for f in facts.values() if f.get('kind') == 'operation' and f.get('function_id') == function_id]
        _reject(set(identifiers) != {f['id'] for f in actual}
                or any(f.get('indexing_mode') != 'ast' or _unknown_expression(f.get('expression', {}))
                       or type(f.get('order')) is not int for f in actual))
    local = [f for f in facts.values() if f.get('function_id') == entry['id']]
    for fact in local:
        if fact.get('kind') in ('operation', 'guard', 'control_transfer', 'call_relation'):
            _reject(fact.get('control_path') != [] or type(fact.get('order')) is not int)
        _reject(fact.get('kind') == 'control_transfer'
                or fact.get('kind') == 'guard' and fact.get('guard_kind') not in ('require', 'assert', 'modifier_application'))
        # The only AST expressions permitted to contain the returned value are
        # its own call and the enclosing exact require/assert operation.
        if fact.get('kind') == 'operation':
            count = _occurrences(fact.get('expression'), expression)
            _reject(count != (1 if fact['id'] in (query['id'], predicate['id']) else 0))
        if fact.get('kind') == 'guard' and fact['id'] != guard['id']:
            _reject(_occurrences(fact.get('condition'), expression) != 0)
        if fact.get('kind') == 'call_relation':
            _reject(fact['id'] != relation['id'] and fact.get('resolution') != 'external_boundary')
    # The complete-source certificate excludes hidden references. Visible extra
    # invocations still invalidate replay rather than trusting the marker.
    _reject(any(f.get('kind') == 'call_relation' and f['id'] != relation['id']
                and any(a.get('target_function_id') in (entry['id'], helper['id']) for a in f.get('alternatives', []))
                for f in facts.values()))
    helper_facts = [f for f in facts.values() if f.get('function_id') == helper['id']]
    returns = [f for f in helper_facts if f.get('kind') == 'control_transfer']
    _reject(set(row['helper_return_ids']) != {f['id'] for f in returns} or len(returns) not in (1, 2))
    for fact in helper_facts:
        if fact.get('kind') not in ('operation', 'guard', 'control_transfer', 'call_relation'):
            continue
        _reject(type(fact.get('order')) is not int or _if_path(fact, facts, helper['id']) is None
                or fact.get('kind') == 'call_relation')
        if fact.get('kind') == 'operation':
            _reject(fact.get('operation') not in ('call', 'arithmetic')
                    or not isinstance(fact.get('expression'), dict) or not _pure(fact['expression']))
        elif fact.get('kind') == 'guard':
            _reject(fact.get('guard_kind') != 'if' or not isinstance(fact.get('condition'), dict)
                    or not _pure(fact['condition']))
        elif fact.get('kind') == 'control_transfer':
            _reject(fact.get('effect') != 'function_return' or not isinstance(fact.get('expression'), dict)
                    or not _pure(fact['expression']))
        required.add(fact['id'])
    helper_guards = [f for f in helper_facts if f.get('kind') == 'guard']
    if len(returns) == 1:
        _reject(bool(helper_guards) or returns[0].get('control_path') != [])
    else:
        _reject(len(helper_guards) != 1)
        branch = helper_guards[0]
        inside = [r for r in returns if r.get('control_path') == [dict(guard_id=branch['id'], branch='true_branch')]]
        terminal = [r for r in returns if r.get('control_path') == []]
        _reject(branch.get('control_path') != [] or len(inside) != 1 or len(terminal) != 1
                or not branch['order'] < inside[0]['order'] < terminal[0]['order'])
    inventory_candidate = dict(operation_inventory=[dict(function_id=f, indexed_operation_count=len(ids))
                                                     for f, ids in inventories.items()])
    modifiers = _modifier_chain(facts, inventory_candidate, entry['id'])
    _reject(modifiers is None or len(modifiers) != len(row['modifiers'])
            or {(a['id'], alt['target_function_id']) for a, alt, _ in modifiers} !=
                {(m['guard_id'], m['function_id']) for m in row['modifiers']})
    for application, alternative, placeholder in modifiers:
        function_id = alternative['target_function_id']
        for fact in facts.values():
            if fact.get('function_id') != function_id or fact.get('kind') not in ('operation', 'guard', 'control_transfer', 'call_relation'):
                continue
            _reject(fact.get('order', placeholder['order']) >= placeholder['order']
                    or fact.get('kind') in ('control_transfer', 'call_relation')
                    or fact.get('kind') == 'guard' and fact.get('guard_kind') not in ('require', 'assert'))
            required.add(fact['id'])
    _reject(any(f.get('missing_kind') in ('unresolved_control_flow', 'expression_structure_unknown')
                and (not f.get('related_ids') or set(inventories) & set(f['related_ids'])) for f in facts.values()))
    return required, inventories


def validate_completions(operation, facts):
    """Reject malformed source observations or conflicting projected facts."""
    rows = operation.get('predicate_completions', [])
    _reject(not isinstance(rows, list))
    seen = set()
    for row in rows:
        try:
            _row(operation, row, facts)
        except (KeyError, TypeError, AttributeError) as error:
            raise ValueError('invalid_completed_predicate_query') from error
        key = row['call_relation_id']
        _reject(key in seen)
        seen.add(key)


def completed_predicate_relations(packet, candidate):
    """Narrow only protection target gaps shared by every reported operation."""
    if candidate.get('category') != 'SWC-104' or candidate.get('deferred_evidence_ids'):
        return []
    facts = {f['id']: f for f in _facts(packet, candidate)}
    reports = [f for f in facts.values() if f.get('kind') == 'report']
    operations = {key for report in reports for key in report.get('operation_ids', [])}
    # Mixed reports require a certificate for every operation. The bounded
    # producer has one native site, so mixed report scope remains unresolved.
    if len(operations) != 1:
        return []
    operation_id = next(iter(operations))
    operation = facts.get(operation_id, {})
    if (not reports or any(report.get('alignment') not in ('aligned', 'ambiguous')
        or operation_id not in report.get('direct_operation_ids', []) for report in reports)):
        return []
    result = []
    try:
        validate_completions(operation, facts)
        for row in operation.get('predicate_completions', []):
            required, inventories = _row(operation, row, facts)
            if any([r.get('indexed_operation_count') for r in candidate.get('operation_inventory', [])
                    if r.get('function_id') == function_id] != [len(ids)] for function_id, ids in inventories.items()):
                continue
            result.append(dict(rule='completed_entry_predicate_query', operation_id=operation_id,
                call_relation_id=row['call_relation_id'], guard_id=row['predicate_guard_id'], evidence_ids=sorted(required),
                closed_gaps=[dict(kind='call_target', evidence_id=row['call_relation_id'], affects='protection')]))
    except (ValueError, KeyError, TypeError, AttributeError):
        return []
    return result
