"""Replayed successful-input witnesses for a narrow unsigned arithmetic effect.

The solver proposes inputs. Independent integer evaluation checks the actual
branch, all executed rollback checks and a directly bound surviving state write.
Unsupported effects or incomplete bodies yield no certificate, never safety.
"""
import copy
import json

from contract_evidence.evidence.protocol.evidence_reasoning import _facts
from contract_evidence.verification.core.evidence_semantics import _entry_queries, _guard_contradiction


def _uint_type(node):
    bits = node.get('bits')
    if node.get('type_family') != 'unsigned_integer' or type(bits) is not int or bits not in range(8, 257, 8):
        raise ValueError('unsupported_integer')
    return bits


def _evaluate(node, values, types, depth=0):
    """Concrete replay deliberately independent of the symbolic translator."""
    if not isinstance(node, dict) or depth > 16:
        raise ValueError('unsupported_expression')
    kind = node.get('kind')
    if kind == 'literal' and type(node.get('value')) in (int, bool):
        if type(node['value']) is int and node['value'] < 0:
            raise ValueError('signed_literal')
        return node['value']
    if kind == 'symbol' and node.get('role') == 'parameter':
        typ = types[node['id']]
        value = values[node['id']]
        if typ.get('type_basis') != 'compiler_ast':
            raise ValueError('untyped_input')
        if typ.get('type_family') == 'boolean':
            if type(value) is not bool:raise ValueError('non_boolean_input')
        elif type(value) is not int or not 0 <= value < 2**_uint_type(typ):
            raise ValueError('out_of_range_input')
        return value
    if kind == 'tuple' and len(node.get('operands', [])) == 1:
        return _evaluate(node['operands'][0], values, types, depth+1)
    if kind == 'unary' and node.get('operator') == '!':
        value = _evaluate(node.get('operand'), values, types, depth+1)
        if type(value) is not bool:raise ValueError('non_boolean_not')
        return not value
    if kind != 'binary' or len(node.get('operands', [])) != 2:
        raise ValueError('unsupported_expression')
    left, right = [_evaluate(value, values, types, depth+1) for value in node['operands']]
    op = node.get('operator')
    if type(left) is not type(right):raise ValueError('mixed_operand_types')
    if op in ('&&', '||') and type(left) is bool:
        return left and right if op == '&&' else left or right
    if op in ('==', '!='):
        return left == right if op == '==' else left != right
    if type(left) is not int:raise ValueError('non_integer_operands')
    if op == '<':return left < right
    if op == '<=':return left <= right
    if op == '>':return left > right
    if op == '>=':return left >= right
    if op in ('+', '-'):
        return (left + right if op == '+' else left - right) % 2**_uint_type(node)
    raise ValueError('unsupported_operator')


def _not(value):
    return dict(kind='unary', operator='!', operand=value)


def _binary(op, left, right):
    return dict(kind='binary', operator=op, operands=[left, right])


def _path(fact, facts, entry):
    steps = fact.get('control_path')
    if not isinstance(steps, list):raise ValueError('unknown_path')
    result = dict(kind='literal', value=True)
    previous = []
    for step in steps:
        guard = facts[step['guard_id']]
        if (guard.get('guard_kind') != 'if' or guard.get('function_id') != entry
                or guard.get('control_path') != previous
                or step.get('branch') not in ('true_branch', 'false_branch')):
            raise ValueError('incomplete_path')
        condition = guard['condition']
        result = _binary('&&', result, condition if step['branch'] == 'true_branch' else _not(condition))
        previous.append(step)
    return result


def arithmetic_relations(packet, candidate):
    empty = dict(execution_witnesses=[], blocking_proofs=[])
    if candidate['category'] != 'SWC-101':return empty
    queries = _entry_queries(packet, candidate)
    if not queries:return empty
    from contract_evidence.verification.core.evidence_grounding import bindings
    scopes = bindings(packet, candidate)['operation_protection_scopes']
    facts = {fact['id']: fact for fact in _facts(packet, candidate)}
    types = {typ['id']: typ for typ in packet.get('symbol_types', [])}
    # This environment is only a syntax/type probe, not a reachability claim.
    probe = {key: False if typ.get('type_family') == 'boolean' else 0 for key, typ in types.items()}
    result = []
    protected = []
    for query in queries:
        try:
            op = facts[query['operation_id']]
            entry = query['entry_id']
            local = [fact for fact in facts.values() if fact.get('function_id') == entry]
            operations = [fact for fact in local if fact['kind'] == 'operation']
            guards = [fact for fact in local if fact['kind'] == 'guard']
            writes = []
            checks = []
            for fact in operations:
                expr = fact['expression']
                _evaluate(_path(fact, facts, entry), probe, types)
                if fact['operation'] == 'arithmetic':
                    _uint_type(expr)
                    _evaluate(expr, probe, types)
                elif fact['operation'] == 'state_write':
                    operands = expr.get('operands', [])
                    if (expr.get('kind') != 'assignment' or expr.get('operator') != '=' or len(operands) != 2
                            or operands[0].get('kind') != 'symbol' or operands[0].get('role') != 'state'):
                        raise ValueError('unsupported_write')
                    target = types[operands[0]['id']]
                    if target.get('type_basis') != 'compiler_ast':raise ValueError('untyped_destination')
                    _uint_type(target)
                    _evaluate(operands[1], probe, types)
                    writes.append(fact)
                elif fact['operation'] == 'call':
                    matches = [g for g in guards if g.get('guard_kind') in ('require', 'assert')
                               and g.get('rollback_check') == 'compiler_builtin'
                               and g.get('order') == fact['order'] and g.get('control_path') == fact['control_path']
                               and expr.get('callee') == dict(kind='builtin', role=g['guard_kind'])
                               and expr.get('arguments') == [g.get('condition')]]
                    if len(matches) != 1:raise ValueError('unsupported_call')
                    checks.append(matches[0])
                else:
                    raise ValueError('unsupported_effect')
            for guard in guards:
                if guard.get('guard_kind') not in ('if', 'require', 'assert'):
                    raise ValueError('unsupported_guard')
                if guard.get('guard_kind') != 'if' and guard not in checks:
                    raise ValueError('unbound_check')
                if type(_evaluate(guard['condition'], probe, types)) is not bool:
                    raise ValueError('non_boolean_condition')
                _path(guard, facts, entry)
            effects = [write for write in writes if write['expression']['operands'][1] == op['expression']
                       and write['control_path'] == op['control_path'] and write['order'] <= op['order']]
            if len(effects) != 1:continue
            effect = effects[0]
            destination = effect['expression']['operands'][0]['id']
            bits = _uint_type(op['expression'])
            if _uint_type(types[destination]) < bits:continue
            later = [write for write in writes if write['order'] > effect['order']
                     and write['expression']['operands'][0]['id'] == destination]
            conditions = [[_path(op, facts, entry), True]]
            for guard in checks:
                conditions.append([_binary('||', _not(_path(guard, facts, entry)), guard['condition']), True])
            formula = dict(conditions=conditions, types=list(types.values()), risk=query['risks'][0])
            if _guard_contradiction(json.dumps(formula, sort_keys=True, separators=(',', ':'))) is True:
                # Universal protection requires UNSAT, never a missing model.
                # Do not add overwrite constraints here: an erased result alone
                # is not proof that an executed arithmetic operation was safe.
                guard_ids = [g['id'] for g in guards if g['id'] in scopes[op['id']]]
                protected.append(dict(rule='successful_entry_checks_exclude_unsigned_wrap',
                    operation_id=op['id'], evidence_ids=[entry, op['id'], effect['id'], *guard_ids],
                    condition='For every immutable typed input, successful entry conditions exclude wrap '
                              'at this reported subtraction. Executed later builtin checks may roll back the entry; '
                              'this is a local operation property, not whole-contract safety.'))
                continue
            conditions.extend([_path(write, facts, entry), False] for write in later)
            encoded = json.dumps(dict(conditions=conditions, types=list(types.values()),
                risk=query['risks'][0], query='counterexample'), sort_keys=True, separators=(',', ':'))
            witness = _guard_contradiction(encoded)
            if not isinstance(witness, dict):continue
            values = witness['parameters']
            # Independently check returned inputs and every success/persistence
            # condition. A SAT flag or an unreplayed model is never evidence.
            if not all(type(_evaluate(condition, values, types)) is bool
                       and _evaluate(condition, values, types) is positive for condition, positive in conditions):
                continue
            left, right = [_evaluate(node, values, types) for node in op['expression']['operands']]
            if type(left) is not int or type(right) is not int or not 0 <= left < right < 2**bits:
                continue
            effect_value = _evaluate(effect['expression']['operands'][1], values, types)
            if effect_value != (left-right) % 2**bits:continue
            result.append(dict(operation_id=op['id'], entry_id=entry, effect_id=effect['id'],
                evidence_ids=[entry, op['id'], effect['id'], *[g['id'] for g in guards]],
                input_witness=copy.deepcopy(witness), effect_value=effect_value,
                scope='successful_entry_persistent_unsigned_subtraction',
                condition='These typed inputs select the reported operation, pass every executed builtin check, '
                          'and retain the wrapped result in this scalar state write. No general exploit or other entry is proved.'))
        except (ValueError, KeyError, TypeError):
            continue
    # Refuting a site set needs a certificate for every reported operation.
    complete = {row['operation_id'] for row in protected} == set(scopes)
    return dict(execution_witnesses=result, blocking_proofs=protected if complete else [])


def arithmetic_execution_witnesses(packet, candidate):
    return arithmetic_relations(packet, candidate)['execution_witnesses']
