"""Addition witnesses with independently replayed, retained expression effects.

The reference suppresses wrapping at ONE reported occurrence. It is a diagnostic
integer evaluation, not a second executable transaction or whole-contract proof.
"""
import copy
from functools import lru_cache
import json

from contract_evidence.verification.arithmetic.evidence_arithmetic_witness import _path, _uint_type
from contract_evidence.evidence.protocol.evidence_reasoning import _facts
from contract_evidence.verification.core.evidence_semantics import _entry_queries


def _occurrences(expr, target, path=()):
    found = [list(path)] if expr == target else []
    for i, child in enumerate(expr.get('operands', [])):
        found.extend(_occurrences(child, target, (*path, i)))
    if expr.get('kind') == 'unary' and isinstance(expr.get('operand'), dict):
        found.extend(_occurrences(expr['operand'], target, (*path, 0)))
    return found


def _queries(packet, candidate):
    if candidate['category'] != 'SWC-101':return []
    facts = {f['id']: f for f in _facts(packet, candidate)}
    reports = [f for f in facts.values() if f['kind'] == 'report']
    if any(oid not in facts for r in reports for oid in r.get('operation_ids', [])):return []
    types = {t['id']: t for t in packet.get('symbol_types', [])}
    result = []
    for query in _entry_queries(packet, candidate, arithmetic_operators=('+',)):
        try:
            target = facts[query['operation_id']]; entry = query['entry_id']
            local = [f for f in facts.values() if f.get('function_id') == entry]
            ops = [f for f in local if f['kind'] == 'operation']
            guards = [f for f in local if f['kind'] == 'guard']
            if len(ops) > 96 or len(guards) > 16:continue
            writes = [f for f in ops if f.get('operation') == 'state_write']
            if len(writes) != 1:continue
            effect = writes[0]; assignment = effect['expression']; operands = assignment.get('operands', [])
            if (assignment.get('kind') != 'assignment' or assignment.get('operator') != '=' or len(operands) != 2
                    or operands[0].get('kind') != 'symbol' or operands[0].get('role') != 'state'):continue
            destination = types[operands[0]['id']]
            if destination.get('type_basis') != 'compiler_ast':continue
            destination_bits = _uint_type(destination)
            if destination_bits < _uint_type(operands[1]):continue
            occurrences = _occurrences(operands[1], target['expression'])
            if (len(occurrences) != 1 or effect['control_path'] != target['control_path']
                    or effect['order'] > target['order']
                    or sum(f.get('expression') == target['expression'] for f in ops) != 1):continue
            checks = set(); evaluations = []
            roots = [(effect['control_path'], operands[1]),
                     *[(g['control_path'], g['condition']) for g in guards]]
            for op in ops:
                path = _path(op, facts, entry)
                if op['operation'] == 'arithmetic':
                    # Complete expression roots preserve lazy &&/|| evaluation.
                    # Structural identity alone cannot drop another occurrence.
                    coverage = sum(len(_occurrences(root, op['expression'])) for control_path, root in roots
                                   if control_path == op['control_path'])
                    if coverage != 1 or sum(f.get('expression') == op['expression'] for f in ops) != 1:
                        raise ValueError('unaccounted_or_ambiguous_arithmetic')
                elif op['id'] == effect['id']:
                    evaluations.append(dict(path=path, expression=operands[1], required=False))
                elif op['operation'] == 'call':
                    matches = [g for g in guards if g.get('guard_kind') in ('require', 'assert')
                        and g.get('rollback_check') == 'compiler_builtin' and g.get('order') == op['order']
                        and g.get('control_path') == op['control_path']
                        and op['expression'].get('callee') == dict(kind='builtin', role=g['guard_kind'])
                        and op['expression'].get('arguments') == [g.get('condition')]]
                    if len(matches) != 1:raise ValueError('unsupported_call')
                    checks.add(matches[0]['id'])
                else:raise ValueError('unsupported_effect')
            for guard in guards:
                if guard.get('guard_kind') not in ('if', 'require', 'assert'):raise ValueError('unsupported_guard')
                if guard['guard_kind'] != 'if' and guard['id'] not in checks:raise ValueError('unbound_check')
                evaluations.append(dict(path=_path(guard, facts, entry), expression=guard['condition'],
                                        required=guard['id'] in checks, boolean=True))
            result.append(dict(operation_id=target['id'], entry_id=entry, effect_id=effect['id'],
                evidence_ids=[entry, target['id'], effect['id'], *[g['id'] for g in guards]],
                expression_path=occurrences[0], destination_bits=destination_bits, types=list(types.values()),
                operation=target['expression'], effect=operands[1], path=_path(effect, facts, entry), evaluations=evaluations))
        except (KeyError, TypeError, ValueError):
            continue
    return result


@lru_cache(maxsize=128)
def _solve(encoded):
    """Propose typed inputs; no SAT/UNSAT result is itself published as proof."""
    try:
        import z3
    except ImportError:return None
    data = json.loads(encoded); types = {t['id']: t for t in data['types']}
    context = z3.Context(); solver = z3.Solver(ctx=context); solver.set(rlimit=200000)
    variables = {}; count = 0
    yes = z3.BoolVal(True, ctx=context)

    def evaluate(node, at=(), reference=False, depth=0):
        nonlocal count
        count += 1
        if count > 2048 or depth > 16 or not isinstance(node, dict):raise ValueError('expression_limit')
        kind = node.get('kind')
        if kind == 'literal' and type(node.get('value')) in (int, bool):
            v = node['value']
            if type(v) is bool:return z3.BoolVal(v,ctx=context), yes
            if not 0 <= v < 2**256:raise ValueError('unsupported_literal')
            return z3.IntVal(v,ctx=context), yes
        if kind == 'symbol' and node.get('role') == 'parameter':
            key = node['id']; typ = types[key]
            if typ.get('type_basis') != 'compiler_ast':raise ValueError('untyped_input')
            if key not in variables:
                if typ.get('type_family') == 'boolean':variables[key] = z3.Bool(key,ctx=context)
                else:
                    variables[key] = z3.Int(key,ctx=context)
                    solver.add(variables[key] >= 0, variables[key] < 2**_uint_type(typ))
            return variables[key], yes
        if kind == 'tuple' and len(node.get('operands', [])) == 1:
            return evaluate(node['operands'][0], (*at, 0), reference, depth+1)
        if kind == 'unary' and node.get('operator') == '!':
            value, defined = evaluate(node['operand'], (*at, 0), reference, depth+1)
            if not z3.is_bool(value):raise ValueError('non_boolean_not')
            return z3.Not(value), defined
        if kind != 'binary' or len(node.get('operands', [])) != 2:raise ValueError('unsupported_expression')
        a, da = evaluate(node['operands'][0], (*at, 0), reference, depth+1)
        b, db = evaluate(node['operands'][1], (*at, 1), reference, depth+1)
        op = node.get('operator'); defined = z3.And(da,db)
        if a.sort() != b.sort():raise ValueError('mixed_types')
        if op in ('&&', '||') and z3.is_bool(a):
            return (z3.And(a,b),z3.And(da,z3.Implies(a,db))) if op == '&&' else (z3.Or(a,b),z3.And(da,z3.Implies(z3.Not(a),db)))
        if op == '==':return a == b, defined
        if op == '!=':return a != b, defined
        if not z3.is_int(a):raise ValueError('non_integer_operands')
        if op == '<':return a < b, defined
        if op == '<=':return a <= b, defined
        if op == '>':return a > b, defined
        if op == '>=':return a >= b, defined
        modulus = 2**_uint_type(node)
        if op not in ('+', '-', '%'):raise ValueError('unsupported_arithmetic')
        if reference and list(at) == data['expression_path']:
            if node != data['operation'] or op != '+':raise ValueError('wrong_reference_site')
            return a+b, defined
        if op == '+':return (a+b) % modulus, defined
        if op == '-':return (a-b) % modulus, defined
        return a % b, z3.And(defined,b > 0)

    try:
        path, path_defined = evaluate(data['path'])
        if not z3.is_bool(path):return None
        solver.add(path_defined,path)
        for row in data['evaluations']:
            active, active_defined = evaluate(row['path']); value, defined = evaluate(row['expression'])
            if not z3.is_bool(active) or row.get('boolean') and not z3.is_bool(value):return None
            solver.add(active_defined,z3.Implies(active,defined))
            if row['required']:solver.add(z3.Implies(active,value))
        left, dl = evaluate(data['operation']['operands'][0]); right, dr = evaluate(data['operation']['operands'][1])
        actual, da = evaluate(data['effect']); reference, dc = evaluate(data['effect'], reference=True)
        solver.add(dl,dr,da,dc,left+right >= 2**_uint_type(data['operation']),actual != reference)
        if solver.check() != z3.sat:return None
        model = solver.model()
        return {key:(z3.is_true(v) if z3.is_bool(v) else v.as_long()) for key,term in variables.items()
                for v in [model.eval(term,model_completion=True)]}
    except (KeyError, ValueError, TypeError, z3.Z3Exception):return None


def _replay(node, values, types, target_path=None, at=(), depth=0):
    """Independent concrete integer interpreter, including lazy Boolean values."""
    if not isinstance(node,dict) or depth > 16:raise ValueError('unsupported_expression')
    kind = node.get('kind')
    if kind == 'literal' and type(node.get('value')) in (int,bool):
        value = node['value']
        if type(value) is int and not 0 <= value < 2**256:raise ValueError('unsupported_literal')
        return value
    if kind == 'symbol' and node.get('role') == 'parameter':
        typ = types[node['id']]; value = values[node['id']]
        if typ.get('type_basis') != 'compiler_ast':raise ValueError('untyped_input')
        if typ.get('type_family') == 'boolean':
            if type(value) is not bool:raise ValueError('non_boolean_input')
        elif type(value) is not int or not 0 <= value < 2**_uint_type(typ):raise ValueError('invalid_input')
        return value
    def child(n,i):return _replay(n,values,types,target_path,(*at,i),depth+1)
    if kind == 'tuple' and len(node.get('operands', [])) == 1:return child(node['operands'][0],0)
    if kind == 'unary' and node.get('operator') == '!':
        value = child(node['operand'],0)
        if type(value) is not bool:raise ValueError('non_boolean_not')
        return not value
    if kind != 'binary' or len(node.get('operands', [])) != 2:raise ValueError('unsupported_expression')
    a = child(node['operands'][0],0); op = node.get('operator')
    if op in ('&&','||'):
        if type(a) is not bool:raise ValueError('non_boolean_operand')
        if op == '&&' and not a:return False
        if op == '||' and a:return True
    b = child(node['operands'][1],1)
    if type(a) is not type(b):raise ValueError('mixed_operands')
    if op in ('&&','||'):return b
    if op == '==':return a == b
    if op == '!=':return a != b
    if type(a) is not int:raise ValueError('non_integer_operands')
    if op == '<':return a < b
    if op == '<=':return a <= b
    if op == '>':return a > b
    if op == '>=':return a >= b
    modulus = 2**_uint_type(node)
    if target_path is not None and list(at) == target_path:
        if op != '+':raise ValueError('wrong_reference_operation')
        return a+b
    if op == '+':return (a+b) % modulus
    if op == '-':return (a-b) % modulus
    if op == '%' and b > 0:return a % b
    raise ValueError('unsupported_or_undefined_arithmetic')


def addition_effect_witnesses(packet, candidate):
    result = []
    for query in _queries(packet,candidate):
        values = _solve(json.dumps(query,sort_keys=True,separators=(',',':')))
        if not isinstance(values,dict):continue
        types = {t['id']:t for t in query['types']}
        try:
            if _replay(query['path'],values,types) is not True:continue
            for row in query['evaluations']:
                active = _replay(row['path'],values,types)
                if type(active) is not bool:raise ValueError('non_boolean_path')
                if not active:continue
                value = _replay(row['expression'],values,types)
                if row.get('boolean') and type(value) is not bool:raise ValueError('non_boolean_condition')
                if row['required'] and value is not True:raise ValueError('rollback')
            a,b = [_replay(n,values,types) for n in query['operation']['operands']]
            bits = _uint_type(query['operation'])
            if type(a) is not int or type(b) is not int or not (0 <= a < 2**bits and 0 <= b < 2**bits and a+b >= 2**bits):continue
            actual = _replay(query['effect'],values,types)
            reference = _replay(query['effect'],values,types,query['expression_path'])
            if type(actual) is not int or type(reference) is not int or not 0 <= actual < 2**query['destination_bits'] or actual == reference:continue
            result.append(dict({k:copy.deepcopy(query[k]) for k in ('operation_id','entry_id','effect_id','evidence_ids','expression_path')},
                input_witness=dict(parameters=copy.deepcopy(values)), operation_value=(a+b)%2**bits,
                mathematical_operation_value=a+b,effect_value=actual,effect_reference_value=reference,
                scope='successful_entry_retained_addition_difference',
                condition='These typed inputs pass the supported entry and its checks. The reported addition wraps, '
                          'and the scalar write differs when only that occurrence is evaluated without wrapping. '
                          'The reference is diagnostic integer evaluation, not a second transaction, storage history or exploit proof.'))
        except (KeyError,ValueError,TypeError):continue
    return result
