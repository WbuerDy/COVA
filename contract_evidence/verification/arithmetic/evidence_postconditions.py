"""Exact unsigned arithmetic whose incorrect result cannot survive a local check.

These are rollback certificates, not arithmetic range certificates. A complete
compiler-projected straight-line body and unchanged local bindings are required;
unsupported structure, dispatch, expressions or partial reports yield no proof.
"""
from contract_evidence.common.trees import walk_dicts as _nodes
from contract_evidence.evidence.protocol.evidence_reasoning import _facts


_UNKNOWN = frozenset((False, True))


def _key(value):
    """Compiler symbol identity is independent of an occurrence's display role."""
    if not isinstance(value, dict):
        return None
    kind = value.get('kind')
    if kind == 'symbol':
        return (kind, value.get('id'))
    if kind == 'literal':
        return (kind, value.get('literal_kind'), value.get('value'))
    if kind == 'binary':
        return (kind, value.get('operator'), tuple(_key(x) for x in value.get('operands', [])))
    if kind == 'unary':
        return (kind, value.get('operator'), _key(value.get('operand')))
    return None


def _typed_unsigned(value, types, bits):
    return (isinstance(value, dict) and value.get('kind') == 'symbol'
            and types.get(value.get('id'), {}).get('type_basis') == 'compiler_ast'
            and types[value['id']].get('type_family') == 'unsigned_integer'
            and type(types[value['id']].get('bits')) is int and types[value['id']]['bits'] == bits)


def _pure(value, types, bits, *, depth=0):
    if depth > 16 or not isinstance(value, dict):
        return False
    kind = value.get('kind')
    if kind == 'symbol':
        metadata = types.get(value.get('id'), {})
        return (value.get('role') in ('parameter', 'local', 'referenced_symbol')
                and metadata.get('type_basis') == 'compiler_ast'
                and (metadata.get('type_family') == 'boolean' or _typed_unsigned(value, types, bits)))
    if kind == 'literal':
        return ((value.get('literal_kind') == 'integer' and type(value.get('value')) is int
                 and 0 <= value['value'] < 2**bits)
                or (value.get('literal_kind') == 'boolean' and type(value.get('value')) is bool))
    if kind == 'unary' and value.get('operator') == '!':
        return _pure(value.get('operand'), types, bits, depth=depth+1)
    if kind == 'binary' and len(value.get('operands', [])) == 2:
        operator = value.get('operator')
        family = value.get('type_family')
        if operator in ('&&', '||', '==', '!=', '<', '<=', '>', '>='):
            valid_type = family == 'boolean'
        elif operator == '/':
            valid_type = family == 'unsigned_integer' and value.get('bits') == bits
        else:
            return False
        return valid_type and all(_pure(x, types, bits, depth=depth+1) for x in value['operands'])
    return False


def _truth_under_wrap(condition, operator, left, right, result):
    """Overapproximate guard truth for *every* wrapped result, without sampling.

    For multiplication, if ab >= M and c = ab mod M, then a,b > 0 and
    floor(c/a) < b (also floor(c/b) < a). For addition wrap, c < a,b;
    for subtraction underflow, c > a. Unknown atoms remain unconstrained.
    Boolean composition is an overapproximation, so only {False} certifies.
    """
    a, b, c = _key(left), _key(right), _key(result)
    zero = ('literal', 'integer', 0)

    def compare(sign, relation):
        return {'==': sign == 0, '!=': sign != 0, '<': sign < 0,
                '<=': sign <= 0, '>': sign > 0, '>=': sign >= 0}[relation]

    def atom(value):
        relation = value.get('operator')
        x, y = value['operands']; kx, ky = _key(x), _key(y)
        if kx == ky and kx is not None:
            return frozenset((compare(0, relation),))
        # Each operand is nonzero in addition/multiplication overflow; only
        # the subtrahend must be nonzero for subtraction underflow.
        positive = {a, b} if operator in ('+', '*') else {b, c}
        if kx in positive and ky == zero:
            return frozenset((compare(1, relation),))
        if ky in positive and kx == zero:
            return frozenset((compare(-1, relation),))
        if operator == '+' and kx == c and ky in (a, b):
            return frozenset((compare(-1, relation),))
        if operator == '+' and ky == c and kx in (a, b):
            return frozenset((compare(1, relation),))
        if operator == '-' and kx == c and ky == a:
            return frozenset((compare(1, relation),))
        if operator == '-' and ky == c and kx == a:
            return frozenset((compare(-1, relation),))
        if operator == '*':
            for divisor, quotient in ((a, b), (b, a)):
                inverse = ('binary', '/', (c, divisor))
                if kx == inverse and ky == quotient:
                    return frozenset((compare(-1, relation),))
                if ky == inverse and kx == quotient:
                    return frozenset((compare(1, relation),))
        return _UNKNOWN

    def truth(value):
        kind = value.get('kind')
        if kind == 'literal' and type(value.get('value')) is bool:
            return frozenset((value['value'],))
        if kind == 'unary' and value.get('operator') == '!':
            return frozenset(not x for x in truth(value['operand']))
        if kind == 'binary':
            op = value.get('operator')
            if op in ('&&', '||'):
                one, two = (truth(x) for x in value['operands'])
                return frozenset((x and y) if op == '&&' else (x or y) for x in one for y in two)
            if op in ('==', '!=', '<', '<=', '>', '>='):
                return atom(value)
        return _UNKNOWN

    return truth(condition)


def _operation_proof(packet, candidate, facts, operation):
    function_id = operation.get('function_id')
    entry = facts.get(function_id, {})
    local = [f for f in facts.values() if f.get('function_id') == function_id]
    operations = [f for f in local if f.get('kind') == 'operation']
    guards = [f for f in local if f.get('kind') == 'guard']
    returns = [f for f in local if f.get('kind') == 'control_transfer']
    inventory = [r.get('indexed_operation_count') for r in candidate.get('operation_inventory', [])
                 if r.get('function_id') == function_id]
    if (entry.get('function_kind') != 'function'
            or entry.get('body_shape') != 'arithmetic_postcondition_body'
            or entry.get('modifier_count') != 0 or type(entry.get('branch_count')) is not int
            or entry['branch_count'] != 0 or inventory != [len(operations)]
            or len(guards) != 1 or len(returns) != 1
            or any(f.get('control_path') != [] or type(f.get('order')) is not int for f in local)
            or any(f.get('kind') == 'call_relation' for f in local)
            or any(f.get('indexing_mode') != 'ast' for f in operations)):
        return None
    expr = operation.get('expression', {})
    bits = expr.get('bits')
    operands = expr.get('operands', [])
    types = {s['id']: s for s in packet.get('symbol_types', [])}
    if (operation.get('operation') != 'arithmetic' or expr.get('kind') != 'binary'
            or expr.get('operator') not in ('+', '-', '*') or expr.get('type_family') != 'unsigned_integer'
            or type(bits) is not int or bits not in range(8, 257, 8) or len(operands) != 2
            or any(x.get('role') != 'parameter' or not _typed_unsigned(x, types, bits) for x in operands)):
        return None
    writes = [f for f in operations if f.get('operation') == 'write']
    calls = [f for f in operations if f.get('operation') == 'call']
    if len(writes) != 1 or len(calls) != 1:
        return None
    write, call, guard, returned = writes[0], calls[0], guards[0], returns[0]
    assignment = write.get('expression', {})
    targets = assignment.get('operands', [])
    if (assignment.get('kind') != 'assignment' or assignment.get('operator') != '=' or len(targets) != 2
            or targets[0].get('role') != 'local' or not _typed_unsigned(targets[0], types, bits)
            or targets[0]['id'] in {x['id'] for x in operands} or _key(targets[1]) != _key(expr)
            or targets[1].get('type_family') != 'unsigned_integer' or targets[1].get('bits') != bits
            or returned.get('effect') != 'function_return' or _key(returned.get('expression')) != _key(targets[0])
            or not write['order'] < operation['order'] < guard['order'] < returned['order']):
        return None
    condition = guard.get('condition', {})
    call_expr = call.get('expression', {})
    check = guard.get('rollback_check')
    callee = call_expr.get('callee', {})
    if (guard.get('guard_kind') not in ('assert', 'require')
            or check not in ('compiler_builtin', 'compiler_local_boolean_revert')
            or call['order'] != guard['order'] or call_expr.get('kind') != 'call'
            or len(call_expr.get('arguments', [])) != 1
            or _key(call_expr['arguments'][0]) != _key(condition)
            or check == 'compiler_builtin' and callee != dict(kind='builtin', role=guard['guard_kind'])
            or check == 'compiler_local_boolean_revert' and callee.get('kind') != 'symbol'
            or not any(r.get('operation_id') == operation['id'] and r.get('source_order') == 'after'
                       for r in guard.get('operation_relations', []))
            or sum(1 for _ in _nodes(condition)) > 128 or not _pure(condition, types, bits)):
        return None
    condition_keys = {_key(x) for x in _nodes(condition)}
    for other in operations:
        if other['id'] in (write['id'], call['id'], operation['id']):
            continue
        if (other.get('operation') != 'arithmetic' or _key(other.get('expression')) not in condition_keys
                or not guard['order'] <= other['order'] < returned['order']):
            return None
    if _truth_under_wrap(condition, expr['operator'], *operands, targets[0]) != frozenset((False,)):
        return None
    return dict(rule='reported_arithmetic_rollback', operation_id=operation['id'],
                evidence_ids=[entry['id'], write['id'], operation['id'], returned['id'], guard['id']],
                condition='If this exact unsigned operation wraps, its unchanged result and operands force the '
                          'subsequent mandatory check false, reverting before return. This proves rollback of '
                          'incorrect arithmetic, not that the operation is mathematically in range.')


def arithmetic_postconditions(packet, candidate):
    """Return proofs only when every exact reported operation is discharged."""
    if (candidate.get('category') != 'SWC-101' or candidate.get('deferred_evidence_ids')
            or packet.get('compiler', {}).get('status') != 'known'):
        return []
    version = packet['compiler'].get('version')
    if (not isinstance(version, list) or len(version) != 3 or any(type(x) is not int for x in version)
            or not [0, 0, 0] < version < [0, 8, 0]):
        return []
    facts = {f['id']: f for f in _facts(packet, candidate)}
    reports = [f for f in facts.values() if f.get('kind') == 'report']
    if (not reports or any(f.get('kind') == 'missing_fact' for f in facts.values())
            or any(not r.get('operation_ids') or not set(r['operation_ids']) <= set(r.get('direct_operation_ids', []))
                   for r in reports)):
        return []
    reported = sorted({oid for r in reports for oid in r['operation_ids']})
    proofs = []
    for oid in reported:
        operation = facts.get(oid)
        if operation is None:
            return []
        proof = _operation_proof(packet, candidate, facts, operation)
        if proof is None:
            return []
        proofs.append(proof)
    return proofs
