"""Local unsigned range certificates; no storage/entry reachability assumptions."""
from contract_evidence.evidence.protocol.evidence_reasoning import _facts
from contract_evidence.verification.core.evidence_semantics import _nodes


def _bits(value):
    bits = value.get('bits')
    if value.get('type_family', value.get('role')) != 'unsigned_integer' or type(bits) is not int or bits not in range(8, 257, 8):
        raise ValueError('unknown_unsigned_type')
    return bits


def _range(expression, types):
    premises = []
    count = 0

    def interval(node, depth=0):
        nonlocal count
        count += 1
        if not isinstance(node, dict) or count > 128 or depth > 16:
            raise ValueError('unsupported_expression')
        kind = node.get('kind')
        if kind == 'literal' and node.get('literal_kind') == 'integer':
            value = node.get('value')
            if type(value) is not int or not 0 <= value < 2**256:raise ValueError('unsupported_literal')
            return value, value
        if kind == 'tuple' and len(node.get('operands', [])) == 1:
            return interval(node['operands'][0], depth+1)
        if kind == 'symbol':
            typ = types[node['id']]
            if typ.get('type_basis') != 'compiler_ast':raise ValueError('untyped_symbol')
            return 0, 2**_bits(typ)-1
        if kind == 'index':
            # Each read is independently arbitrary. No key equality, alias or
            # stable storage version is needed for this universal value bound.
            if any(n.get('kind') in ('binary', 'unary', 'assignment', 'call', 'type_conversion',
                                     'unknown_expression', 'lexical_features') for n in _nodes(node)):
                raise ValueError('unsupported_index_expression')
            return 0, 2**_bits(node)-1
        if kind == 'type_conversion':
            target = node.get('callee', {})
            if target.get('kind') != 'builtin' or len(node.get('arguments', [])) != 1:
                raise ValueError('unsupported_conversion')
            limit = 2**_bits(target)-1
            arg = node['arguments'][0]
            if (target['bits'] == 256 and arg.get('kind') == 'call'
                    and arg.get('callee') in (dict(kind='builtin', role='keccak256'), dict(kind='builtin', role='sha256'))):
                # A compiler-bound bytes32 hash fits uint256. Its input remains
                # opaque, but do not erase visible arithmetic nested inside it.
                if any(n.get('kind') in ('binary', 'unary', 'assignment', 'type_conversion',
                                        'unknown_expression', 'lexical_features') for n in _nodes(arg)):
                    raise ValueError('unverified_hash_input_arithmetic')
                return 0, limit
            lo, hi = interval(arg, depth+1)
            if hi > limit:raise ValueError('narrowing_conversion')
            return lo, hi
        if kind != 'binary' or len(node.get('operands', [])) != 2:
            raise ValueError('unsupported_expression')
        limit = 2**_bits(node)-1
        (alo, ahi), (blo, bhi) = [interval(n, depth+1) for n in node['operands']]
        if max(ahi, bhi) > limit:raise ValueError('inconsistent_operand_width')
        operator = node.get('operator')
        if operator == '+':lo, hi = alo+blo, ahi+bhi
        elif operator == '-':lo, hi = alo-bhi, ahi-blo
        elif operator == '*':lo, hi = alo*blo, ahi*bhi
        elif operator == '%':
            if bhi == 0:raise ValueError('no_successful_modulo_evaluation')
            lo, hi = 0, min(ahi, bhi-1)
            if blo == 0:
                premises.append(dict(kind='nonzero_divisor_if_evaluated', expression=node['operands'][1]))
        else:raise ValueError('unsupported_operator')
        if lo < 0 or hi > limit:raise ValueError('possible_nested_wrap')
        return lo, hi

    result = interval(expression)
    return list(result), premises


def arithmetic_range_proofs(packet, candidate):
    """All reported +/-/* sites stay in range whenever that operation evaluates.

    Modulo-zero and opaque callees are separate questions. No statement here
    establishes that a complete entry returns, or that all its operations are safe.
    """
    if candidate['category'] != 'SWC-101' or candidate.get('deferred_evidence_ids'):return []
    compiler = packet.get('compiler', {})
    if compiler.get('status') != 'known' or not [0, 0, 0] < compiler.get('version', []) < [0, 8, 0]:return []
    from contract_evidence.verification.core.evidence_grounding import bindings
    facts = {f['id']: f for f in _facts(packet, candidate)}
    operations = bindings(packet, candidate)['reported_operations']
    reports = [f for f in facts.values() if f['kind'] == 'report']
    if not operations or not reports or len(operations) > 8:return []
    if any(not r.get('operation_ids') or not set(r['operation_ids']) <= set(r.get('direct_operation_ids', [])) for r in reports):return []
    # bindings() filters to facts in this candidate's scope. A missing reported
    # operation is a proof gap even when no deferred metadata announces it.
    if {oid for r in reports for oid in r['operation_ids']} != set(operations):return []
    types = {t['id']: t for t in packet.get('symbol_types', [])}
    proofs = []
    try:
        for oid in operations:
            op = facts[oid]; expr = op.get('expression', {})
            if (op.get('indexing_mode') != 'ast' or op.get('operation') != 'arithmetic'
                    or expr.get('kind') != 'binary' or expr.get('operator') not in ('+', '-', '*')):return []
            bounds, premises = _range(expr, types)
            proofs.append(dict(rule='typed_expression_arithmetic_in_range', operation_id=oid,
                evidence_ids=[op['function_id'], oid], bits=_bits(expr), result_bounds=bounds, premises=premises,
                scope='reported_arithmetic_operation_only',
                condition='Compiler-typed operand ranges keep this exact arithmetic operation in range whenever '
                          'it evaluates. Nested modulo must have evaluated with a nonzero divisor; this does not '
                          'prove that divisor is always nonzero or that the entry, callees or other operations are safe.'))
    except (KeyError, ValueError, TypeError):
        return []
    return proofs
