"""Bounded false-result evaluation, distinct from complete protection proofs.

A symbol-occurrence relation is enough to describe require(FALSE) *if reached*.
It is never an SSA, compiler-binding, or dominance certificate. Only complete
compiler paths or the existing complete if-chain verifier grant proof authority.
"""
from contract_evidence.evidence.protocol.evidence_reasoning import _facts
from contract_evidence.verification.core.evidence_grounding import bindings
from contract_evidence.evidence.model.evidence_packet import _Projection


def _false_value(expression, operation, symbols, direct):
    """Three-valued, side-effect-free Boolean substitution; unknown stays None."""
    if not isinstance(expression, dict):
        return None
    if direct and expression == operation.get('expression'):
        return False
    kind = expression.get('kind')
    if kind == 'symbol':
        return False if expression.get('id') in symbols else None
    if kind == 'literal' and type(expression.get('value')) is bool:
        return expression['value']
    if kind == 'unary' and expression.get('operator') == '!':
        value = _false_value(expression.get('operand'), operation, symbols, direct)
        return None if value is None else not value
    if kind != 'binary' or len(expression.get('operands', [])) != 2:
        return None
    left, right = [_false_value(e, operation, symbols, direct) for e in expression['operands']]
    operator = expression.get('operator')
    if operator == '&&':
        return False if left is False or right is False else True if left is True and right is True else None
    if operator == '||':
        return True if left is True or right is True else False if left is False and right is False else None
    if operator in ('==', '!=') and left is not None and right is not None:
        return (left == right) if operator == '==' else (left != right)
    return None


def _pure(expression, operation, direct=False):
    """Never substitute through a predicate that may change its own inputs."""
    if not isinstance(expression, dict):
        return False
    if direct and expression == operation.get('expression'):
        return True
    kind = expression.get('kind')
    if kind in ('symbol', 'builtin', 'literal'):
        return True
    if kind == 'unary' and expression.get('operator') in ('!', '~', '+', '-'):
        return _pure(expression.get('operand'), operation, direct)
    if kind in ('binary', 'tuple'):
        return bool(expression.get('operands')) and all(
            _pure(value, operation, direct) for value in expression['operands'])
    if kind == 'index':
        return _pure(expression.get('base'), operation, direct) and _pure(expression.get('index'), operation, direct)
    if kind == 'member':
        return _pure(expression.get('base'), operation, direct)
    if kind == 'type_conversion':
        return all(_pure(value, operation, direct) for value in expression.get('arguments', []))
    return False


def _check_operations(facts, operation, guard):
    return [f for f in facts.values() if f.get('kind') == 'operation'
            and f.get('function_id') == operation.get('function_id') and f.get('order') == guard.get('order')
            and f.get('expression', {}).get('kind') == 'call'
            and f['expression'].get('arguments', [])[:1] == [guard.get('condition')]]


def _builtin_rollback(guard, checks):
    if guard.get('rollback_check') == 'compiler_builtin':
        return True
    builtin = dict(kind='builtin', role=guard['guard_kind'])
    compiler_checks = [f for f in checks if f.get('indexing_mode') == 'ast']
    if compiler_checks:
        return all(f['expression'].get('callee') == builtin for f in compiler_checks)
    # A conventional lexical builtin supports only a conditional local reading;
    # the caller still receives no compiler/dominance proof from this fallback.
    return bool(checks) and all(f['expression'].get('callee') == builtin for f in checks)


def _exact_report_binding(facts, operation):
    reports = [f for f in facts.values() if f.get('kind') == 'report'
               and operation['id'] in f.get('operation_ids', [])]
    # Exact metadata may enumerate multiple calls. It binds each result guard
    # independently without proving that every reported call is protected.
    return (bool(reports) and all(r.get('alignment') in ('aligned', 'ambiguous')
            and operation['id'] in r.get('direct_operation_ids', [])
            and set(r.get('operation_ids', [])) <= set(r.get('direct_operation_ids', [])) for r in reports))


def _complete_entry(facts, candidate, operation):
    """No loops, returns, assembly, modifiers, omitted operations, or lexical AST."""
    entry = facts.get(operation.get('function_id'), {})
    local = [f for f in facts.values() if f.get('function_id') == entry.get('id')]
    operations = [f for f in local if f.get('kind') == 'operation']
    guards = [f for f in local if f.get('kind') == 'guard']
    if (entry.get('function_kind') != 'function' or entry.get('visibility') not in ('public', 'external')
            or entry.get('body_shape') not in ('single_expression', 'two_expressions', 'if_chain', 'acyclic_body', 'result_guard_body')
            or entry.get('modifier_count') != 0 or type(entry.get('branch_count')) is not int
            or entry['branch_count'] != sum(g.get('guard_kind') == 'if' for g in guards)
            or [r['indexed_operation_count'] for r in candidate.get('operation_inventory', [])
                if r['function_id'] == entry.get('id')] != [len(operations)]
            or any(f.get('indexing_mode') != 'ast' for f in operations)
            or any(f.get('kind') == 'control_transfer' for f in local)
            or any(f.get('missing_kind') in ('unresolved_control_flow', 'expression_structure_unknown')
                   and entry.get('id') in f.get('related_ids', []) for f in facts.values())):
        return False
    for fact in [*operations, *guards]:
        path = fact.get('control_path')
        if not isinstance(path, list):
            return False
        prefix = []
        for step in path:
            guard = facts.get(step.get('guard_id'), {})
            if (guard.get('guard_kind') != 'if' or guard.get('function_id') != entry['id']
                    or guard.get('control_path') != prefix
                    or step.get('branch') not in ('true_branch', 'false_branch')):
                return False
            prefix = [*prefix, step]
    return True


def _success_symbols(operation):
    binding = operation.get('result_binding', {})
    if binding.get('status') != 'assigned':
        return set()
    if 'slots' in binding:
        return {r['symbol_id'] for r in binding['slots'] if r.get('index') == 0}
    # The lexical extractor only records one declared bool destination. More
    # than one destination without typed slot identity cannot identify success.
    symbols = binding.get('symbol_ids', [])
    return set(symbols) if len(symbols) == 1 else set()


def _abort_proof(packet, candidate, facts, operation, guard, relation, symbols, channels):
    if not _complete_entry(facts, candidate, operation):
        return None
    reports = [f for f in facts.values() if f.get('kind') == 'report']
    if (len(bindings(packet, candidate)['reported_operations']) != 1 or not reports
            or any(operation['id'] not in r.get('direct_operation_ids', []) for r in reports)
            or relation.get('source_order') != 'after'
            or relation.get('scope_relation') != 'encloses_risk_syntax'
            or not any(c.get('binding_basis') == 'compiler_ast' for c in channels)):
        return None
    types = {s['id']: s for s in packet.get('symbol_types', [])}
    if not symbols or any(types.get(s, {}).get('type_basis') != 'compiler_ast'
                          or types[s].get('type_family') != 'boolean' for s in symbols):
        return None
    # Restrict assignment proofs to actual local/parameter bool identities.
    # Persistent flags can be rewritten through foreign calls or storage aliases.
    def state_symbol(value):
        if isinstance(value, dict):
            return (value.get('kind') == 'symbol' and value.get('id') in symbols
                    and value.get('role') == 'state') or any(state_symbol(v) for v in value.values())
        return isinstance(value, list) and any(state_symbol(v) for v in value)
    if state_symbol(guard.get('condition')):
        return None
    guard_path, operation_path = guard.get('control_path'), operation.get('control_path')
    if operation_path[:len(guard_path)] != guard_path:
        return None
    # Inventory writes independently; do not trust an accidentally empty relation.
    if any(f.get('kind') == 'operation' and f.get('function_id') == operation['function_id']
           and operation['order'] < f.get('order', -1) < guard['order']
           and symbols & _Projection.written_symbols(f.get('expression')) for f in facts.values()):
        return None
    checks = [f for f in facts.values() if f.get('kind') == 'operation'
              and f.get('function_id') == operation['function_id'] and f.get('order') == guard.get('order')
              and f.get('expression', {}).get('callee') == dict(kind='builtin', role=guard['guard_kind'])
              and f.get('expression', {}).get('arguments', [])[:1] == [guard.get('condition')]
              and f.get('control_path') == guard_path]
    if len(checks) != 1:
        return None
    return dict(rule='reported_result_guard_aborts', operation_id=operation['id'],
                evidence_ids=[operation['function_id'], operation['id'], checks[0]['id'], guard['id']],
                condition='The exact compiler-bound success flag is false. This mandatory require/assert '
                          'rejects it on the complete acyclic modifier-free path and rolls back the transaction.')


def result_guard_constraints(packet, candidate):
    result = dict(blocking_proofs=[], protection_obligations=[], unresolved_guard_ids=[], evaluations=[])
    if candidate.get('category') != 'SWC-104':
        return result
    facts = {f['id']: f for f in _facts(packet, candidate)}
    from contract_evidence.verification.core.evidence_semantics import result_guard_proofs, result_guard_local_effects
    result['blocking_proofs'] = result_guard_proofs(packet, candidate)
    local_effects = result_guard_local_effects(packet, candidate)
    for oid in bindings(packet, candidate)['reported_operations']:
        operation = facts.get(oid, {})
        if operation.get('operation') != 'external_call':
            continue
        channels = [f for f in facts.values() if f.get('kind') == 'call_relation'
                    and (f.get('function_id'), f.get('order')) == (operation.get('function_id'), operation.get('order'))
                    and f.get('resolution') == 'external_boundary'
                    and f.get('external_boundary', {}).get('failure_reporting') == 'success_flag']
        if not channels:
            continue
        success = _success_symbols(operation)
        for guard in facts.values():
            if (guard.get('kind') != 'guard' or guard.get('function_id') != operation.get('function_id')
                    or guard.get('guard_kind') not in ('if', 'require', 'assert')):
                continue
            for relation in guard.get('operation_relations', []):
                if relation.get('operation_id') != oid:
                    continue
                direct = (guard.get('condition') == operation.get('expression')
                          and relation.get('source_order') == 'overlaps'
                          and relation.get('scope_relation') == 'encloses_risk_syntax')
                symbols = success & set(relation.get('result_symbol_ids', []))
                assigned = (bool(symbols) and relation.get('value_relation') == 'symbol_identity_only'
                            and relation.get('source_order') == 'after')
                if not (direct or assigned):
                    continue
                writes = set(relation.get('intervening_write_ids', []))
                if assigned:
                    writes.update(f['id'] for f in facts.values() if f.get('kind') == 'operation'
                                  and f.get('function_id') == operation.get('function_id')
                                  and operation['order'] < f.get('order', -1) < guard['order']
                                  and symbols & _Projection.written_symbols(f.get('expression')))
                checks = _check_operations(facts, operation, guard)
                pure = _pure(guard.get('condition'), operation, direct) and all(
                    all(_pure(arg, operation, direct and i == 0)
                        for i, arg in enumerate(check['expression'].get('arguments', []))) for check in checks)
                value = None if writes or not pure else _false_value(guard.get('condition'), operation, symbols, direct)
                kind = guard['guard_kind']
                effect = ('transaction_revert' if value is False else 'passes' if value is True else 'unknown')
                if kind in ('require', 'assert') and not _builtin_rollback(guard, checks):
                    effect = 'unknown'
                if kind == 'if':
                    effect = 'false_branch' if value is False else 'true_branch' if value is True else 'unknown'
                optional = relation.get('scope_relation') != 'encloses_risk_syntax'
                proof = None
                if not writes and value is False and effect == 'transaction_revert' and not optional:
                    proof = _abort_proof(packet, candidate, facts, operation, guard, relation, symbols, channels)
                    if proof:
                        result['blocking_proofs'].append(proof)
                proved = proof is not None or any(p['operation_id'] == oid and guard['id'] in p['evidence_ids']
                                                  for p in result['blocking_proofs'])
                protection = 'proved' if proved else 'optional' if optional else 'not_proven'
                if (assigned and not proved and not optional and not writes
                        and effect == 'transaction_revert' and _exact_report_binding(facts, operation)):
                    protection = 'unresolved'
                    result['unresolved_guard_ids'].append(guard['id'])
                if (direct and not proved and not optional and not writes and effect == 'false_branch'
                        and any(row['operation_id'] == oid and guard['id'] in row['evidence_ids']
                                for row in local_effects)):
                    protection = 'unresolved'
                    result['unresolved_guard_ids'].append(guard['id'])
                result['evaluations'].append(dict(operation_id=oid, guard_id=guard['id'],
                    evidence_ids=[oid, guard['id']], binding_basis='direct_expression' if direct else 'symbol_identity_only',
                    false_condition_value=value, false_effect=effect, scope_relation=relation.get('scope_relation'),
                    intervening_write_ids=sorted(writes), global_protection=protection))
                result['protection_obligations'].append(dict(rule='reported_result_guard', guard_id=guard['id'],
                    evidence=[oid, guard['id']], condition='This exact call result has a supplied guard. Substitute FALSE '
                    'into the success flag, respecting intervening writes, guard polarity and optional paths. '
                    'The local evaluation describes the guard if reached; lexical occurrence alone does not prove '
                    'dominance or unconditional rollback. Do not describe this result as ignored. A false result '
                    'can also be handled by safely skipping success-only effects.'))
    result['unresolved_guard_ids'] = sorted(set(result['unresolved_guard_ids']))
    return result
