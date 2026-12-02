"""Checked counterexamples to a reported mechanism; no textual verdict rules."""


def absence_proofs(candidate, facts, bound):
    category = candidate['category']; operations = bound['reported_operations']
    if category not in ('SWC-124', 'SWC-115') or not operations:
        return []
    proofs = []
    for oid in operations:
        op = facts[oid]; expr = op.get('expression', {})
        if op.get('indexing_mode') != 'ast':
            return []
        if category == 'SWC-124':
            callee = expr.get('callee', {}); base = callee.get('base', {})
            if (expr.get('kind') != 'call' or callee.get('kind') != 'member'
                    or callee.get('role') != 'array_push' or base.get('role') != 'state'):
                return []
            relations = [f for f in facts.values() if f.get('kind') == 'state_relation'
                         and f.get('state_id') == base.get('id')
                         and f.get('array_length_policy') == 'native_append_only']
            if len(relations) != 1:
                return []
            relation = relations[0]
            accesses = [a for w in relation.get('writers', []) for a in w.get('accesses', [])]
            if not accesses or any(a.get('binding_basis') != 'compiler_ast'
                                   or a.get('access_basis') != 'array_mutator' for a in accesses):
                return []
            proofs.append(dict(rule='native_append_without_arbitrary_length_write', operation_id=oid,
                evidence_ids=[oid, relation['id']],
                condition='Compiler-bound native append; the declaring-contract inventory allows only native length mutation. '
                          'This operation is not an attacker-selected arbitrary storage write. No whole-contract safety claim.'))
        else:
            if expr != dict(kind='builtin', role='transaction_origin'):
                return []
            matches = []
            for guard in facts.values():
                condition = guard.get('condition', {}); operands = condition.get('operands', [])
                if (guard.get('kind') != 'guard' or guard.get('function_id') != op.get('function_id')
                        or guard.get('guard_kind') not in ('if', 'require', 'assert')
                        or condition.get('kind') != 'binary' or condition.get('operator') != '=='
                        or len(operands) != 2
                        or operands not in ([dict(kind='builtin', role='transaction_origin'),
                                             dict(kind='builtin', role='message_sender')],
                                            [dict(kind='builtin', role='message_sender'),
                                             dict(kind='builtin', role='transaction_origin')])
                        or not any(r.get('operation_id') == oid and r.get('source_order') == 'overlaps'
                                   and r.get('scope_relation') == 'encloses_risk_syntax'
                                   for r in guard.get('operation_relations', []))):
                    continue
                matches.append(guard['id'])
            if len(matches) != 1:
                return []
            proofs.append(dict(rule='origin_sender_equality_not_impersonation', operation_id=oid,
                evidence_ids=[oid, matches[0]],
                condition='This exact origin occurrence only compares origin with immediate sender. '
                          'Equality excludes an intermediary; it is not authorization of an intermediary by victim origin. '
                          'Other uses of origin and other access-control mechanisms remain separate candidates.'))
    return proofs
