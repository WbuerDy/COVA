"""Operation-scoped nonblocking witnesses under an exact native-failure premise.

These relationships do not prove continuation or vulnerability. They only stop
an already-completed entry predicate (or the native success flag itself) from
being presented as rollback of that same call's false result. Unknown ordering,
repetition, caller continuations and modifier suffixes remain available.
"""
from contract_evidence.evidence.protocol.evidence_reasoning import _facts, _unknown_expression


def _if_path(fact, facts, function_id):
    path = fact.get('control_path')
    if not isinstance(path, list):
        return None
    prefix = []
    for step in path:
        guard = facts.get(step.get('guard_id'), {})
        if (guard.get('function_id') != function_id or guard.get('guard_kind') != 'if'
                or guard.get('control_path') != prefix
                or step.get('branch') not in ('true_branch', 'false_branch')):
            return None
        prefix = [*prefix, step]
    return path


def _complete_nonrepeating_function(facts, candidate, function_id):
    """Inventory and site paths certify this limited ordering, never reachability."""
    local = [f for f in facts.values() if f.get('function_id') == function_id]
    operations = [f for f in local if f.get('kind') == 'operation']
    if ([r.get('indexed_operation_count') for r in candidate.get('operation_inventory', [])
         if r.get('function_id') == function_id] != [len(operations)]
            or any(f.get('indexing_mode') != 'ast' for f in operations)
            or any(_unknown_expression(f.get('expression', {})) for f in operations)):
        return False
    for fact in facts.values():
        if (fact.get('missing_kind') in ('unresolved_control_flow', 'expression_structure_unknown')
                and (not fact.get('related_ids') or function_id in fact['related_ids'])):
            return False
    for fact in local:
        if fact.get('kind') not in ('operation', 'guard', 'control_transfer', 'call_relation'):
            continue
        if type(fact.get('order')) is not int or _if_path(fact, facts, function_id) is None:
            return False
        if fact.get('guard_kind') in ('for', 'while', 'unknown'):
            return False
        # Calls into helpers can revisit this body. This narrow certificate does
        # not infer a recursion/repetition proof from a partial call graph.
        if fact.get('kind') == 'call_relation' and fact.get('resolution') != 'external_boundary':
            return False
    return True


def _modifier_chain(facts, candidate, function_id):
    applications = [f for f in facts.values() if f.get('function_id') == function_id
                    and f.get('guard_kind') == 'modifier_application']
    count = facts.get(function_id, {}).get('modifier_count')
    if count is not None and count != len(applications):
        return None
    result = []
    by_id = {f['id']: f for f in applications}
    for application in applications:
        alternatives = application.get('alternatives', [])
        if (application.get('resolution') != 'resolved'
                or application.get('binding_basis') != 'compiler_ast' or len(alternatives) != 1):
            return None
        alternative = alternatives[0]
        target = alternative.get('target_function_id')
        placeholders = alternative.get('placeholders', [])
        if (alternative.get('binding_status') != 'bound_syntax'
                or alternative.get('placeholder_count') != 1 or len(placeholders) != 1
                or facts.get(target, {}).get('function_kind') != 'modifier'
                or type(placeholders[0].get('order')) is not int
                or _if_path(placeholders[0], facts, target) is None
                or not _complete_nonrepeating_function(facts, candidate, target)):
            return None
        continuation = application.get('continuation_guard_id')
        if continuation:
            if continuation not in by_id:
                return None
        elif application.get('continuation_function_id') != function_id:
            return None
        segments = alternative.get('segments', [])
        before = [s for s in segments if s.get('phase') == 'before_placeholder']
        after = [s for s in segments if s.get('phase') == 'after_placeholder']
        point = placeholders[0]['order']
        if (len(segments) != 2 or len(before) != 1 or len(after) != 1
                or any(type(s.get(k)) is not int for s in segments for k in ('start_order', 'end_order'))
                or not before[0]['start_order'] <= before[0]['end_order'] <= point
                or not point < after[0]['start_order'] <= after[0]['end_order']):
            return None
        result.append((application, alternative, placeholders[0]))
    # A malformed cycle cannot certify that this chain enters the body once.
    for application in applications:
        seen = set()
        while application.get('continuation_guard_id'):
            if application['id'] in seen:
                return None
            seen.add(application['id'])
            application = by_id[application['continuation_guard_id']]
    return result


def _guard_operation_ids(guard, facts):
    """Only the exact AST builtin wrapper shares the guard's precondition role."""
    if guard.get('guard_kind') not in ('require', 'assert'):
        return []
    return [f['id'] for f in facts.values() if f.get('kind') == 'operation'
            and f.get('indexing_mode') == 'ast'
            and (f.get('function_id'), f.get('order'), f.get('control_path'))
            == (guard.get('function_id'), guard.get('order'), guard.get('control_path'))
            and f.get('expression', {}).get('callee')
            == dict(kind='builtin', role=guard['guard_kind'])
            and f['expression'].get('arguments', [])[:1] == [guard.get('condition')]]


def _call_constituents(operation, facts):
    """Unique compiler subexpressions are evaluated before this call returns.

    Source preorder gives argument expressions larger order values than their
    enclosing call. Structural occurrence and operation uniqueness are both
    required; duplicate expressions remain unresolved rather than guessing a
    source range absent from this packet.
    """
    expressions = []

    def walk(value):
        if isinstance(value, dict):
            expressions.append(value)
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    for value in operation.get('expression', {}).values():
        walk(value)
    local = [f for f in facts.values() if f.get('kind') == 'operation'
             and f.get('function_id') == operation.get('function_id')]
    result = []
    for fact in local:
        expression = fact.get('expression')
        if (fact['id'] != operation['id'] and fact.get('indexing_mode') == 'ast'
                and type(fact.get('order')) is int and fact['order'] > operation['order']
                and fact.get('control_path') == operation.get('control_path')
                and expressions.count(expression) == 1
                and sum(other.get('expression') == expression for other in local) == 1):
            result.append(fact['id'])
    return result


def failure_scope(packet, candidate, bound):
    """Return per-operation exclusions; callers must preserve mixed-report scope.

    ``bound`` is the already-computed binding dictionary. This function never
    calls bindings or constraints, so it is safe to integrate inside either.
    """
    result = dict(operation_exclusions=[])
    if candidate.get('category') != 'SWC-104':
        return result
    from contract_evidence.verification.core.evidence_grounding import _invoked_success_operation
    facts = {f['id']: f for f in _facts(packet, candidate)}
    protection_scope = set(bound.get('protection_scope', []))
    for operation_id in bound.get('reported_operations', []):
        operation = facts.get(operation_id, {})
        invoked = _invoked_success_operation(operation.get('expression', {}))
        reports = [f for f in facts.values() if f.get('kind') == 'report'
                   and operation_id in f.get('operation_ids', [])]
        if (operation.get('operation') != 'external_call' or operation.get('indexing_mode') != 'ast'
                or type(operation.get('order')) is not int or invoked is None or not reports
                or any(r.get('alignment') not in ('aligned', 'ambiguous')
                       or operation_id not in r.get('direct_operation_ids', []) for r in reports)):
            continue
        channels = [f['id'] for f in facts.values() if f.get('kind') == 'call_relation'
                    and f.get('binding_basis') == 'compiler_ast' and f.get('resolution') == 'external_boundary'
                    and (f.get('function_id'), f.get('order'), f.get('control_path'))
                    == (operation.get('function_id'), operation.get('order'), operation.get('control_path'))
                    and f.get('external_boundary', {}).get('operation') == invoked
                    and f.get('external_boundary', {}).get('failure_reporting') == 'success_flag']
        if not channels:
            continue
        relationships = []

        def add(rule, ids, evidence, condition):
            ids = sorted(set(ids) & protection_scope)
            if ids:
                relationships.append(dict(rule=rule, protection_ids=ids,
                    evidence_ids=sorted({operation_id, *channels, *evidence}), condition=condition))

        if operation.get('failure_check', {}).get('status') != 'all_failure_paths_revert':
            add('native_false_result_is_not_rollback', [operation_id], [],
                'Assume this exact native call executes and returns false. Its success flag alone '
                'does not establish rollback; assess result checks and caller continuation separately.')
        function_id = operation['function_id']
        entry = facts.get(function_id, {})
        # A public function can also be used as an internal helper. A later
        # invocation may revisit the same guard; the local entry certificate
        # deliberately does not prove whole-caller invocation order.
        has_bound_caller = any(f.get('kind') == 'call_relation'
            and f.get('binding_basis') == 'compiler_ast' and f.get('resolution') == 'resolved'
            and any(a.get('target_function_id') == function_id and a.get('binding_status') == 'bound_syntax'
                    for a in f.get('alternatives', [])) for f in facts.values())
        if (entry.get('function_kind') == 'function' and entry.get('visibility') in ('public', 'external')
                # Candidate context may omit a function-pointer or this.f caller.
                # Only a complete-source compiler reference certificate closes
                # those invocation contexts; a missing edge in this packet does not.
                and entry.get('entry_reference_scope') == 'no_local_references'
                and not has_bound_caller and not candidate.get('deferred_evidence_ids')
                and _complete_nonrepeating_function(facts, candidate, function_id)):
            modifiers = _modifier_chain(facts, candidate, function_id)
            if modifiers is not None:
                add('native_call_argument_evaluation_precedes_failure', _call_constituents(operation, facts),
                    [function_id], 'These unique AST subexpressions are part of this exact call. '
                    'Their evaluation completed before the assumed false result; they do not check that result.')
                for guard in facts.values():
                    path = _if_path(guard, facts, function_id)
                    if (guard.get('function_id') != function_id or guard.get('guard_kind') not in ('if', 'require', 'assert')
                            or type(guard.get('order')) is not int or guard['order'] >= operation['order']
                            or path is None or operation.get('control_path', [])[:len(path)] != path
                            or not any(r.get('operation_id') == operation_id and r.get('source_order') == 'before'
                                       and r.get('scope_relation') == 'encloses_risk_syntax'
                                       for r in guard.get('operation_relations', []))):
                        continue
                    ids = [guard['id'], *_guard_operation_ids(guard, facts)]
                    add('entry_precondition_before_reported_failure', ids, [function_id, *ids],
                        'Assume the exact reported call has executed and returned false. This earlier '
                        'nonrepeating entry predicate has already completed and cannot handle that false result.')
                for application, alternative, placeholder in modifiers:
                    target = alternative['target_function_id']
                    local = [f for f in facts.values() if f.get('function_id') == target]
                    point = placeholder['order']
                    for guard in local:
                        path = _if_path(guard, facts, target)
                        if (guard.get('guard_kind') not in ('if', 'require', 'assert')
                                or guard.get('order', point) >= point or path is None
                                or placeholder['control_path'][:len(path)] != path):
                            continue
                        ids = [guard['id'], *_guard_operation_ids(guard, facts)]
                        add('modifier_prefix_before_reported_failure', ids,
                            [function_id, application['id'], target, *ids],
                            'This compiler-bound modifier has one nonrepeating placeholder. Its prefix '
                            'predicate completed before entry to the body containing the assumed failed call.')
                    # The application denotes the whole modifier; retain it if
                    # any suffix fact could still roll the transaction back.
                    suffix = [f for f in local if f.get('kind') in
                              ('operation', 'guard', 'control_transfer', 'call_relation') and f.get('order', point) >= point]
                    if not suffix:
                        add('modifier_application_has_only_entry_preconditions', [application['id']],
                            [function_id, target, application['id']],
                            'This resolved single-placeholder modifier has no indexed suffix effects. '
                            'Its entry gate cannot roll back the already-executed call on a false result.')
        excluded = sorted({key for row in relationships for key in row['protection_ids']})
        if excluded:
            result['operation_exclusions'].append(dict(operation_id=operation_id,
                evidence_ids=excluded, relationships=relationships))
    return result
