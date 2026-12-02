"""Additional compiler evidence for locating an already admitted access-control review."""
from .entry_review import _condition
from .static_authority_review import _Authority, _params
from .universal_op_index import _expression, _identifier, _kind, _type
from contract_evidence.source.blind_spots.builtins import magic


def _is_actor(view, expr):
    return magic(view.view.bridge, expr) == 'msg.sender'


def _identity_test(view, node):
    """A caller actually participates in this predicate; its truth need not be sufficient."""
    if node.get('function'):
        return None
    kind, operator = _kind(node), node.get('operator')
    if kind == 'BinaryOperation':
        left, right = node['leftExpression'], node['rightExpression']
        if operator in ('&&', '||'):
            return _identity_test(view, left) or _identity_test(view, right)
        if operator in ('==', '!='):
            for actor, other in ((left, right), (right, left)):
                if _is_actor(view, actor) and not _is_actor(view, other) and _type(other).startswith('t_address'):
                    return node
    if kind == 'UnaryOperation' and operator == '!':
        return _identity_test(view, node['subExpression'])
    if (kind == 'IndexAccess' and _type(node) == 't_bool' and _is_actor(view, node['indexExpression'])
            and view.view.state_roots(node['baseExpression'])):
        return node
    if (kind == 'FunctionCall' and node.get('kind') == 'functionCall' and _type(node) == 't_bool'
            and _type(_expression(node)).startswith(('t_function_external_view', 't_function_external_pure'))
            and any(_is_actor(view, a) for a in node.get('arguments', []))):
        return node


def _entry_for(view, owner):
    if owner in view.view.abi:
        return owner, None
    callers = [(entry, call) for entry, call, kind in view.view.calls_to[owner]
               if kind == 'internal' and entry in view.view.abi and view.raw[entry].get('scope') == view.raw[owner].get('scope')]
    # A single unambiguous, compiler-resolved ABI caller gives the helper a specific citation.
    return callers[0] if len(callers) == 1 else (None, None)


def _effect(view, stmt):
    if _kind(stmt) != 'ExpressionStatement':
        return None
    expr = _expression(stmt)
    if expr.get('id') not in view.nodes:
        return None
    view.view.inspect(expr)
    if view.view.writes.get(expr['id']) or (view.view.is_external(expr) and
            _type(_expression(expr)).startswith(('t_function_external_nonpayable','t_function_external_payable'))):
        return expr


def _adjacent_effect(view, stmt):
    parent = view.raw.get(view.view.parent(stmt['id']), {})
    siblings = parent.get('statements', [])
    return next((_effect(view, nxt) for current, nxt in zip(siblings, siblings[1:])
                 if current['id'] == stmt['id']), None)


def _guard_observations(view):
    for ident, stmt in view.raw.items():
        if ident not in view.nodes or _kind(stmt) not in ('ExpressionStatement', 'IfStatement'):
            continue
        owner = view.view.owners[ident]
        if owner is None:
            continue
        entry, call = _entry_for(view, owner)
        if entry is None:
            continue
        cond = _condition(stmt)
        if not cond:
            continue
        proof = _identity_test(view, cond)
        if proof is None:
            continue
        primary = cond if _kind(stmt) == 'IfStatement' else _expression(stmt)
        main = view.point(primary['id'])
        if not main['concrete']:
            continue
        effect = _adjacent_effect(view, stmt)
        links = [('caller_identity_predicate', proof)]
        if effect:
            links.append(('consequent_operation', effect))
        if call is not None:
            links.append(('abi_to_helper_call', view.raw[call]))
        links.append(('abi_entry_declaration', view.raw[entry]))
        related = []
        seen = {primary['id']}
        for role, node in links:
            if node['id'] not in seen:
                related.append(view.point(node['id'], role))
                seen.add(node['id'])
        yield dict(main, rule='caller_identity_in_rejection', related_evidence=related, related=related,
                   guard_status='caller_identity_test_observed', counterevidence=['caller_identity_test_observed'],
                   entry_ast_id=entry, core_function_ast_id=owner, strength=.30,
                   retrieval_priority=.82 if effect else .80,
                   rationale='A compiler-bound rejection predicate tests the caller identity. This citation does not establish the policy or its completeness.')


def _uncertain_writes(view):
    for row in view.review():
        if row['guard_status'] != 'unresolved_guard_scope':
            continue
        if row['rule'] == 'authority_state_write':
            yield dict(row, retrieval_priority=.84)
        elif row['rule'] == 'membership_configuration' and row['effect_scope'] == 'direct_entry':
            op = view.raw[row['ast_id']]
            target = op.get('leftHandSide') or {}
            if (op.get('operator') == '=' and _kind(target) == 'IndexAccess'
                    and _type(target['baseExpression']).startswith('t_mapping')
                    and _identifier(target['indexExpression']) in _params(view.raw[row['entry_ast_id']])):
                yield dict(row, retrieval_priority=.78)


def authority_location_evidence(index, ctx, path, *, operations=None):
    """Return review-only evidence for an existing family. Detached internal functions abstain."""
    view = _Authority(index, ctx, path, operations)
    if _kind(ctx['root']) != 'SourceUnit':
        return []
    observations = sorted([*_guard_observations(view), *_uncertain_writes(view)],
                          key=lambda p: (-p['retrieval_priority'], p['start'], p['end'], p['ast_id'], p['entry_ast_id']))
    unique = {}
    for site in observations:
        point = dict(site, family='access_control', category='access_control', stage_source='structure',
                     evidence_role='review_hypothesis', location_only=True, admission_eligible=False, static_vote=False)
        unique.setdefault((site['ast_id'], site['entry_ast_id']), point)
    return list(unique.values())
