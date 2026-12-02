"""Source-level review of ABI boundaries and transaction progress in compact solc ASTs."""
from collections import defaultdict
import re

from contract_evidence.source.evidence_slices import _builtin
from contract_evidence.source.source_index import _ast_walk


def _words(name):
    return set(re.findall(r'[A-Z]+(?=[A-Z][a-z]|$)|[A-Z]?[a-z]+', name))


def _boundary(mod, raw):
    name = mod.get('modifierName', {})
    ref = name.get('referencedDeclaration')
    if not isinstance(ref, int) or ref < 0:
        return
    tokens = {w.lower() for w in _words(name.get('name', '').split('.')[-1])}
    if (tokens & {'owner', 'role', 'admin', 'authority', 'governor', 'operator', 'guardian'} and
            tokens & {'only', 'requires', 'require'}) or tokens == {'restricted'}:
        family = 'access_control'
    elif tokens & {'paused', 'pause', 'unpaused', 'open', 'enabled', 'active'} and tokens & {'when', 'not', 'while'}:
        family = 'denial_of_service'
    else:
        return
    target = raw.get(ref)
    if target:
        statements = (target.get('body') or {}).get('statements', [])
        placeholder = next((i for i, s in enumerate(statements) if s['nodeType'] == 'PlaceholderStatement'), None)
        if placeholder is None or not any(_modifier_check(s, raw) for s in statements[:placeholder]):
            return
    return family, ref


def _state_slot(expr, raw):
    lhs = expr.get('leftHandSide', {}) if expr.get('nodeType') == 'Assignment' else {}
    while lhs.get('nodeType') in {'MemberAccess', 'IndexAccess'}:
        lhs = lhs.get('baseExpression') or lhs.get('expression') or {}
    ref = lhs.get('referencedDeclaration')
    if lhs.get('nodeType') == 'Identifier' and raw.get(ref, {}).get('stateVariable'):
        return ref


def _external_effect(expr):
    callee = expr.get('expression', {})
    signature = callee.get('typeDescriptions', {}).get('typeIdentifier', '')
    return (expr.get('nodeType') == 'FunctionCall' and callee.get('nodeType') == 'MemberAccess'
            and signature.startswith(('t_function_external_nonpayable', 't_function_external_payable')))


def _reads_external(raw):
    return [n for n, _ in _ast_walk(raw) if n.get('nodeType') == 'FunctionCall'
            and n.get('expression', {}).get('typeDescriptions', {}).get('typeIdentifier', '').startswith(
                ('t_function_external_view', 't_function_external_pure'))]


def _condition(statement):
    expr = statement.get('expression', {})
    if _builtin(expr, {'require', 'assert'}) and expr.get('arguments'):
        return expr['arguments'][0]
    if statement.get('nodeType') == 'IfStatement' and not statement.get('falseBody'):
        branch = statement['trueBody']
        body = branch.get('statements', [branch])
        if len(body) == 1 and (body[0].get('nodeType') == 'RevertStatement'
                               or _builtin(body[0].get('expression', {}), {'revert'})):
            return statement['condition']


def _modifier_check(statement, raw):
    if _condition(statement):
        return True
    call = statement.get('expression') or {}
    name = call.get('expression', {})
    if call.get('nodeType') != 'FunctionCall' or name.get('nodeType') != 'Identifier':
        return False
    target = raw.get(name.get('referencedDeclaration'))
    if target:
        return any(_condition(s) for s in (target.get('body') or {}).get('statements', []))
    return (isinstance(name.get('referencedDeclaration'), int) and name['referencedDeclaration'] > 0
            and name.get('name', '').lstrip('_').startswith(('check', 'require')))


def _predicate_dependencies(statements, raw):
    for i, statement in enumerate(statements[:-1]):
        condition = _condition(statement)
        if not condition:
            continue
        effect = statements[i+1].get('expression', {})
        if _state_slot(effect, raw) is None and not _external_effect(effect):
            continue
        calls = _reads_external(condition)
        if i and not calls:
            prev = statements[i-1]
            decls = prev.get('declarations', [])
            if prev.get('nodeType') == 'VariableDeclarationStatement' and len(decls) == 1 and decls[0]:
                refs = {n.get('referencedDeclaration') for n, _ in _ast_walk(condition)
                        if n.get('nodeType') == 'Identifier'}
                if decls[0]['id'] in refs:
                    calls = _reads_external(prev.get('initialValue') or {})
        if len(calls) == 1 and calls[0]['id'] != condition['id']:
            yield condition, calls[0], effect
        elif len(calls) == 1:
            # A bare boolean call is itself the condition. Keep the guard separate.
            guard = statement.get('expression')
            if guard is None:
                branch = statement['trueBody']
                guard = (branch.get('statements') or [branch])[0]
            yield guard, calls[0], effect


def _delegated_effects(expr, params, raw):
    callee = expr.get('expression', {})
    target = raw.get(callee.get('referencedDeclaration'), {})
    if (expr.get('nodeType') != 'FunctionCall' or expr.get('names') or callee.get('nodeType') != 'Identifier'
            or target.get('nodeType') != 'FunctionDefinition' or not target.get('body')
            or target.get('virtual') or target.get('visibility') not in {'internal', 'private'}):
        return
    carried = {formal['id'] for formal, actual in zip(target['parameters']['parameters'], expr['arguments'])
               if any(n.get('referencedDeclaration') in params for n, _ in _ast_walk(actual))}
    for statement in target['body']['statements']:
        effect = statement.get('expression', {})
        if (_state_slot(effect, raw) is not None or _external_effect(effect)) and any(
                n.get('referencedDeclaration') in carried for n, _ in _ast_walk(effect)):
            yield effect


def _point(raw, ctx, source):
    node = ctx['nodes'][raw['id']]
    return dict(ast_id=node['id'], start=node['start'], end=node['end'],
                text=source[node['start']:node['end']])


def entry_sites(index, ctx):
    """Bind modifier applications and ordered operations in implemented public entries."""
    raw = ctx['raw']
    source = index['source']
    writes = defaultdict(list)
    protected = defaultdict(list)

    def chain(family, rule, primary, related, rationale, rank):
        return dict(family=family, rule=rule, anchor=_point(primary, ctx, source),
                    related=[(role, _point(n, ctx, source)) for role, n in related],
                    rationale=rationale, rank=rank)

    for fn in raw.values():
        if (fn.get('nodeType') != 'FunctionDefinition' or fn.get('kind') != 'function'
                or fn.get('visibility') not in {'public', 'external'} or not fn.get('body')
                or fn.get('stateMutability') in {'pure', 'view'}):
            continue
        gates = [(info, mod) for mod in fn.get('modifiers', []) if (info := _boundary(mod, raw))]
        auth_refs = {ref for (family, ref), _ in gates if family == 'access_control'}
        params = {p['id'] for p in fn['parameters']['parameters']}
        for block, _ in _ast_walk(fn['body']):
            if block.get('nodeType') not in {'Block', 'UncheckedBlock'}:
                continue
            for condition, call, effect in _predicate_dependencies(block['statements'], raw):
                yield chain('denial_of_service', 'external_value_gates_state_transition', condition,
                            [('external_value', call), ('gated_effect', effect)],
                            'A value returned by this external call feeds a failing-or-continuing '
                            'condition immediately before the stateful operation.', 20)
            previous = None
            for statement in block['statements']:
                expr = statement.get('expression') or {}
                if gates and statement['nodeType'] == 'ExpressionStatement':
                    for effect in _delegated_effects(expr, params, raw):
                        for (family, _), mod in gates:
                            role = 'authority' if family == 'access_control' else 'availability'
                            yield chain(family, 'declared_' + role + '_gate_on_delegated_effect', effect,
                                        [(role + '_modifier', mod), ('internal_dispatch', expr)],
                                        'An entry bearing this declared modifier passes an input to a '
                                        'resolved internal function, which uses that parameter in this operation.', 55)
                slot = _state_slot(expr, raw)
                external = _external_effect(expr)
                if statement['nodeType'] != 'ExpressionStatement' or (slot is None and not external):
                    previous = None
                    continue
                kind = 'state_commit' if slot is not None else 'external_call'
                if previous and previous[0] != kind:
                    call, commit = (expr, previous[1]) if external else (previous[1], expr)
                    yield chain('denial_of_service', 'state_commit_and_mandatory_external_call', call,
                                [('state_commit', commit)],
                                'An uncaught typed external call and this storage update are consecutive '
                                'on the same path. Review whether this transition can complete if the call fails.', 35)
                previous = kind, expr
                if slot is not None:
                    writes[slot].append((fn['id'], auth_refs, expr))
                if not params.intersection(n.get('referencedDeclaration') for n, _ in _ast_walk(expr)):
                    continue
                for (family, ref), mod in gates:
                    if family == 'access_control':
                        if slot is not None:
                            protected[slot].append((fn['id'], ref, mod, expr))
                        yield chain(family, 'declared_authority_gate_on_effect', expr, [('authority_modifier', mod)],
                                    'The entry declares an authority modifier and uses an input in this '
                                    'state-changing operation. Review the scope of the declared permission.', 60)
                    else:
                        yield chain(family, 'declared_availability_gate_on_effect', expr, [('availability_modifier', mod)],
                                    'The entry declares an availability modifier and uses an input in this '
                                    'state-changing operation. Review when the operation must remain available.', 60)
    for slot, boundaries in protected.items():
        for owner, ref, mod, other in boundaries:
            for fid, guards, expr in writes[slot]:
                if owner != fid and ref not in guards:
                    yield chain('access_control', 'shared_write_with_different_entry_guard', expr,
                                [('other_entry_write', other), ('authority_modifier', mod)],
                                'Two public entry points write the same resolved storage declaration. Only '
                                'one declares this particular authority modifier. Review both authorization paths.', 25)
