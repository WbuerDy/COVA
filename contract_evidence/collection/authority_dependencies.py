"""Compiler-resolved source evidence about configured identities and call targets."""

from collections import Counter, defaultdict

from contract_evidence.common.schema import source_digest
from contract_evidence.source.source_index import _ast_walk
from .account_operations import _ordered_arguments, _parameters, _type_id
from .authorization_review import _expression, _guard, _parts, _passive, _ref, _sender, _state
from .entry_review import _condition, _point


def _address(n):
    return _type_id(n) in {'t_address', 't_address_payable'} or _type_id(n).startswith('t_contract')


def _address_ref(expr):
    """Unwrap only compiler-defined address/contract type conversions."""
    while expr.get('nodeType') == 'FunctionCall' and expr.get('kind') == 'typeConversion':
        args = expr.get('arguments', [])
        if not _address(expr) or len(args) != 1 or not _address(args[0]):
            return
        expr = args[0]
    if _address(expr):
        return _ref(expr)


def _call_target(op):
    if op.get('nodeType') != 'FunctionCall' or op.get('kind') != 'functionCall':
        return
    callee = op.get('expression', {})
    if callee.get('nodeType') == 'FunctionCallOptions':
        callee = callee['expression']
    if (callee.get('nodeType') == 'MemberAccess' and type(callee.get('referencedDeclaration')) is int
            and _type_id(callee).startswith(('t_function_external_payable', 't_function_external_nonpayable'))
            and _type_id(callee['expression']).startswith('t_contract')):
        return callee['expression']


def _state_action(op, raw):
    if _call_target(op):
        return True
    lhs = op.get('leftHandSide') if op.get('nodeType') == 'Assignment' else None
    if op.get('nodeType') == 'UnaryOperation' and op.get('operator') in ('delete', '++', '--'):
        lhs = op['subExpression']
    while lhs and lhs.get('nodeType') in ('IndexAccess', 'MemberAccess'):
        lhs = lhs.get('baseExpression') or lhs.get('expression')
    return bool(lhs and _state(lhs, raw) is not None)


def _write_counts(body):
    counts = Counter()
    for n, _ in _ast_walk(body):
        if n.get('nodeType') == 'InlineAssembly':
            return None
        if n.get('nodeType') == 'Assignment':
            lhs = n['leftHandSide']
        elif n.get('nodeType') == 'UnaryOperation' and n.get('operator') in ('delete', '++', '--'):
            lhs = n['subExpression']
        else:
            continue
        targets = list(lhs.get('components') or []) if lhs.get('nodeType') == 'TupleExpression' else [lhs]
        while targets:
            target = targets.pop()
            if not target:
                continue
            if target.get('nodeType') == 'TupleExpression':
                targets.extend(target['components'])
            elif _ref(target) is not None:
                counts[_ref(target)] += 1
    return counts


def _inspectable_entry(fn, raw):
    if (fn.get('nodeType') != 'FunctionDefinition' or fn.get('kind') != 'function'
            or fn.get('visibility') not in ('public', 'external') or fn.get('isConstructor')
            or fn.get('stateMutability') in ('view', 'pure') or not fn.get('body')):
        return False
    for mod in fn.get('modifiers', []):
        target = raw.get(mod.get('modifierName', {}).get('referencedDeclaration'), {})
        body = _parts(target)
        if (target.get('virtual') or not body or body[-1].get('nodeType') != 'PlaceholderStatement'
                or any(not (_condition(s) or _passive(s)) for s in body[:-1])):
            return False
    return True


def _active_statements(fn):
    """Direct entry sequence, ending at an explicit terminal statement."""
    for stmt in _parts(fn):
        yield stmt
        op = _expression(stmt)
        if (stmt['nodeType'] in ('Return', 'RevertStatement', 'Throw')
                or _type_id(op.get('expression', {})).startswith('t_function_revert_')):
            break


def _statement_call(stmt):
    """Return an eagerly evaluated call in a direct expression/value position."""
    node = stmt.get('initialValue') if stmt.get('nodeType') == 'VariableDeclarationStatement' else stmt.get('expression')
    if not node:
        return {}
    return node.get('rightHandSide', {}) if node.get('nodeType') == 'Assignment' else node


def _safe_suffix(statements):
    for s in statements:
        if s['nodeType'] == 'Return':
            return (s.get('expression') or {}).get('nodeType') in (None, 'Literal', 'Identifier')
        if not _passive(s):
            return False
    return True


def _next_action(statements, start, raw):
    for i in range(start, len(statements)):
        s = statements[i]
        if _passive(s):
            continue
        op = _expression(s)
        if _state_action(op, raw):
            return op
        call = _statement_call(s)
        if _call_target(call):
            return call
        break


def _caller_consumer(fn, stmt, effect, changed, raw, consumers, via=()):
    guard = _guard(stmt, raw)
    if guard and guard.kind == 'state' and _address(raw[guard.subject]) and not changed[guard.subject]:
        consumers[fn['scope'], guard.subject].append((fn['id'], 'entry_configures_caller_authority',
            [('caller_condition', _condition(stmt)), *via, ('guarded_effect', effect)],
            'Another public entry compares the caller with this configured identity before the observed stateful operation.'))


def _role_surfaces(raw):
    """Resolve the local interface's role lookup, grant and revoke signatures."""
    signatures = defaultdict(set)
    for n in raw.values():
        if n.get('nodeType') != 'FunctionDefinition' or n.get('visibility') not in ('public', 'external'):
            continue
        name = n.get('name')
        if name not in ('hasRole', 'grantRole', 'revokeRole') or [
                _type_id(p) for p in _parameters(n)] != ['t_bytes32', 't_address']:
            continue
        returns = [_type_id(p) for p in n['returnParameters']['parameters']]
        if name == 'hasRole':
            if n.get('stateMutability') != 'view' or returns != ['t_bool']:
                continue
        elif n.get('stateMutability') != 'nonpayable' or returns:
            continue
        signatures[n['scope']].add(name)
    return {scope for scope, methods in signatures.items() if len(methods) == 3
            and raw.get(scope, {}).get('contractKind') == 'interface'}


def _query_subject(call, fn, raw, role_surfaces):
    if call.get('nodeType') != 'FunctionCall' or _type_id(call) != 't_bool':
        return
    callee = call.get('expression', {})
    target = raw.get(callee.get('referencedDeclaration'), {})
    args = _ordered_arguments(call, _parameters(target))
    if (callee.get('nodeType') == 'MemberAccess' and target.get('scope') in role_surfaces
            and target.get('name') == 'hasRole' and len(args) == 2
            and _type_id(callee).startswith('t_function_external_view')
            and _type_id(callee['expression']).startswith('t_contract')):
        return args[1], []
    if (callee.get('nodeType') != 'Identifier' or target.get('nodeType') != 'FunctionDefinition'
            or target.get('scope') != fn['scope'] or target.get('virtual') or target.get('modifiers')
            or target.get('visibility') not in ('internal', 'private') or target.get('stateMutability') != 'view'
            or len(args) != 1 or len(_parameters(target)) != 1 or not _address(_parameters(target)[0])):
        return
    body = _parts(target)
    if len(body) != 1 or body[0].get('nodeType') != 'Return':
        return
    predicate = body[0].get('expression') or {}
    if predicate.get('operator') != '==' or predicate.get('function'):
        return
    a, b = predicate['leftExpression'], predicate['rightExpression']
    for subject, identity in ((a, b), (b, a)):
        if (_address_ref(subject) == _parameters(target)[0]['id']
                and raw.get(_address_ref(identity), {}).get('stateVariable')):
            return args[0], [('identity_comparison', predicate)]


def _query_evidence(stmt, cond, effect, fn, raw, role_surfaces, changed):
    # Query success must be the accepting path of this exact rejecting guard.
    positive = stmt['nodeType'] != 'IfStatement'
    call = cond
    if call.get('nodeType') == 'UnaryOperation' and call.get('operator') == '!' and not call.get('function'):
        positive = not positive
        call = call['subExpression']
    resolved = _query_subject(call, fn, raw, role_surfaces) if positive else None
    if not resolved:
        return
    subject, extra = resolved
    params = {p['id'] for p in _parameters(fn) if _address(p) and not changed[p['id']]}
    ref = _address_ref(subject)
    if not _sender(subject) and not (ref in params and any(_ref(n) == ref for n, _ in _ast_walk(effect))):
        return
    # A bare require(query(...)) has identical query and condition ranges.
    rejecting = stmt if call['id'] == cond['id'] else cond
    return call, [('checked_subject', subject), ('acceptance_check', rejecting),
                  *extra, ('guarded_effect', effect)]


def authority_dependency_sites(index, ctx):
    """Yield source review relationships. Permissions and runtime behavior require separate review."""
    source = index.get('source')
    compiler = index.get('compiler_ast') or {}
    if (not ctx or not isinstance(source, str) or source_digest(source) != ctx.get('snapshot_id')
            or index.get('snapshot_id') != ctx['snapshot_id'] or not ctx.get('compilation_id')
            or ctx.get('root') != compiler.get('ast', compiler.get('AST'))
            or (ctx.get('root') or {}).get('nodeType') != 'SourceUnit'):
        return
    raw = ctx['raw']
    surfaces = _role_surfaces(raw)
    setters = []
    consumers = defaultdict(list)

    def evidence(rule, op, links, why):
        ids = [op['id'], *(n['id'] for _, n in links)]
        if len(ids) == len(set(ids)) and all(i in ctx['nodes'] for i in ids):
            yield dict(family='access_control', rule=rule, rank=1, anchor=_point(op, ctx, source),
                       related=[(role, _point(n, ctx, source)) for role, n in links], rationale=why)

    for fn in raw.values():
        if not _inspectable_entry(fn, raw):
            continue
        changed = _write_counts(fn['body'])
        if changed is None:
            continue
        params = {p['id']: p for p in _parameters(fn) if _address(p) and not changed[p['id']]}
        statements = list(_active_statements(fn))
        first = _next_action(statements, 0, raw)
        if first:
            for application in fn.get('modifiers', []):
                modifier = raw[application['modifierName']['referencedDeclaration']]
                for check in _parts(modifier)[:-1]:
                    if _condition(check):
                        _caller_consumer(fn, check, first, changed, raw, consumers, [('modifier_application', application)])
        for i, stmt in enumerate(statements):
            op = _expression(stmt)
            if op.get('nodeType') == 'Assignment' and op.get('operator') == '=':
                slot = _state(op['leftHandSide'], raw)
                inp = _address_ref(op['rightHandSide'])
                if (inp in params and slot is not None and changed[slot] == 1 and _address(raw[slot])
                        and _safe_suffix(statements[i+1:])):
                    setters.append((fn, slot, op, params[inp]))
            direct_call = _statement_call(stmt)
            receiver = _call_target(direct_call)
            if receiver:
                slot = _address_ref(receiver)
                if raw.get(slot, {}).get('stateVariable') and not changed[slot]:
                    consumers[fn['scope'], slot].append((fn['id'], 'entry_configures_typed_call_target',
                         [('configured_call', direct_call)], 'Another public entry uses the configured value as '
                         'the receiver of a typed, stateful external call. Review authority to choose that receiver.'))
            if stmt.get('nodeType') not in ('ExpressionStatement', 'IfStatement'):
                continue
            cond = _condition(stmt)
            if not cond:
                continue
            effect = _next_action(statements, i+1, raw)
            if not effect:
                continue
            _caller_consumer(fn, stmt, effect, changed, raw, consumers)
            query = _query_evidence(stmt, cond, effect, fn, raw, surfaces, changed)
            if query:
                call, links = query
                yield from evidence('resolved_authority_query_guards_effect', call, links,
                                    'The checked address is bound to a local stored identity comparison or to the '
                                    'address operand of a declared role interface. The query must accept before the cited operation.')
    for fn, slot, op, param in setters:
        for consumer, rule, links, why in consumers[fn['scope'], slot]:
            if consumer != fn['id']:
                yield from evidence(rule, op, [('entry_parameter', param), *links], why)
