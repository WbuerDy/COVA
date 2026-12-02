"""Find source-bound review sites for stored work and mandatory progress dependencies.

These opt-in hypotheses describe operations in the audited source. They do not
establish runtime array sizes, failure of a service, or deployability.
"""
from collections import defaultdict
from hashlib import sha256

from contract_evidence.source.source_index import _ast_walk
from .entry_review import _condition, _external_effect, _point


def _ref(n):
    return n.get('referencedDeclaration') if n.get('nodeType') == 'Identifier' else None


def _type(n):
    return n.get('typeDescriptions', {}).get('typeIdentifier', '')


def _dynamic(ref, raw):
    typ = raw.get(ref, {}).get('typeName', {})
    return typ.get('nodeType') == 'ArrayTypeName' and typ.get('length') is None


def _storage_array(ref, raw):
    return raw.get(ref, {}).get('stateVariable') is True and _dynamic(ref, raw)


def _locals(statement):
    decls = statement.get('declarations', [])
    if statement.get('nodeType') == 'VariableDeclarationStatement' and len(decls) == 1 and decls[0]:
        return decls[0], statement.get('initialValue') or {}
    return {}, {}


def _ingress(entries, raw):
    # A preceding or following check can bound the accepted input. Restrict
    # this witness to an entry whose entire body is the growth operation.
    growth = defaultdict(dict)
    for fn in entries:
        statements = fn['body']['statements']
        if fn.get('modifiers') or len(statements) != 1 or statements[0].get('nodeType') != 'ExpressionStatement':
            continue
        params = {d['id'] for d in fn['parameters']['parameters']}
        node = statements[0]['expression']
        call = node.get('expression', {})
        slot = _ref(call.get('expression', {}))
        args = node.get('arguments', [])
        if (node.get('nodeType') == 'FunctionCall' and _type(call).startswith('t_function_arraypush_')
                and call.get('memberName') == 'push' and _storage_array(slot, raw)
                and len(args) == 1 and _ref(args[0]) in params):
            growth[fn['scope']].setdefault(slot, node)
        elif node.get('nodeType') == 'Assignment' and node.get('operator') == '=':
            slot = _ref(node['leftHandSide'])
            arg = _ref(node['rightHandSide'])
            if _storage_array(slot, raw) and arg in params and _dynamic(arg, raw):
                growth[fn['scope']].setdefault(slot, node)
    return growth


def _storage_target(op):
    if op.get('nodeType') == 'UnaryOperation' and op.get('operator') == 'delete':
        return op['subExpression']
    if op.get('nodeType') == 'Assignment':
        return op['leftHandSide']
    return {}


def _loop_work(loop, raw, growth):
    test = loop.get('condition') or {}
    bound = test.get('rightExpression', {})
    slot = _ref(bound.get('expression', {}))
    decl, start = _locals(loop.get('initializationExpression') or {})
    counter = decl.get('id')
    update = (loop.get('loopExpression') or {}).get('expression', {})
    if (slot not in growth or bound.get('memberName') != 'length' or test.get('operator') != '<'
            or counter is None or _ref(test.get('leftExpression', {})) != counter
            or start.get('kind') != 'number' or start.get('value') != '0'
            or update.get('operator') != '++' or _ref(update.get('subExpression', {})) != counter):
        return
    body = loop['body']
    statements = body.get('statements', [body])
    # Additional expressions can reassign the index or shrink the array.
    if len(statements) != 1 or statements[0].get('nodeType') != 'ExpressionStatement':
        return
    op = statements[0]['expression']
    target = _storage_target(op)
    if target.get('nodeType') != 'IndexAccess':
        return
    container = _ref(target.get('baseExpression', {}))
    key = target.get('indexExpression') or {}
    if (raw.get(container, {}).get('stateVariable') and key.get('nodeType') == 'IndexAccess'
            and _ref(key['baseExpression']) == slot and _ref(key.get('indexExpression') or {}) == counter):
        yield ('input_grown_storage_loop_work', op, [('growth', growth[slot]), ('loop_bound', test)],
               'Each pass updates an entry selected by the current stored array element. An ABI entry '
               'can grow the same array; review the cost of processing the complete bound.', 4)


def _stored_work(fn, raw, growth):
    statements = fn['body']['statements']
    for pos, stmt in enumerate(statements):
        op = stmt.get('expression') or {}
        if op.get('nodeType') == 'UnaryOperation' and op.get('operator') == 'delete':
            slot = _ref(op['subExpression'])
            if slot in growth:
                yield ('input_grown_storage_clear', op, [('growth', growth[slot])],
                       'This operation clears an entire stored array that another source operation can grow '
                       'from ABI input. Review completion cost against the accumulated length.', 4)
        if op.get('nodeType') == 'Assignment' and op.get('operator') == '=':
            slot, dest = _ref(op['rightHandSide']), _ref(op['leftHandSide'])
            if slot in growth and dest != slot and _storage_array(dest, raw):
                yield ('input_grown_storage_copy', op, [('growth', growth[slot])],
                       'A state transition copies an entire stored array with input-driven growth. '
                       'Review how the work changes with the number of stored elements.', 3)
        decl, rhs = _locals(stmt)
        slot = _ref(rhs)
        if slot in growth and decl.get('storageLocation') == 'memory' and pos + 1 < len(statements):
            consumer = statements[pos + 1].get('expression') or {}
            if (consumer.get('nodeType') == 'Assignment' and consumer.get('operator') == '='
                    and _ref(consumer['rightHandSide']) == decl['id']
                    and _storage_array(_ref(consumer['leftHandSide']), raw)):
                yield ('input_grown_storage_copy', stmt, [('growth', growth[slot]), ('copy_consumer', consumer)],
                       'This memory snapshot of a growing stored array is immediately consumed by a bulk '
                       'state write. Review the cost of the transition with accumulated entries.', 3)
        if stmt.get('nodeType') == 'ForStatement':
            yield from _loop_work(stmt, raw, growth)


def _source_value(value, fn, raw):
    """Resolve a typed result directly, or through one non-dispatched single-return wrapper."""
    if value.get('nodeType') != 'FunctionCall':
        return
    call = value
    callee = value.get('expression', {})
    wrappers = []
    formals = {}
    if callee.get('nodeType') == 'Identifier':
        helper = raw.get(_ref(callee), {})
        statements = (helper.get('body') or {}).get('statements', [])
        if (helper.get('nodeType') != 'FunctionDefinition' or helper.get('visibility') not in ('private', 'internal')
                or helper.get('scope') != fn.get('scope') or helper.get('virtual') or helper.get('modifiers')
                or len(statements) != 1 or statements[0].get('nodeType') != 'Return'):
            return
        params = helper['parameters']['parameters']
        args = value.get('arguments', [])
        if len(params) != len(args) or value.get('names'):
            return
        formals = {p['id']: _ref(a) for p, a in zip(params, args)}
        call = statements[0].get('expression') or {}
        callee = call.get('expression', {})
        wrappers = [('helper_call', value)]
    receiver = raw.get(_ref(callee.get('expression', {})), {})
    if (call.get('nodeType') != 'FunctionCall' or callee.get('nodeType') != 'MemberAccess'
            or not _type(callee).startswith('t_function_external_') or not receiver.get('stateVariable')
            or not _type(receiver).startswith('t_contract')):
        return
    arg_refs = {_ref(a) for a in call.get('arguments', [])}
    carried = {formals.get(ref, ref) for ref in arg_refs if ref is not None}
    params = {p['id'] for p in fn['parameters']['parameters']}
    return call, wrappers, carried & params


def _result_guard(cond, local):
    if _ref(cond) == local:
        return True
    if cond.get('nodeType') == 'UnaryOperation' and cond.get('operator') == '!' and not cond.get('function'):
        return _ref(cond['subExpression']) == local
    if (cond.get('nodeType') == 'BinaryOperation' and cond.get('operator') in ('<', '<=', '>', '>=', '==', '!=')
            and not cond.get('function') and _meaningful_comparison(cond)):
        left, right = cond['leftExpression'], cond['rightExpression']
        return (_ref(left) == local and right.get('nodeType') == 'Literal' or
                _ref(right) == local and left.get('nodeType') == 'Literal')
    return False


def _result_gates(fn, raw):
    statements = fn['body']['statements']
    # Adjacency rules out an intervening assignment or a different control path.
    for binding, check, action in zip(statements, statements[1:], statements[2:]):
        local, value = _locals(binding)
        cond = _condition(check) or {}
        if not local or not _result_guard(cond, local['id']):
            continue
        source = _source_value(value, fn, raw)
        if not source:
            continue
        call, wrappers, subjects = source
        if action.get('nodeType') != 'ExpressionStatement':
            continue
        effect = action['expression']
        target = _storage_target(effect)
        if (target.get('nodeType') != 'IndexAccess' or not raw.get(
                _ref(target['baseExpression']), {}).get('stateVariable')
                or _ref(target.get('indexExpression') or {}) not in subjects):
            continue
        yield ('dependency_result_gates_keyed_progress', cond,
               [('dependency_call', call), *wrappers, ('result_binding', binding), ('guarded_progress', effect)],
               'A stored service returns a result for this entry parameter. Its separately bound result '
               'must pass the rejection condition before the state transition for the same key can proceed.', 2)


def _path(node):
    """Compiler-resolved value path, retaining subscripts and struct fields."""
    kind = node.get('nodeType')
    if kind == 'Identifier' and _ref(node) is not None:
        return (_ref(node),)
    if kind == 'Literal':
        return ('literal', node.get('kind'), node.get('hexValue'))
    if kind == 'IndexAccess':
        base = _path(node['baseExpression'])
        key = _path(node.get('indexExpression') or {})
        if base and key:
            return (*base, ('index', key))
    if kind == 'MemberAccess':
        obj = node['expression']
        base = _path(obj)
        ref = node.get('referencedDeclaration')
        if base and ref is not None:
            return (*base, ('member', ref))
        name = node.get('memberName')
        if base and ((_type(obj).startswith('t_array') and name == 'length')
                     or (_type(obj), name) in {('t_magic_block', 'timestamp'), ('t_magic_message', 'sender')}):
            return (*base, ('builtin', name))


def _meaningful_comparison(node):
    """Exclude statically fixed comparisons of integers at their type bounds."""
    left, right = node['leftExpression'], node['rightExpression']
    operator = node['operator']
    if _path(left) is not None and _path(left) == _path(right):
        return False
    if left.get('kind') == 'number':
        left, right = right, left
        operator = {'<': '>', '<=': '>=', '>': '<', '>=': '<='}.get(operator, operator)
    name = _type(left)
    if right.get('kind') != 'number' or not name.startswith(('t_uint', 't_int')):
        return True
    bits = name.removeprefix('t_uint') if name.startswith('t_uint') else name.removeprefix('t_int')
    if not bits.isdigit() or right.get('subdenomination'):
        return False
    try:
        value = int(right['value'].replace('_', ''), 0)
    except ValueError:
        return False
    width = int(bits)
    lo, hi = (0, (1 << width) - 1) if name.startswith('t_uint') else (-(1 << (width - 1)), (1 << (width - 1)) - 1)
    if operator in ('<', '>='):
        return lo < value <= hi
    if operator in ('>', '<='):
        return lo <= value < hi
    return lo <= value <= hi


def _terms(expr, raw, params):
    """References to entry inputs and concrete storage paths in an expression."""
    terms, covered = set(), set()
    for n, _ in _ast_walk(expr):
        path = _path(n)
        if not path:
            continue
        if len(path) == 1 and path[0] in params:
            terms.add(path)
        if not raw.get(path[0], {}).get('stateVariable') or n['id'] in covered:
            continue
        if not _type(n).startswith('t_contract'):
            terms.add(path)
        # Subscripting two different keys does not establish a shared read.
        base = n
        while base.get('nodeType') in {'IndexAccess', 'MemberAccess'}:
            base = base.get('baseExpression') or base['expression']
            covered.add(base['id'])
    return terms


def _action(effect, raw):
    target = _storage_target(effect)
    if effect.get('nodeType') == 'UnaryOperation' and effect.get('operator') in ('++', '--'):
        target = effect['subExpression']
    callee = effect.get('expression') or {}
    if effect.get('nodeType') == 'FunctionCall' and _type(callee).startswith(
            ('t_function_arraypush_', 't_function_arraypop_')):
        target = callee['expression']
    path = _path(target)
    if _external_effect(effect) or path and raw.get(path[0], {}).get('stateVariable'):
        return target


def _phase_value(node, raw):
    if node.get('kind') == 'bool':
        return node['value'] == 'true'
    ref = node.get('referencedDeclaration')
    if raw.get(ref, {}).get('nodeType') == 'EnumValue':
        return ('enum', ref)


def _changes_phase(cond, guard, effect, target, raw):
    if (not _type(target).startswith(('t_bool', 't_enum')) or effect.get('operator') != '='
            or _path(target) is None):
        return False
    new = _phase_value(effect['rightHandSide'], raw)
    if new is None:
        return False
    required = guard['nodeType'] != 'IfStatement'
    if cond.get('nodeType') == 'UnaryOperation' and cond.get('operator') == '!':
        cond, required = cond['subExpression'], not required
    if _path(cond) == _path(target):
        return _type(target) == 't_bool' and new != required
    if cond.get('operator') not in ('==', '!=') or cond.get('function'):
        return False
    left, right = cond['leftExpression'], cond['rightExpression']
    if _path(right) == _path(target):
        left, right = right, left
    previous = _phase_value(right, raw)
    if _path(left) == _path(target) and previous is not None:
        must_equal = required == (cond['operator'] == '==')
        return (new != previous) if must_equal else (new == previous)
    return False


def _guard_basis(cond, guard, effect, target, raw, params, effect_terms):
    if _changes_phase(cond, guard, effect, target, raw):
        return 'The permitted phase and the written phase refer to the same storage location and differ.'
    predicate = cond
    if predicate.get('nodeType') == 'UnaryOperation' and predicate.get('operator') == '!':
        predicate = predicate['subExpression']
    operands = [predicate]
    if predicate.get('nodeType') == 'BinaryOperation':
        if (predicate.get('operator') not in ('==', '!=', '>', '<', '>=', '<=') or predicate.get('function')
                or not _meaningful_comparison(predicate)):
            return
        operands = [predicate['leftExpression'], predicate['rightExpression']]
    for node in operands:
        receiver = node.get('expression') or {}
        if node.get('nodeType') == 'FunctionCall':
            if (receiver.get('nodeType') == 'MemberAccess' and _type(receiver).startswith(
                    ('t_function_external_view', 't_function_external_pure'))
                    and raw.get(_ref(receiver.get('expression', {})), {}).get('stateVariable')
                    and any(_terms(arg, raw, params) & effect_terms for arg in node['arguments'])):
                return 'A required service query and the subsequent operation use the same resolved input or stored value.'
        if node.get('nodeType') != 'MemberAccess':
            continue
        if node.get('memberName') == 'timestamp' and _type(receiver) == 't_magic_block':
            if _terms(cond, raw, params) & effect_terms:
                return 'A protocol time condition and the subsequent operation share a resolved input or stored value.'
        if (node.get('memberName') == 'length' and _type(receiver).startswith('t_array')
                and 'dyn_storage' in _type(receiver)):
            path = _path(receiver)
            if path and raw.get(path[0], {}).get('stateVariable') and (
                    _terms(cond, raw, params) & effect_terms
                    or any(_path(n) == path for n, _ in _ast_walk(effect))):
                return 'A dynamic storage length bounds an operation on the same collection or a shared input.'


def _guarded_actions(fn, raw):
    statements = fn['body']['statements']
    params = {p['id'] for p in fn['parameters']['parameters']}
    for pos, stmt in enumerate(statements):
        if stmt['nodeType'] != 'ExpressionStatement':
            continue
        effect = stmt['expression']
        target = _action(effect, raw)
        if target is None:
            continue
        effect_terms = _terms(effect, raw, params)
        refs = {_ref(n) for n, _ in _ast_walk(effect)}
        middle = []
        for previous in range(pos - 1, -1, -1):
            prior = statements[previous]
            cond = _condition(prior)
            if cond:
                basis = _guard_basis(cond, prior, effect, target, raw, params, effect_terms)
                if basis:
                    yield ('protocol_guarded_progress_operation', effect,
                           [('blocking_condition', cond), *reversed(middle)], basis, 2)
                break
            local, read = _locals(prior)
            # Only direct, side-effect-free reads may separate guard and effect.
            if not local or _path(read) is None or local.get('storageLocation') == 'storage':
                break
            if local['id'] in refs:
                middle.append(('local_read', prior))
                refs.update(_ref(n) for n, _ in _ast_walk(read))
                effect_terms.update(_terms(read, raw, params))


def progress_sites(index, ctx):
    """Yield verified character offsets with the source operations needed to review each question."""
    source = index.get('source')
    wrapper = index.get('compiler_ast') or {}
    if (not isinstance(source, str) or not ctx or ctx.get('snapshot_id') != index.get('snapshot_id')
            or sha256(source.encode()).hexdigest() != ctx['snapshot_id']
            or ctx.get('root') != wrapper.get('ast', wrapper.get('AST'))
            or (ctx.get('root') or {}).get('nodeType') != 'SourceUnit'):
        return
    raw = ctx['raw']
    entries = [fn for fn in raw.values() if fn.get('nodeType') == 'FunctionDefinition'
               and fn.get('kind', 'function') == 'function' and fn.get('visibility') in ('public', 'external')
               and not fn.get('isConstructor') and fn.get('body')]
    growth = _ingress(entries, raw)
    for fn in entries:
        for generator in (_stored_work(fn, raw, growth.get(fn['scope'], {})), _result_gates(fn, raw),
                          _guarded_actions(fn, raw)):
            for rule, primary, related, rationale, rank in generator:
                ids = [primary['id'], *(n['id'] for _, n in related)]
                if len(set(ids)) == len(ids) and all(i in ctx['nodes'] for i in ids):
                    yield {'family': 'denial_of_service', 'rule': rule, 'rank': rank,
                           'anchor': _point(primary, ctx, source),
                           'related': [(role, _point(node, ctx, source)) for role, node in related],
                           'rationale': rationale}
