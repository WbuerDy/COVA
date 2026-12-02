"""Optional source-only review of progress dependencies in compact Solidity ASTs.

Each result identifies a structural dependency on the normal execution path.
The checks establish neither a deployed failure nor the absence of another
recovery mechanism. They do not perform runtime calls or consult audit labels.
"""
from collections import defaultdict
from hashlib import sha256

from contract_evidence.common.schema import source_digest
from contract_evidence.source.alignment_scopes import function_owner_id


def _ref(node):
    if node.get('nodeType') == 'Identifier':
        return node.get('referencedDeclaration')
    return None


def _type(node):
    return node.get('typeDescriptions', {}).get('typeIdentifier', '')


def _external(node):
    callee = node.get('expression', {})
    return (node.get('nodeType') == 'FunctionCall' and callee.get('nodeType') == 'MemberAccess'
            and _type(callee).startswith('t_function_external_'))


def _required(node, raw):
    callee = node.get('expression', {})
    if (node.get('nodeType') == 'FunctionCall' and callee.get('name') == 'require'
            and callee.get('nodeType') == 'Identifier' and _ref(callee) not in raw
            and _type(callee).startswith('t_function_require_') and node.get('arguments')):
        return node['arguments'][0]
    return {}


def _state(slot, raw):
    decl = raw.get(slot, {})
    return (decl.get('nodeType') == 'VariableDeclaration' and decl.get('stateVariable') is True
            and not decl.get('constant') and decl.get('mutability') not in ('constant', 'immutable'))


def _flag(slot, raw):
    return _state(slot, raw) and _type(raw[slot]) == 't_bool' and raw[slot].get('visibility') == 'private'


def _flag_test(expr, raw):
    test = _required(expr, raw)
    positive = True
    if test.get('nodeType') == 'UnaryOperation' and test.get('operator') == '!':
        test = test['subExpression']
        positive = False
    slot = _ref(test)
    return (slot, positive) if _flag(slot, raw) else None


def _flag_set(expr, raw):
    if expr.get('nodeType') == 'Assignment' and expr.get('operator') == '=':
        slot = _ref(expr['leftHandSide'])
        value = expr['rightHandSide']
        if _flag(slot, raw) and value.get('kind') == 'bool' and value.get('value') in ('true', 'false'):
            return slot, value['value'] == 'true'
    return None


def _written_slots(node):
    if node.get('nodeType') == 'TupleExpression':
        for child in node.get('components', []):
            if child:
                yield from _written_slots(child)
    elif _ref(node) is not None:
        yield _ref(node)


def _loop_dependency(loop, raw):
    """Match a forward induction variable, dynamic storage bound and receiver indexed by that variable."""
    init = loop.get('initializationExpression') or {}
    declarations = init.get('declarations', [])
    start = init.get('initialValue') or {}
    if (len(declarations) != 1 or not declarations[0] or start.get('kind') != 'number'
            or start.get('value') != '0'):
        return
    counter = declarations[0]['id']
    test = loop.get('condition') or {}
    bound = test.get('rightExpression', {})
    update = (loop.get('loopExpression') or {}).get('expression', {})
    array = _ref(bound.get('expression', {}))
    if (test.get('operator') != '<' or _ref(test.get('leftExpression', {})) != counter
            or bound.get('nodeType') != 'MemberAccess' or bound.get('memberName') != 'length'
            or not _state(array, raw) or raw[array].get('typeName', {}).get('nodeType') != 'ArrayTypeName'
            or raw[array]['typeName'].get('length') is not None
            or update.get('operator') != '++' or _ref(update.get('subExpression', {})) != counter):
        return
    body = loop['body']
    statements = body.get('statements', [body])
    if len(statements) != 1 or statements[0].get('nodeType') != 'ExpressionStatement':
        return
    call = statements[0]['expression']
    receiver = call.get('expression', {}).get('expression', {})
    if (_external(call) and receiver.get('nodeType') == 'IndexAccess'
            and _ref(receiver.get('baseExpression', {})) == array
            and _ref(receiver.get('indexExpression') or {}) == counter):
        return call, update


def availability_sites(index, ctx):
    """Yield primary and related anchors from the caller's verified source index."""
    wrapper = index.get('compiler_ast') or {}
    if (not ctx or not isinstance(index.get('source'), str)
            or ctx.get('snapshot_id') != sha256(index['source'].encode()).hexdigest()
            or ctx.get('snapshot_id') != index.get('snapshot_id')
            or ctx['snapshot_id'] != source_digest(index['source'])
            or ctx.get('root') != wrapper.get('ast', wrapper.get('AST'))
            or (ctx.get('root') or {}).get('nodeType') != 'SourceUnit'):
        return
    raw, nodes = ctx['raw'], ctx['nodes']
    declarations = {d['id']: d['ast_id'] for d in index['declarations'] if d.get('ast_id') in nodes}
    anchors = {}
    for a in index['anchors']:
        n = nodes.get(a.get('ast_id'))
        if (a['indexing_mode'] == 'ast' and n and (a['start'], a['end']) == (n['start'], n['end'])
                and declarations.get(a['declaration_id']) == function_owner_id(n, nodes)):
            anchors[n['id']] = a

    def site(rule, primary, related, rationale, rank):
        ids = [primary['id'], *(n['id'] for _, n in related)]
        if len(set(ids)) == len(ids) and all(i in anchors for i in ids):
            return {'family': 'denial_of_service', 'rule': rule, 'anchor': anchors[ids[0]],
                    'related': [(role, anchors[n['id']]) for role, n in related],
                    'rationale': rationale, 'rank': rank}
        return None

    # Retain only direct statements up to the first control-flow split. This
    # keeps an uncaught call distinct from calls in branches and try/catch.
    entries = {}
    writes = defaultdict(set)
    for n in raw.values():
        kind = n.get('nodeType')
        if kind == 'Assignment':
            for slot in _written_slots(n['leftHandSide']):
                writes[slot].add(n['id'])
        elif kind == 'UnaryOperation' and n.get('operator') in ('delete', '++', '--'):
            for slot in _written_slots(n['subExpression']):
                writes[slot].add(n['id'])
        elif (kind == 'FunctionDefinition' and n.get('visibility') in ('public', 'external')
              and n.get('kind', 'function') == 'function' and not n.get('isConstructor')
              and n.get('name') and n.get('body')):
            direct = []
            for statement in n['body'].get('statements', []):
                if statement['nodeType'] == 'VariableDeclarationStatement':
                    continue
                if statement['nodeType'] != 'ExpressionStatement':
                    break
                direct.append(statement['expression'])
            entries[n['id']] = direct

    for n in raw.values():
        if n.get('nodeType') != 'ForStatement' or function_owner_id(nodes.get(n['id']), nodes) not in entries:
            continue
        pair = _loop_dependency(n, raw)
        if pair:
            call, advance = pair
            evidence = site('storage_array_loop_external_dependency', call, [('loop_advance', advance)],
                            'The storage-array bound and external receiver use the same array and index. '
                            'Review iteration progress when the typed call does not complete normally.', 30)
            if evidence:
                yield evidence

    guards, transitions, setters = defaultdict(list), defaultdict(list), defaultdict(list)
    for owner, exprs in entries.items():
        for pos, expr in enumerate(exprs):
            key = _flag_test(expr, raw)
            if key:
                guards[key].append((owner, pos, expr))
            key = _flag_set(expr, raw)
            if key:
                transitions[key].append((owner, pos, expr))
            if expr.get('nodeType') == 'Assignment' and expr.get('operator') == '=':
                slot = _ref(expr['leftHandSide'])
                parameter = raw.get(_ref(expr['rightHandSide']), {})
                if (_state(slot, raw) and _type(raw[slot]).startswith('t_contract')
                        and parameter.get('id') in {p['id'] for p in raw[owner]['parameters']['parameters']}):
                    setters[slot].append((owner, expr))

    for (flag, value), changes in transitions.items():
        for finish, end, release in changes:
            previous = guards[flag, not value]
            for owner, start_pos, finish_guard in previous:
                if owner != finish or start_pos >= end:
                    continue
                for begin, enter_pos, enter in transitions.get((flag, not value), ()):
                    if begin == finish or writes[flag] != {enter['id'], release['id']}:
                        continue
                    opening = next((g for o, p, g in guards.get((flag, value), ())
                                    if o == begin and p < enter_pos), None)
                    if opening:
                        roles = [('blocking_entry_guard', opening), ('phase_entered', enter),
                                 ('completion_guard', finish_guard), ('phase_released', release)]
                        for call in entries[finish][start_pos + 1:end]:
                            if _external(call):
                                evidence = site('shared_phase_release_external_dependency', call, roles,
                                    'One entry is gated by the private phase flag. In the complementary entry, '
                                    'an uncaught external call precedes the assignment that releases that phase.', 10)
                                if evidence:
                                    yield evidence

            # A getter on its own says nothing about progress. Require its
            # boolean result to gate this phase write, a distinct entry to
            # consume the written value, and a separate setter for its receiver.
            for gate in entries[finish][:end]:
                call = _required(gate, raw)
                if not _external(call) or _type(call) != 't_bool':
                    continue
                dependency = _ref(call['expression']['expression'])
                setter = next((n for o, n in setters.get(dependency, ()) if o != finish), None)
                if not setter:
                    continue
                for consumer, guard_pos, guard in guards.get((flag, value), ()):
                    if consumer == finish:
                        continue
                    after_guard = entries[consumer][guard_pos + 1:]
                    if not any((_external(n) and n['expression'].get('typeDescriptions', {}).get(
                               'typeIdentifier', '').startswith(('t_function_external_nonpayable', 't_function_external_payable')))
                               or (n.get('nodeType') == 'Assignment'
                               and _state(_ref(n['leftHandSide']), raw)) for n in after_guard):
                        continue
                    roles = [('dependency_setter', setter), ('successful_result_required', gate),
                             ('phase_written', release), ('consumer_guard', guard)]
                    evidence = site('mutable_service_gates_shared_phase', call, roles,
                                    'A mutable service must return true before this entry changes a private phase '
                                    'flag. Another entry requires the changed value before performing a stateful operation.', 20)
                    if evidence:
                        yield evidence
