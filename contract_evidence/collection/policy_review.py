"""Localize security-policy rejection and progress dependencies in verified compact ASTs."""
from collections import defaultdict, deque
import re

from contract_evidence.source.source_index import _ast_walk
from .entry_review import _condition, _external_effect, _point, _state_slot, _words


def _live_scopes(raw):
    """Visit concrete ABI implementations and their directly referenced local helpers/modifiers."""
    queue = deque(n for n in raw.values() if n.get('nodeType') == 'FunctionDefinition'
                  and n.get('kind') == 'function' and n.get('visibility') in {'public', 'external'}
                  and n.get('stateMutability') not in {'pure', 'view'} and n.get('body'))
    seen = set()
    while queue:
        fn = queue.popleft()
        if fn['id'] in seen:
            continue
        seen.add(fn['id'])
        yield fn
        for n, _ in _ast_walk(fn):
            if n.get('nodeType') == 'ModifierInvocation':
                callee = n.get('modifierName') or {}
            elif n.get('nodeType') == 'FunctionCall':
                callee = n.get('expression') or {}
                if callee.get('nodeType') != 'Identifier':
                    continue
            else:
                continue
            target = raw.get(callee.get('referencedDeclaration'), {})
            if target.get('nodeType') in {'FunctionDefinition', 'ModifierDefinition'} and target.get('body'):
                queue.append(target)


def _rejection(statement):
    if statement.get('nodeType') != 'IfStatement':
        return statement['expression']
    branch = statement['trueBody']
    return (branch.get('statements') or [branch])[0]


def _authority(condition, rejection):
    error = rejection.get('errorCall', {}).get('expression', {})
    words = {w.lower() for w in _words(error.get('name') or error.get('memberName', ''))}
    if words & {'unauthorized', 'unauthorised', 'forbidden'} or {'access', 'denied'} <= words:
        return error
    nodes = {n['id']: n for n, _ in _ast_walk(condition) if 'id' in n}
    for n, parent_id in _ast_walk(condition):
        parent = nodes.get(parent_id, {})
        direct_identity = (parent.get('nodeType') == 'BinaryOperation'
                           and parent.get('operator') in {'==', '!='}) or (
                           parent.get('nodeType') == 'IndexAccess'
                           and parent.get('typeDescriptions', {}).get('typeString') == 'bool')
        if n.get('nodeType') == 'MemberAccess' and n.get('memberName') in {'sender', 'origin'}:
            if direct_identity and n.get('expression', {}).get('typeDescriptions', {}).get('typeIdentifier') in {
                    't_magic_message', 't_magic_transaction'}:
                return n
        if n.get('nodeType') != 'FunctionCall':
            continue
        callee = n.get('expression') or {}
        name = (callee.get('name') or callee.get('memberName', '')).lstrip('_')
        if (direct_identity and name == 'msgSender') or (n.get('typeDescriptions', {}).get('typeString') == 'bool'
                and name in {'hasRole', 'isAuthorized', 'isAuthorised', 'isApprovedForAll', 'canCall'}):
            return n


def _mutable_scalar(ref, raw):
    slot = raw.get(ref, {})
    typ = slot.get('typeDescriptions', {}).get('typeString', '')
    return (slot.get('stateVariable') and not slot.get('constant') and slot.get('mutability') != 'immutable'
            and (typ == 'bool' or typ.startswith('enum ') or re.fullmatch(r'u?int\d*', typ)))


def _indexed_work(loop, raw):
    cond = loop.get('condition') or {}
    if cond.get('nodeType') != 'BinaryOperation' or cond.get('operator') != '<':
        return
    size = cond['rightExpression']
    array = raw.get(size.get('expression', {}).get('referencedDeclaration'), {})
    if (size.get('nodeType') != 'MemberAccess' or size.get('memberName') != 'length'
            or not array.get('stateVariable') or array.get('typeName', {}).get('nodeType') != 'ArrayTypeName'
            or array['typeName'].get('length') is not None):
        return
    counter = cond['leftExpression'].get('referencedDeclaration')
    if counter is None or any(n.get('nodeType') in {'Break', 'Return', 'TryStatement'}
                              for n, _ in _ast_walk(loop['body'])):
        return
    for n, _ in _ast_walk(loop['body']):
        if _state_slot(n, raw) is None and not _external_effect(n):
            continue
        if any(v.get('nodeType') == 'IndexAccess' and (v.get('indexExpression') or {}).get(
               'referencedDeclaration') == counter for v, _ in _ast_walk(n)):
            yield cond, n


def policy_sites(index, ctx):
    raw = ctx['raw']
    scopes = list(_live_scopes(raw))
    writers = defaultdict(list)
    for fn in scopes:
        for n, _ in _ast_walk(fn['body']):
            slot = _state_slot(n, raw)
            if slot is not None and _mutable_scalar(slot, raw):
                writers[slot].append((fn, n))

    def chain(family, rule, primary, related, rationale, rank):
        return dict(family=family, rule=rule, anchor=_point(primary, ctx, index['source']),
                    related=[(role, _point(n, ctx, index['source'])) for role, n in related],
                    rationale=rationale, rank=rank)

    for fn in scopes:
        for n, _ in _ast_walk(fn['body']):
            condition = _condition(n) if n.get('nodeType') in {'IfStatement', 'ExpressionStatement'} else None
            if condition:
                failure = _rejection(n)
                principal = _authority(condition, failure)
                if principal:
                    related = [('rejection', failure)]
                    if principal['id'] not in {failure['id'], condition['id']}:
                        related.append(('authority_operand', principal))
                    yield chain('access_control', 'principal_rejection_condition', condition, related,
                                'Review which principal is accepted at this check and the exact rejection path.', 0)
                else:
                    for operand, _ in _ast_walk(condition):
                        if operand.get('nodeType') != 'Identifier':
                            continue
                        matches = [(other, write) for other, write in writers.get(operand.get('referencedDeclaration'), [])
                                   if other['id'] != fn['id'] and other.get('scope') == fn.get('scope')]
                        if matches:
                            _, write = min(matches, key=lambda pair: ctx['nodes'][pair[1]['id']]['start'])
                            yield chain('denial_of_service', 'mutable_state_rejection_condition', condition,
                                        [('rejection', failure), ('other_storage_write', write)],
                                        'A rejecting condition reads mutable protocol state written in another '
                                        'reachable routine. Review whether a required transition can become unavailable.', 4)
            if n.get('nodeType') == 'ForStatement':
                for cond, effect in _indexed_work(n, raw):
                    yield chain('denial_of_service', 'storage_sized_iteration_with_effect', cond,
                                [('per_iteration_effect', effect)], 'A dynamic storage-array length bounds a '
                                'loop with indexed stateful work. Review the cost of completing this operation.', 3)
            if n.get('nodeType') not in {'Block', 'UncheckedBlock'}:
                continue
            statements = n['statements']
            for first, second in zip(statements, statements[1:]):
                if first.get('nodeType') != 'ExpressionStatement' or second.get('nodeType') != 'ExpressionStatement':
                    continue
                call, effect = first['expression'], second['expression']
                if _external_effect(call) and _state_slot(effect, raw) is not None:
                    yield chain('reentrancy', 'external_call_before_storage_commit', call,
                                [('subsequent_storage_write', effect)], 'The typed external call precedes '
                                'this state write on the same path. Review state visible during the call.', 10)
