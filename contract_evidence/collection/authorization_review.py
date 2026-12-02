"""Source-bound authorization relationships for human review, without defect verdicts."""

from typing import NamedTuple

from contract_evidence.common.schema import source_digest
from contract_evidence.source.evidence_slices import _builtin
from contract_evidence.source.semantic_dependencies import _type
from contract_evidence.source.source_index import _ast_walk


def _ref(node):
    if node.get('nodeType') == 'Identifier':
        return node.get('referencedDeclaration')


def _sender(node):
    return (node.get('nodeType') == 'MemberAccess' and node.get('memberName') == 'sender'
            and node.get('expression', {}).get('typeDescriptions', {}).get('typeIdentifier') == 't_magic_message')


def _parts(owner):
    return (owner.get('body') or {}).get('statements', [])


def _expression(stmt):
    return stmt.get('expression', {}) if stmt.get('nodeType') == 'ExpressionStatement' else {}


def _state(node, raw):
    ident = _ref(node)
    if raw.get(ident, {}).get('stateVariable') is True:
        return ident


class Guard(NamedTuple):
    kind: str
    subject: object
    receipt: dict
    role: str


def _guard(stmt, raw):
    receipt, positive = _expression(stmt), True
    if _builtin(receipt, {'require', 'assert'}):
        condition = receipt['arguments'][0]
        role = 'caller_guard'
    elif stmt.get('nodeType') == 'IfStatement' and not stmt.get('falseBody'):
        branch = stmt['trueBody']
        if branch.get('nodeType') == 'Block' and len(branch['statements']) == 1:
            branch = branch['statements'][0]
        receipt = branch.get('errorCall', {}) if branch.get('nodeType') == 'RevertStatement' else _expression(branch)
        if not (branch.get('nodeType') == 'RevertStatement' or _builtin(receipt, {'revert'})):
            return None
        condition, positive, role = stmt['condition'], False, 'caller_guard_revert'
    else:
        return None
    if condition.get('nodeType') == 'UnaryOperation' and condition.get('operator') == '!':
        condition, positive = condition['subExpression'], not positive
    if positive and condition.get('nodeType') == 'IndexAccess' and _type(condition) == 'bool':
        slot = _state(condition['baseExpression'], raw)
        if slot is not None and _sender(condition['indexExpression']):
            return Guard('state', slot, receipt, role)
    if condition.get('nodeType') != 'BinaryOperation' or condition.get('operator') != ('==' if positive else '!='):
        return None
    left, right = condition['leftExpression'], condition['rightExpression']
    for origin, subject in ((left, right), (right, left)):
        if _type(subject) not in {'address', 'address payable'} or _ref(subject) is None:
            continue
        if _sender(origin):
            kind = 'state' if _state(subject, raw) is not None else 'parameter'
            return Guard(kind, _ref(subject), receipt, role)
        if (_builtin(origin, {'ecrecover'}) and len(origin.get('arguments', [])) == 4
                and _type(origin['arguments'][0]) == 'bytes32'):
            return Guard('signature', (_state(subject, raw), _ref(origin['arguments'][0])), receipt, role)
    return None


def _passive_emit(stmt):
    call = stmt.get('eventCall', {})
    return (stmt.get('nodeType') == 'EmitStatement'
            and all(arg.get('nodeType') in {'Identifier', 'Literal'} for arg in call.get('arguments', [])))


def _passive(stmt):
    if _passive_emit(stmt):
        return True
    if stmt.get('nodeType') != 'VariableDeclarationStatement':
        return False
    initial = stmt.get('initialValue') or {}
    decls = stmt.get('declarations', [])
    return (len(decls) == 1 and decls[0] and decls[0].get('storageLocation') != 'storage'
            and initial.get('nodeType') in {'Literal', 'Identifier'}
            and _type(decls[0]).split()[0] in {'address', 'bool', 'uint256', 'bytes32'})


def _boundaries(fn, raw):
    body = fn['body']
    top = [s for s in _parts(fn) if not _passive(s)]
    mods = fn.get('modifiers', [])
    if not mods and len(top) == 1:
        yield None, _expression(top[0])
    if len(mods) == 1 and top:
        mod = raw.get(mods[0].get('modifierName', {}).get('referencedDeclaration'), {})
        parts = [s for s in _parts(mod) if not _passive(s)]
        if (not mods[0].get('arguments') and len(parts) == 2
                and parts[1].get('nodeType') == 'PlaceholderStatement' and not mod.get('virtual')):
            guard = _guard(parts[0], raw)
            if guard:
                yield guard, _expression(top[0])
    # Walk individual blocks. A guard must precede the operation inside the same
    # block, with only simple value copies or passive event emissions in between.
    for block, _ in _ast_walk(body):
        if block.get('nodeType') not in {'Block', 'UncheckedBlock'}:
            continue
        stmts = [s for s in block['statements'] if not _passive(s)]
        for first, second in zip(stmts, stmts[1:]):
            guard = _guard(first, raw)
            if guard:
                yield guard, _expression(second)


def _replacement(effect, params, raw):
    if effect.get('nodeType') != 'Assignment' or effect.get('operator') != '=':
        return None
    lhs, rhs = effect['leftHandSide'], effect['rightHandSide']
    if _ref(rhs) in params and _type(rhs) in {'address', 'address payable'}:
        return _state(lhs, raw)
    if (lhs.get('nodeType') == 'IndexAccess' and _type(lhs) == 'bool'
            and _ref(lhs.get('indexExpression', {})) in params
            and _type(lhs['indexExpression']) in {'address', 'address payable'}
            and (_ref(rhs) in params or rhs.get('nodeType') == 'Literal')):
        return _state(lhs['baseExpression'], raw)


def _account_effect(effect, params, raw):
    if effect.get('nodeType') == 'Assignment':
        lhs = effect['leftHandSide']
        if (lhs.get('nodeType') != 'IndexAccess' or _state(lhs['baseExpression'], raw) is None
                or not (_type(lhs).startswith('uint') or _type(lhs) == 'bool')):
            return None
        account = lhs.get('indexExpression', {})
    elif effect.get('nodeType') == 'FunctionCall':
        callee = effect.get('expression', {})
        target = raw.get(callee.get('referencedDeclaration'), {})
        if (callee.get('nodeType') != 'MemberAccess' or target.get('nodeType') != 'FunctionDefinition'
                or callee.get('memberName') != 'transferFrom' or target.get('name') != 'transferFrom'
                or target.get('visibility') not in {'external', 'public'}
                or target.get('stateMutability') in {'view', 'pure'} or ' external' not in _type(callee)
                or [_type(p) for p in target['parameters']['parameters']] != ['address', 'address', 'uint256']
                or effect.get('names') or len(effect.get('arguments', [])) != 3):
            return None
        account = effect['arguments'][0]
    else:
        return None
    if _type(account) in {'address', 'address payable'} and _ref(account) in params:
        return _ref(account)


def _site(rule, anchor, related, rationale, rank):
    return dict(family='access_control', rule=rule, anchor=anchor, related=related,
                rationale=rationale, rank=rank)


def authorization_sites(index, ctx):
    """Yield hypotheses from resolved declarations and exact anchors in one verified source unit."""
    source = index.get('source')
    if (not ctx or not isinstance(source, str) or ctx.get('snapshot_id') != index.get('snapshot_id')
            or ctx.get('snapshot_id') != source_digest(source)
            or not ctx.get('compilation_id') or ctx.get('root') != (index.get('compiler_ast') or {}).get('ast')):
        return
    raw = ctx['raw']
    anchors = {}
    for a in index.get('anchors', []):
        n = ctx['nodes'].get(a.get('ast_id'))
        if (a.get('indexing_mode') == 'ast' and n and a.get('declaration_id')
                and (a.get('start'), a.get('end')) == (n['start'], n['end'])
                and a.get('text') == source[n['start']:n['end']]):
            anchors[n['id']] = a
    functions = [f for f in raw.values() if f.get('nodeType') == 'FunctionDefinition'
                 and f.get('kind') == 'function' and f.get('visibility') in {'external', 'public'}
                 and f.get('stateMutability') not in {'view', 'pure'} and _parts(f)]

    boundaries, consumers = [], {}
    for fn in functions:
        for guard, effect in _boundaries(fn, raw):
            anchor = anchors.get(effect.get('id'))
            if not anchor or anchor['kind'] not in {'state_write', 'external_call'}:
                continue
            if guard and guard.receipt.get('id') not in anchors:
                continue
            if guard and guard.kind == 'state':
                consumers.setdefault(guard.subject, (guard.role, anchors[guard.receipt['id']]))
            boundaries.append((fn['id'], guard, effect, anchor))

    for fid, guard, effect, anchor in boundaries:
        params = {p['id'] for p in raw[fid]['parameters']['parameters']}
        slot = _replacement(effect, params, raw)
        if not guard:
            if slot in consumers:
                yield _site('caller_authority_storage_write', anchor, [consumers[slot]],
                            'Review the external assignment to storage used to check callers in another entry point.', 1)
            continue
        kind, subject, call, role = guard
        anchor_guard = anchors[call['id']]
        if kind == 'signature':
            authority, digest = subject
            if authority is not None and authority == slot and authority in consumers and digest in params:
                yield _site('signed_authority_replacement', anchor,
                            [('signature_guard', anchor_guard), consumers[authority]],
                            'Review how the supplied digest is associated with the separately supplied replacement authority.', 0)
            continue
        account = _account_effect(effect, params, raw)
        if account is None:
            continue
        if kind == 'parameter':
            if subject not in params or subject == account or effect.get('operator') not in {'-=', None}:
                continue
            yield _site('checked_and_affected_account_parameters', anchor, [(role, anchor_guard)],
                        'Review the relationship between the caller-checked parameter and the distinct account parameter at the operation.', 1)
        elif kind == 'state':
            yield _site('caller_authority_and_account_effect', anchor, [(role, anchor_guard)],
                        'Review the account affected by this operation under the observed caller authority check.', 2)
