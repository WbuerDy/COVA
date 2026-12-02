"""Trace a transfer-shaped call's source-account operand to a public entry parameter."""

import re

from contract_evidence.common.schema import source_digest
from contract_evidence.source.source_index import _ast_walk
from contract_evidence.source.semantic_dependencies import _type
from .authorization_review import _guard, _ref, _sender
from .entry_review import _point


def _type_id(expr):
    return expr.get('typeDescriptions', {}).get('typeIdentifier', '')


def _parameters(fn):
    return fn.get('parameters', {}).get('parameters', [])


def _ordered_arguments(call, formals):
    args, names = call.get('arguments', []), call.get('names', [])
    if not names:
        return args
    if len(set(names)) != len(args) or {p['name'] for p in formals} != set(names):
        return []
    by_name = dict(zip(names, args))
    return [by_name[p['name']] for p in formals]


_ACCESSORS = {'balanceOf': ('address', 'uint256'), 'ownerOf': ('uint256', 'address')}


def _token_types(raw):
    """Bind an independent read capability to the exact nominal receiver type."""
    local, observed = set(), set()
    for node in raw.values():
        if node.get('nodeType') == 'FunctionDefinition' and node.get('name') in _ACCESSORS:
            arg, ret = _ACCESSORS[node['name']]
            if (node.get('visibility') in {'public', 'external'} and node.get('stateMutability') in {'view', 'pure'}
                    and [_type(p) for p in _parameters(node)] == [arg]
                    and [_type(p) for p in node['returnParameters']['parameters']] == [ret]):
                local.add(node['scope'])
        elif node.get('nodeType') == 'MemberAccess' and node.get('memberName') in _ACCESSORS:
            arg, ret = _ACCESSORS[node['memberName']]
            signature = _type_id(node)
            if (isinstance(node.get('referencedDeclaration'), int) and node['referencedDeclaration'] > 0
                    and signature in {f't_function_external_{m}$_t_{arg}_$returns$_t_{ret}_$'
                                      for m in ('view', 'pure')}):
                observed.add(_type_id(node['expression']))
    inherited = {n['id'] for n in raw.values() if n.get('nodeType') == 'ContractDefinition'
                 and local.intersection(n.get('linearizedBaseContracts', []))}
    return inherited, observed


def _transfer(call, raw, surfaces):
    callee = call.get('expression', {})
    name = callee.get('memberName')
    if name not in {'transferFrom', 'safeTransferFrom'} or callee.get('nodeType') != 'MemberAccess':
        return
    ref = callee.get('referencedDeclaration')
    receiver = _type_id(callee['expression'])
    match = re.fullmatch(r't_contract\$.*_\$(\d+)', receiver)
    if (not isinstance(ref, int) or ref <= 0 or not match
            or (int(match[1]) not in surfaces[0] and receiver not in surfaces[1])):
        return
    signature = _type_id(callee)
    params = '$_t_address_$_t_address_$_t_uint256_$'
    extension = signature == ('t_function_internal_nonpayable$_' + receiver + '_' + params
                              + 'returns$__$attached_to$_' + receiver + '_$')
    direct = any(signature == 't_function_external_' + mode + params + 'returns' + returns
                 for mode in ('payable', 'nonpayable') for returns in ('$__$', '$_t_bool_$'))
    if not (direct or (extension and name == 'safeTransferFrom')):
        return
    declaration = raw.get(ref, {})
    formals = _parameters(declaration)
    args = _ordered_arguments(call, formals[1:] if extension else formals)
    if len(args) != 3:
        return
    if extension and declaration.get('body'):
        # A local implementation is inspectable. Require the same four formals
        # to be forwarded to a typed token call, not merely a conventional name.
        if len(formals) != 4:
            return
        for child, _ in _ast_walk(declaration['body']):
            target = child.get('expression') or {}
            if (child.get('nodeType') != 'FunctionCall' or target.get('memberName') != 'transferFrom'
                    or not _type_id(target).startswith('t_function_external_nonpayable' + params)
                    or _ref(target.get('expression') or {}) != formals[0]['id']):
                continue
            other = _ordered_arguments(child, _parameters(raw.get(target.get('referencedDeclaration'), {})))
            if [_ref(a) for a in other] == [p['id'] for p in formals[1:]]:
                break
        else:
            return
    return args[0], args[1]


def _caller_is_account(condition, account, positive):
    return (condition.get('nodeType') == 'BinaryOperation'
            and condition.get('operator') == ('==' if positive else '!=')
            and any(_sender(a) and _ref(b) == account for a, b in (
                (condition['leftExpression'], condition['rightExpression']),
                (condition['rightExpression'], condition['leftExpression']))))


def _modifier_checks_account(fn, account, raw):
    for invocation in fn.get('modifiers', []):
        mod = raw.get(invocation.get('modifierName', {}).get('referencedDeclaration'), {})
        if mod.get('nodeType') != 'ModifierDefinition' or mod.get('virtual') or not mod.get('body'):
            continue
        args, formals = invocation.get('arguments') or [], _parameters(mod)
        if len(args) != len(formals):
            continue
        matching = {p['id'] for p, a in zip(formals, args) if _ref(a) == account}
        stmts = mod['body']['statements']
        # An exact guard/placeholder form precludes reassignment or alternative
        # entry to the function body within this modifier.
        if matching and len(stmts) == 2 and stmts[1].get('nodeType') == 'PlaceholderStatement':
            guard = _guard(stmts[0], raw)
            if guard and guard.kind == 'parameter' and guard.subject in matching:
                return True
    return False


def _guarded(call, account, ctx):
    """Inspect only lexical ancestors and preceding statements in each enclosing block."""
    nodes, raw = ctx['nodes'], ctx['raw']
    child = call
    while child.get('id') in nodes:
        parent = raw.get(nodes[child['id']]['parent_id'], {})
        if parent.get('nodeType') == 'FunctionDefinition':
            return _modifier_checks_account(parent, account, raw)
        if parent.get('nodeType') in {'Block', 'UncheckedBlock'}:
            for stmt in parent['statements']:
                if stmt['id'] == child['id']:
                    break
                guard = _guard(stmt, raw)
                if guard and guard.kind == 'parameter' and guard.subject == account:
                    return True
        if parent.get('nodeType') == 'IfStatement':
            if ((child == parent.get('trueBody') and _caller_is_account(parent['condition'], account, True))
                    or (child == parent.get('falseBody') and _caller_is_account(parent['condition'], account, False))):
                return True
        child = parent
    return False


def _calls(fn):
    calls, modified = [], set()
    for n, _ in _ast_walk(fn['body']):
        kind = n.get('nodeType')
        if kind == 'InlineAssembly':
            return [], set()
        if kind == 'FunctionCall':
            calls.append(n)
        if kind in {'Assignment', 'UnaryOperation'}:
            lhs = n.get('leftHandSide') or n.get('subExpression') or {}
            if kind == 'Assignment' or n.get('operator') in {'delete', '++', '--'}:
                modified.update(_ref(part) for part, _ in _ast_walk(lhs))
    return calls, modified


def account_sites(index, ctx):
    """Return review questions. An external account may have legitimately authorized the transfer."""
    source = index.get('source')
    if (not ctx or not isinstance(source, str) or ctx.get('snapshot_id') != index.get('snapshot_id')
            or ctx.get('snapshot_id') != source_digest(source) or not ctx.get('compilation_id')
            or ctx.get('root') != (index.get('compiler_ast') or {}).get('ast')):
        return
    raw = ctx['raw']
    surfaces = _token_types(raw)
    functions = {n['id']: n for n in raw.values() if n.get('nodeType') == 'FunctionDefinition'
                 and n.get('kind') == 'function' and n.get('body')
                 and n.get('stateMutability') not in {'view', 'pure'}}
    calls = {fid: _calls(fn) for fid, fn in functions.items()}

    def emit(call, account, param, via=()):
        related = [('source_account', account), ('entry_parameter', param), *via]
        if any(n.get('id') not in ctx['nodes'] for n in [call, *(n for _, n in related)]):
            return
        yield dict(family='access_control', rule='entry_account_to_transfer_operand', rank=-2,
                   anchor=_point(call, ctx, source), related=[(role, _point(n, ctx, source)) for role, n in related],
                   rationale='The compiler binds the source-account operand of this transfer-shaped call '
                             'to an address supplied at an entry point. Review the authority for using that account.')

    for fid, entry in functions.items():
        if entry.get('visibility') not in {'external', 'public'}:
            continue
        operations, changed = calls[fid]
        inputs = {p['id']: p for p in _parameters(entry) if _type(p) in {'address', 'address payable'}
                  and p['id'] not in changed}
        if not inputs:
            continue
        for call in operations:
            args = _transfer(call, raw, surfaces)
            if args:
                source_arg, dest = args
                ref = _ref(source_arg)
                if ref in inputs and _ref(dest) != ref and not _guarded(call, ref, ctx):
                    yield from emit(call, source_arg, inputs[ref])
                continue
            callee = call.get('expression', {})
            helper = functions.get(_ref(callee))
            if not helper or helper.get('visibility') not in {'private', 'internal'} or helper.get('virtual'):
                continue
            formals = _parameters(helper)
            actuals = _ordered_arguments(call, formals)
            if len(actuals) != len(formals):
                continue
            inner, assigned = calls[helper['id']]
            forward = {p['id']: a for p, a in zip(formals, actuals) if _ref(a) in inputs
                       and p['id'] not in assigned and _type(p) in {'address', 'address payable'}}
            if not forward:
                continue
            for op in inner:
                args = _transfer(op, raw, surfaces)
                if not args:
                    continue
                source_arg, dst = args
                formal = _ref(source_arg)
                actual = forward.get(formal)
                if (not actual or _ref(dst) == formal or _guarded(op, formal, ctx)
                        or _guarded(call, _ref(actual), ctx)):
                    continue
                if _ref(dst) in forward and _ref(forward[_ref(dst)]) == _ref(actual):
                    continue
                yield from emit(op, source_arg, inputs[_ref(actual)],
                                [('forwarded_account', actual), ('helper_call', call)])
