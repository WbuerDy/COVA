"""Find adjacent checks of the same unsigned bound and compare their failure payloads."""
from bisect import bisect_right
import re

from contract_evidence.common.schema import digest
from contract_evidence.source.source_index import _ast_walk
from .no_effect_declaration_review import _verified


_SCALAR = re.compile(r't_(?:bool|address(?:_payable)?|u?int\d+|bytes\d+)')


def _type(n):
    return n.get('typeDescriptions', {}).get('typeIdentifier', '')


def _value(n, build, env):
    kind = n.get('nodeType')
    if kind == 'Literal' and n.get('kind') in ('string', 'unicodeString'):
        data = n.get('hexValue')
        if isinstance(data, str) and re.fullmatch(r'(?:[0-9a-fA-F]{2})*', data):
            return ('string', data.lower())
    if kind == 'Identifier':
        ref = n.get('referencedDeclaration')
        if ref in env:
            return env[ref]
        d = build.nodes.get(ref, {})
        if (d.get('nodeType') == 'VariableDeclaration' and not d.get('constant')
                and (_SCALAR.fullmatch(_type(n)) or d.get('stateVariable') and _type(n).startswith('t_mapping'))):
            return ('ref', ref)
    if kind == 'MemberAccess' and n.get('memberName') == 'sender':
        base = n['expression']
        if (base.get('nodeType') == 'Identifier' and base.get('name') == 'msg' and _type(base) == 't_magic_message'
                and base.get('referencedDeclaration') not in build.nodes):
            return ('msg.sender',)
    if kind == 'IndexAccess' and _type(n['baseExpression']).startswith('t_mapping') and _SCALAR.fullmatch(_type(n['indexExpression'])):
        root = _value(n['baseExpression'], build, env)
        key = _value(n['indexExpression'], build, env)
        if root and key:
            return ('key', root, key)
    return None


def _guard(stmt, build, env):
    e = stmt.get('expression') or {}
    f = e.get('expression') or {}
    name, args = f.get('name'), e.get('arguments', [])
    if (stmt.get('nodeType') != 'ExpressionStatement' or e.get('nodeType') != 'FunctionCall'
            or e.get('names') or f.get('nodeType') != 'Identifier' or name not in ('require', 'assert')
            or f.get('referencedDeclaration') in build.nodes or not _type(f).startswith(f't_function_{name}_')
            or len(args) not in (1, 2)):
        return None
    cond = args[0]
    if cond.get('nodeType') != 'BinaryOperation' or cond.get('function') is not None or cond['operator'] not in ('>', '<', '>=', '<='):
        return None
    lhs, rhs = cond['leftExpression'], cond['rightExpression']
    if not re.fullmatch(r't_uint\d+', _type(lhs)) or _type(lhs) != _type(rhs):
        return None
    left, right = _value(lhs, build, env), _value(rhs, build, env)
    if not left or not right:
        return None
    predicate = ('strict' if len(cond['operator']) == 1 else 'inclusive',
                 *((right, left) if cond['operator'].startswith('<') else (left, right)))
    failure = dict(builtin=name, string_hex=None)
    if len(args) == 2:
        message = _value(args[1], build, env)
        if name != 'require' or not message or message[0] != 'string':
            return None
        failure['string_hex'] = message[1]
    return predicate, failure


def _invocation(stmt, build, env):
    kind = stmt.get('nodeType')
    if kind == 'VariableDeclarationStatement':
        call = stmt.get('initialValue') or {}
    elif kind in ('Return', 'ExpressionStatement'):
        call = stmt.get('expression') or {}
        if call.get('nodeType') == 'Assignment':
            if call.get('operator') != '=' or not _value(call['leftHandSide'], build, env):
                return None
            call = call['rightHandSide']
    else:
        return None
    f = call.get('expression') or {}
    fn = build.nodes.get(f.get('referencedDeclaration'), {})
    owner = build.nodes.get(fn.get('scope'), {})
    if (call.get('nodeType') != 'FunctionCall' or call.get('kind') != 'functionCall' or call.get('names')
            or fn.get('nodeType') != 'FunctionDefinition' or fn.get('stateMutability') != 'pure'
            or fn.get('visibility') not in ('internal', 'private') or fn.get('modifiers') or not fn.get('body')
            or (owner.get('contractKind') != 'library' and fn.get('visibility') != 'private')):
        return None
    args = list(call['arguments'])
    if f.get('nodeType') == 'MemberAccess' and owner.get('contractKind') == 'library':
        if '$bound_to' in _type(f):
            args.insert(0, f['expression'])
        elif f['expression'].get('referencedDeclaration') != owner['id']:
            return None
    elif f.get('nodeType') != 'Identifier':
        return None
    params = fn['parameters']['parameters']
    if len(args) != len(params):
        return None
    bindings = {}
    for a, p in zip(args, params):
        val = _value(a, build, env)
        if not val or not (_SCALAR.fullmatch(_type(p)) and _type(p) == _type(a) or
                           val[0] == 'string' and _type(p).startswith('t_string_memory')):
            return None
        bindings[p['id']] = val
    return fn, bindings


def _repeat(stmt, build, file, func_paths):
    env, calls = {}, []
    for _ in range(5):
        g = _guard(stmt, build, env)
        if g:
            return *g, file, stmt, calls
        invoked = _invocation(stmt, build, env)
        if not invoked:
            break
        fn, env = invoked
        body = fn['body'].get('statements', [])
        if fn['id'] in calls or not body or fn['id'] not in func_paths:
            break
        calls.append(fn['id'])
        file = func_paths[fn['id']]
        stmt = body[0]
        # A wrapper may only forward straight to another helper. Its first
        # instruction cannot evaluate an effect before the inner bound.
        if not _guard(stmt, build, env) and not (len(body) == 1 and stmt['nodeType'] == 'Return'):
            break
    return None


def probe(raw, scope):
    build = _verified(raw, scope)
    if (not build or build.standard['settings'].get('debug', {}).get('revertStrings', 'default') != 'default'
            or digest(build.standard) != raw['compiler_ast']['provenance'].get('standard_input_sha256')):
        return []
    paths = {fn['id']:path for path, c in build.contracts for fn in c['nodes'] if fn.get('nodeType') == 'FunctionDefinition'}
    out = []
    for path, tree in build.trees.items():
        for block, _ in _ast_walk(tree):
            if block.get('nodeType') not in ('Block', 'UncheckedBlock'):
                continue
            statements = block['statements']
            for a, b in zip(statements, statements[1:]):
                first = _guard(a, build, {})
                if not first:
                    continue
                repeat = _repeat(b, build, path, paths)
                if not repeat or repeat[0] != first[0]:
                    continue
                _, failure, target, inner, calls = repeat
                source = build.sources[target]
                span = source.span(inner)
                if not span or not build.sources[path].span(a):
                    continue
                lo, hi = span
                line = bisect_right(source.starts, lo)
                same = first[1] == failure
                text = ('The next statement tests the same unsigned bound before other effects. '
                        + ('The builtin and failure payload match.' if same else
                           'The builtin or failure payload differs, so the first check has distinct failure behavior.'))
                out.append(build.witness(path, a, 'solc:repeated_unsigned_bound' if same else 'solc:distinct_bound_failure',
                    text, same_failure=same, first_failure=first[1], repeated_failure=failure, helper_ast_ids=calls,
                    predicate_sha256=digest(first[0]), following_statement_ast_id=b['id'],
                    repeated_guard=dict(file=target, snapshot_id=build.files[target]['snapshot_id'], line=line,
                        ast_id=inner['id'], quote=source.lines[line-1], source_byte_range=dict(start=lo, length=hi-lo))))
    return out


def collect(raw, scope):
    """Only same-builtin/same-payload checks qualify for a no-effect finding."""
    return [w for w in probe(raw, scope) if w['same_failure']]
