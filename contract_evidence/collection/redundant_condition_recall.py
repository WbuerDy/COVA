"""Prove fixed outcomes on fallthrough in straight Solidity if/else-if chains."""
from itertools import product
import operator
import re

from contract_evidence.collection.no_effect_declaration_review import _verified
from contract_evidence.source.source_index import _ast_walk


_SCALAR = re.compile(r't_(?:bool|address(?:_payable)?|u?int\d+|bytes\d+)')
_BINARY = {'&&': operator.and_, '||': operator.or_, '==': operator.eq, '!=': operator.ne}


def _type(n):
    return n.get('typeDescriptions', {}).get('typeIdentifier', '')


def _read(n, build):
    """Stable reads with no calls, bounds checks, or evaluating constant initializers."""
    kind = n.get('nodeType')
    if kind == 'Identifier':
        ref = n.get('referencedDeclaration')
        declaration = build.nodes.get(ref, {})
        if (declaration.get('nodeType') == 'VariableDeclaration' and not declaration.get('constant')
                and _type(n) == _type(declaration)
                and (_SCALAR.fullmatch(_type(n)) or declaration.get('stateVariable') and _type(n).startswith('t_mapping'))):
            return ('id', ref)
    elif kind == 'IndexAccess':
        base, index = n['baseExpression'], n['indexExpression']
        if _type(base).startswith('t_mapping') and _SCALAR.fullmatch(_type(index)):
            root, key = _read(base, build), _read(index, build)
            if root and key:
                return ('key', root, key)
    elif kind == 'MemberAccess' and n.get('memberName') == 'sender':
        base = n['expression']
        if (_type(base) == 't_magic_message' and base.get('nodeType') == 'Identifier'
                and base.get('name') == 'msg' and base.get('referencedDeclaration', 0) < 0):
            return ('msg.sender',)
    return None


def _term(n, build, atoms, depth=0):
    if depth > 32 or _type(n) != 't_bool' or n.get('function') is not None:
        return None
    kind, op = n.get('nodeType'), n.get('operator')
    if kind == 'Literal' and n.get('kind') == 'bool' and n.get('value') in ('true', 'false'):
        return ('literal', n['value'] == 'true')
    if kind == 'TupleExpression' and len(n['components']) == 1 and n['components'][0]:
        return _term(n['components'][0], build, atoms, depth + 1)
    if kind == 'UnaryOperation' and op == '!':
        value = _term(n['subExpression'], build, atoms, depth + 1)
        return ('!', value) if value else None
    if kind == 'BinaryOperation' and op in _BINARY:
        left = _term(n['leftExpression'], build, atoms, depth + 1)
        right = _term(n['rightExpression'], build, atoms, depth + 1)
        return (op, left, right) if left and right else None
    key = _read(n, build)
    if key:
        # Different mapping keys may alias at runtime. Treating those reads
        # independently enlarges the possible assignments, which is conservative.
        return ('atom', atoms.setdefault(key, len(atoms)))
    return None


def _value(term, row):
    op = term[0]
    if op == 'atom':
        return row[term[1]]
    if op == 'literal':
        return term[1]
    if op == '!':
        return not _value(term[1], row)
    return _BINARY[op](_value(term[1], row), _value(term[2], row))


def _dispatch(arm, build):
    """Recognize the same ordinary internal handler in an arm and the fallback."""
    if arm.get('nodeType') == 'Block':
        if len(arm['statements']) != 1:
            return None
        arm = arm['statements'][0]
    call = arm.get('expression') or {}
    callee = call.get('expression') or {}
    fn = build.nodes.get(callee.get('referencedDeclaration'), {})
    if (arm.get('nodeType') != 'ExpressionStatement' or call.get('nodeType') != 'FunctionCall'
            or call.get('names') or callee.get('nodeType') != 'Identifier'
            or fn.get('nodeType') != 'FunctionDefinition' or fn.get('visibility') != 'private'
            or fn.get('kind', 'function') != 'function' or not fn.get('body') or fn.get('modifiers')):
        return None
    observable = False
    for n, _ in _ast_walk(fn['body']):
        if (n.get('nodeType') in ('Throw', 'RevertStatement', 'InlineAssembly') or n.get('nodeType') == 'Identifier'
                and n.get('referencedDeclaration', 0) < 0 and n.get('name') in ('require', 'assert', 'revert')):
            return None
        if n.get('nodeType') == 'Assignment':
            lhs = n['leftHandSide']
            while lhs.get('nodeType') == 'IndexAccess':
                lhs = lhs['baseExpression']
            observable |= bool(build.nodes.get(lhs.get('referencedDeclaration'), {}).get('stateVariable'))
        observable |= n.get('nodeType') == 'EmitStatement'
    args = tuple(_read(a, build) for a in call['arguments'])
    if observable and all(args) and all(_SCALAR.fullmatch(_type(a)) for a in call['arguments']):
        return fn['id'], args, arm['id']
    return None


def _chain(build, path, root):
    atoms, terms, tests = {}, [], []
    current = root
    while current and current.get('nodeType') == 'IfStatement':
        n = current['condition']
        term = _term(n, build, atoms)
        if not term or len(atoms) > 8 or len(terms) == 32 or not build.sources[path].span(n):
            return
        tests.append(current)
        terms.append(term)
        current = current.get('falseBody')
    fallback = _dispatch(current, build) if current else None
    if current is not None and fallback is None or len(terms) < 2 or not atoms:
        return
    rows = list(product((False, True), repeat=len(atoms)))
    remaining = rows
    prefix, fallback_match = [], {}
    for test, term in zip(tests, terms):
        n = test['condition']
        matching = [row for row in remaining if _value(term, row)]
        fixed = len(matching) in (0, len(remaining))
        if prefix and fixed and (not fallback or fallback_match) and len({_value(term, row) for row in rows}) == 2:
            status = 'entailed' if matching else 'unreachable'
            observation = ('Earlier conditions in this else-if chain leave only assignments where '
                           f'this condition is {"true" if matching else "false"}. Its operands are stable Boolean reads.')
            yield build.witness(path, n, f'solc:{status}_else_if_condition', observation,
                preceding_conditions=list(prefix), atom_count=len(atoms), possible_assignments=len(rows),
                remaining_assignments=len(remaining), satisfying_remaining_assignments=len(matching), **fallback_match)
        if len(matching) == len(remaining):
            break
        if fallback and matching and not fallback_match:
            arm = _dispatch(test['trueBody'], build)
            if arm and arm[:2] == fallback[:2]:
                fallback_match = dict(fallback_dispatch=dict(callee_ast_id=fallback[0],
                    fallback_statement_ast_id=fallback[2], matched_arm_statement_ast_id=arm[2]))
        lo, hi = build.sources[path].span(n)
        prefix.append(dict(ast_id=n['id'], source_byte_range=dict(start=lo, length=hi-lo)))
        remaining = [row for row in remaining if not _value(term, row)]


def collect(raw, scope):
    """Collect source-snapshot-bound SWC-135 observations on redundant branch conditions."""
    build = _verified(raw, scope)
    if build is None:
        return []
    result = []
    for path, tree in build.trees.items():
        nodes = [n for n, _ in _ast_walk(tree) if n.get('nodeType') == 'IfStatement']
        continuations = {tail['id'] for n in nodes if (tail := n.get('falseBody'))
                         and tail.get('nodeType') == 'IfStatement'}
        for n in nodes:
            if n['id'] not in continuations:
                result.extend(_chain(build, path, n))
    return result
