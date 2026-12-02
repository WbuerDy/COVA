"""Finite source/AST syntax boundaries; no reachability or protection claims."""
from .source_index import _mask, _node_kind


STATEMENTS = {'ExpressionStatement', 'VariableDeclarationStatement', 'Return',
              'RevertStatement', 'Throw', 'EmitStatement'}
_EXPRESSIONS = {'Identifier', 'IdentifierPath', 'Literal', 'Assignment', 'BinaryOperation',
                'UnaryOperation', 'FunctionCall', 'FunctionCallOptions', 'MemberAccess',
                'IndexAccess', 'IndexRangeAccess', 'ElementaryTypeNameExpression',
                'TupleExpression', 'Conditional', 'NewExpression'}


def _span(raw, view, source):
    if not isinstance(raw, dict) or type(raw.get('id')) is not int:
        return None
    span = view.normal.get(raw.get('id'), {})
    start, end = span.get('start'), span.get('end')
    if type(start) is int and type(end) is int and 0 <= start < end <= len(source):
        return start, end
    return None


def if_header(raw, condition, origin, ancestry, view, source, *, on_invalid=None):
    """Accept only the actual if child condition and its token-delimited header."""
    def reject():
        if on_invalid is not None:
            on_invalid(raw.get('id') if isinstance(raw, dict) else None)
        return None

    if not all(isinstance(node, dict) for node in (raw, condition, origin)):
        return reject()
    if 'nodeType' in raw:
        actual, body = raw.get('condition'), raw.get('trueBody')
    else:
        # Do not filter malformed entries: otherwise a false body can shift into
        # the missing mandatory true-body position of a legacy child list.
        children = raw.get('children', [])
        actual = children[0] if children else None
        body = children[1] if len(children) > 1 else None
    if not isinstance(actual, dict) or not isinstance(body, dict):
        return reject()
    outer, cond, arm = (_span(node, view, source) for node in (raw, condition, body))
    if (actual.get('id') != condition.get('id') or not outer or not cond or not arm
            or not outer[0] <= cond[0] < cond[1] <= arm[0] < arm[1] <= outer[1]):
        return reject()
    # Retain string quote tokens: a string cannot masquerade as trivia between
    # structural tokens, while its contents cannot affect parenthesis matching.
    masked = _mask(source, keep_string_bounds=True)
    start = outer[0]
    if masked[start:start+2] != 'if':
        return reject()
    pos = start + 2
    while pos < cond[0] and masked[pos].isspace():
        pos += 1
    if pos >= cond[0] or masked[pos] != '(':
        return reject()
    opening, depth, closing = pos, 0, None
    for pos in range(opening, arm[0]):
        if masked[pos] == '(':
            depth += 1
        elif masked[pos] == ')':
            depth -= 1
            if depth == 0:
                closing = pos
                break
    if closing is None or not opening < cond[0] < cond[1] <= closing:
        return reject()
    if masked[closing+1:arm[0]].strip():
        return reject()
    brace = arm[0] if _node_kind(body) == 'Block' else None
    if brace is not None and masked[brace] != '{':
        return reject()
    end = brace + 1 if brace is not None else closing + 1
    witness = dict(kind='control_header', origin_ast_id=origin['id'], if_ast_id=raw['id'],
                   condition_ast_id=condition['id'], true_body_ast_id=body['id'],
                   ancestry_ast_ids=ancestry + [raw['id']], open_paren=opening,
                   close_paren=closing, body_open_brace=brace)
    return raw, start, end, witness


def syntax_boundary(origin, view, parents, source, *, on_invalid=None):
    """Walk only contained expression ancestors to one statement or if header.

    A modifier argument, loop condition, parameter or other unsupported ancestry
    retains its original range. No sibling, function or entire body is selected.
    """
    raw, ancestry, seen = origin, [origin['id']], set()
    while raw.get('id') not in seen:
        seen.add(raw['id'])
        span = _span(raw, view, source)
        if not span:
            return None
        if _node_kind(raw) in STATEMENTS:
            start, end = span
            if source[end:end+1] == ';':
                end += 1
            return raw, start, end, dict(kind='executable_statement', origin_ast_id=origin['id'],
                                        statement_ast_id=raw['id'], ancestry_ast_ids=ancestry)
        if _node_kind(raw) not in _EXPRESSIONS:
            return None
        parent = parents.get(raw['id'], {})
        parent_span = _span(parent, view, source)
        if (not parent_span or not parent_span[0] <= span[0] < span[1] <= parent_span[1]
                or view.owner(parent) != view.owner(origin)):
            return None
        if _node_kind(parent) == 'IfStatement':
            return if_header(parent, raw, origin, ancestry, view, source, on_invalid=on_invalid)
        if _node_kind(parent) not in _EXPRESSIONS | STATEMENTS:
            return None
        raw = parent
        ancestry = ancestry + [raw['id']]
    return None
