"""Finite source/AST denomination syntax, without evaluating numeric quantities."""
import re

from ..source_index import _attrs, _node_kind


_DIGITS = r'[0-9](?:_?[0-9])*'
_DECIMAL = rf'(?:{_DIGITS}(?:\.(?:{_DIGITS})?)?|\.{_DIGITS})(?:[eE]-?{_DIGITS})?'
_NUMBER = rf'(?:0x[0-9a-fA-F](?:_?[0-9a-fA-F])*|{_DECIMAL})'
_DENOMINATION = re.compile(rf'({_NUMBER})[ \t\r\n\f\v]+([a-z]+)')
_UNITS = {'wei', 'gwei', 'szabo', 'finney', 'ether',
          'seconds', 'minutes', 'hours', 'days', 'weeks', 'years'}


def denomination(ctx, node):
    """Return spelling/unit only for a supported, source-bound numeric Literal."""
    if (not ctx.valid or _node_kind(node) != 'Literal'
            or ctx.view.raw.get(node.get('id')) is not node):
        return None
    attrs = _attrs(node)
    span = ctx.check.span(node)
    version = ctx.version
    if (not span or attrs.get('kind', attrs.get('token')) != 'number'
            or version is None or not (0, 4, 0) <= version < (0, 9, 0)):
        return None
    unit = attrs.get('subdenomination')
    if (not isinstance(unit, str) or not isinstance(attrs.get('value'), str)
            or unit not in _UNITS or unit == 'years' and version >= (0, 5, 0)
            or unit in {'szabo', 'finney'} and version >= (0, 7, 0)
            or unit == 'gwei' and version < (0, 6, 11)):
        return None
    # Comments are masked to whitespace by the existing compiler-bound scanner.
    # Do not strip the span: its boundaries must be the coefficient/unit tokens.
    match = _DENOMINATION.fullmatch(ctx.check.masked[slice(*span)])
    if not match or match.group(1) != attrs.get('value') or match.group(2) != unit:
        return None
    coefficient = match.group(1)
    if (version < (0, 5, 0) and '_' in coefficient
            or version >= (0, 5, 0) and
            (coefficient.startswith('0x') or coefficient.split('e')[0].split('E')[0].endswith('.'))):
        return None
    return coefficient, unit


def zero_denomination(ctx, node):
    """Zero depends only on mantissa digits; never allocate an exponent/bigint."""
    while _node_kind(node) == 'TupleExpression':
        components = node.get('components', node.get('children', []))
        if (not ctx.valid or ctx.view.raw.get(node.get('id')) is not node
                or _attrs(node).get('isInlineArray', False) is not False
                or not isinstance(components, list) or len(components) != 1
                or not isinstance(components[0], dict)
                or not ctx.check.expr_parts(node, components, [], prefix='(', suffix=')')):
            return False
        node = components[0]
    parsed = denomination(ctx, node)
    if parsed is None:
        return False
    coefficient = parsed[0]
    if coefficient.startswith('0x'):
        return all(c in '0_' for c in coefficient[2:])
    mantissa = re.split('[eE]', coefficient, maxsplit=1)[0]
    return all(c in '0._' for c in mantissa)
