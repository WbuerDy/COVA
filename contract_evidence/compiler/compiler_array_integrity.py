"""A narrow whole-declaring-contract inventory for native array length writes."""
from contract_evidence.source.source_index import _ast_walk, _attrs, _node_kind


def append_only_length(contract, declaration, symbol, project):
    """True only for a default array without aliases, arbitrary calls or writes.

    This certifies the length mutation mechanism, not integer range, gas usage,
    transaction feasibility or contract safety. All bodies in the declaring
    contract are inspected, including bodies outside the candidate context.
    """
    attrs = _attrs(declaration)
    typename = attrs.get('type', attrs.get('typeDescriptions', {}).get('typeString', ''))
    if '[]' not in typename or typename.count('[') != 1:
        return False
    children = declaration.get('children', [])
    initial = declaration.get('value') if 'nodeType' in declaration else next(
        (n for n in children if _node_kind(n) not in ('ArrayTypeName', 'ElementaryTypeName',
                                                    'UserDefinedTypeName')), None)
    if initial is not None or contract.get('baseContracts') or len(_attrs(contract).get('linearizedBaseContracts', [])) > 1:
        return False
    nodes = list(_ast_walk(contract))
    if len(nodes) > 10000:
        return False
    for node, _ in nodes:
        kind = _node_kind(node); info = _attrs(node)
        if kind in ('InlineAssembly', 'InheritanceSpecifier'):
            return False
        if kind == 'VariableDeclaration' and not info.get('stateVariable'):
            typ = info.get('type', info.get('typeDescriptions', {}).get('typeString', ''))
            if info.get('storageLocation') == 'storage' or ' storage' in typ:
                return False
        if kind in ('Assignment', 'UnaryOperation'):
            if kind == 'UnaryOperation' and info.get('operator') not in ('++', '--', 'delete'):
                continue
            expr = project(node)
            target = expr.get('operands', [None])[0] if expr.get('kind') == 'assignment' else expr.get('operand')
            if not isinstance(target, dict):
                return False
            while target.get('kind') in ('member', 'index'):
                target = target.get('base', {})
            if target.get('kind') != 'symbol' or target.get('id') == symbol:
                return False
        if kind == 'FunctionCall':
            expr = project(node); callee = expr.get('callee', {})
            if expr.get('kind') == 'type_conversion' and callee.get('kind') == 'builtin':
                continue
            if callee.get('kind') == 'builtin' and callee.get('role') in ('require', 'assert', 'revert'):
                continue
            if (callee.get('kind') == 'member' and callee.get('role') in ('array_push', 'array_pop')
                    and callee.get('base', {}).get('kind') == 'symbol'
                    and callee['base'].get('role') == 'state'):
                continue
            return False
    return True
