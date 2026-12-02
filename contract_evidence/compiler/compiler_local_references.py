"""Declaration-time reference facts; no runtime alias or vulnerability inference."""
import re

from contract_evidence.source.source_index import _attrs, _node_kind


def local_reference_metadata(declaration, statement, uses, statement_text):
    """Read only a compiler-bound local declaration and its identifier uses.

    The initializer belongs to VariableDeclarationStatement: a declaration's
    own value is null even for initialized locals. Source consistency is a veto,
    never a substitute for an absent compiler initializer marker. In particular,
    absence at declaration does not say whether a later assignment bound it.
    """
    attrs = _attrs(declaration)
    if (_node_kind(declaration) != 'VariableDeclaration'
            or attrs.get('stateVariable') is not False
            or _node_kind(statement) != 'VariableDeclarationStatement'):
        return None
    descriptions = [attrs] + [_attrs(n) for n in uses]
    locations = set()
    families = set()
    for description in descriptions:
        types = description.get('typeDescriptions', {})
        spelling = description.get('type', types.get('typeString', ''))
        if not isinstance(spelling, str):
            return None
        if spelling.startswith(('mapping(', 'mapping (')):
            families.add('mapping')
        elif re.search(r'\[[0-9]*\]', spelling):
            families.add('array')
        elif spelling.startswith('struct '):
            families.add('struct')
        elif re.match(r'^(bytes|string)(?:\s|$)', spelling):
            families.add(spelling.split()[0])
        elif spelling:
            return None
        locations.update(re.findall(r'\b(storage|memory|calldata)\b', spelling))
        identifier = types.get('typeIdentifier', '')
        if isinstance(identifier, str):
            match = re.search(r'_(storage|memory|calldata)(?:_ptr|_slice)?$', identifier)
            if match:
                locations.add(match[1])
    declared = attrs.get('storageLocation')
    if declared in ('storage', 'memory', 'calldata'):
        locations.add(declared)
    if declared not in ('default', 'storage', 'memory', 'calldata'):
        return None
    if len(locations) != 1 or len(families) != 1:
        return None
    location = next(iter(locations))
    children = statement.get('children', [])
    if 'nodeType' in statement:
        marker = 'initialValue' in statement
        initializer = statement.get('initialValue')
    else:
        marker = 'initialValue' in _attrs(statement) and _attrs(statement)['initialValue'] is None
        initializer = next((n for n in children if _node_kind(n) != 'VariableDeclaration'), None)
    has_assignment = bool(re.search(r'(?<![=!<>])=(?!=|>)', statement_text))
    status = 'unknown'
    if statement_text and isinstance(initializer, dict) and has_assignment:
        status = 'present'
    elif statement_text and marker and initializer is None and not has_assignment:
        status = 'absent'
    return dict(type_family=next(iter(families)), local_reference=dict(
        binding_basis='compiler_ast', data_location=location, declared_location=declared,
        declaration_initializer_status=status))


def reference_binding_body(definition, nodes, ranges, source):
    """Certify only a complete flat body of initialized declarations/assignments.

    This certificate is separate from generic branch/dominance metadata. Source
    gaps veto missing statements; unsupported syntax never becomes an empty
    operation list. Actual storage initialization is checked by the consumer.
    """
    attrs = _attrs(definition)
    children = definition.get('children', [])
    body = definition.get('body', next((n for n in children if _node_kind(n) == 'Block'), None))
    if (_node_kind(definition) != 'FunctionDefinition' or attrs.get('isConstructor') is True
            or not attrs.get('name') or definition.get('modifiers')
            or any(_node_kind(n) == 'ModifierInvocation' for n in children)
            or not isinstance(body, dict) or _node_kind(body) != 'Block'):
        return {}

    def child(node, name, index=0):
        return node.get(name, (node.get('children', []) + [None] * (index + 1))[index])

    def pure(node):
        if not isinstance(node, dict) or node.get('id') not in ranges:
            return False
        kind, attrs = _node_kind(node), _attrs(node)
        if kind == 'Identifier':
            target = nodes.get(attrs.get('referencedDeclaration'), {})
            if _node_kind(target) == 'VariableDeclaration':
                return attrs.get('name', attrs.get('value')) == _attrs(target).get('name')
            return attrs.get('type', attrs.get('typeDescriptions', {}).get('typeString')) in ('msg', 'block', 'tx')
        if kind == 'Literal':
            return True
        if kind == 'MemberAccess':
            return pure(child(node, 'expression'))
        if kind == 'IndexAccess':
            return pure(child(node, 'baseExpression')) and pure(child(node, 'indexExpression', 1))
        if kind == 'BinaryOperation':
            return pure(child(node, 'leftExpression')) and pure(child(node, 'rightExpression', 1))
        if kind == 'UnaryOperation' and attrs.get('operator') in ('!', '~', '+', '-'):
            return pure(child(node, 'subExpression'))
        return False

    statements = body.get('statements', body.get('children'))
    position = ranges.get(body.get('id'))
    if (not isinstance(statements, list) or not statements or position is None
            or source[position['start']:position['start'] + 1] != '{'
            or source[position['end'] - 1:position['end']] != '}'):
        return {}
    cursor = position['start'] + 1
    for statement in statements:
        span = ranges.get(statement.get('id'))
        if (span is None or not cursor <= span['start'] < span['end'] < position['end']
                or source[cursor:span['start']].strip(' \t\r\n;')):
            return {}
        cursor = span['end']
        kind = _node_kind(statement)
        if kind == 'VariableDeclarationStatement':
            declarations = statement.get('declarations', [n for n in statement.get('children', [])
                if _node_kind(n) == 'VariableDeclaration'])
            initializer = statement.get('initialValue', next((n for n in statement.get('children', [])
                if _node_kind(n) != 'VariableDeclaration'), None))
            if (len(declarations) != 1 or not isinstance(declarations[0], dict)
                    or _attrs(declarations[0]).get('stateVariable') is not False
                    or declarations[0].get('id') not in ranges or not pure(initializer)):
                return {}
        elif kind == 'ExpressionStatement':
            expression = child(statement, 'expression')
            if not isinstance(expression, dict) or _node_kind(expression) != 'Assignment':
                return {}
            left, right = child(expression, 'leftHandSide'), child(expression, 'rightHandSide', 1)
            if _node_kind(left or {}) not in ('Identifier', 'MemberAccess', 'IndexAccess') or not pure(left) or not pure(right):
                return {}
        else:
            return {}
    if source[cursor:position['end'] - 1].strip(' \t\r\n;'):
        return {}
    return dict(reference_binding_body='straight_line_reference_assignments')
