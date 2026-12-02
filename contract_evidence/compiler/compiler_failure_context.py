"""Complete, bounded caller contexts for an already-executed native failure.

These observations identify predicates evaluated before one exact native call.
They do not prove vulnerability, rollback absence in arbitrary Solidity, or
reachability. The grammar admits only single-base inheritance without overrides,
terminal direct callers, and pure single-placeholder modifier prefixes.
"""
import re

from contract_evidence.compiler.compiler_failure_paths import _Check, _abi_selector, _children, _part, _type
from contract_evidence.source.source_index import _ast_walk, _attrs, _call_configuration, _node_kind


CONTEXT_SHAPE = 'single_base_terminal_callers'


class _Context(_Check):
    def __init__(self, source, index):
        super().__init__(source, index)
        self.index = index

    def complete(self):
        if not self.valid or not self.span(self.root) or re.search(r'\bimport\b', self.masked):
            return False
        left, right = self.span(self.root)
        children = _children(self.root, 'nodes')
        if (self.masked[:left].strip() or self.masked[right:].strip()
                or not self.covered(children, left, right)
                or any(_node_kind(n) not in ('PragmaDirective', 'ContractDefinition') for n in children)):
            return False
        contracts = [n for n in children if _node_kind(n) == 'ContractDefinition']
        if not contracts:
            return False
        self.contracts = contracts
        self.bases = {}
        names = []
        for contract in contracts:
            attrs, span = _attrs(contract), self.span(contract)
            if not span or attrs.get('contractKind', 'contract') != 'contract':
                return False
            members = _children(contract, 'nodes')
            bases = contract.get('baseContracts', [n for n in members if _node_kind(n) == 'InheritanceSpecifier'])
            if not isinstance(bases, list) or len(bases) > 1:
                return False
            body = [n for n in members if _node_kind(n) != 'InheritanceSpecifier']
            suffix = ''
            base_id = None
            if bases:
                base = bases[0]
                named = _part(base, 'baseName')
                target = self.nodes.get(_attrs(named or {}).get('referencedDeclaration'), {})
                base_name = _attrs(target).get('name')
                if (_node_kind(base) != 'InheritanceSpecifier' or target not in contracts
                        or base.get('arguments', base.get('children', [])[1:])
                        or not isinstance(base_name, str) or self.text(base) != base_name
                        or self.text(named) != base_name):
                    return False
                base_id = target['id']
                suffix = r'\s+is\s+' + re.escape(base_name)
            header = re.match(r'contract\s+' + re.escape(attrs.get('name', '')) + suffix + r'\s*\{',
                              self.masked[slice(*span)])
            if (not header or self.masked[span[1] - 1] != '}'
                    or not self.covered(body, span[0] + header.end(), span[1] - 1)):
                return False
            self.bases[contract['id']] = base_id
            for member in body:
                if _node_kind(member) in ('FunctionDefinition', 'ModifierDefinition'):
                    name = _attrs(member).get('name')
                    if _attrs(member).get('isConstructor') or _attrs(member).get('kind') == 'constructor':
                        return False
                    if name:
                        names.append(name)
        # Overloads and overrides can change virtual dispatch and name coverage.
        if len(names) != len(set(names)):
            return False
        for contract in contracts:
            chain, current = [], contract['id']
            while current is not None:
                if current in chain or current not in self.bases:
                    return False
                chain.append(current)
                current = self.bases[current]
            if _attrs(contract).get('linearizedBaseContracts') != chain:
                return False
        return True

    def definition(self, node):
        if _node_kind(node or {}) != 'ModifierDefinition':
            return super().definition(node)
        attrs, span = _attrs(node), self.span(node)
        body = node.get('body', next((n for n in node.get('children', []) if _node_kind(n) == 'Block'), None))
        body_span, statements = self.span(body), self.block(body)
        name = attrs.get('name')
        if (not span or not body_span or statements is None or not isinstance(name, str)
                or self.params(node) or node.get('modifiers')
                or not re.fullmatch(r'modifier\s+' + re.escape(name) + r'\s*(?:\(\s*\))?\s*',
                                    self.masked[span[0]:body_span[0]])):
            return None
        return statements, []

    def fixed_selector(self, expression):
        converted = self.call(expression)
        attrs = _attrs(expression or {})
        if (not converted or _type(expression) != 'bytes4'
                or not (attrs.get('kind') == 'typeConversion' or attrs.get('type_conversion') is True)
                or _node_kind(converted[0]) != 'ElementaryTypeNameExpression'
                or self.text(converted[0]) != 'bytes4' or len(converted[1]) != 1):
            return None
        hashed = self.call(converted[1][0])
        if not hashed or len(hashed[1]) != 1:
            return None
        callee, literals = hashed
        ca, ref = _attrs(callee), _attrs(callee).get('referencedDeclaration')
        name = ca.get('name', ca.get('value'))
        native = type(ref) is int and (ref < 0 or self.version in ('0.4.24', '0.4.25', '0.4.26')
            and ref > self.root['id'] and all(key <= self.root['id'] for key in self.nodes))
        if (_node_kind(callee) != 'Identifier' or name not in ('sha3', 'keccak256')
                or self.text(callee) != name or ref in self.nodes or not native
                or _type(callee) not in ('function () pure returns (bytes32)', 'function (bytes memory) pure returns (bytes32)')):
            return None
        literal = literals[0]
        value = _attrs(literal).get('value')
        span = self.span(literal)
        if (_node_kind(literal) != 'Literal' or not span or not isinstance(value, str)
                or not value.isascii() or '\\' in value
                or self.source[slice(*span)] not in ('"' + value + '"', "'" + value + "'")):
            return None
        return _abi_selector(value)

    def pure(self, node, depth=0):
        return super().pure(node, depth) or (
            _node_kind(node or {}) == 'FunctionCall' and self.fixed_selector(node) is not None)

    def statement_expression(self, statement, expression):
        return (_node_kind(statement or {}) == 'ExpressionStatement'
                and _part(statement, 'expression') == expression
                and self.expr_parts(statement, [expression], [],
                    suffix=';' if self.text(statement).endswith(';') else ''))

    def assignment(self, statement):
        expression = _part(statement or {}, 'expression')
        if _node_kind(expression or {}) != 'Assignment':
            return None
        left, right = _part(expression, 'leftHandSide'), _part(expression, 'rightHandSide', 1)
        operator = _attrs(expression).get('operator')
        if (operator not in ('=', '+=', '-=') or not self.pure(left) or not self.pure(right)
                or not self.expr_parts(expression, [left, right], [operator])
                or not self.statement_expression(statement, expression)):
            return None
        return expression['id']

    def terminal_path(self, statements, terminal, allow_writes=True, depth=0):
        """All enclosing branches end at the unique operation/placeholder."""
        if not statements or depth > 24:
            return None
        guards, effects = [], []
        for statement in statements[:-1]:
            if self.check(statement):
                guards.append(statement['id'])
            elif allow_writes and (assignment := self.assignment(statement)) is not None:
                effects.append(assignment)
            else:
                return None
        last = statements[-1]
        if last == terminal:
            return guards, effects
        branch = self.branch(last)
        if not branch or branch[2] is not None or not self.pure(branch[0]):
            return None
        body = self.block(branch[1]) if _node_kind(branch[1]) == 'Block' else [branch[1]]
        nested = self.terminal_path(body, terminal, allow_writes, depth + 1)
        return (guards + [last['id']] + nested[0], effects + nested[1]) if nested else None

    def inventory(self, function):
        rows = [d for d in self.index.get('declarations', []) if d.get('ast_id') == function['id']]
        if len(rows) != 1 or (rows[0]['start'], rows[0]['end']) != self.span(function):
            return None
        nodes = [n for n, _ in _ast_walk(function)
                 if _node_kind(n) == 'Assignment'
                 or _node_kind(n) == 'FunctionCall' and not _call_configuration(n)]
        expected = {n['id'] for n in nodes}
        anchors = [a for a in self.index.get('anchors', []) if a.get('declaration_id') == rows[0]['id']]
        if (len(anchors) != len(expected) or {a.get('ast_id') for a in anchors} != expected
                or any(a.get('indexing_mode') != 'ast' or (a['start'], a['end']) != self.span(self.nodes.get(a['ast_id']))
                       for a in anchors)):
            return None
        return [n['id'] for n in sorted(nodes, key=lambda n: (self.span(n)[0], -self.span(n)[1]))]

    def modifier_prefix(self, function, invocation):
        callee = _part(invocation, 'modifierName')
        target = self.nodes.get(_attrs(callee or {}).get('referencedDeclaration'), {})
        definition = self.definition(target)
        owner = self.nodes.get(self.parents.get(function['id']), {})
        if (not definition or _node_kind(target) != 'ModifierDefinition'
                or self.parents.get(target.get('id')) not in _attrs(owner).get('linearizedBaseContracts', [])
                or invocation.get('arguments', invocation.get('children', [])[1:])
                or _node_kind(callee or {}) != 'Identifier' or self.text(callee) != _attrs(target).get('name')
                or not self.expr_parts(invocation, [callee], [], suffix='()' if self.text(invocation).endswith('()') else '')):
            return None
        placeholders = [n for n, _ in _ast_walk(target) if _node_kind(n) == 'PlaceholderStatement']
        if len(placeholders) != 1 or self.text(placeholders[0]) not in ('_', '_;'):
            return None
        path = self.terminal_path(definition[0], placeholders[0], allow_writes=False)
        if path is None:
            return None
        return dict(function_ast_id=function['id'], invocation_ast_id=invocation['id'],
            definition_ast_id=target['id'], placeholder_ast_id=placeholders[0]['id'], precondition_ast_ids=path[0])

    def enclosing_function(self, node):
        current = node
        while current:
            if _node_kind(current) == 'FunctionDefinition':
                return current
            current = self.nodes.get(self.parents.get(current.get('id')))
        return None

    def native(self, call):
        parts = self.call(call)
        if not parts:
            return None
        members = [n for n, _ in _ast_walk(call) if _node_kind(n) == 'MemberAccess'
                   and _attrs(n).get('memberName', _attrs(n).get('member_name')) in ('call', 'send')]
        for member in members:
            attrs, base = _attrs(member), _part(member, 'expression')
            name = attrs.get('memberName', attrs.get('member_name'))
            if (attrs.get('referencedDeclaration') is None and 'referencedDeclaration' in attrs
                    and _type(base or {}) in ('address', 'address payable')
                    and self.pure(base) and self.native_invocation(member) == call
                    and _type(call) == 'bool' and self.expr_parts(member, [base], [], suffix='.' + name)
                    and all(self.pure(a) for a in parts[1])):
                return member
        return None

    def dispatch(self, operation, functions):
        if (re.search(r'\bassembly\b', self.masked)
                or any(_node_kind(n) in ('InlineAssembly', 'FunctionTypeName') for n in self.nodes.values())):
            return False
        for token in re.finditer(r'\bfunction\s*\(', self.masked):
            choices = [n for n in self.nodes.values() if _node_kind(n) == 'FunctionDefinition'
                       and _attrs(n).get('name') == '' and self.span(n) and self.span(n)[0] == token.start()
                       and not self.params(n) and re.match(r'function\s*\(\s*\)', self.masked[token.start():])]
            if len(choices) != 1:
                return False
        selectors = {self.selector(n) for n in functions}
        if None in selectors:
            return False
        members = [n for n in self.nodes.values() if _node_kind(n) == 'MemberAccess']
        for token in re.finditer(r'\.\s*([A-Za-z_$][\w$]*)', self.masked):
            choices = [n for n in members if self.span(n) and self.span(n)[1] == token.end()
                       and _attrs(n).get('memberName', _attrs(n).get('member_name')) == token[1]]
            if len(choices) != 1:
                return False
            member = choices[0]
            attrs, base = _attrs(member), _part(member, 'expression')
            name, typ = attrs.get('memberName', attrs.get('member_name')), _type(member)
            if not self.expr_parts(member, [base], [], suffix='.' + name):
                return False
            if (name in ('gas', 'value') and attrs.get('referencedDeclaration') is None
                    and (typ.startswith('function ') or self.invocation(member) is not None)):
                if (not typ.startswith('function ')
                        or not _call_configuration(self.nodes.get(self.parents.get(member['id']), {}))):
                    return False
                continue
            if name in ('call', 'callcode', 'delegatecall', 'staticcall', 'send', 'transfer'):
                if (_type(base or {}) not in ('address', 'address payable')
                        or attrs.get('referencedDeclaration') is not None or not typ.startswith('function ')):
                    return False
                call = self.native_invocation(member)
                if call is None:
                    return False
                if name in ('send', 'transfer'):
                    continue
                if name != 'call':
                    return False
                args = self.call(call)[1]
                empty = not args or len(args) == 1 and _node_kind(args[0]) == 'Literal' and self.source[slice(*self.span(args[0]))] in ('""', "''", 'hex""', "hex''")
                if not empty and (not args or self.fixed_selector(args[0]) in (None, *selectors)
                                  or not all(self.pure(a) for a in args[1:])):
                    return False
            elif (typ.startswith('function ')
                    or _node_kind(self.nodes.get(attrs.get('referencedDeclaration'), {})) == 'FunctionDefinition'
                    or self.invocation(member) is not None):
                # Typed external aliases, this.f and dynamic member dispatch are
                # outside this direct-inherited grammar even with distinct names.
                return False
        return True

    def context(self, operation):
        function = self.enclosing_function(operation)
        if not function or not self.native(operation):
            return None
        terminal = self.nodes.get(self.parents.get(operation['id']), {})
        if not self.statement_expression(terminal, operation):
            return None
        result = dict(operation_ast_id=operation['id'], function_ast_id=function['id'],
            context_shape=CONTEXT_SHAPE, scope_functions=[], caller_reference_count=0,
            callers=[], modifiers=[], precondition_ast_ids=[], argument_operation_ast_ids=[])
        visited, active, definitions = set(), set(), {}

        def visit(current, terminal_statement, target=None, reference=None, call=None):
            if current['id'] in active or current['id'] in visited:
                return False
            active.add(current['id'])
            self.contract = self.nodes.get(self.parents.get(current['id']), {})
            definition = self.definition(current)
            if (not definition or _attrs(current).get('visibility') not in ('public', 'external')
                    or self.params(current, True) or _attrs(current).get('virtual')
                    or _attrs(current).get('superFunction') is not None):
                return False
            path = self.terminal_path(definition[0], terminal_statement)
            inventory = self.inventory(current)
            modifiers = [self.modifier_prefix(current, invocation) for invocation in definition[1]]
            if path is None or inventory is None or any(m is None for m in modifiers):
                return False
            definitions[current['id']] = current
            result['scope_functions'].append(dict(function_ast_id=current['id'], operation_ast_ids=inventory))
            result['modifiers'].extend(modifiers)
            if target is None:
                result['precondition_ast_ids'] = path[0]
                result['argument_operation_ast_ids'] = [ast_id for ast_id in inventory
                    if ast_id != operation['id'] and self.span(operation)[0] <= self.span(self.nodes[ast_id])[0]
                    and self.span(self.nodes[ast_id])[1] <= self.span(operation)[1]]
            else:
                result['callers'].append(dict(reference_ast_id=reference['id'], call_ast_id=call['id'],
                    function_ast_id=current['id'], target_function_ast_id=target['id'],
                    precondition_ast_ids=path[0], prefix_effect_ast_ids=path[1]))
            references = [n for n in self.nodes.values() if _attrs(n).get('referencedDeclaration') == current['id']]
            if not self.name_coverage(current, references):
                return False
            for ref in sorted(references, key=lambda n: self.span(n) or (-1, -1)):
                called = self.nodes.get(self.parents.get(ref['id']), {})
                caller = self.enclosing_function(called)
                statement = self.nodes.get(self.parents.get(called.get('id')), {})
                parts = self.call(called, current)
                owner = self.nodes.get(self.parents.get(caller.get('id')), {}) if caller else {}
                if (not caller or _node_kind(ref) != 'Identifier' or not parts or parts[0] != ref
                        or self.parents.get(current['id']) not in _attrs(owner).get('linearizedBaseContracts', [])
                        or not all(self.pure(a) for a in parts[1]) or not self.statement_expression(statement, called)
                        or not visit(caller, statement, current, ref, called)):
                    return False
            active.remove(current['id'])
            visited.add(current['id'])
            return True

        if not visit(function, terminal) or not result['callers'] or not self.dispatch(operation, list(definitions.values())):
            return None
        for modifier in result['modifiers']:
            identifier = modifier['definition_ast_id']
            if identifier not in definitions:
                target = self.nodes[identifier]
                inventory = self.inventory(target)
                if inventory is None:
                    return None
                result['scope_functions'].append(dict(function_ast_id=identifier, operation_ast_ids=inventory))
                definitions[identifier] = target
        result['caller_reference_count'] = len(result['callers'])
        return result


def analyze_failure_contexts(source, index):
    """Return source-covered AST contexts; uncertainty grants no certificate."""
    if not isinstance(source, str) or not isinstance(index, dict):
        return []
    try:
        checker = _Context(source, index)
        if not checker.complete():
            return []
        results = []
        for node in checker.nodes.values():
            if _node_kind(node) == 'FunctionCall':
                checker.contract = checker.nodes.get(checker.parents.get((checker.enclosing_function(node) or {}).get('id')), {})
                proof = checker.context(node)
                if proof is not None:
                    results.append(proof)
        return results
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, RecursionError):
        return []
