"""Source-bound completion of direct, once-only helper predicate queries.

The result says only that this invocation cannot inspect a later native false
result. It does not prove reachability, rollback, or any vulnerability verdict.
"""
import re

from contract_evidence.compiler.compiler_failure_paths import _Check, _children, _part, _type
from contract_evidence.source.source_index import _ast_walk, _attrs, _node_kind, _call_configuration


ENTRY_SHAPE = 'flat_nonrepeating_body'
QUERY_SHAPE = 'direct_predicate_only_return'
HELPER_SHAPE = 'pure_scalar_return'


class _PredicateCheck(_Check):
    def native_builtin(self, callee, names):
        attrs = _attrs(callee or {})
        name = attrs.get('name', attrs.get('value'))
        ref = attrs.get('referencedDeclaration')
        native = (type(ref) is int and ref < 0) or (
            self.version in ('0.4.24', '0.4.25', '0.4.26') and type(ref) is int
            and ref > self.root['id'] and all(k <= self.root['id'] for k in self.nodes))
        return (_node_kind(callee or {}) == 'Identifier' and name in names
                and self.text(callee) == name and ref not in self.nodes and native
                and bool(re.search(r'\bpure\b', _type(callee))))

    def pure(self, node, depth=0):
        if super().pure(node, depth):
            return True
        if not isinstance(node, dict) or depth > 24:
            return False
        parts = self.call(node)
        if not parts:
            return False
        callee, args = parts
        if not all(self.pure(a, depth + 1) for a in args):
            return False
        attrs = _attrs(node)
        if attrs.get('kind') == 'typeConversion' or attrs.get('type_conversion') is True:
            return (_node_kind(callee) == 'ElementaryTypeNameExpression' and len(args) == 1
                    and bool(re.fullmatch(r'(?:address|bool|u?int(?:[0-9]+)?|bytes(?:[0-9]+)?)', self.text(callee) or '')))
        if self.native_builtin(callee, ('keccak256', 'sha3', 'ecrecover')):
            return True
        if _node_kind(callee) == 'MemberAccess':
            base = _part(callee, 'expression')
            name = _attrs(callee).get('memberName', _attrs(callee).get('member_name'))
            return (_node_kind(base or {}) == 'Identifier' and self.text(base) == 'abi' and _type(base) == 'abi'
                    and name in ('encode', 'encodePacked') and _attrs(callee).get('referencedDeclaration') is None
                    and ' pure ' in _type(callee) and self.expr_parts(callee, [base], [], suffix='.' + name))
        return False

    def definition(self, node):
        """Complete declaration header, including every parameter and modifier."""
        attrs = _attrs(node or {})
        kind = _node_kind(node or {})
        span = self.span(node)
        body = node.get('body', next((n for n in node.get('children', []) if _node_kind(n) == 'Block'), None))
        bspan = self.span(body)
        statements = self.block(body)
        name = attrs.get('name')
        if (kind not in ('FunctionDefinition', 'ModifierDefinition') or not span or not bspan
                or statements is None or not name or attrs.get('isConstructor') or attrs.get('virtual')
                or attrs.get('kind') in ('constructor', 'fallback', 'receive')):
            return None
        lists = [n for n in node.get('children', []) if _node_kind(n) == 'ParameterList']
        params = node.get('parameters', lists[0] if lists else {})
        pspan = self.span(params)
        if (not pspan or not re.fullmatch(r'(?:function|modifier)\s+' + re.escape(name) + r'\s*',
                                        self.masked[span[0]:pspan[0]])):
            return None
        if not self.parameter_list(params):
            return None
        mods = node.get('modifiers', [n for n in node.get('children', []) if _node_kind(n) == 'ModifierInvocation'])
        returns = node.get('returnParameters', lists[1] if len(lists) > 1 else {})
        removed = []
        if self.params(node, True):
            rspan = self.span(returns)
            if not rspan or not self.parameter_list(returns):
                return None
            match = re.search(r'\breturns\s*$', self.masked[pspan[1]:rspan[0]])
            if not match:
                return None
            removed.append((pspan[1] + match.start(), rspan[1]))
        for mod in mods:
            mspan = self.span(mod)
            if not mspan:
                return None
            removed.append(mspan)
        cursor = pspan[1]
        tail = ''
        for left, right in sorted(removed):
            if not cursor <= left < right <= bspan[0]:
                return None
            tail += self.masked[cursor:left]; cursor = right
        tail += self.masked[cursor:bspan[0]]
        if re.sub(r'\b(?:public|external|private|internal|view|pure|payable|constant)\b', '', tail).strip():
            return None
        return statements, mods

    def parameter_list(self, node):
        span = self.span(node)
        values = _children(node, 'parameters')
        if not span or self.masked[span[0]] != '(' or self.masked[span[1] - 1] != ')':
            return False
        cursor = span[0] + 1
        for i, value in enumerate(values):
            vspan = self.span(value)
            if (not vspan or not cursor <= vspan[0] < vspan[1] < span[1]
                    or self.masked[cursor:vspan[0]].strip() != (',' if i else '')
                    or not self.scalar_declaration(value)):
                return False
            cursor = vspan[1]
        return not self.masked[cursor:span[1] - 1].strip()

    def scalar_declaration(self, node):
        typ = _type(node)
        if not re.fullmatch(r'(?:address(?: payable)?|bool|u?int(?:[0-9]+)?|bytes[0-9]+)', typ):
            return False
        name = _attrs(node).get('name', '')
        text = self.text(node)
        if name:
            text = re.sub(r'\s+' + re.escape(name) + r'$', '', text or '')
        if text in ('uint', 'int'):
            text += '256'
        return text == typ and _attrs(node).get('storageLocation') != 'storage'

    def return_statement(self, statement):
        expression = _part(statement or {}, 'expression')
        return (_node_kind(statement or {}) == 'Return' and self.helper_pure(expression)
                and self.expr_parts(statement, [expression], [], prefix='return',
                                    suffix=';' if self.text(statement).endswith(';') else ''))

    def helper_pure(self, node):
        """Match the consumer's scalar expression grammar exactly.

        Entry statements may use builtin crypto operations, but helper returns
        and non-query predicate operands only admit ordinary scalar reads and
        conversions. Unsupported pure operations leave the target gap open.
        """
        return self.pure(node) and all(
            _node_kind(n) != 'FunctionCall' or _attrs(n).get('kind') == 'typeConversion'
            or _attrs(n).get('type_conversion') is True for n, _ in _ast_walk(node))

    def helper(self, function):
        definition = self.definition(function)
        returns = self.params(function, True)
        if (not definition or self.parents.get(function['id']) != self.contract['id']
                or _attrs(function).get('visibility') not in ('public', 'private', 'internal')
                or len(returns) != 1 or self.params(function) or definition[1]):
            return None
        statements = definition[0]
        if len(statements) == 1 and self.return_statement(statements[0]):
            return [statements[0]['id']]
        if len(statements) != 2 or not self.return_statement(statements[-1]):
            return None
        branch = self.branch(statements[0])
        if (not branch or branch[2] is not None or not self.helper_pure(branch[0])
                or not self.return_statement(branch[1])):
            return None
        return [branch[1]['id'], statements[-1]['id']]

    def predicate(self, statement):
        call = _part(statement or {}, 'expression')
        parts = self.call(call)
        if (_node_kind(statement or {}) != 'ExpressionStatement' or not parts
                or not self.native_builtin(parts[0], ('require', 'assert')) or len(parts[1]) not in (1, 2)
                or not self.expr_parts(statement, [call], [], suffix=';' if self.text(statement).endswith(';') else '')):
            return None
        condition = parts[1][0]
        calls = [n for n, _ in _ast_walk(condition) if _node_kind(n) == 'FunctionCall'
                 and not self.pure(n)]
        if len(calls) != 1 or not all(self.pure(a) for a in parts[1][1:]):
            return None
        query = calls[0]
        bound = self.call(query)
        target = self.nodes.get(_attrs(bound[0]).get('referencedDeclaration'), {}) if bound else {}
        if (not bound or bound[1] or _node_kind(bound[0]) != 'Identifier'
                or _node_kind(target) != 'FunctionDefinition' or self.text(bound[0]) != _attrs(target).get('name')):
            return None
        returned = self.helper(target)
        if returned is None:
            return None
        # Only value-preserving pure expression parents may surround the call.
        # Assignment, local capture, conditional calls and message-argument uses
        # cannot acquire this certificate.
        current = query
        while current != condition:
            parent = self.nodes.get(self.parents.get(current['id']), {})
            if _node_kind(parent) not in ('BinaryOperation', 'UnaryOperation', 'TupleExpression'):
                return None
            if not self.pure_with_query(parent, query):
                return None
            current = parent
        references = [n for n in self.nodes.values() if _attrs(n).get('referencedDeclaration') == target['id']]
        if references != [bound[0]] or not self.name_coverage(target, references):
            return None
        return call, query, target, returned

    def pure_with_query(self, node, query):
        if node == query:
            return True
        # Temporarily selecting the allowed exact call is confined to recursion;
        # no AST or source is rewritten to satisfy purity.
        kind = _node_kind(node or {})
        if kind == 'BinaryOperation':
            left, right = _part(node, 'leftExpression'), _part(node, 'rightExpression', 1)
            op = _attrs(node).get('operator')
            return (_attrs(node).get('function') is None and op in ('>=', '>', '<=', '<', '==', '!=', '+', '-', '*', '/')
                    and self.pure_with_query(left, query) and self.pure_with_query(right, query)
                    and self.expr_parts(node, [left, right], [op]))
        if kind == 'UnaryOperation':
            sub, op = _part(node, 'subExpression'), _attrs(node).get('operator')
            return (_attrs(node).get('function') is None and op in ('!', '~', '+', '-')
                    and self.pure_with_query(sub, query) and self.expr_parts(node, [sub], [], prefix=op))
        if kind == 'TupleExpression':
            values = _children(node, 'components')
            return len(values) == 1 and self.pure_with_query(values[0], query) and self.expr_parts(node, values, [], prefix='(', suffix=')')
        return self.helper_pure(node)

    def native_statement(self, statement):
        call = _part(statement or {}, 'expression')
        if (_node_kind(statement or {}) != 'ExpressionStatement' or _type(call or {}) != 'bool'
                or not self.expr_parts(statement, [call], [], suffix=';' if self.text(statement).endswith(';') else '')):
            return None
        members = [n for n, _ in _ast_walk(call) if _node_kind(n) == 'MemberAccess'
                   and _attrs(n).get('memberName', _attrs(n).get('member_name')) in ('call', 'send')]
        if len(members) != 1:
            return None
        member = members[0]
        name = _attrs(member).get('memberName', _attrs(member).get('member_name'))
        base = _part(member, 'expression')
        if (_type(base or {}) not in ('address', 'address payable') or not self.pure(base)
                or 'referencedDeclaration' not in _attrs(member) or _attrs(member)['referencedDeclaration'] is not None
                or not self.expr_parts(member, [base], [], suffix='.' + name)
                or self.native_invocation(member) != call):
            return None
        parts = self.call(call)
        if not parts or not all(self.pure(a) for a in parts[1]):
            return None
        return call

    def ordinary_statement(self, statement):
        if self.check(statement) or self.event(statement):
            return True
        kind = _node_kind(statement)
        if kind == 'VariableDeclarationStatement':
            declarations = statement.get('declarations', [n for n in statement.get('children', []) if _node_kind(n) == 'VariableDeclaration'])
            initial = statement.get('initialValue', next((n for n in statement.get('children', []) if _node_kind(n) != 'VariableDeclaration'), None))
            if len(declarations) != 1 or not declarations[0] or not self.pure(initial):
                return False
            declaration = declarations[0]
            if not self.scalar_declaration(declaration):
                # A source-checked local storage alias is permitted; query
                # returns still never bind to it or enter this initializer.
                attrs = _attrs(declaration)
                members = _children(declaration)
                if (attrs.get('storageLocation') != 'storage' or len(members) != 1
                        or _node_kind(members[0]) != 'UserDefinedTypeName'
                        or _node_kind(self.nodes.get(_attrs(members[0]).get('referencedDeclaration'), {})) != 'StructDefinition'
                        or self.text(declaration) != self.text(members[0]) + ' storage ' + attrs.get('name', '')):
                    return False
            return self.expr_parts(statement, [declaration, initial], ['='], suffix=';' if self.text(statement).endswith(';') else '')
        expression = _part(statement, 'expression')
        if kind != 'ExpressionStatement' or _node_kind(expression or {}) != 'Assignment':
            return False
        left, right = _part(expression, 'leftHandSide'), _part(expression, 'rightHandSide', 1)
        op = _attrs(expression).get('operator')
        return (op in ('=', '+=', '-=') and self.pure(left) and self.pure(right)
                and self.expr_parts(expression, [left, right], [op])
                and self.expr_parts(statement, [expression], [], suffix=';' if self.text(statement).endswith(';') else ''))

    def dispatch_closed(self, function):
        """All source-covered typed/native local dispatch has a distinct selector."""
        # The base checker conservatively rejects an own native call plus any
        # typed call. Refine that case only through actual selector comparisons,
        # while repeating the source/member coverage and function-value vetoes.
        selector = self.selector(function)
        if selector is None or re.search(r'\bassembly\b', self.masked):
            return False
        if any(_node_kind(n) in ('InlineAssembly', 'FunctionTypeName') for n in self.nodes.values()):
            return False
        for token in re.finditer(r'\bfunction\s*\(', self.masked):
            fallbacks = [n for n in self.nodes.values() if _node_kind(n) == 'FunctionDefinition'
                         and _attrs(n).get('name') == '' and self.span(n) and self.span(n)[0] == token.start()
                         and not self.params(n) and re.match(r'function\s*\(\s*\)', self.masked[token.start():])]
            if len(fallbacks) != 1:
                return False
        members = [n for n in self.nodes.values() if _node_kind(n) == 'MemberAccess']
        native_calls = []
        for token in re.finditer(r'\.\s*([A-Za-z_$][\w$]*)', self.masked):
            matches = [n for n in members if self.span(n) and self.span(n)[1] == token.end()
                       and _attrs(n).get('memberName', _attrs(n).get('member_name')) == token[1]]
            if len(matches) != 1:
                return False
            member = matches[0]
            attrs = _attrs(member); name = token[1]; base = _part(member, 'expression')
            if not self.expr_parts(member, [base], [], suffix='.' + name):
                return False
            referenced = self.nodes.get(attrs.get('referencedDeclaration'), {})
            parent = self.nodes.get(self.parents.get(member['id']), {})
            if (_node_kind(parent) == 'FunctionCall' and _part(parent, 'expression') == member
                    and not _type(member).startswith('function ')):
                return False
            if (_node_kind(referenced) == 'FunctionDefinition'
                    and (not _type(member).startswith('function ') or _attrs(referenced).get('name') != name)):
                return False
            if name in ('call', 'callcode', 'delegatecall', 'staticcall'):
                call = self.native_invocation(member)
                parts = self.call(call)
                if (name != 'call' or _type(base or {}) not in ('address', 'address payable')
                        or not _type(member).startswith('function ')
                        or attrs.get('referencedDeclaration') is not None or not parts or not parts[1]
                        or self.fixed_selector(parts[1][0]) in (None, selector)
                        or not all(self.pure(a) for a in parts[1][1:])):
                    return False
                native_calls.append(call)
            elif _type(member).startswith('function '):
                if name in ('gas', 'value') and attrs.get('referencedDeclaration') is None:
                    if not _call_configuration(self.nodes.get(self.parents.get(member['id']), {})):
                        return False
                elif name in ('send', 'transfer') and _type(base or {}) in ('address', 'address payable') and attrs.get('referencedDeclaration') is None:
                    continue
                elif (_type(base or {}) == 'abi' and name in ('encode', 'encodePacked', 'encodeWithSelector', 'encodeWithSignature', 'decode')
                      and attrs.get('referencedDeclaration') is None and ' pure ' in _type(member)):
                    continue
                else:
                    target = self.nodes.get(attrs.get('referencedDeclaration'), {})
                    if (_node_kind(target) != 'FunctionDefinition' or not re.search(r'\bexternal\b', _type(member))
                            or self.invocation(member) is None or self.selector(target) in (None, selector)):
                        return False
        span = self.span(function)
        return selector is not None and sum(span[0] <= self.span(call)[0] < self.span(call)[1] <= span[1]
                                            for call in native_calls) <= 1

    def entry(self, function):
        self.contract = self.nodes.get(self.parents.get(function['id']), {})
        definition = self.definition(function)
        if (not definition or _attrs(function).get('visibility') not in ('public', 'external')
                or self.params(function, True) or not self.closed_entry(function)):
            return []
        statements, applications = definition
        modifiers = [self.modifier(m) for m in applications]
        if any(m is None for m in modifiers):
            return []
        queries, natives = [], []
        for i, statement in enumerate(statements):
            query = self.predicate(statement)
            native = self.native_statement(statement)
            if query:
                queries.append((i, query))
            elif native:
                natives.append((i, native))
            elif not self.ordinary_statement(statement):
                return []
        if len(natives) != 1 or len(queries) != 1 or queries[0][0] >= natives[0][0]:
            return []
        predicate, query, helper, returned = queries[0][1]
        return [dict(operation_ast_id=natives[0][1]['id'], entry_ast_id=function['id'], query_ast_id=query['id'],
                     helper_ast_id=helper['id'], predicate_ast_id=predicate['id'], helper_return_ast_ids=returned,
                     modifiers=modifiers, entry_shape=ENTRY_SHAPE, query_shape=QUERY_SHAPE, helper_shape=HELPER_SHAPE)]


def analyze_predicate_completions(source, index):
    """Return exact source-complete observations; unsupported input grants none."""
    if not isinstance(source, str) or not isinstance(index, dict):
        return []
    try:
        checker = _PredicateCheck(source, index)
        if not checker.complete():
            return []
        return [row for contract in checker.contracts for function in _children(contract, 'nodes')
                if _node_kind(function) == 'FunctionDefinition' for row in checker.entry(function)]
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, RecursionError):
        return []
