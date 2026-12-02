"""Source-bound observations for one small private-send continuation grammar.

This producer does not assign verdicts. Its complete-body observations accompany
AST identities so a packet consumer can replay the return/caller/modifier links.
Unsupported syntax and incomplete source coverage produce no observation.
"""
import hashlib
import re

from contract_evidence.source.source_index import _ast_walk, _attrs, _call_configuration, _mask, _node_kind


HELPER_SHAPE = 'assigned_bool_events_terminal_return'
CALLER_SHAPE = 'pure_checks_final_if'
MODIFIER_SHAPE = 'pure_checks_single_placeholder'


def _abi_selector(signature):
    """Ethereum selectors use Keccak, never the distinct SHA3-256 primitive."""
    try:
        from Crypto.Hash import keccak
    except ImportError:
        return None
    return keccak.new(digest_bits=256, data=signature.encode('ascii')).digest()[:4]


def _children(node, field='children'):
    return node.get(field, node.get('children', []))


def _part(node, field, position=0):
    return node.get(field, (node.get('children', []) + [None] * (position + 1))[position])


def _type(node):
    attrs = _attrs(node)
    return attrs.get('type', attrs.get('typeDescriptions', {}).get('typeString', ''))


class _Check:
    def __init__(self, source, index):
        self.source, self.masked = source, _mask(source)
        wrapper = index.get('compiler_ast') or {}
        self.root = wrapper.get('ast', wrapper.get('AST', {}))
        walked = list(_ast_walk(self.root))
        self.nodes = {n.get('id'): n for n, _ in walked}
        self.parents = {n.get('id'): parent for n, parent in walked}
        self.ranges = {n['id']: n for n in index.get('ast_nodes', [])}
        self.version = wrapper.get('provenance', {}).get('compiler', {}).get('version')
        self.valid = (len(walked) <= 12000 and len(self.nodes) == len(walked)
                      and all(type(k) is int for k in self.nodes)
                      and index.get('source') == source
                      and index.get('source_sha256') == hashlib.sha256(source.encode()).hexdigest()
                      and _node_kind(self.root) == 'SourceUnit')
        provenance = wrapper.get('provenance', {})
        self.valid = self.valid and (provenance.get('snapshot_id') == index.get('source_sha256')
            and provenance.get('input_source', {}).get('sha256') == index.get('source_sha256')
            and provenance.get('execution', {}).get('returncode') == 0
            and not provenance.get('execution', {}).get('external_timeout'))

    def span(self, node):
        row = self.ranges.get(node.get('id')) if isinstance(node, dict) else None
        if not row or row.get('src') != node.get('src') or row.get('kind') != _node_kind(node):
            return None
        start, end = row.get('start'), row.get('end')
        if type(start) is not int or type(end) is not int or not 0 <= start < end <= len(self.source):
            return None
        return start, end

    def text(self, node):
        span = self.span(node)
        return self.masked[slice(*span)].strip() if span else None

    def covered(self, nodes, start, end):
        spans = [self.span(n) for n in nodes]
        if any(span is None for span in spans):
            return False
        cursor = start
        for left, right in sorted(spans):
            if not cursor <= left < right <= end or self.masked[cursor:left].strip(' \t\r\n;'):
                return False
            cursor = right
        return not self.masked[cursor:end].strip(' \t\r\n;')

    def complete(self):
        if not self.valid or not self.span(self.root) or re.search(r'\bimport\b', self.masked):
            return False
        start, end = self.span(self.root)
        children = _children(self.root, 'nodes')
        if self.masked[:start].strip() or self.masked[end:].strip() or not self.covered(children, start, end):
            return False
        contracts = [n for n in children if _node_kind(n) == 'ContractDefinition']
        # Private dispatch stays in the declaring contract. Independently
        # declared contracts are allowed only when every member is inventoried.
        if not contracts or any(_node_kind(n) not in ('PragmaDirective', 'ContractDefinition') for n in children):
            return False
        for contract in contracts:
            attrs = _attrs(contract)
            if attrs.get('contractKind', 'contract') != 'contract' or attrs.get('linearizedBaseContracts') != [contract['id']]:
                return False
            span = self.span(contract)
            if not span:
                return False
            header = re.match(r'contract\s+' + re.escape(attrs.get('name', '')) + r'\s*\{', self.masked[slice(*span)])
            members = _children(contract, 'nodes')
            if not (header and self.masked[span[1] - 1] == '}'
                    and self.covered(members, span[0] + header.end(), span[1] - 1)
                    and all(_node_kind(n) != 'InheritanceSpecifier' for n in members)):
                return False
        self.contracts = contracts
        return True

    def block(self, node):
        span = self.span(node)
        if _node_kind(node or {}) != 'Block' or not span or self.masked[span[0]] != '{' or self.masked[span[1] - 1] != '}':
            return None
        statements = _children(node, 'statements')
        return statements if self.covered(statements, span[0] + 1, span[1] - 1) else None

    def params(self, definition, returns=False):
        lists = [n for n in definition.get('children', []) if _node_kind(n) == 'ParameterList']
        field = 'returnParameters' if returns else 'parameters'
        node = definition.get(field, lists[1 if returns else 0] if len(lists) > (1 if returns else 0) else {})
        return _children(node, 'parameters')

    def definition(self, node):
        """Check the complete header too: a dropped modifier is not no modifier."""
        kind, attrs = _node_kind(node), _attrs(node)
        body = node.get('body', next((n for n in node.get('children', []) if _node_kind(n) == 'Block'), None))
        span, body_span = self.span(node), self.span(body)
        statements = self.block(body)
        if kind not in ('FunctionDefinition', 'ModifierDefinition') or not span or not body_span or statements is None:
            return None
        name = attrs.get('name')
        if not isinstance(name, str) or not name or attrs.get('isConstructor') or attrs.get('kind') in ('constructor', 'fallback', 'receive'):
            return None
        mods = node.get('modifiers', [n for n in node.get('children', []) if _node_kind(n) == 'ModifierInvocation'])
        header = self.masked[span[0]:body_span[0]]
        for modifier in reversed(mods):
            mspan = self.span(modifier)
            if not mspan or not span[0] <= mspan[0] < mspan[1] <= body_span[0]:
                return None
            header = header[:mspan[0] - span[0]] + ' ' * (mspan[1] - mspan[0]) + header[mspan[1] - span[0]:]
        prefix = r'(?:function|modifier)\s+' + re.escape(name) + r'\s*\('
        match = re.match(prefix, header)
        if not match:
            return None
        closing = header.find(')', match.end())
        if closing < 0:
            return None
        # Scalar parameters only; no callback/function values or aliasable data.
        parameters = self.params(node)
        if any(not re.fullmatch(r'(?:address(?: payable)?|u?int(?:[0-9]+)?|bool)', _type(p))
               or _attrs(p).get('storageLocation') == 'storage' for p in parameters):
            return None
        if len([x for x in header[match.end():closing].split(',') if x.strip()]) != len(parameters):
            return None
        tail = header[closing + 1:]
        tail = re.sub(r'\breturns\s*\(\s*bool\s*\)', '', tail)
        if re.sub(r'\b(?:public|external|private|internal|view|pure|payable|constant)\b', '', tail).strip():
            return None
        return statements, mods

    def expr_parts(self, node, parts, separators, prefix='', suffix=''):
        span = self.span(node)
        spans = [self.span(n) for n in parts]
        if not span or not spans or any(s is None for s in spans):
            return False
        gaps = [self.masked[span[0]:spans[0][0]],
                *[self.masked[a[1]:b[0]] for a, b in zip(spans, spans[1:])],
                self.masked[spans[-1][1]:span[1]]]
        return (all(span[0] <= a < b <= span[1] for a, b in spans)
                and all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
                and [re.sub(r'\s+', '', gap) for gap in gaps] == [prefix, *separators, suffix])

    def pure(self, node, depth=0):
        if not isinstance(node, dict) or not self.span(node) or depth > 24:
            return False
        kind, attrs = _node_kind(node), _attrs(node)
        # Solidity user-defined operators execute their compiler-bound function.
        if kind in ('BinaryOperation', 'UnaryOperation') and attrs.get('function') is not None:
            return False
        sub = lambda x: self.pure(x, depth + 1)
        if kind == 'Identifier':
            target = self.nodes.get(attrs.get('referencedDeclaration'), {})
            name = attrs.get('name', attrs.get('value'))
            return self.text(node) == name and (_node_kind(target) == 'VariableDeclaration'
                or name in ('msg', 'block', 'tx', 'this') and _type(node) in ('msg', 'block', 'tx', 'contract ' + _attrs(self.contract)['name']))
        if kind == 'Literal':
            raw = self.source[slice(*self.span(node))].strip()
            return bool(re.fullmatch(r'(?:true|false|[0-9][0-9a-fA-FxX_.]*|(?:hex)?"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')', raw))
        if kind == 'MemberAccess':
            base = _part(node, 'expression')
            name = attrs.get('memberName', attrs.get('member_name'))
            return sub(base) and isinstance(name, str) and self.expr_parts(node, [base], [], suffix='.' + name)
        if kind == 'IndexAccess':
            base, offset = _part(node, 'baseExpression'), _part(node, 'indexExpression', 1)
            return sub(base) and sub(offset) and self.expr_parts(node, [base, offset], ['['], suffix=']')
        if kind == 'BinaryOperation':
            left, right = _part(node, 'leftExpression'), _part(node, 'rightExpression', 1)
            op = attrs.get('operator')
            return op in ('+', '-', '*', '/', '%', '**', '==', '!=', '<', '<=', '>', '>=', '&', '|', '^', '<<', '>>', '&&', '||') and sub(left) and sub(right) and self.expr_parts(node, [left, right], [op])
        if kind == 'UnaryOperation':
            operand, op = _part(node, 'subExpression'), attrs.get('operator')
            return op in ('!', '~', '+', '-') and sub(operand) and self.expr_parts(node, [operand], [], prefix=op)
        if kind == 'TupleExpression':
            values = _children(node, 'components')
            return len(values) == 1 and sub(values[0]) and self.expr_parts(node, values, [], prefix='(', suffix=')')
        if kind == 'FunctionCall' and (attrs.get('kind') == 'typeConversion' or attrs.get('type_conversion') is True):
            callee, args = _part(node, 'expression'), _children(node, 'arguments')[1:] if 'arguments' not in node else node['arguments']
            return (_node_kind(callee or {}) == 'ElementaryTypeNameExpression' and self.text(callee) == 'address'
                    and len(args) == 1 and sub(args[0]) and self.call(node) is not None)
        return False

    def call(self, node, target=None):
        if _node_kind(node or {}) != 'FunctionCall':
            return None
        callee = _part(node, 'expression')
        args = node.get('arguments', node.get('children', [])[1:])
        names = _attrs(node).get('names', [])
        if names == [None] and 'nodeType' not in node:
            names = []
        if not isinstance(args, list) or not isinstance(names, list) or any(not isinstance(x, dict) for x in args):
            return None
        if names:
            if (len(names) != len(args) or any(not isinstance(n, str) or not n for n in names)
                    or len(set(names)) != len(names) or target is None):
                return None
            formals = [_attrs(p).get('name') for p in self.params(target)]
            if len(formals) != len(names) or set(formals) != set(names):
                return None
            separators = ['({' + names[0] + ':', *[',' + name + ':' for name in names[1:]]]
            if not self.expr_parts(node, [callee, *args], separators, suffix='})'):
                return None
        elif args:
            if not self.expr_parts(node, [callee, *args], ['(', *[','] * (len(args) - 1)], suffix=')'):
                return None
        elif not self.expr_parts(node, [callee], [], suffix='()'):
            return None
        if target is not None and len(args) != len(self.params(target)):
            return None
        return callee, args

    def check(self, statement):
        call = _part(statement, 'expression') if _node_kind(statement or {}) == 'ExpressionStatement' else None
        parts = self.call(call)
        if not parts:
            return False
        callee, args = parts
        attrs = _attrs(callee)
        name, ref = attrs.get('name', attrs.get('value')), attrs.get('referencedDeclaration')
        native = (type(ref) is int and ref < 0) or (self.version in ('0.4.24', '0.4.25', '0.4.26')
            and type(ref) is int and ref > self.root['id'] and all(k <= self.root['id'] for k in self.nodes))
        return (name in ('require', 'assert') and _node_kind(callee) == 'Identifier' and self.text(callee) == name
                and ref not in self.nodes and native and len(args) in (1, 2)
                and _type(callee) in ('function (bool) pure', 'function (bool,string memory) pure', 'function (bool, string memory) pure')
                and all(self.pure(arg) for arg in args) and self.expr_parts(statement, [call], [], suffix=';' if self.text(statement).endswith(';') else ''))

    def branch(self, statement):
        if _node_kind(statement or {}) != 'IfStatement':
            return None
        condition, yes, no = (_part(statement, 'condition'), _part(statement, 'trueBody', 1), _part(statement, 'falseBody', 2))
        parts, separators = [condition, yes], [')']
        if no is not None:
            parts.append(no); separators.append('else')
        return (condition, yes, no) if self.expr_parts(statement, parts, separators, prefix='if(') else None

    def event(self, statement):
        if _node_kind(statement or {}) != 'EmitStatement':
            return None
        call = _part(statement, 'eventCall')
        parts = self.call(call)
        if not parts:
            return None
        callee, args = parts
        target = self.nodes.get(_attrs(callee).get('referencedDeclaration'), {})
        if (_node_kind(callee) != 'Identifier' or _node_kind(target) != 'EventDefinition'
                or self.text(callee) != _attrs(target).get('name') or len(args) != len(self.params(target))
                or not all(self.pure(a) for a in args)
                or not self.expr_parts(statement, [call], [], prefix='emit', suffix=';' if self.text(statement).endswith(';') else '')):
            return None
        return call['id'], target['id']

    def modifier(self, invocation):
        callee = _part(invocation, 'modifierName')
        target = self.nodes.get(_attrs(callee or {}).get('referencedDeclaration'), {})
        definition = self.definition(target)
        args = invocation.get('arguments', invocation.get('children', [])[1:])
        if (_node_kind(target) != 'ModifierDefinition' or not definition or args or self.params(target)
                or _node_kind(callee or {}) != 'Identifier' or self.text(callee) != _attrs(target).get('name')
                or not self.expr_parts(invocation, [callee], [], suffix='()' if self.text(invocation).endswith('()') else '')):
            return None
        statements, mods = definition
        if (mods or not statements or _node_kind(statements[-1]) != 'PlaceholderStatement'
                or self.text(statements[-1]) not in ('_', '_;') or not all(self.check(s) for s in statements[:-1])):
            return None
        return dict(invocation_ast_id=invocation['id'], definition_ast_id=target['id'],
                    placeholder_ast_id=statements[-1]['id'], modifier_shape=MODIFIER_SHAPE)

    def name_coverage(self, function, references):
        """Every source name occurrence is its declaration or a known reference."""
        name = _attrs(function)['name']
        occurrences = {m.span() for m in re.finditer(r'\b' + re.escape(name) + r'\b', self.masked)}
        span = self.span(function)
        declared = re.search(r'\b' + re.escape(name) + r'\b', self.masked[slice(*span)])
        if declared is None or any(self.text(node) != name for node in references):
            return False
        allowed = {(span[0] + declared.start(), span[0] + declared.end())}
        allowed.update(self.span(node) for node in references)
        return occurrences == allowed

    def selector(self, function):
        """Only source-covered scalar ABI parameter lists have a selector here."""
        attrs = _attrs(function)
        span = self.span(function)
        name = attrs.get('name')
        if (not span or _node_kind(function) != 'FunctionDefinition' or not isinstance(name, str)
                or not re.match(r'function\s+' + re.escape(name) + r'\s*\(', self.masked[slice(*span)])):
            return None
        lists = [n for n in function.get('children', []) if _node_kind(n) == 'ParameterList']
        params = function.get('parameters', lists[0] if lists else {})
        position = self.span(params)
        values = self.params(function)
        if not position or self.masked[position[0]] != '(' or self.masked[position[1] - 1] != ')':
            return None
        cursor, canonical = position[0] + 1, []
        for parameter in values:
            located = self.span(parameter)
            if (not located or not cursor <= located[0] < located[1] < position[1]
                    or self.masked[cursor:located[0]].strip() != (',' if canonical else '')):
                return None
            typ = re.sub(r'\s+(?:memory|calldata|storage|payable)\b', '', _type(parameter))
            if typ in ('uint', 'int'):
                typ += '256'
            integer = re.fullmatch(r'(u?int)([0-9]+)', typ)
            fixed = re.fullmatch(r'bytes([0-9]+)', typ)
            if not (typ in ('address', 'bool', 'bytes', 'string')
                    or integer and 8 <= int(integer[2]) <= 256 and int(integer[2]) % 8 == 0
                    or fixed and 1 <= int(fixed[1]) <= 32):
                return None
            spelling = self.masked[located[0]:located[1]].strip()
            pname = _attrs(parameter).get('name', '')
            source_type = re.sub(r'\s+' + re.escape(pname) + r'\s*$', '', spelling) if pname else spelling
            source_type = re.sub(r'\s+(?:memory|calldata|storage|payable)\b', '', source_type).strip()
            if source_type in ('uint', 'int'):
                source_type += '256'
            if source_type != typ:
                return None
            canonical.append(typ); cursor = located[1]
        if self.masked[cursor:position[1] - 1].strip():
            return None
        return _abi_selector(name + '(' + ','.join(canonical) + ')')

    def invocation(self, member):
        """Resolve one exact member invocation, including legacy gas/value options."""
        current = member
        while True:
            parent = self.nodes.get(self.parents.get(current['id']), {})
            if (_node_kind(parent) != 'FunctionCall' or _part(parent, 'expression') != current
                    or self.call(parent) is None):
                return None
            if not _call_configuration(parent):
                return parent
            # A configuration call consumes an option member, then yields the
            # callable that must itself be invoked in the same callee chain.
            if not all(self.pure(a) for a in self.call(parent)[1]):
                return None
            current = parent

    def native_invocation(self, member):
        current = member
        seen = set()
        while True:
            parent = self.nodes.get(self.parents.get(current['id']), {})
            if _node_kind(parent) == 'MemberAccess':
                role = _attrs(parent).get('memberName', _attrs(parent).get('member_name'))
                if (role not in ('gas', 'value') or role in seen or _part(parent, 'expression') != current
                        or not self.expr_parts(parent, [current], [], suffix='.' + role)):
                    return None
                seen.add(role)
                configured = self.nodes.get(self.parents.get(parent['id']), {})
                parts = self.call(configured)
                if (not _call_configuration(configured) or not parts or parts[0] != parent
                        or not all(self.pure(a) for a in parts[1])):
                    return None
                current = configured
                continue
            parts = self.call(parent)
            return parent if parts and parts[0] == current else None

    def fixed_selector(self, expression):
        """Exact bytes4(compiler-keccak256(simple string literal)), with no effects."""
        converted = self.call(expression)
        attrs = _attrs(expression)
        if (not converted or _type(expression) != 'bytes4'
                or not (attrs.get('kind') == 'typeConversion' or attrs.get('type_conversion') is True)
                or _node_kind(converted[0]) != 'ElementaryTypeNameExpression'
                or self.text(converted[0]) != 'bytes4' or len(converted[1]) != 1):
            return None
        hashed = self.call(converted[1][0])
        if not hashed or len(hashed[1]) != 1:
            return None
        callee, literals = hashed
        ca = _attrs(callee); reference = ca.get('referencedDeclaration')
        native = (type(reference) is int and reference < 0) or (
            self.version in ('0.4.24', '0.4.25', '0.4.26') and type(reference) is int
            and reference > self.root['id'] and all(key <= self.root['id'] for key in self.nodes))
        if (_node_kind(callee) != 'Identifier' or self.text(callee) != 'keccak256'
                or ca.get('name', ca.get('value')) != 'keccak256' or reference in self.nodes or not native
                or _type(callee) not in ('function () pure returns (bytes32)', 'function (bytes memory) pure returns (bytes32)')):
            return None
        literal = literals[0]
        if _node_kind(literal) != 'Literal' or not self.span(literal):
            return None
        raw = self.source[slice(*self.span(literal))]
        value = _attrs(literal).get('value')
        if (not isinstance(value, str) or not value.isascii() or '\\' in value
                or raw not in ('"' + value + '"', "'" + value + "'")):
            return None
        return _abi_selector(value)

    def dispatch_closed(self, function):
        """No local dispatch can enter this function through an unknown selector.

        Source member-token coverage is a veto against omitted expression ASTs.
        This models direct same-contract dispatch, not foreign callback safety.
        """
        if re.search(r'\bassembly\b', self.masked) or any(_node_kind(n) == 'InlineAssembly' for n in self.nodes.values()):
            return False
        # A function-valued parameter/local can supply both address and selector
        # without any member expression. Source tokens veto omitted type nodes;
        # only a complete actual zero-parameter fallback declaration is exempt.
        if any(_node_kind(n) == 'FunctionTypeName' for n in self.nodes.values()):
            return False
        for token in re.finditer(r'\bfunction\s*\(', self.masked):
            fallbacks = [n for n in self.nodes.values() if _node_kind(n) == 'FunctionDefinition'
                         and _attrs(n).get('name') == '' and not _attrs(n).get('isConstructor')
                         and self.span(n) and self.span(n)[0] == token.start()
                         and not self.params(n) and re.match(r'function\s*\(\s*\)', self.masked[token.start():])]
            if len(fallbacks) != 1:
                return False
        members = [n for n in self.nodes.values() if _node_kind(n) == 'MemberAccess']
        tokens = list(re.finditer(r'\.\s*([A-Za-z_$][\w$]*)', self.masked))
        matched = []
        for token in tokens:
            choices = [n for n in members if self.span(n) and self.span(n)[1] == token.end()
                       and _attrs(n).get('memberName', _attrs(n).get('member_name')) == token[1]]
            if len(choices) != 1:
                return False
            matched.append(choices[0])
        native_names = {'call', 'callcode', 'delegatecall', 'staticcall'}
        own_native = []
        native = []
        typed = []
        entry_span = self.span(function)
        for member in matched:
            attrs = _attrs(member)
            name = attrs.get('memberName', attrs.get('member_name'))
            typ = _type(member)
            base = _part(member, 'expression')
            if not self.expr_parts(member, [base], [], suffix='.' + name):
                return False
            if name in native_names:
                if (_type(base or {}) not in ('address', 'address payable')
                        or attrs.get('referencedDeclaration') is not None or not typ.startswith('function ')):
                    return False
                call = self.native_invocation(member)
                if call is None:
                    return False
                location = self.span(call)
                if entry_span[0] <= location[0] < location[1] <= entry_span[1]:
                    own_native.append(call)
                else:
                    native.append((name, call))
            elif typ.startswith('function '):
                if name in ('gas', 'value') and attrs.get('referencedDeclaration') is None:
                    # Only a genuine recognized native configuration is safe.
                    parent = self.nodes.get(self.parents.get(member['id']), {})
                    if not _call_configuration(parent):
                        return False
                elif (name in ('send', 'transfer') and _type(base or {}) in ('address', 'address payable')
                      and attrs.get('referencedDeclaration') is None):
                    continue  # Empty calldata invokes fallback, not a named entry selector.
                elif (_type(base or {}) == 'abi' and name in ('encode', 'encodePacked', 'encodeWithSelector', 'encodeWithSignature', 'decode')
                      and attrs.get('referencedDeclaration') is None and ' pure ' in typ):
                    continue
                else:
                    target = self.nodes.get(attrs.get('referencedDeclaration'), {})
                    call = self.invocation(member)
                    if _node_kind(target) != 'FunctionDefinition' or not re.search(r'\bexternal\b', typ) or call is None:
                        return False
                    typed.append(target)
        # A single own call can be the reported site (c027). Repeated own
        # dispatch could revisit a supposedly earlier prefix after that site.
        if len(own_native) > 1 or own_native and typed:
            return False
        if not native and not typed:
            return True
        selector = self.selector(function)
        if selector is None:
            return False
        for name, call in native:
            args = self.call(call)[1]
            selected = self.fixed_selector(args[0]) if args else None
            if (name != 'call' or selected is None or selected == selector
                    or not all(self.pure(a) for a in args[1:])):
                return False
        for target in typed:
            selected = self.selector(target)
            if selected is None or selected == selector:
                return False
        return True

    def closed_entry(self, function):
        # Public functions may be called internally, and external functions can
        # be called through this.f. Such callers have their own continuations.
        # No reference/escape is admitted until that continuation is modeled.
        self.contract = self.nodes.get(self.parents.get(function.get('id')), {})
        return (not any(_attrs(node).get('referencedDeclaration') == function['id']
                        for node in self.nodes.values()) and self.name_coverage(function, [])
                and self.dispatch_closed(function))

    def caller(self, reference, helper):
        call = self.nodes.get(self.parents.get(reference['id']), {})
        branch = self.nodes.get(self.parents.get(call.get('id')), {})
        parts = self.branch(branch)
        if not parts or parts[0] != call or parts[2] is not None:
            return None
        args = self.call(call, helper)
        if not args or args[0] != reference or not all(self.pure(a) for a in args[1]):
            return None
        body = self.nodes.get(self.parents.get(branch['id']), {})
        function = self.nodes.get(self.parents.get(body.get('id')), {})
        definition = self.definition(function)
        if (not definition or self.parents.get(function.get('id')) != self.contract['id']
                or _attrs(function).get('visibility') not in ('public', 'external') or self.params(function, True)
                or not self.closed_entry(function)):
            return None
        statements, mods = definition
        if not statements or statements[-1] != branch or not all(self.check(s) for s in statements[:-1]):
            return None
        effects = self.block(parts[1])
        if effects is None:
            return None
        effect_ids = []
        for statement in effects:
            expr = _part(statement, 'expression')
            left, right = _part(expr or {}, 'leftHandSide'), _part(expr or {}, 'rightHandSide', 1)
            op = _attrs(expr or {}).get('operator')
            if (_node_kind(statement) != 'ExpressionStatement' or _node_kind(expr or {}) != 'Assignment'
                    or op not in ('=', '+=', '-=') or not self.pure(left) or not self.pure(right)
                    or not self.expr_parts(expr, [left, right], [op])
                    or not self.expr_parts(statement, [expr], [], suffix=';' if self.text(statement).endswith(';') else '')):
                return None
            effect_ids.append(expr['id'])
        modifiers = [self.modifier(m) for m in mods]
        if any(m is None for m in modifiers):
            return None
        return dict(reference_ast_id=reference['id'], call_ast_id=call['id'], function_ast_id=function['id'],
                    guard_ast_id=branch['id'], success_effect_ast_ids=effect_ids, modifiers=modifiers,
                    caller_shape=CALLER_SHAPE)

    def helper(self, function):
        self.contract = self.nodes.get(self.parents.get(function.get('id')), {})
        attrs = _attrs(function)
        definition = self.definition(function)
        if (not definition or attrs.get('visibility') != 'private' or attrs.get('virtual')
                or self.parents.get(function.get('id')) != self.contract['id']
                or len(self.params(function, True)) != 1 or _type(self.params(function, True)[0]) != 'bool'):
            return None
        statements, mods = definition
        if mods or len(statements) != 3:
            return None
        assignment, branch, returned = statements
        declarations = assignment.get('declarations', [n for n in assignment.get('children', []) if _node_kind(n) == 'VariableDeclaration'])
        initial = assignment.get('initialValue', next((n for n in assignment.get('children', []) if _node_kind(n) != 'VariableDeclaration'), None))
        if (_node_kind(assignment) != 'VariableDeclarationStatement' or len(declarations) != 1
                or not isinstance(declarations[0], dict) or _type(declarations[0]) != 'bool'
                or _attrs(declarations[0]).get('stateVariable') is not False
                or _attrs(declarations[0]).get('storageLocation') == 'storage'):
            return None
        result = declarations[0]
        call = self.call(initial)
        if not call:
            return None
        member, args = call
        receiver = _part(member, 'expression')
        if (_node_kind(member) != 'MemberAccess' or _attrs(member).get('memberName', _attrs(member).get('member_name')) != 'send'
                or _attrs(member).get('referencedDeclaration') is not None or 'referencedDeclaration' not in _attrs(member)
                or _type(member) not in ('function (uint256) returns (bool)', 'function (uint256) nonpayable returns (bool)')
                or _type(receiver or {}) not in ('address', 'address payable') or len(args) != 1
                or _type(initial) != 'bool' or not self.pure(receiver) or not self.pure(args[0])
                or not self.expr_parts(member, [receiver], [], suffix='.send')
                or not self.expr_parts(assignment, [result, initial], ['='], suffix=';' if self.text(assignment).endswith(';') else '')):
            return None
        parts = self.branch(branch)
        returned_value = _part(returned, 'expression')
        if (not parts or _node_kind(parts[0]) != 'Identifier' or _attrs(parts[0]).get('referencedDeclaration') != result['id']
                or not self.pure(parts[0]) or _node_kind(returned) != 'Return'
                or _node_kind(returned_value or {}) != 'Identifier' or _attrs(returned_value).get('referencedDeclaration') != result['id']
                or not self.pure(returned_value) or not self.expr_parts(returned, [returned_value], [], prefix='return',
                    suffix=';' if self.text(returned).endswith(';') else '')):
            return None
        events = []
        for block in parts[1:]:
            leaves = self.block(block)
            if leaves is None:
                return None
            for statement in leaves:
                event = self.event(statement)
                if event is None:
                    return None
                events.append(event)
        # Source-name coverage catches references omitted from otherwise intact
        # unrelated bodies. Every remaining reference must be a direct caller.
        references = [node for node in self.nodes.values() if _node_kind(node) == 'Identifier'
                      and _attrs(node).get('referencedDeclaration') == function['id']]
        if not references or not self.name_coverage(function, references):
            return None
        callers = [self.caller(reference, function) for reference in sorted(references, key=lambda n: self.span(n))]
        if any(c is None for c in callers):
            return None
        return dict(operation_ast_id=initial['id'], helper_ast_id=function['id'], assignment_ast_id=assignment['id'],
                    result_ast_id=result['id'], helper_guard_ast_id=branch['id'], return_ast_id=returned['id'],
                    event_ast_ids=[row[0] for row in events], event_declaration_ast_ids=[row[1] for row in events],
                    caller_reference_count=len(references), callers=callers, helper_shape=HELPER_SHAPE)


def analyze_private_failure_paths(source, index):
    """Return bounded AST traces; malformed, partial and unsupported input fails closed."""
    if not isinstance(source, str) or not isinstance(index, dict):
        return []
    try:
        checker = _Check(source, index)
        if not checker.complete():
            return []
        return [trace for contract in checker.contracts for node in _children(contract, 'nodes')
                if _node_kind(node) == 'FunctionDefinition' and (trace := checker.helper(node)) is not None]
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, RecursionError):
        return []


def analyze_closed_entries(source, index):
    """Return entry AST IDs with complete-source absence of local references.

    This certificate covers reference/escape inventory only. It does not prove
    body reachability or nonrepetition through modifiers/loops. Consumers must
    establish those separately. Imports and inheritance remain unsupported.
    Unlike the private-helper grammar, parameter types do not affect whether a
    function name is referenced elsewhere in this complete compilation unit.
    """
    if not isinstance(source, str) or not isinstance(index, dict):
        return []
    try:
        checker = _Check(source, index)
        if not checker.complete():
            return []
        return sorted(node['id'] for contract in checker.contracts
            for node in _children(contract, 'nodes')
            if _node_kind(node) == 'FunctionDefinition'
            and _attrs(node).get('visibility') in ('public', 'external')
            and isinstance(_attrs(node).get('name'), str) and _attrs(node)['name']
            and not _attrs(node).get('isConstructor')
            and _attrs(node).get('kind') not in ('constructor', 'fallback', 'receive')
            and checker.span(node) is not None and checker.closed_entry(node))
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, RecursionError):
        return []
