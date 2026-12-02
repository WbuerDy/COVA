"""Location-bound Solidity compiler observations for explicitly requested SWCs."""
import bisect
import re

from contract_evidence.collection.candidates import _source_files
from contract_evidence.compiler.compiler_ast import SCHEMA, validate_artifact
from contract_evidence.source.source_index import _ast_walk, _mask


_CATEGORIES = {'SWC-100', 'SWC-108', 'SWC-111', 'SWC-119', 'SWC-135'}
_VISIBILITY = {'public', 'internal', 'private', 'external'}
_TOKENS = re.compile(r'[A-Za-z_$][A-Za-z0-9_$]*|[()]')


class _Source:
    def __init__(self, text, source_id):
        self.data = text.encode('utf-8')
        self.lines = text.split('\n')
        self.starts = [0] + [m.end() for m in re.finditer(b'\n', self.data)]
        self.id = source_id

    def span(self, node):
        parts = node.get('src', '').split(':') if isinstance(node, dict) else []
        if len(parts) != 3 or not all(p.isdecimal() for p in parts):
            return None
        start, size, file_id = map(int, parts)
        if file_id == self.id and size > 0 and start + size <= len(self.data):
            return start, start + size

    def masked(self, start, end):
        return _mask(self.data[start:end].decode('utf-8'))


def _outer_words(text):
    """Visibility keywords nested in function type arguments belong to the type."""
    depth = 0
    for match in _TOKENS.finditer(text):
        token = match.group()
        if token == '(':
            depth += 1
        elif token == ')':
            depth -= 1
        elif depth == 0:
            yield token


def _implicit_function(node, contract, source):
    if (contract.get('contractKind') == 'interface' or node.get('visibility') != 'public'
            or node.get('kind', 'function') != 'function' or node.get('isConstructor')
            or not node.get('name') or node['name'] == contract.get('name')):
        return None
    span, body = source.span(node), source.span(node.get('body'))
    if not span or not body or not span[0] < body[0] < span[1]:
        return None
    header = source.masked(span[0], body[0])
    if not _VISIBILITY.intersection(_outer_words(header)):
        return span[0], body[0]


def _implicit_state(node, source):
    if node.get('visibility') != 'internal':
        return False
    span, type_span = source.span(node), source.span(node.get('typeName'))
    if not span or not type_span or not span[0] <= type_span[0] < type_span[1] <= span[1]:
        return False
    if node['typeName'].get('nodeType') == 'FunctionTypeName':
        # Older solc spans for a function type can run into the declarator.
        # In this grammar the first visibility before "returns" belongs to
        # the function type, a second (or one after "returns") to the field.
        header = source.masked(*span).partition('=')[0]
        words = list(_outer_words(header))
        if not words or words[0] != 'function' or words[-1] != node.get('name'):
            return False
        tail = words[1:-1]
        if 'returns' in tail and _VISIBILITY.intersection(tail[tail.index('returns') + 1:]):
            return False
        return sum(word in _VISIBILITY for word in tail) <= 1
    # The compiler records effective visibility, even when there is no source
    # keyword. Skip the type (which may itself include a visibility specifier)
    # and the initializer before looking at declaration modifiers.
    tail = source.masked(type_span[1], span[1]).partition('=')[0]
    words = list(_outer_words(tail))
    return bool(words and words[-1] == node.get('name') and not _VISIBILITY.intersection(words))


def _discardable(expr):
    """Only operations whose evaluation neither mutates state nor can revert."""
    if not isinstance(expr, dict) or expr.get('function') is not None:
        return False
    kind = expr.get('nodeType')
    if kind in {'Identifier', 'Literal'}:
        return True
    if kind == 'MemberAccess':
        return _discardable(expr.get('expression'))
    if kind == 'IndexAccess':
        # Mapping lookup has no array bounds check. Reads from a dynamic
        # array can revert, even if the result is discarded.
        base = expr.get('baseExpression') or {}
        return (base.get('typeDescriptions', {}).get('typeIdentifier', '').startswith('t_mapping')
                and _discardable(base) and _discardable(expr.get('indexExpression')))
    if kind == 'UnaryOperation' and expr.get('operator') in {'!', '~'}:
        return _discardable(expr.get('subExpression'))
    if kind == 'BinaryOperation' and expr.get('operator') in {
            '==', '!=', '<', '>', '<=', '>=', '&&', '||', '&', '|', '^'}:
        return _discardable(expr.get('leftExpression')) and _discardable(expr.get('rightExpression'))
    if kind == 'TupleExpression' and not expr.get('isInlineArray'):
        parts = expr.get('components', [])
        return bool(parts) and all(_discardable(part) for part in parts)
    return False


def _diagnostic_category(message):
    if message == 'Statement has no effect.':
        return 'SWC-135'
    # Only a compiler diagnosis of the actual builtin/language operation
    # establishes deprecation. Other messages include unrelated CLI/syntax
    # deprecations, constructor naming and event invocation conventions.
    matched = re.match(r"""^["'`]([^"'`]+)["'`] (?:is|has been) deprecated\b""", message)
    if matched and matched[1] in {
            'throw', 'suicide', 'selfdestruct', 'callcode', 'block.blockhash',
            'msg.gas', 'sha3', 'send', 'transfer'}:
        return 'SWC-111'
    if re.match(r'^Use of the ["\']var["\'] keyword is deprecated\b', message):
        return 'SWC-111'


def _state_variables(contract):
    return [n for n in contract.get('nodes', []) if n.get('nodeType') == 'VariableDeclaration'
            and n.get('stateVariable') is True and n.get('name')]


def _local_declarations(member):
    for parameter_list in ('parameters', 'returnParameters'):
        yield from member.get(parameter_list, {}).get('parameters', [])
    for node, _ in _ast_walk(member.get('body')):
        if node.get('nodeType') == 'VariableDeclarationStatement':
            yield from (n for n in node.get('declarations', []) if n)


def collect_compiler_witnesses(raw, allowed_swc):
    """Return source quotes verified against a sealed, successful compilation."""
    allowed = _CATEGORIES.intersection(allowed_swc)
    artifact = raw.get('compiler_ast')
    if not allowed or not isinstance(artifact, dict) or artifact.get('schema') != SCHEMA:
        return []
    primary, files = _source_files(raw)
    verified = validate_artifact(artifact, files, primary)
    if verified['status'] != 'matched':
        return []
    sources = {file: _Source(files[file]['source'], entry['source_id'])
               for file, entry in artifact['files'].items()}
    contracts = {n['id']: (file, n) for file, entry in verified['files'].items()
                 for n in entry['ast'].get('nodes', []) if n.get('nodeType') == 'ContractDefinition'}
    records = {}

    def add(category, file, span, basis, observation):
        if category not in allowed or not span or file not in sources:
            return
        source = sources[file]
        if not 0 <= span[0] < span[1] <= len(source.data):
            return
        line = bisect.bisect_right(source.starts, span[0])
        records.setdefault((category, file, span[0]), {
            'category': category, 'file': file, 'line': line,
            'quote': source.lines[line - 1].removesuffix('\r'), 'basis': basis,
            'observation': observation, 'snapshot_id': files[file]['snapshot_id'],
            'compilation_id': artifact['integrity_sha256'],
            'source_byte_range': {'start': span[0], 'length': span[1] - span[0]},
        })

    for warning in artifact.get('diagnostics', []):
        if warning.get('severity') != 'warning':
            continue
        message = warning.get('message', '')
        category = _diagnostic_category(message)
        loc = warning.get('sourceLocation', {})
        if category in allowed and type(loc.get('start')) is int and type(loc.get('end')) is int:
            add(category, loc.get('file'), (loc['start'], loc['end']), 'solc:diagnostic', message)

    version = verified['compiler'].get('version') or []
    for file, contract in contracts.values():
        source = sources[file]
        inherited = {}
        if 'SWC-119' in allowed:
            for base_id in contract.get('linearizedBaseContracts', []):
                if base_id in contracts and base_id != contract['id']:
                    base = contracts[base_id][1]
                    for state in _state_variables(base):
                        if state.get('visibility') in {'public', 'internal'}:
                            inherited.setdefault(state['name'], base['name'])
        states = _state_variables(contract)
        for state in states:
            span = source.span(state)
            name = state['name']
            if 'SWC-108' in allowed and _implicit_state(state, source):
                add('SWC-108', file, span, 'solc:VariableDeclaration',
                    f'State variable {name} omits a visibility keyword and defaults to internal.')
            if name in inherited:
                add('SWC-119', file, span, 'solc:linearizedBaseContracts',
                    f'State variable {contract["name"]}.{name} shadows {inherited[name]}.{name}.')
        visible_states = {**inherited, **{n['name']: contract['name'] for n in states}}
        for member in contract.get('nodes', []):
            if ('SWC-119' in allowed and visible_states
                    and member.get('nodeType') in {'FunctionDefinition', 'ModifierDefinition'}):
                for local in _local_declarations(member):
                    name = local.get('name')
                    if name in visible_states:
                        add('SWC-119', file, source.span(local), 'solc:VariableDeclaration.scope',
                            f'Local declaration {name} shadows state variable {visible_states[name]}.{name}.')
            if ('SWC-100' in allowed and version and tuple(version) < (0, 5)
                    and member.get('nodeType') == 'FunctionDefinition'):
                header = _implicit_function(member, contract, source)
                if header:
                    add('SWC-100', file, header, 'solc:FunctionDefinition',
                        f'Function {member["name"]} omits a visibility keyword and defaults to public.')
        if 'SWC-135' in allowed:
            for node, _ in _ast_walk(contract):
                if node.get('nodeType') == 'ExpressionStatement' and _discardable(node.get('expression')):
                    add('SWC-135', file, source.span(node), 'solc:ExpressionStatement',
                        'This expression discards its value and has no runtime effect.')
    return [records[key] for key in sorted(records)]
