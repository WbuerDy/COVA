"""Conservative, source-grounded Solidity evidence alignment.

Ranges use Python character offsets internally; solc byte ranges are explicitly
converted. Neither lexical blocks nor AST blocks constitute execution/path proof.
No detector conclusion is manufactured from an anchor: anchors only locate claims.
"""
from __future__ import annotations

import bisect
import copy
import hashlib
import re
from typing import Any
from contract_evidence.compiler.compiler_ast import validate_artifact


_EXTERNAL = re.compile(r'\.\s*(?:call|delegatecall|staticcall|callcode|send|transfer)\b')
_CALL = re.compile(r'\b([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\(')
_DECL = re.compile(r'\b(function|constructor|fallback|receive|modifier)\s*([A-Za-z_$][\w$]*)?\s*\(')
_EXCLUDED_CALLS = {'if', 'for', 'while', 'return', 'mapping', 'function', 'event', 'emit'}


def _id(*parts: Any) -> str:
    return hashlib.sha256('|'.join(map(str, parts)).encode()).hexdigest()[:24]


def _mask(source: str, *, keep_string_bounds=False) -> str:
    """Mask comments and string content without moving any source coordinates."""
    chars = list(source)
    pattern = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\[\s\S]|[^"\\])*"|\'(?:\\[\s\S]|[^\'\\])*\'')
    for match in pattern.finditer(source):
        for pos in range(match.start(), match.end()):
            if keep_string_bounds and match.group()[0] in {'"', "'"} and pos in {match.start(), match.end() - 1}:
                continue
            if chars[pos] not in '\r\n':
                chars[pos] = ' '
    return ''.join(chars)


def _pairs(mask: str, left='{', right='}') -> dict[int, int]:
    stack, result = [], {}
    for pos, char in enumerate(mask):
        if char == left:
            stack.append(pos)
        elif char == right and stack:
            result[stack.pop()] = pos + 1
    return result


def _line_starts(source: str) -> list[int]:
    return [0] + [m.end() for m in re.finditer('\n', source)]


def _range_lines(starts: list[int], start: int, end: int) -> list[int]:
    return list(range(bisect.bisect_right(starts, start),
                      bisect.bisect_right(starts, max(start, end - 1)) + 1))


def _node_kind(node: dict) -> str:
    return node.get('nodeType') or node.get('name', '')


def _attrs(node: dict) -> dict:
    return node.get('attributes', {}) if 'nodeType' not in node else node


def _ast_walk(node: Any, parent=None):
    if isinstance(node, dict):
        kind = _node_kind(node)
        is_node = isinstance(kind, str) and ('src' in node or 'nodeType' in node)
        if is_node:
            yield node, parent
            parent = node.get('id', parent)
        for key, value in node.items():
            if key != 'attributes':
                yield from _ast_walk(value, parent)
    elif isinstance(node, list):
        for child in node:
            yield from _ast_walk(child, parent)


def _callee(node):
    return node.get('expression') or (node.get('children') or [{}])[0]


def _ungroup_expression(node):
    while _node_kind(node) == 'TupleExpression' and not _attrs(node).get('isInlineArray'):
        components = node.get('components', node.get('children', []))
        if len(components) != 1 or not isinstance(components[0], dict):
            break
        node = components[0]
    return node


def _low_level_callee(node):
    """Follow the callee only; calls inside arguments are different operations."""
    node = _ungroup_expression(node)
    kind, attrs = _node_kind(node), _attrs(node)
    if kind == 'MemberAccess':
        member = attrs.get('memberName', attrs.get('member_name', ''))
        if member in {'call', 'delegatecall', 'staticcall', 'callcode', 'send', 'transfer'}:
            return True
        return member in {'value', 'gas'} and _low_level_callee(_callee(node))
    if kind in {'FunctionCall', 'FunctionCallOptions'}:
        return _low_level_callee(_callee(node))
    return False


def _call_configuration(node):
    """Recognize compiler-typed native function options, not user methods."""
    if _node_kind(node) != 'FunctionCall':
        return False
    callee = _ungroup_expression(_callee(node))
    attrs, result = _attrs(callee), _attrs(node)
    member = attrs.get('memberName', attrs.get('member_name'))
    description = attrs.get('typeDescriptions', {})
    signature = attrs.get('type', description.get('typeString'))
    result_type = result.get('type', result.get('typeDescriptions', {}).get('typeString'))
    base = _attrs(_ungroup_expression(_callee(callee)))
    base_type = base.get('type', base.get('typeDescriptions', {}).get('typeString'))
    return (_node_kind(callee) == 'MemberAccess' and member in {'value', 'gas'}
            and 'referencedDeclaration' in attrs and attrs['referencedDeclaration'] is None
            and isinstance(result_type, str) and result_type.startswith('function (')
            and base_type == result_type
            and signature == 'function (uint256) returns (' + result_type + ')'
            and ('nodeType' not in callee or str(description.get('typeIdentifier', '')).startswith(
                't_function_set' + member + '_')))


def _call_postfix_chain(masked, parens, braces, cursor, limit, *, configuration=False):
    """Consume options and invocations separately; option arguments do not call."""
    invoked = False
    while cursor < limit:
        while cursor < limit and masked[cursor].isspace():
            cursor += 1
        if cursor in parens and parens[cursor] <= limit:
            cursor = parens[cursor]
            invoked |= not configuration
            configuration = False
        elif cursor in braces and braces[cursor] <= limit:
            cursor = braces[cursor]
        elif masked[cursor:cursor + 1] == '.':
            postfix = re.match(r'\.\s*(?:value|gas)\b', masked[cursor:])
            if not postfix:
                break
            cursor += postfix.end()
            configuration = True
        else:
            break
    while cursor > 0 and masked[cursor - 1].isspace():
        cursor -= 1
    return cursor, invoked, configuration


def _grouped_call_chain(masked, parens, braces, start, end, limit, invoked, configuration=False):
    """Extend grouping of the callee only when a postfix follows that group."""
    best = start, end, invoked
    while start > 0:
        opening = start - 1
        while opening >= 0 and masked[opening].isspace():
            opening -= 1
        closing = end
        while closing < limit and masked[closing].isspace():
            closing += 1
        if opening < 0 or masked[opening] != '(' or parens.get(opening) != closing + 1:
            break
        # A function/control argument is not a parenthesized callee. Only the
        # return keyword can immediately precede a grouping in this position.
        prefix = masked[:opening].rstrip()
        if prefix and (prefix[-1].isalnum() or prefix[-1] in '_$.)]'):
            if not re.search(r'\breturn$', prefix):
                break
        start, end = opening, closing + 1
        after, called, configuration = _call_postfix_chain(
            masked, parens, braces, end, limit, configuration=configuration)
        if after > end:
            end = after
            invoked |= called
            best = start, end, invoked
    return best


def build_program_index(source: str, snapshot_id: str, ast: dict | None = None) -> dict:
    """Index declarations, blocks, and concrete operations on the original source.

    The full compiler AST is retained when supplied, together with normalized
    source ranges and symbol references for both compact and legacy solc ASTs.
    Missing or malformed AST coverage uses explicitly tagged lexical anchors.
    """
    if not isinstance(source, str) or not isinstance(snapshot_id, str) or not snapshot_id:
        raise ValueError('source and a nonempty snapshot_id must be strings')
    masked = _mask(source)
    starts = _line_starts(source)
    braces = _pairs(masked)
    diagnostics: list[str] = []
    if ast is not None:
        actual_snapshot = hashlib.sha256(source.encode()).hexdigest()
        check = validate_artifact(ast, {'source': {'snapshot_id': actual_snapshot}}, 'source')
        if check['status'] != 'matched' or snapshot_id != actual_snapshot:
            diagnostics.extend(check['reasons'] or ['AST source snapshot mismatch'])
            ast = None
    contracts = []
    for match in re.finditer(r'\b(?:contract|library|interface)\s+(\w+)[^{;]*\{', masked):
        opening = match.end() - 1
        if opening in braces:
            contracts.append(dict(name=match.group(1), start=match.start(), end=braces[opening]))

    def contract_at(pos):
        owners = [c for c in contracts if c['start'] <= pos < c['end']]
        return min(owners, key=lambda c: c['end'] - c['start'])['name'] if owners else ''

    def declaration(name, kind, start, end, mode, ast_id=None):
        return dict(id=_id(snapshot_id, 'declaration', start, end), name=name,
                    kind=kind, contract=contract_at(start), start=start, end=end,
                    lines=_range_lines(starts, start, end), indexing_mode=mode, ast_id=ast_id)

    declarations = []
    for match in _DECL.finditer(masked):
        terminator = re.search(r'[;{]', masked[match.end():])
        if not terminator:
            continue
        opening = match.end() + terminator.start()
        end = braces.get(opening, opening + 1)
        name = match.group(2) or (match.group(1) if match.group(1) != 'function' else '<fallback>')
        declarations.append(declaration(name, match.group(1), match.start(), end, 'lexical_fallback'))

    byte_boundaries = {0: 0}
    total = 0
    for pos, char in enumerate(source):
        total += len(char.encode('utf-8'))
        byte_boundaries[total] = pos + 1
    ast_nodes = []
    valid_ast = []
    source_unit_file = None
    if ast:
        root = ast.get('ast', ast.get('AST', ast))
        root_src = root.get('src', '') if isinstance(root, dict) else ''
        if isinstance(root_src, str) and len(root_src.split(':')) == 3:
            source_unit_file = root_src.split(':')[2]
        for node, parent in _ast_walk(root):
            kind, attrs = _node_kind(node), _attrs(node)
            try:
                src = node.get('src', '')
                if not isinstance(src, str):
                    raise TypeError('AST source range must be text')
                start_byte, length_byte, file_id = map(int, src.split(':'))
                if source_unit_file is not None and str(file_id) != source_unit_file:
                    continue
                start, end = byte_boundaries[start_byte], byte_boundaries[start_byte + length_byte]
                if length_byte <= 0:
                    continue
            except (ValueError, TypeError, KeyError):
                diagnostics.append(f'Ignored invalid AST source range for {kind}: {node.get("src")}')
                continue
            summary = dict(id=node.get('id'), parent_id=parent, kind=kind, start=start, end=end,
                           lines=_range_lines(starts, start, end), src=node.get('src'),
                           name=attrs.get('name', ''), referenced_declaration=attrs.get('referencedDeclaration'),
                           state_variable=attrs.get('stateVariable'), type=attrs.get('typeDescriptions', attrs.get('type')))
            ast_nodes.append(summary)
            valid_ast.append((node, kind, attrs, start, end))
            if kind in {'FunctionDefinition', 'ModifierDefinition'}:
                name = attrs.get('name') or attrs.get('kind') or '<fallback>'
                fresh = declaration(name, kind, start, end, 'ast', node.get('id'))
                declarations = [d for d in declarations if not (d['start'] == start or
                                (start <= d['start'] < end and d['end'] <= end))]
                declarations.append(fresh)
    declarations.sort(key=lambda d: (d['start'], d['end']))
    blocks = [dict(id=_id(snapshot_id, 'block', a, b), start=a, end=b,
                   lines=_range_lines(starts, a, b)) for a, b in sorted(braces.items())]

    def owner(start, end):
        eligible = [d for d in declarations if d['start'] <= start and end <= d['end']]
        return min(eligible, key=lambda d: d['end'] - d['start']) if eligible else None

    def path(start, end):
        return [b['id'] for b in blocks if b['start'] <= start and end <= b['end']]

    anchors = []

    def add(kind, start, end, mode, ast_id=None):
        dec = owner(start, end)
        if not dec or not (0 <= start < end <= len(source)):
            return
        # Do not accept compiler ranges that point solely into comments/literals.
        if not masked[start:end].strip():
            return
        anchors.append(dict(id=_id(snapshot_id, 'anchor', kind, start, end), kind=kind,
                            start=start, end=end, lines=_range_lines(starts, start, end),
                            text=source[start:end], declaration_id=dec['id'],
                            block_path=path(start, end), indexing_mode=mode, ast_id=ast_id))

    # Fallback state declarations are recognized only outside function bodies.
    state_names = set()
    for match in re.finditer(r'\b(?:mapping\s*\([^;]+?\)|(?:u?int\d*|address|bool|bytes\d*|string)(?:\s*\[[^\]]*\])*)\s+(?:(?:public|private|internal|constant|immutable)\s+)*([A-Za-z_$][\w$]*)\s*(?:[;=])', masked):
        if owner(match.start(), match.end()) is None:
            state_names.add(match.group(1))
    state_ids = {node.get('id') for node, kind, attrs, _, _ in valid_ast
                 if kind == 'VariableDeclaration' and attrs.get('stateVariable')}
    state_names.update(attrs.get('name', '') for _, kind, attrs, _, _ in valid_ast
                       if kind == 'VariableDeclaration' and attrs.get('stateVariable'))

    local_names = {}
    for dec in declarations:
        code = masked[dec['start']:dec['end']]
        # A name declared in parameters or the body shadows the storage name.
        # Scope is deliberately over-approximated: uncertain writes stay local.
        local_names[dec['id']] = {name for name in state_names if name and re.search(
            r'\b(?:u?int\d*|address|bool|bytes\d*|string|[A-Z][\w$]*)(?:\s*\[[^\]]*\])*\s+'
            r'(?:(?:memory|storage|calldata|payable)\s+)*' + re.escape(name) + r'\b', code)}

    def lexical_state_lhs(code, dec):
        return any(re.search(r'\b' + re.escape(name) + r'\b', code) and
                   (name not in local_names.get(dec['id'], set()) or
                    re.search(r'\bthis\s*\.\s*' + re.escape(name) + r'\b', code))
                   for name in state_names if name)

    configuration_ranges = set()
    for node, kind, attrs, start, end in valid_ast:
        code = masked[start:end]
        if kind == 'FunctionCall':
            expression = _ungroup_expression(_callee(node))
            expr_attrs = _attrs(expression)
            type_info = str(expr_attrs.get('typeDescriptions', expr_attrs.get('type', '')))
            low_level = _low_level_callee(expression)
            member = expr_attrs.get('memberName', expr_attrs.get('member_name', ''))
            # Legacy .value(...)/.gas(...) configure a call; they do not execute
            # it. The enclosing final FunctionCall owns the actual operation.
            if (low_level and _node_kind(expression) == 'MemberAccess' and member in {'value', 'gas'}
                    and expr_attrs.get('referencedDeclaration') is None):
                configuration_ranges.add((start, end))
                continue
            anchor_kind = 'external_call' if low_level or 'external' in type_info else 'call'
            if re.match(r'\s*(selfdestruct|suicide)\s*\(', code):
                anchor_kind = 'destruction'
            add(anchor_kind, start, end, 'ast', node.get('id'))
        elif kind in {'Assignment', 'UnaryOperation'}:
            op = attrs.get('operator', '')
            if kind == 'UnaryOperation' and op not in {'++', '--', 'delete'}:
                continue
            lhs = node.get('leftHandSide', node.get('subExpression', (node.get('children') or [node])[0]))
            refs = {_attrs(child).get('referencedDeclaration') for child, _ in _ast_walk(lhs)} - {None, -1}
            dec = owner(start, end)
            lhs_code = re.split(r'(?<![=!<>])(?:\+=|-=|\*=|/=|%=|=(?!=))', code, maxsplit=1)[0]
            is_state = bool(refs & state_ids) if refs else bool(dec and lexical_state_lhs(lhs_code, dec))
            add('state_write' if is_state else 'write', start, end, 'ast', node.get('id'))
        elif kind == 'VariableDeclarationStatement':
            children = node.get('children', [])
            initializer = node.get('initialValue') if 'initialValue' in node else (
                children[-1] if children and _node_kind(children[-1]) != 'VariableDeclaration' else None)
            if initializer is not None:
                add('write', start, end, 'ast', node.get('id'))
        elif kind == 'BinaryOperation' and attrs.get('operator') in {'+', '-', '*', '/', '%', '**'}:
            add('arithmetic', start, end, 'ast', node.get('id'))
        elif kind == 'MemberAccess':
            member = attrs.get('memberName', attrs.get('member_name', ''))
            if member in {'timestamp', 'number', 'blockhash', 'difficulty', 'prevrandao', 'origin'}:
                add('environment', start, end, 'ast', node.get('id'))

    # Lexical fallback runs per declaration. Operations covered by AST are omitted.
    ast_coverage = [(a['start'], a['end'], a['kind']) for a in anchors]
    # Imported at use time: the scope parser reuses this module's delimiter
    # utility, while indexing needs its unbraced statement boundaries.
    from contract_evidence.source.control_scope import control_scopes
    for dec in declarations:
        start, end = dec['start'], dec['end']
        body = masked.find('{', start, end)
        if body < 0:
            continue
        control_bodies = control_scopes(masked, body + 1, end - 1)['scopes']
        control_headers = sorted({(s['guard_start'], s['guard_end']) for s in control_bodies})
        for match in re.finditer(r'[^;{}]+;', masked[body + 1:end]):
            stmt_start, stmt_end = body + 1 + match.start(), body + 1 + match.end()
            code = masked[stmt_start:stmt_end]
            leading = len(code) - len(code.lstrip())
            stmt_start += leading
            code = code.lstrip()
            if not code:
                continue
            # Low-level calls are extracted independently below so two calls in
            # one statement and modern {value: ...} options stay distinct.
            ext = _EXTERNAL.search(code)
            destruction = re.search(r'\b(?:selfdestruct|suicide)\s*\(', code)
            if not ext and not destruction and not any(a <= stmt_start and stmt_end - 1 <= b for a, b, _ in ast_coverage):
                call = _CALL.search(code)
                if call and call.group(1).strip() not in _EXCLUDED_CALLS:
                    add('call', stmt_start + call.start(), stmt_end - 1, 'lexical_fallback')
            # A semicolon-delimited fragment can straddle a control header and
            # its unbraced body (e.g. `i++) ok=true`). Keep their writes distinct.
            write_ranges = [(stmt_start, stmt_end - 1)]
            for header_start, header_end in control_headers:
                opening = masked.find('(', header_start, header_end)
                refined = []
                for left, right in write_ranges:
                    if right <= header_start or header_end <= left:
                        refined.append((left, right))
                    else:
                        refined.extend((a, b) for a, b in [
                            (left, min(right, header_start)),
                            (max(left, opening + 1), min(right, header_end - 1)),
                            (max(left, header_end), right)] if a < b)
                write_ranges = refined
            for write_start, write_end in write_ranges:
                fragment = masked[write_start:write_end]
                write_start += len(fragment) - len(fragment.lstrip())
                write_end -= len(fragment) - len(fragment.rstrip())
                assignment = re.search(r'(?<![=!<>])(?:\+=|-=|\*=|/=|%=|=(?!=)|\+\+|--)', masked[write_start:write_end])
                if not assignment:
                    continue
                assignment_start = write_start + assignment.start()
                # `else` and `do` have no parenthesized header of their own.
                # Their parsed unbraced body still supplies the write boundary.
                write_start = max([write_start] + [s['body_start'] for s in control_bodies
                                  if s['body_start'] <= assignment_start < s['body_end']
                                  and masked[s['body_start']:s['body_start'] + 1] != '{'])
                lhs = masked[write_start:assignment_start]
                kind = 'state_write' if lexical_state_lhs(lhs, dec) else 'write'
                if not any(a <= write_start and write_end <= b and k in {'write', 'state_write'} for a, b, k in ast_coverage):
                    add(kind, write_start, write_end, 'lexical_fallback')
            if re.search(r'(?<![+])\+(?![+])|(?<![-])-+(?![-])|\*|/(?!=)|%', code):
                if not any(a >= stmt_start and b <= stmt_end and k == 'arithmetic' for a, b, k in ast_coverage):
                    add('arithmetic', stmt_start, stmt_end - 1, 'lexical_fallback')
            for env in re.finditer(r'\b(?:tx\s*\.\s*origin|block\s*\.\s*(?:timestamp|number|difficulty|prevrandao|blockhash)|now)\b', code):
                a, b = stmt_start + env.start(), stmt_start + env.end()
                if not any(x == a and y == b and k == 'environment' for x, y, k in ast_coverage):
                    add('environment', a, b, 'lexical_fallback')

    # Match each low-level call, then consume only that call's postfix chain.
    # Parenthesis/brace maps keep strings, options, and old .value() forms intact.
    parens = _pairs(masked, '(', ')')
    for dec in declarations:
        body = masked.find('{', dec['start'], dec['end'])
        if body < 0:
            continue
        matches = [(m, 'external_call') for m in _EXTERNAL.finditer(masked, body + 1, dec['end'])]
        matches += [(m, 'destruction') for m in re.finditer(r'\b(?:selfdestruct|suicide)\b', masked[body + 1:dec['end']])]
        for match, kind in matches:
            offset = body + 1 if kind == 'destruction' else 0
            call_start, cursor = match.start() + offset, match.end() + offset
            if kind == 'external_call':
                pos, depth = call_start - 1, 0
                while pos >= body + 1:
                    char = masked[pos]
                    if char in ')]':
                        depth += 1
                    elif char in '([':
                        if depth == 0:
                            break
                        depth -= 1
                    elif depth == 0 and not (char.isalnum() or char in '_$.'):
                        break
                    pos -= 1
                call_start = pos + 1
            call_end, consumed_call, configuration = _call_postfix_chain(masked, parens, braces, cursor, dec['end'])
            call_start, call_end, consumed_call = _grouped_call_chain(
                masked, parens, braces, call_start, call_end, dec['end'], consumed_call, configuration)
            if (consumed_call and (call_start, call_end) not in configuration_ranges
                    and not any(a <= call_start and call_end <= b and k == kind for a, b, k in ast_coverage)):
                add(kind, call_start, call_end, 'lexical_fallback')

    # Distinct calls in arguments must survive an enclosing external call.
    # Legacy call configuration nodes were excluded when visiting the AST.
    anchors = list({(a['kind'], a['start'], a['end']): a for a in sorted(anchors, key=lambda a: a['indexing_mode'] == 'ast')}.values())
    anchors.sort(key=lambda a: (a['start'], a['end'], a['kind']))
    mode = 'ast' if ast_nodes else 'lexical_fallback'
    if ast and not ast_nodes:
        diagnostics.append('No valid compiler AST nodes; using lexical fallback')
    return dict(snapshot_id=snapshot_id, source=source, source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                line_count=len(source.splitlines()) or 1, line_starts=starts, indexing_mode=mode,
                declarations=declarations, blocks=blocks, anchors=anchors, ast_nodes=ast_nodes,
                compiler_ast=copy.deepcopy(ast), diagnostics=diagnostics,
                limitations=['Syntactic block compatibility is not execution proof',
                             'Lexical fallback does not resolve inheritance, aliases, or dynamic dispatch'])

