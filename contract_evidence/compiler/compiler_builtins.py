"""Compiler identity checks shared by expression and dependency projection."""
import re

from contract_evidence.source.source_index import _ast_walk, _attrs, _mask, _node_kind


_BLOCKHASH_SIGNATURES = {'function (uint256) view returns (bytes32)',
                       'function (uint256) returns (bytes32)'}
_BLOCKHASH_TYPE = 't_function_blockhash_view$_t_uint256_$returns$_t_bytes32_$'
_SHA3_SIGNATURES = {'function () pure returns (bytes32)',
                    'function () returns (bytes32)'}


def _complete_local_inheritance(contracts, ranges, masked, covered):
    """Check source headers, member coverage and every local base declaration."""
    graph = {}
    for key, node in contracts.items():
        if key not in ranges:
            return False
        span = ranges[key]
        header = re.match(r'(?:contract|library|interface)\s+([A-Za-z_$][\w$]*)\s*',
                          masked[span['start']:span['end']])
        if not header or header.group(1) != _attrs(node).get('name'):
            return False
        cursor = span['start'] + header.end()
        opening = masked.find('{', cursor, span['end'])
        if opening < 0 or masked[span['end'] - 1] != '}':
            return False
        children = node.get('nodes', node.get('children', []))
        bases = [child for child in children if _node_kind(child) == 'InheritanceSpecifier']
        members = [child for child in children if _node_kind(child) != 'InheritanceSpecifier']
        if not covered(members, opening + 1, span['end'] - 1):
            return False
        graph[key] = []
        for position, base in enumerate(bases):
            located = ranges.get(base.get('id'))
            if (not located or not cursor <= located['start'] < located['end'] <= opening
                    or masked[cursor:located['start']].strip() != ('is' if position == 0 else ',')):
                return False
            base_name = base.get('baseName', (base.get('children') or [{}])[0])
            attrs = _attrs(base_name)
            target = attrs.get('referencedDeclaration')
            name_span = ranges.get(base_name.get('id'))
            if (type(target) is not int or target not in contracts
                    or _node_kind(base_name) != 'UserDefinedTypeName' or not name_span
                    or not located['start'] <= name_span['start'] < name_span['end'] <= located['end']
                    or attrs.get('name') != _attrs(contracts[target]).get('name')
                    or masked[name_span['start']:name_span['end']].strip() != attrs.get('name')):
                return False
            graph[key].append(target)
            cursor = located['end']
        if masked[cursor:opening].strip() or len(set(graph[key])) != len(graph[key]):
            return False
    for key, node in contracts.items():
        linearized = _attrs(node).get('linearizedBaseContracts')
        if (not isinstance(linearized, list) or not linearized or linearized[0] != key
                or any(type(base) is not int or base not in contracts for base in linearized)
                or len(set(linearized)) != len(linearized)):
            return False
        ancestors, pending = set(), list(graph[key])
        while pending:
            base = pending.pop()
            if base == key:
                return False
            if base not in ancestors:
                ancestors.add(base)
                pending.extend(graph[base])
        if set(linearized) != {key, *ancestors}:
            return False
    return True


def _legacy_hash_reference(index, reference, name='blockhash'):
    """Bound positive legacy builtin IDs to a complete, self-contained unit.

    These compiler versions allocate builtin IDs after source node IDs. A
    declaration omitted from a fragment keeps its original in-range ID. Range
    coverage and source-name checks also exclude omitted source declarations;
    matching a legacy function signature alone is never native identity.
    """
    if not index or type(reference) is not int or reference < 0:
        return False
    wrapper = index.get('compiler_ast') or {}
    if wrapper.get('provenance', {}).get('compiler', {}).get('version') not in ('0.4.24', '0.4.25', '0.4.26'):
        return False
    root = wrapper.get('ast', wrapper.get('AST', wrapper))
    root_id = root.get('id')
    if (_node_kind(root) != 'SourceUnit' or type(root_id) is not int
            or not 0 <= root_id < reference):
        return False
    nodes = [node for node, _ in _ast_walk(root)]
    ids = [node.get('id') for node in nodes]
    if (any(type(key) is not int or not 0 <= key <= root_id for key in ids)
            or len(set(ids)) != len(ids)):
        return False
    ranges = {node['id']: node for node in index.get('ast_nodes', [])}
    if root_id not in ranges:
        return False
    masked = _mask(index['source'])
    root_range = ranges[root_id]
    allow_local_inheritance = name == 'sha3'
    if (masked[:root_range['start']].strip() or masked[root_range['end']:].strip()
            or re.search(r'\bimport\b', masked)
            or any(_node_kind(node) == 'ImportDirective' or
                   (not allow_local_inheritance and _node_kind(node) == 'InheritanceSpecifier') for node in nodes)):
        return False

    def covered(children, start, end):
        if any(child.get('id') not in ranges for child in children):
            return False
        spans = sorted((ranges[child['id']]['start'], ranges[child['id']]['end']) for child in children)
        cursor = start
        for left, right in spans:
            if not cursor <= left < right <= end or masked[cursor:left].strip(' \t\r\n;'):
                return False
            cursor = right
        return not masked[cursor:end].strip(' \t\r\n;')

    if not covered(root.get('nodes', root.get('children', [])), root_range['start'], root_range['end']):
        return False
    contracts = {node['id']: node for node in nodes if _node_kind(node) == 'ContractDefinition'}
    if allow_local_inheritance:
        root_contracts = {node['id'] for node in root.get('nodes', root.get('children', []))
                          if _node_kind(node) == 'ContractDefinition'}
        if set(contracts) != root_contracts or not _complete_local_inheritance(contracts, ranges, masked, covered):
            return False
    else:
        for node in contracts.values():
            span = ranges[node['id']]
            header = re.match(r'(?:contract|library|interface)\s+[A-Za-z_$][\w$]*\s*\{', masked[span['start']:span['end']])
            if (not header or masked[span['end'] - 1] != '}'
                    or not covered(node.get('nodes', node.get('children', [])),
                                   span['start'] + header.end(), span['end'] - 1)):
                return False
    # Every source occurrence must be a compiler Identifier, never a missing
    # function/parameter/local declaration that could shadow the native name.
    identifiers = {(ranges[node['id']]['start'], ranges[node['id']]['end']) for node in nodes
                   if node['id'] in ranges and _node_kind(node) == 'Identifier'
                   and _attrs(node).get('name', _attrs(node).get('value')) == name}
    return all(match.span() in identifiers for match in re.finditer(r'\b' + re.escape(name) + r'\b', masked))


def hash_builtin_role(callee, target=None, *, index=None):
    """Recognize hash spellings only with exact compiler identity.

    A missing positive declaration and a matching return type are insufficient:
    a fragment can omit a user-defined function with that same signature.
    """
    if target:
        return None
    attrs = _attrs(callee)
    if _node_kind(callee) == 'MemberAccess':
        base = callee.get('expression', (callee.get('children') or [{}])[0])
        base_attrs = _attrs(base)
        description = attrs.get('typeDescriptions', {})
        base_description = base_attrs.get('typeDescriptions', {})
        signature = attrs.get('type', description.get('typeString'))
        reference_known = ('referencedDeclaration' in attrs and attrs['referencedDeclaration'] is None)
        # Solc0.4.9 omits this field on native member access. Its compiler
        # magic-object type still distinguishes block from a user contract
        # variable with that spelling. Missing fields in other schemas remain
        # unknown, and an explicit user declaration always rejects promotion.
        compiler = (((index or {}).get('compiler_ast') or {}).get('provenance') or {}).get('compiler') or {}
        old_member_schema = ('nodeType' not in callee and 'referencedDeclaration' not in attrs
            and compiler.get('version') == '0.4.9')
        if (_node_kind(base) != 'Identifier'
                or base_attrs.get('name', base_attrs.get('value')) != 'block'
                or attrs.get('memberName', attrs.get('member_name')) != 'blockhash'
                or not (reference_known or old_member_schema)
                or signature not in ('function (uint256) view returns (bytes32)',
                                     'function (uint256) returns (bytes32)')):
            return None
        if 'nodeType' in callee:
            native = (base_description.get('typeIdentifier') == 't_magic_block'
                and base_description.get('typeString') == 'block'
                and description.get('typeIdentifier') ==
                    't_function_blockhash_view$_t_uint256_$returns$_t_bytes32_$')
        else:
            native = base_attrs.get('type') == 'block'
        return 'blockhash' if native else None
    if _node_kind(callee) != 'Identifier':
        return None
    name = attrs.get('name', attrs.get('value'))
    description = attrs.get('typeDescriptions', {})
    identifier = description.get('typeIdentifier')
    signature = attrs.get('type', description.get('typeString'))
    reference = attrs.get('referencedDeclaration')
    if name == 'blockhash':
        if signature not in _BLOCKHASH_SIGNATURES:
            return None
        if 'nodeType' in callee:
            native = identifier == _BLOCKHASH_TYPE
        else:
            native = _legacy_hash_reference(index, reference)
        return 'blockhash' if native else None
    if name != 'sha3':
        return None
    if (str(identifier or '').startswith('t_function_sha3_')
            or (not identifier and type(reference) is int and reference < 0
                and signature in _SHA3_SIGNATURES)
            or ('nodeType' not in callee and not identifier and signature in _SHA3_SIGNATURES
                and _legacy_hash_reference(index, reference, name='sha3'))):
        return 'keccak256'
    return None
