"""Located source blind spots independent of warning reports or SWC guesses."""
import re
from .source_index import _attrs, _ast_walk, _callee, _id, _mask, _node_kind, _pairs, _ungroup_expression
from .semantic_dependencies import _ASTView, _call_kind, _children

_CRYPTO = {1: 'ecrecover', 2: 'sha256', 3: 'ripemd160', 5: 'modexp',
           6: 'bn254_add', 7: 'bn254_mul', 8: 'bn254_pairing', 9: 'blake2f', 10: 'kzg_point_evaluation'}


def _integer(raw):
    if not isinstance(raw, dict):
        return None
    kind, attrs = _node_kind(raw), _attrs(raw)
    if kind in {'Literal', 'YulLiteral'}:
        value = attrs.get('value')
        try:
            return int(value, 16 if str(value).lower().startswith('0x') else 10)
        except (ValueError, TypeError):
            return None
    if kind == 'FunctionCall' and (attrs.get('kind') == 'typeConversion' or attrs.get('type_conversion') is True):
        args = raw.get('arguments', _children(raw)[1:])
        if len(args) == 1:
            return _integer(args[0])
    return None


def _precompile(raw):
    if _call_kind(raw) != 'external_call':
        return None
    callee = _ungroup_expression(_callee(raw))
    while _node_kind(callee) in {'FunctionCallOptions', 'FunctionCall'}:
        callee = _ungroup_expression(_callee(callee))
        if _node_kind(callee) == 'MemberAccess' and _attrs(callee).get('memberName', _attrs(callee).get('member_name')) in {'value', 'gas'}:
            callee = _ungroup_expression(_callee(callee))
    if _node_kind(callee) != 'MemberAccess':
        return None
    member = _attrs(callee).get('memberName', _attrs(callee).get('member_name'))
    return _integer(_callee(callee)) if member in {'staticcall', 'call', 'delegatecall', 'callcode'} else None


def _assembly_crypto(raw):
    reasons = []
    # Modern Yul nodes intentionally have no Solidity IDs. Only attach evidence
    # to their enclosing validated InlineAssembly, never a fabricated Yul node.
    for node, _ in _ast_walk(raw):
        if _node_kind(node) != 'YulFunctionCall':
            continue
        name = node.get('functionName', {}).get('name')
        arguments = node.get('arguments', [])
        if name in {'staticcall', 'call', 'delegatecall', 'callcode'} and len(arguments) >= 2:
            address = _integer(arguments[1])
            if address in _CRYPTO:
                reasons.append('cryptographic_precompile_' + _CRYPTO[address] + '_semantics_not_modeled')
    # solc 0.4.x serializes compiler-parsed assembly as operations text instead
    # of Yul nodes. Recognize only a literal second argument in that AST field.
    operations = _mask(_attrs(raw).get('operations', ''))
    literal = r'(?:0x[0-9a-fA-F]+|[0-9]+)'
    pattern = r'\b(?:staticcall|call|delegatecall|callcode)\s*\(\s*(?:gas(?:\s*\(\s*\))?|' + literal + r')\s*,\s*(' + literal + r')\s*,'
    for match in re.finditer(pattern, operations):
        value = match.group(1)
        address = int(value, 16 if value.lower().startswith('0x') else 10)
        if address in _CRYPTO:
            reasons.append('cryptographic_precompile_' + _CRYPTO[address] + '_semantics_not_modeled')
    return reasons


def detect_opaque_regions(index, file_path):
    """Inventory assembly, unchecked arithmetic and concrete crypto boundaries.

    Masked lexical fallback preserves coverage gaps only; it is never AST proof.
    Symbolic precompile targets and legacy assembly internals remain unresolved.
    """
    view = _ASTView(index, file_path)
    regions = []
    if view.available:
        for raw in view.raw.values():
            kind = _node_kind(raw)
            if kind in {'InlineAssembly', 'UncheckedBlock', 'ForStatement', 'WhileStatement', 'DoWhileStatement'}:
                region = view.identity(raw, 'opaque')
                region.update(kind='inline_assembly' if kind == 'InlineAssembly' else 'unchecked' if kind == 'UncheckedBlock' else 'complex_loop',
                              reasons=['inline_assembly_semantics_not_modeled'] if kind == 'InlineAssembly'
                              else ['unchecked_arithmetic_semantics_not_modeled'] if kind == 'UncheckedBlock'
                              else ['loop_semantics_not_modeled'], basis='compiler_ast')
                if kind == 'InlineAssembly':
                    region['reasons'].extend(_assembly_crypto(raw))
                regions.append(region)
            elif kind == 'FunctionCall':
                address = _precompile(raw)
                if address in _CRYPTO:
                    region = view.identity(raw, 'opaque')
                    region.update(kind='cryptographic_precompile', basis='compiler_ast',
                                  reasons=['cryptographic_precompile_' + _CRYPTO[address] + '_semantics_not_modeled'])
                    regions.append(region)
    # A mixed/partial AST index can still contain uncovered lexical boundaries.
    masked = _mask(index['source'])
    pairs = _pairs(masked)
    for match in re.finditer(r'\b(assembly|unchecked)\s*(?:\([^{}]*\)\s*)?\{', masked):
        start, opening = match.start(), match.end() - 1
        end = pairs.get(opening)
        if end is None or any(r['start'] <= start and end <= r['end'] for r in regions):
            continue
        owners = [d for d in index.get('declarations', []) if d['start'] <= start and end <= d['end']]
        owner = min(owners, key=lambda d: d['end'] - d['start']) if owners else None
        kind = 'inline_assembly' if match.group(1) == 'assembly' else 'unchecked'
        regions.append(dict(id=_id('opaque_lexical', file_path, index['snapshot_id'], start, end, kind),
            file=file_path, snapshot_id=index['snapshot_id'], start=start, end=end,
            declaration_id=owner['id'] if owner else None, function_ast_id=None, ast_id=None,
            kind=kind, reasons=['lexical_boundary_unverified', kind + '_semantics_not_modeled'], basis='lexical_fallback'))
    for region in regions:
        region['reasons'] = sorted(set(region['reasons']))
    return sorted(regions, key=lambda r: (r['start'], r['end'], r['kind'], r['id']))
