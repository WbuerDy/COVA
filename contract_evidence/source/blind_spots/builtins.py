"""Native identities, independent of Solidity spellings and warning labels."""
import re
from ...compiler.compiler_builtins import _legacy_hash_reference, hash_builtin_role
from ..source_index import _attrs, _callee, _call_configuration, _node_kind, _ungroup_expression
from ..semantic_dependencies import _children, _type
from .literals import zero_denomination


def part(node, field, position=0):
    return node.get(field, (_children(node) + [{}] * (position + 1))[position])


def args(node):
    return node.get('arguments', _children(node)[1:])


def native_identifier(ctx, node, names):
    if getattr(ctx, 'discovery', None):
        return ctx.discovery.native_identifier(node, names)
    attrs = _attrs(node)
    name = attrs.get('name', attrs.get('value'))
    ref = attrs.get('referencedDeclaration')
    if _node_kind(node) != 'Identifier' or name not in names or ref in ctx.view.raw:
        return None
    identifier = attrs.get('typeDescriptions', {}).get('typeIdentifier', '')
    if identifier.startswith('t_function_' + ('selfdestruct' if name == 'suicide' else name) + '_'):
        return name
    if 'nodeType' not in node and (type(ref) is int and ref < 0 or _legacy_hash_reference(ctx.index, ref, name=name)):
        signatures = {'require': r'function \(bool(?:, ?string(?: memory)?)?\)(?: pure)?',
                      'assert': r'function \(bool\)(?: pure)?',
                      'revert': r'function \((?:string(?: memory)?)?\)(?: pure)?',
                      'selfdestruct': r'function \(address(?: payable)?\)',
                      'suicide': r'function \(address(?: payable)?\)'}
        if name in signatures and re.fullmatch(signatures[name], _type(node)):
            return name
    return None


def magic(ctx, node):
    if getattr(ctx, 'discovery', None):
        return ctx.discovery.magic(node)
    if _node_kind(node) == 'Identifier':
        attrs = _attrs(node)
        if attrs.get('name', attrs.get('value')) != 'now' or _type(node) != 'uint256':
            return None
        ref = attrs.get('referencedDeclaration')
        if ref not in ctx.view.raw and (type(ref) is int and ref < 0 or _legacy_hash_reference(ctx.index, ref, name='now')):
            return 'block.timestamp'
        return None
    if _node_kind(node) != 'MemberAccess':
        return None
    base, attrs = _ungroup_expression(_callee(node)), _attrs(node)
    ba = _attrs(base)
    name = ba.get('name', ba.get('value'))
    member = attrs.get('memberName', attrs.get('member_name'))
    expected = {'msg': ('t_magic_message', {'value', 'sender'}), 'tx': ('t_magic_transaction', {'origin'}),
                'block': ('t_magic_block', {'timestamp', 'number'})}
    if (name not in expected or member not in expected[name][1] or _node_kind(base) != 'Identifier'
            or attrs.get('referencedDeclaration', None if 'nodeType' in node else 'missing') is not None or ba.get('referencedDeclaration') in ctx.view.raw):
        return None
    if 'nodeType' in base:
        native = ba.get('typeDescriptions', {}).get('typeIdentifier') == expected[name][0] and _type(base) == name
    else:
        ref = ba.get('referencedDeclaration')
        native = _type(base) == name and (type(ref) is int and ref < 0 or _legacy_hash_reference(ctx.index, ref, name=name))
    return name + '.' + member if native else None


def native_call(ctx, node):
    """Return call role/recipient/value only for compiler-native invocations."""
    if getattr(ctx, 'discovery', None):
        return ctx.discovery.native_call(node)
    if _node_kind(node) != 'FunctionCall' or _call_configuration(node):
        return None
    callee = _ungroup_expression(_callee(node))
    direct = native_identifier(ctx, callee, {'require', 'assert', 'revert', 'selfdestruct', 'suicide'})
    if direct:
        return dict(role=direct, recipient=(args(node) or [None])[0] if direct in {'selfdestruct', 'suicide'} else None)
    if hash_builtin_role(callee, index=ctx.index) == 'blockhash':
        return dict(role='blockhash')
    value = None
    while _node_kind(callee) in {'FunctionCallOptions', 'FunctionCall'}:
        if _node_kind(callee) == 'FunctionCallOptions':
            for name, option in zip(callee.get('names', []), callee.get('options', [])):
                if name == 'value':
                    value = option
            callee = _ungroup_expression(_callee(callee))
        elif _call_configuration(callee):
            setter = _ungroup_expression(_callee(callee))
            if _attrs(setter).get('memberName', _attrs(setter).get('member_name')) == 'value':
                value = (args(callee) or [None])[0]
            callee = _ungroup_expression(_callee(setter))
        else:
            return None
    attrs = _attrs(callee)
    member = attrs.get('memberName', attrs.get('member_name'))
    families = {'call': 'barecall', 'delegatecall': 'baredelegatecall', 'callcode': 'barecallcode',
                'staticcall': 'barestaticcall', 'send': 'send', 'transfer': 'transfer'}
    if (_node_kind(callee) != 'MemberAccess' or member not in families
            or attrs.get('referencedDeclaration', None if 'nodeType' in callee else 'missing') is not None
            or _type(_callee(callee)) not in {'address', 'address payable'}):
        return None
    if 'nodeType' in callee:
        identifier = attrs.get('typeDescriptions', {}).get('typeIdentifier', '')
        if not identifier.startswith('t_function_' + families[member] + '_'):
            return None
    elif not (_type(callee).startswith('function (') and
              (member == 'transfer' and 'returns' not in _type(callee) or 'returns (bool)' in _type(callee))):
        return None
    if member in {'send', 'transfer'}:
        value = (args(node) or [None])[0]
    return dict(role=member, recipient=_callee(callee), value=value)


def asset_exit(ctx, node):
    call = native_call(ctx, node)
    if not call:
        return None
    if call['role'] in {'selfdestruct', 'suicide'}:
        return call
    if call['role'] not in {'transfer', 'send', 'call', 'callcode'} or call.get('value') is None:
        return None
    value = call['value']
    if (_node_kind(value) == 'Literal' and str(_attrs(value).get('value')) in {'0', '0x0', '0x00'}
            or zero_denomination(ctx, value)):
        return None
    return call
