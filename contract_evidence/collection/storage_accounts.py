"""Review state operations on an ABI-supplied account when peers use caller-scoped records."""
from collections import defaultdict

from contract_evidence.source.source_index import _ast_walk
from .account_operations import _guarded, _parameters
from .authorization_review import _ref, _sender
from .entry_review import _point


def _account_record(expr, raw):
    if expr.get('nodeType') != 'IndexAccess':
        return None
    slot = _ref(expr.get('baseExpression') or {})
    declaration = raw.get(slot, {})
    if not declaration.get('stateVariable') or declaration.get('typeName', {}).get('nodeType') != 'Mapping':
        return None
    key = expr.get('indexExpression') or {}
    if key.get('typeDescriptions', {}).get('typeString') not in {'address', 'address payable'}:
        return None
    return slot, key


def storage_account_sites(index, ctx):
    raw = ctx['raw']
    source = index['source']
    readers = defaultdict(list)
    entries = [fn for fn in raw.values() if fn.get('nodeType') == 'FunctionDefinition'
               and fn.get('kind') == 'function' and fn.get('visibility') in {'public','external'} and fn.get('body')]
    for fn in entries:
        for node, _ in _ast_walk(fn['body']):
            item = _account_record(node, raw)
            if item and _sender(item[1]):
                readers[(fn['scope'], item[0])].append((fn['id'], node))
    for fn in entries:
        if fn.get('stateMutability') in {'pure','view'}:
            continue
        nodes = [n for n, _ in _ast_walk(fn['body'])]
        if any(n.get('nodeType') == 'InlineAssembly' for n in nodes):
            continue
        changed = {_ref(n.get('leftHandSide') or n.get('subExpression') or {}) for n in nodes
                   if n.get('nodeType') == 'Assignment' or n.get('operator') in {'++', '--', 'delete'}}
        if any(n.get('nodeType') == 'TupleExpression' for n in
               (op.get('leftHandSide') or {} for op in nodes)):
            continue
        params = {p['id']:p for p in _parameters(fn) if p['id'] not in changed}
        for node in nodes:
            kind, op = node.get('nodeType'), node.get('operator')
            if kind == 'Assignment' and op == '-=':
                target = node['leftHandSide']
            elif kind == 'UnaryOperation' and op == 'delete':
                target = node['subExpression']
            else:
                continue
            item = _account_record(target, raw)
            if not item or _ref(item[1]) not in params or _guarded(node, _ref(item[1]), ctx):
                continue
            reader = next((n for fid,n in readers.get((fn['scope'],item[0]), ()) if fid != fn['id']), None)
            if reader is None:
                continue
            yield dict(family='access_control',rule='external_account_storage_effect',rank=0,
                       anchor=_point(node,ctx,source), related=[
                           ('entry_account',_point(params[_ref(item[1])],ctx,source)),
                           ('caller_indexed_record',_point(reader,ctx,source))],
                       rationale='This entry reduces or clears a record for a supplied account. Another entry '
                                 'indexes the same storage declaration by caller. Review the authority at the write.')
