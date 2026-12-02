"""Compiler-bound Solidity source views with physical, one-based line numbers."""
from bisect import bisect_right
from collections import defaultdict
from hashlib import sha256
import re

from contract_evidence.learning.small_model_schema import strip_comments
from contract_evidence.source.source_index import _ast_walk


# Declaration hashes from the integrity-checked @openzeppelin/contracts npm releases
# 3.4.2, 4.9.6, 5.0.2. Remove comments/blank lines and strip each source line
# exactly as _declaration_hash does. Altered implementations keep their full text.
_OZ_DECLARATIONS = {
    'Context': {
        '0b6ece8a4e8ab8578c40ec33a303267d2d8d047001731d588f8c7f9393caf00f',
        '5fc110a8a04e985068340263d775454af676f7d84a4e2860fdeb24c6738d838c',
    },
    'Ownable': {
        '9911c3cef8100bfc000332893aa3cc6fc2b01ec5aa4cf747f3ef70cbd3a8a412',
        '0439da3cef3caf326ec9a67c87ad55403d1f8483032b87b99b6b806951736ca3',
        '4855baed1c7353e85c10758dc024f10dfb14e10433938dca354d5cba25fa8335',
    },
    'ReentrancyGuard': {
        'ee22ca839bcad015461c40ebe691f307a3553bf7e11bdc10fa9b7497624e9a2b',
        '664a67944ef41e02e204476cf5cd58e4363b0dcb4900bc97b212cc97c1b135cc',
        '32c76759f50fce277011789269c4b2feedbce68be5043abde4e6be5ec1d9ae40',
    },
    'SafeMath': {
        'e4520837132e3256c704644fec0175d0bb8d00a0371fa6db18520ebfbf5726f9',
        'd8dcc0653216368e5f16935e5110d8fc99ec41e1bdb8f86a12d441eaa77acd81',
    },
}
_OZ_SUMMARY = {
    'Context': 'Default _msgSender() and _msgData() return msg.sender and msg.data; inspect overrides.',
    'Ownable': 'Default onlyOwner checks the current owner against _msgSender(); ownership can change.',
    'ReentrancyGuard': 'nonReentrant checks the shared entry status, sets it around the body, then resets it.',
    'SafeMath': 'Unsigned arithmetic wrappers provide checked operations; try* methods return a success flag.',
}


def _declaration_hash(clean_text):
    canonical = '\n'.join(line.strip() for line in clean_text.split('\n') if line.strip())
    return sha256(canonical.encode('utf-8')).hexdigest()


class _Coordinates:
    def __init__(self, source, ast, source_id):
        self.clean = strip_comments(source)
        offsets = {0: 0}
        byte = 0
        for pos, char in enumerate(source, 1):
            byte += len(char.encode('utf-8'))
            offsets[byte] = pos
        self.starts = [0] + [m.end() for m in re.finditer('\n', source)]
        self.spans = {}
        root_id = int(ast['src'].split(':')[2])
        if root_id < 0 or (source_id is not None and source_id != root_id):
            raise ValueError('Solidity source id mismatch')
        for node, _ in _ast_walk(ast):
            ident = node.get('id')
            if type(ident) is not int:
                continue
            start, length, file_id = map(int, node['src'].split(':'))
            if file_id != root_id or length < 0 or start not in offsets or start+length not in offsets:
                raise ValueError('AST span is outside the primary UTF-8 source')
            if ident in self.spans:
                raise ValueError('duplicate compiler node ID')
            self.spans[ident] = offsets[start], offsets[start+length]

    def text(self, node):
        start,end = self.spans[node['id']]
        return self.clean[start:end]

    def record(self, node, owner):
        start,end = self.spans[node['id']]
        body = node.get('body')
        if body:
            signature_end = self.spans[body['id']][0]
        elif node['nodeType'] == 'ContractDefinition':
            # Inheritance constructor arguments can contain nested expressions; the
            # contract body starts after the last compiler-bound base specifier.
            bases = node.get('baseContracts', [])
            after = self.spans[bases[-1]['id']][1] if bases else start
            signature_end = self.clean.find('{', after, end)
            if signature_end < 0:
                raise ValueError('contract declaration has no opening brace')
        else:
            signature_end = end
        return dict(id=node['id'], name=node.get('name') or node.get('kind',''),
                    contract_id=owner, line=bisect_right(self.starts,start),
                    end_line=bisect_right(self.starts,max(start,end-1)),
                    signature=' '.join(self.clean[start:signature_end].split()))


def _nodes(node):
    # externalReferences inside inline assembly have a src but no nodeType.
    return (n for n,_ in _ast_walk(node) if 'nodeType' in n)


def _refs(node, declarations):
    return {n['referencedDeclaration'] for n in _nodes(node)
            if n.get('referencedDeclaration') in declarations}


def _root_nodes(expr):
    """Return root identifiers of lvalues, excluding their selector expressions."""
    if not expr:
        return []
    if expr['nodeType'] == 'TupleExpression':
        return [ref for child in expr.get('components', []) for ref in _root_nodes(child)]
    while expr['nodeType'] in ('MemberAccess','IndexAccess','IndexRangeAccess'):
        expr = expr.get('baseExpression') or expr['expression']
    return [expr] if expr['nodeType'] == 'Identifier' else []


def _usage(fn, states, functions, modifiers):
    nodes = list(_nodes(fn))
    aliases = defaultdict(set)
    alias_assignments = []
    for n in nodes:
        if n['nodeType'] == 'VariableDeclarationStatement':
            targets = n.get('declarations') or []
            if len(targets)==1 and targets[0] and targets[0].get('storageLocation')=='storage':
                aliases[targets[0]['id']] = set()
                alias_assignments.append((targets[0]['id'], n.get('initialValue')))
        elif n['nodeType']=='Assignment' and n.get('operator')=='=':
            left = n['leftHandSide']
            if left['nodeType']=='Identifier':
                alias_assignments.append((left.get('referencedDeclaration'), n['rightHandSide']))

    def roots(ident):
        return {ident} if ident in states else aliases.get(ident, set())

    # A local storage reference may be rebound or depend on a second alias.
    while True:
        before = sum(map(len,aliases.values()))
        for ident, value in alias_assignments:
            if ident in aliases:
                for root in _root_nodes(value):
                    aliases[ident].update(roots(root.get('referencedDeclaration')))
        if before == sum(map(len,aliases.values())):
            break
    write_only, writes, guard_states = set(),set(),set()
    assembly_refs, internal_calls = set(),set()
    for n in nodes:
        kind = n['nodeType']
        expr = None
        only = False
        if kind == 'Assignment':
            expr,only = n['leftHandSide'],n.get('operator')=='='
        elif kind == 'UnaryOperation' and n.get('operator') in ('delete','++','--'):
            expr,only = n['subExpression'],n['operator']=='delete'
        elif kind == 'FunctionCall':
            callee = n.get('expression') or {}
            target = callee.get('referencedDeclaration')
            callee_type = callee.get('typeDescriptions',{}).get('typeIdentifier','') or ''
            if target in functions and callee_type.startswith('t_function_internal_'):
                internal_calls.add(target)
            if callee.get('memberName') in ('push','pop') and not callee.get('referencedDeclaration'):
                expr = callee.get('expression')
            if callee.get('nodeType')=='Identifier' and callee.get('name') in ('require','assert'):
                args = n.get('arguments',[])
                if args:
                    guard_states.update(_refs(args[0],states))
        elif kind in ('IfStatement','Conditional'):
            guard_states.update(_refs(n['condition'],states))
        elif kind == 'InlineAssembly':
            # Slot references identify coupling; the address may be passed on to
            # another Yul routine, so they do not prove execution of an sstore.
            assembly_refs.update(ref.get('declaration') for ref in n.get('externalReferences',[])
                                 if isinstance(ref,dict) and ref.get('declaration') in states)
        for root in _root_nodes(expr):
            ref = root.get('referencedDeclaration')
            if ref in aliases and root is expr and only and kind=='Assignment':
                continue  # '=' rebinds a local storage reference.
            writes.update(roots(ref))
            if only:
                write_only.add(root.get('id'))
    reads = set(assembly_refs)
    for n in nodes:
        if n['nodeType'] in ('Identifier','MemberAccess') and n.get('id') not in write_only:
            reads.update(roots(n.get('referencedDeclaration')))
    if fn['nodeType']=='ModifierDefinition':
        guard_states.update(reads)
    return dict(reads=sorted(reads), writes=sorted(writes),
                calls=sorted(_refs(fn,functions)), internal_calls=sorted(internal_calls),
                modifiers=sorted(_refs(fn,modifiers))), guard_states


def _trivial_reader(node):
    """Prune only clearly read-only projections, retaining code with semantic work."""
    if node.get('stateMutability') not in ('pure','view') or node.get('virtual') or node.get('overrides'):
        return False
    if node.get('modifiers'):
        return False
    statements = (node.get('body') or {}).get('statements',[])
    if len(statements)!=1 or statements[0]['nodeType']!='Return':
        return False
    for n in _nodes(statements[0]):
        if n['nodeType'] not in {'Return','Identifier','MemberAccess','IndexAccess','Literal','TupleExpression'}:
            return False
        if n['nodeType']=='Identifier' and n.get('name') in ('msg','tx','block'):
            return False
    return True


def build_compact_view(source: str, ast: dict, *, source_id: int | None = None) -> dict:
    """Build an original-line view. The caller binds the SourceUnit to its source snapshot.

    lines contains only source text. Folded summaries and flattened signatures are
    navigation metadata; neither grants an operation or quote any evidence credit.
    """
    if ast.get('nodeType') != 'SourceUnit' or not isinstance(ast.get('nodes'),list):
        raise ValueError('a compact solc SourceUnit AST is required')
    coords = _Coordinates(source,ast,source_id)
    groups = {k:{} for k in ('ContractDefinition','FunctionDefinition','VariableDeclaration','ModifierDefinition')}
    owners, cuts = {},[]
    for decl in ast['nodes']:
        members = decl.get('nodes',[]) if decl['nodeType']=='ContractDefinition' else []
        for n,owner in [(decl,None)]+[(m,decl['id']) for m in members]:
            k = n['nodeType']
            if k in ('EventDefinition','ErrorDefinition'):
                cuts.append(coords.spans[n['id']])
            if k in groups and (k!='VariableDeclaration' or n.get('stateVariable')):
                groups[k][n['id']] = n
                owners[n['id']] = owner
    contracts, functions, states, modifiers = (groups[k] for k in
        ('ContractDefinition','FunctionDefinition','VariableDeclaration','ModifierDefinition'))
    summaries, folded = [],set()
    for ident, n in contracts.items():
        name = n['name']
        label = None
        if n.get('contractKind') == 'interface':
            signatures = [coords.record(m,ident)['signature'] for m in n.get('nodes',[]) if m['nodeType']=='FunctionDefinition']
            label = coords.record(n,None)['signature']+' { '+' '.join(signatures)+' }'
        elif name in _OZ_DECLARATIONS and _declaration_hash(coords.text(n)) in _OZ_DECLARATIONS[name]:
            label = '[OpenZeppelin '+name+'] '+_OZ_SUMMARY[name]
        if label:
            folded.add(ident)
            info = coords.record(n,None)
            summaries.append(dict(id=ident,line=info['line'],end_line=info['end_line'],text=label))
            cuts.append(coords.spans[ident])
    entries, guard_states = {},set()
    for ident,node in {**functions,**modifiers}.items():
        entry = coords.record(node,owners[ident])
        usage, guards = _usage(node,states,functions,modifiers)
        entry.update(usage)
        guard_states.update(guards)
        if ident in functions:
            entry.update(visibility=node.get('visibility'),mutability=node.get('stateMutability'),
                         kind=node.get('kind') or ('constructor' if node.get('isConstructor') else 'function'))
        else:
            entry['summary'] = ' '.join(coords.text(node).split())
        entries[ident] = entry

    keep = set(modifiers)
    overrides = defaultdict(set)
    for ident,n in functions.items():
        for base in n.get('baseFunctions',[]):
            overrides[base].add(ident)
        if (not _trivial_reader(n) or guard_states.intersection(entries[ident]['reads'])
                or owners[ident] is None):
            keep.add(ident)
    # Function-valued references, modifier body calls and virtual overrides all
    # participate. Traversal to a fixed point retains chains of read-only helpers.
    pending = list(keep)
    while pending:
        ident = pending.pop()
        edges = set(entries[ident]['calls']) | overrides[ident]
        pending.extend(edges-keep)
        keep.update(edges)
    for ident,node in {**functions,**modifiers}.items():
        visible = ident in keep and owners[ident] not in folded and bool(node.get('body'))
        entries[ident]['visible'] = visible
        if not visible and owners[ident] not in folded:
            if node.get('body'):
                cuts.append(coords.spans[ident])
            else:
                # Unimplemented abstract prototypes remain available to readers.
                entries[ident]['visible'] = True
    buf = list(coords.clean)
    for start,end in cuts:
        # solc excludes a final semicolon from some declaration spans. Do not
        # leave a lonely semicolon when an event/error shares a line with code.
        if end < len(buf) and coords.clean[end]==';':
            end+=1
        for i in range(start,end):
            if buf[i] not in '\r\n':
                buf[i]=' '
    lines = {i:line.rstrip() for i,line in enumerate(''.join(buf).split('\n'),1) if line.strip()}
    return dict(lines=lines, summaries=summaries,
                contracts=[coords.record(n,None) for n in contracts.values()],
                states=[coords.record(n,owners[i]) for i,n in states.items()],
                functions=[entries[i] for i in functions], modifiers=[entries[i] for i in modifiers])
