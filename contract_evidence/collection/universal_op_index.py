"""Index concrete compiler-bound Solidity operations without nominating any review family."""
from collections import defaultdict
from types import SimpleNamespace

from contract_evidence.common.schema import digest
from contract_evidence.source.alignment_scopes import function_owner_id, verified_ast_context
from contract_evidence.source.blind_spots.builtins import magic, native_call
from contract_evidence.source.semantic_dependencies import _children
from .authorization_review import _guard
from .entry_review import _condition


ROLE_ORDER = ('state_write', 'external_call', 'loop_guard', 'asset_arith')
LOOPS = {'ForStatement', 'WhileStatement', 'DoWhileStatement'}
MATH = {'+', '-', '*', '/', '%', '**', '++', '--', '<<', '>>'}
ENVIRONMENT = {'block.timestamp', 'block.number', 'tx.origin'}


def _kind(node):
    return (node or {}).get('nodeType')


def _type(node):
    return (node or {}).get('typeDescriptions', {}).get('typeIdentifier', '')


def _identifier(node):
    if _kind(node) == 'Identifier':
        return node.get('referencedDeclaration')


def _expression(node):
    return node.get('expression') or {}


class _OpIndex:
    def __init__(self, index, ctx, path):
        self.index, self.ctx, self.path = index, ctx, path
        self.raw, self.nodes = ctx['raw'], ctx['nodes']
        self.source = index['source']
        self.bridge = SimpleNamespace(index=index, view=SimpleNamespace(raw=self.raw))
        self.roles, self.kinds = defaultdict(set), defaultdict(set)
        self.writes = defaultdict(set)
        self.calls_from, self.calls_to = defaultdict(list), defaultdict(list)
        self.abi, self.params, self.abi_params = set(), set(), set()
        self.alias, self.local_value = {}, {}
        self.conditions, self.direct_guards = {}, {}
        self.prefix_guards = defaultdict(list)
        self.auth_guards = set()
        self.owners = {i:function_owner_id(n,self.nodes) for i,n in self.nodes.items()}

    def note(self, ident, role, description):
        if ident in self.nodes and self.owners[ident] is not None:
            self.roles[ident].add(role)
            self.kinds[ident].add(description)

    def parent(self, ident):
        return self.nodes.get(ident, {}).get('parent_id')

    def state_roots(self, node):
        if not node:
            return set()
        if _kind(node) == 'TupleExpression':
            return set().union(*(self.state_roots(n) for n in node.get('components', [])))
        while _kind(node) in ('IndexAccess', 'IndexRangeAccess', 'MemberAccess'):
            node = node.get('baseExpression') or _expression(node)
        ref = _identifier(node)
        if self.raw.get(ref, {}).get('stateVariable'):
            return {ref}
        return self.alias.get(ref, set())

    def is_external(self, node):
        callee = _expression(node)
        if _kind(callee) == 'FunctionCallOptions':
            callee = _expression(callee)
        # Solidity <0.7 represents a genuine .value()/gas() configuration as an inner call.
        while _kind(callee) == 'FunctionCall':
            option = _expression(callee)
            if (_kind(option) != 'MemberAccess' or not _type(option).startswith(('t_function_setvalue_', 't_function_setgas_'))):
                break
            callee = _expression(option)
        return _type(callee).startswith('t_function_external_')

    def prepare(self):
        rebinding = set()
        for n in self.raw.values():
            k = _kind(n)
            if k == 'FunctionDefinition' and n.get('body'):
                self.params.update(p['id'] for p in n['parameters']['parameters'])
                if (n.get('visibility') in ('public', 'external') and n.get('kind', 'function') in ('function', 'fallback', 'receive')
                        and not n.get('isConstructor')):
                    self.abi.add(n['id'])
                    self.abi_params.update(p['id'] for p in n['parameters']['parameters'])
            if k == 'Assignment':
                left = n.get('leftHandSide') or {}
                if _kind(left) == 'TupleExpression':
                    rebinding.update(_identifier(c) for c in left.get('components', []) if c)
                else:
                    rebinding.add(_identifier(left))
            elif k == 'UnaryOperation' and n.get('operator') in ('++','--','delete'):
                rebinding.add(_identifier(n.get('subExpression')))
        for i in sorted(self.nodes, key=lambda key:self.nodes[key]['start']):
            n = self.raw[i]
            if _kind(n) != 'VariableDeclarationStatement':
                continue
            ds, value = n.get('declarations', []), n.get('initialValue')
            if len(ds) != 1 or not ds[0] or not value or ds[0]['id'] in rebinding:
                continue
            decl = ds[0]
            if decl.get('storageLocation') == 'storage':
                roots = self.state_roots(value)
                if roots:
                    self.alias[decl['id']] = roots
            else:
                self.local_value[decl['id']] = value
        for i, n in self.raw.items():
            if i not in self.nodes:
                continue
            owner, k = self.owners[i], _kind(n)
            if owner is None:
                continue
            if k == 'FunctionCall' and n.get('kind', 'functionCall') == 'functionCall':
                callee = _expression(n)
                target = self.raw.get(_identifier(callee), {})
                if (_kind(target) == 'FunctionDefinition' and target.get('body') and not target.get('virtual')
                        and _type(callee).startswith('t_function_internal_')):
                    self.add_call(owner, target['id'], i, 'internal')
            elif k == 'ModifierInvocation':
                ref = (n.get('modifierName') or {}).get('referencedDeclaration')
                target = self.raw.get(ref, {})
                if _kind(target) == 'ModifierDefinition' and target.get('body') and not target.get('virtual'):
                    self.add_call(owner, ref, i, 'modifier')
            if k in LOOPS | {'IfStatement','Conditional'} and n.get('condition'):
                self.conditions[i] = n['condition']['id']
                if k in LOOPS:
                    self.note(self.conditions[i], 'loop_guard', 'loop_condition')
            if k in ('IfStatement', 'ExpressionStatement'):
                cond = _condition(n)
                if cond:
                    gate = _expression(n) if k == 'ExpressionStatement' else cond
                    self.direct_guards[i] = gate['id']
                    auth = _guard(n, self.raw)
                    if auth and (auth.kind == 'state' or auth.kind == 'signature' and self.raw.get(auth.subject[0], {}).get('stateVariable')):
                        self.auth_guards.add(gate['id'])
                    if k == 'IfStatement':
                        self.note(gate['id'], 'loop_guard', 'explicit_rejection_condition')
        for caller, edges in self.calls_from.items():
            for target, _, mode in edges:
                if mode != 'modifier':
                    continue
                body = self.raw[target]['body'].get('statements', [])
                placeholders = [s for s in body if _kind(s)=='PlaceholderStatement']
                if len(placeholders) == 1:
                    for s in body:
                        if s is placeholders[0]:
                            break
                        if s['id'] in self.direct_guards:
                            self.prefix_guards[caller].append(self.direct_guards[s['id']])

    def add_call(self, owner, target, site, mode):
        self.calls_from[owner].append((target, site, mode))
        self.calls_to[target].append((owner, site, mode))

    def references(self, node, resolve_locals=True):
        if not node:
            return set()
        result = set()
        pending = [node]
        seen = set()
        while pending:
            obj = pending.pop()
            ident = obj.get('id')
            if ident is None or ident in seen:
                continue
            seen.add(ident)
            ref = _identifier(obj)
            if ref is not None:
                result.add(ref)
                result.update(self.alias.get(ref, ()))
                if resolve_locals and ref in self.local_value:
                    pending.append(self.local_value[ref])
            pending.extend(_children(obj))
        return result

    def numeric_sink(self, n):
        i=n['id']
        while i in self.nodes:
            pid=self.parent(i); parent=self.raw.get(pid,{})
            k=_kind(parent)
            if k in ('BinaryOperation','UnaryOperation','TupleExpression','Conditional'):
                i=pid
                continue
            if k=='Assignment':
                return parent.get('rightHandSide',{}).get('id')==i and bool(self.state_roots(parent['leftHandSide']))
            if k=='Return':
                return True
            if k=='FunctionCall':
                call=native_call(self.bridge,parent) or {}
                return (call.get('value') or {}).get('id')==i
            return False
        return False

    def inspect(self, n):
        i, k, op = n['id'], _kind(n), n.get('operator', '')
        roots=set()
        if k=='Assignment':
            roots=self.state_roots(n.get('leftHandSide'))
        elif k=='UnaryOperation' and op in ('++','--','delete'):
            roots=self.state_roots(n.get('subExpression'))
        if k=='FunctionCall' and n.get('kind','functionCall')=='functionCall':
            callee=_expression(n)
            if _type(callee).startswith(('t_function_arraypush_', 't_function_arraypop_')):
                roots=self.state_roots(_expression(callee))
            native=native_call(self.bridge,n) or {}
            method=native.get('role')
            if method in ('call','callcode','delegatecall','staticcall','send','transfer') or self.is_external(n):
                self.note(i,'external_call',method or 'typed_external_call')
            if method in ('require','assert','revert','blockhash'):
                self.note(i,'loop_guard',method)
        if roots:
            self.note(i,'state_write','storage_mutation')
            self.writes[i].update(roots)
        if k in ('RevertStatement', 'Throw'):
            self.note(i,'loop_guard','explicit_revert')
        env=magic(self.bridge,n) if k in ('Identifier','MemberAccess') else None
        if env in ENVIRONMENT:
            self.note(i,'loop_guard',env)
        if k in ('BinaryOperation','UnaryOperation','Assignment'):
            arithmetic = op[:-1] if k=='Assignment' and op.endswith('=') else op
            if arithmetic in MATH and not n.get('function') and _type(n).startswith(('t_uint','t_int','t_fixed','t_ufixed')):
                refs=self.references(n)
                if self.abi_params.intersection(refs) or any(self.raw.get(r,{}).get('stateVariable') for r in refs) or self.numeric_sink(n):
                    self.note(i,'asset_arith','typed_numeric_'+arithmetic)

    def guard_ids(self, ident, owner):
        result=set(self.prefix_guards[owner])
        child=ident
        while child in self.nodes and child!=owner:
            pid=self.parent(child); parent=self.raw.get(pid,{})
            if pid in self.conditions and self.conditions[pid]!=child:
                # The first do/while iteration and the for initializer occur before the first loop test.
                if _kind(parent)!='DoWhileStatement' and (parent.get('initializationExpression') or {}).get('id')!=child:
                    result.add(self.conditions[pid])
            if _kind(parent) in ('Block','UncheckedBlock'):
                for stmt in parent.get('statements',[]):
                    if stmt['id']==child:
                        break
                    if stmt['id'] in self.direct_guards:
                        result.add(self.direct_guards[stmt['id']])
            child=pid
        return sorted(result-{ident})

    def read_state_ids(self, node):
        kind = _kind(node)
        if kind == 'Assignment' and node.get('operator') == '=':
            refs = self.references(node.get('rightHandSide'))
            pending = [node.get('leftHandSide') or {}]
            while pending:
                left = pending.pop()
                if _kind(left) in ('IndexAccess', 'IndexRangeAccess'):
                    for key in ('indexExpression', 'startExpression', 'endExpression'):
                        refs.update(self.references(left.get(key)))
                    pending.append(left.get('baseExpression') or {})
                elif _kind(left) == 'MemberAccess':
                    pending.append(_expression(left))
                elif _kind(left) == 'TupleExpression':
                    pending.extend(x for x in left.get('components', []) if x)
        elif kind == 'UnaryOperation' and node.get('operator') == 'delete':
            return self.read_state_ids(dict(node, nodeType='Assignment', operator='=',
                                           leftHandSide=node.get('subExpression'), rightHandSide={}))
        else:
            refs = self.references(node)
        return sorted(ref for ref in refs if self.raw.get(ref, {}).get('stateVariable'))

    def call_receipts(self, owner):
        edges = {(owner, target, site, mode) for target, site, mode in self.calls_from[owner]}
        edges.update((caller, owner, site, mode) for caller, site, mode in self.calls_to[owner])
        return [dict(ast_id=site, line=self.nodes[site]['lines'][0], kind=mode,
                     caller_ast_id=caller, caller_function=self.display_name(self.raw[caller]),
                     callee_ast_id=target, callee_function=self.display_name(self.raw[target]))
                for caller, target, site, mode in sorted(edges, key=lambda e: (self.nodes[e[2]]['start'], e))]

    @staticmethod
    def display_name(fn):
        return (fn.get('name') or ('constructor' if fn.get('isConstructor') else fn.get('kind'))
                or ('fallback' if fn.get('visibility') in ('external','public') else ''))

    def user_fields(self, ident, owner, guards):
        node, fn = self.raw[ident], self.raw[owner]
        reads = self.read_state_ids(node)
        writes = sorted(self.writes[ident])
        observed = sorted(g for g in guards if g in self.auth_guards)
        return dict(ast_node_id=ident, function=self.display_name(fn), visibility=fn.get('visibility'),
                    reads_state_vars=sorted({self.raw[x]['name'] for x in reads}),
                    writes_state_vars=sorted({self.raw[x]['name'] for x in writes}), read_state_ast_ids=reads,
                    has_caller_auth_guard=bool(observed), caller_auth_guard_ast_ids=observed,
                    auth_guard_scope='local prior rejecting guard and resolved modifier prefixes; dynamic guards and callers outside this function are unproved',
                    enclosing_guard_lines=sorted({self.nodes[g]['lines'][0] for g in guards}),
                    call_sites=self.call_receipts(owner))

    def row(self, ident):
        n,node=self.raw[ident],self.nodes[ident]
        owner=self.owners[ident]; fn=self.raw[owner]
        c=self.parent(owner)
        while c in self.raw and _kind(self.raw[c])!='ContractDefinition':
            c=self.parent(c)
        cname=self.raw.get(c,{}).get('name','')
        fname=fn.get('name') or fn.get('kind') or ('fallback' if fn.get('visibility') in ('external','public') else '')
        st,end=node['start'],node['end']; quote=self.source[st:end]
        roles=[r for r in ROLE_ORDER if r in self.roles[ident]]
        refs=self.references(n)
        state_ids=sorted(r for r in refs if self.raw.get(r,{}).get('stateVariable'))
        ins=self.calls_to[owner]; outs=self.calls_from[owner]
        guards=self.guard_ids(ident,owner)
        return dict(op_id=digest([self.path,self.ctx['snapshot_id'],self.ctx['compilation_id'],ident]),op_kind=roles[0],
            role_flags=roles,op_subtypes=sorted(self.kinds[ident]),ast_kind=node['kind'],ast_id=ident,
            snapshot_id=self.ctx['snapshot_id'],compilation_id=self.ctx['compilation_id'],file=self.path,
            start=st,end=end,byte_start=int(node['src'].split(':')[0]),byte_length=int(node['src'].split(':')[1]),
            start_column=st-self.source.rfind('\n',0,st),end_column_exclusive=end-self.source.rfind('\n',0,end),
            start_line=node['lines'][0],end_line=node['lines'][-1],line=node['lines'][0],lines=node['lines'],
            op_interval=[st,end],quote=quote,excerpt=quote[:240],concrete=True,
            function_ast_id=owner,function_name=fname,contract_ast_id=c,contract_name=cname,
            entry_ast_ids=sorted(({owner} if owner in self.abi else set())|{cid for cid,_,_ in ins if cid in self.abi}),
            enclosing_guard_ast_ids=guards,one_hop_callees=sorted({other for other,_,m in outs if m=='internal'}),
            one_hop_callers=sorted({other for other,_,m in ins if m=='internal'}),
            modifier_ast_ids=sorted({other for other,_,m in outs if m=='modifier'}),
            incoming_call_sites=[dict(function_ast_id=f,ast_id=site,kind=mode) for f,site,mode in sorted(ins)],
            outgoing_call_sites=[dict(function_ast_id=f,ast_id=site,kind=mode) for f,site,mode in sorted(outs)],
            referenced_state_ast_ids=state_ids,written_state_ast_ids=sorted(self.writes[ident]),input_ast_ids=sorted(refs & self.params),abi_input_ast_ids=sorted(refs & self.abi_params),
            **self.user_fields(ident,owner,guards))

    def build(self):
        self.prepare()
        for ident,n in self.raw.items():
            if self.owners.get(ident) is not None:
                self.inspect(n)
        return [self.row(i) for i in sorted(self.roles,key=lambda k:(self.nodes[k]['start'],self.nodes[k]['end'],k))]


def build_universal_op_index(index,ctx,path):
    """Return role-bearing executable AST points, fully bound to one saved source and compiler."""
    if not isinstance(path,str) or not path:
        raise ValueError('Expected a source path')
    verified=verified_ast_context(index)
    if ctx != verified:
        raise ValueError('Operation index context differs from its source or compiler')
    if _kind(verified['root'])!='SourceUnit':
        return []  # Legacy AST shape is explicitly unsupported.
    return _OpIndex(index,verified,path).build()
