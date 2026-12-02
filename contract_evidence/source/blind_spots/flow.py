"""Bounded scalar provenance, kept separate from established graph edges.

Each token carries an AST use/definition trace. Unknown calls never return their
argument tokens. Overwrites kill old tokens; differing branch definitions carry explicit unknowns.
The caller has already verified complete, acyclic statement coverage.
"""
from ..source_index import _attrs, _node_kind
from ..semantic_dependencies import _children, _type
from .builtins import part, args, magic, native_call


def extend(tokens, raw):
    return {key: path + (raw['id'],) if path[-1] != raw['id'] else path for key,path in tokens.items()}


class Flow:
    def __init__(self, ctx, scope):
        self.ctx,self.scope=ctx,scope
        self.values,self.controls,self.guards,self.returned,self.calls={},{},[],set(),{}
        self.active=[]
        self.uncertainties=set()
        self.input_roots={}
        external=_attrs(scope['function']).get('visibility') in {'public','external'}
        env={p['id']:({('input',p['id']):(p['id'],)} if external else {}) for p in ctx.parameters(scope['function'])}
        self.statement(ctx.body(scope['function']),env)

    def expr(self,raw,env):
        if not isinstance(raw,dict) or not raw.get('id'): return {}
        kind,attrs=_node_kind(raw),_attrs(raw)
        tokens={}
        if kind=='Identifier':
            ref=self.ctx.reference(raw)
            tokens=env.get(ref,{})
            if ref is None and _type(raw) in {'bool','address','uint256','int256'} and not magic(self.ctx,raw):
                self.uncertainties.add('unresolved_identifier_provenance')
            if any(token[0]=='unknown_join' for token in tokens):
                self.uncertainties.add('unresolved_branch_join_provenance')
            if ref not in env and _type(raw)=='bool' and self.ctx.is_state(self.ctx.view.raw.get(ref,{})):
                tokens={('boolean_storage',ref):(raw['id'],)}
            if magic(self.ctx,raw)=='block.timestamp': tokens={('environment',raw['id']):(raw['id'],)}
        elif kind=='FunctionCall':
            role=native_call(self.ctx,raw)
            # Traverse arguments for their uses, but never identify argument/output ports.
            for child in _children(raw): self.expr(child,env)
            if role:
                self.calls[raw['id']]=role
                if role['role'] in {'call','callcode','delegatecall','staticcall','send'}:
                    tokens={('success',raw['id']):(raw['id'],)}
                elif role['role']=='blockhash': tokens={('environment',raw['id']):(raw['id'],)}
            elif attrs.get('kind')=='typeConversion' or attrs.get('type_conversion') is True:
                for child in args(raw): tokens.update(self.values.get(child.get('id'),{}))
            else:
                # Configuration returns a callable, never its value argument.
                tokens={}
        elif kind=='Assignment':
            lhs,rhs=part(raw,'leftHandSide'),part(raw,'rightHandSide',1)
            tokens=self.expr(rhs,env)
            if attrs.get('operator')!='=':
                tokens={**self.expr(lhs,env),**tokens}
                if attrs.get('operator') in {'+=','-=','*='}: tokens[('operation',raw['id'])]=(raw['id'],)
            tokens=extend(tokens,raw)
            if _node_kind(lhs)=='Identifier':
                ref=self.ctx.reference(lhs)
                if ref is not None: env[ref]=tokens
                else: self.uncertainties.add('unresolved_identifier_provenance')
        else:
            for child in _children(raw): tokens.update(self.expr(child,env))
            role=magic(self.ctx,raw)
            if role=='msg.value':
                root=self.input_roots.setdefault('msg.value',raw['id'])
                tokens={('input',root):(raw['id'],)}
            elif role=='msg.sender': tokens={('sender',raw['id']):(raw['id'],)}
            elif role in {'block.timestamp','block.number'}: tokens={('environment',raw['id']):(raw['id'],)}
            if kind=='BinaryOperation' and attrs.get('operator') in {'+','-','*'}:
                tokens[('operation',raw['id'])]=(raw['id'],)
            if kind=='UnaryOperation' and attrs.get('operator') in {'++','--','delete'}:
                operand=part(raw,'subExpression')
                if _node_kind(operand)=='Identifier':
                    ref=self.ctx.reference(operand)
                    if ref is not None: env.pop(ref,None)
        tokens=extend(tokens,raw)
        self.values[raw['id']]=tokens
        self.controls[raw['id']]=list(self.active)
        return tokens

    def guard(self,raw,kind,arm='true'):
        record=dict(ast_id=raw['id'],kind=kind,arm=arm,tokens=self.values.get(raw['id'],{}))
        self.guards.append(record)
        return record

    def statement(self,raw,env):
        if not isinstance(raw,dict): return True
        kind=_node_kind(raw)
        if kind in {'Block','UncheckedBlock'}:
            for child in raw.get('statements',_children(raw)):
                if not self.statement(child,env): return False
        elif kind=='VariableDeclarationStatement':
            decs=raw.get('declarations',[n for n in _children(raw) if _node_kind(n)=='VariableDeclaration'])
            initial=raw.get('initialValue',next((n for n in reversed(_children(raw)) if _node_kind(n)!='VariableDeclaration'),None))
            tokens=self.expr(initial,env)
            tokens=extend(tokens,raw) if tokens else {}
            if len(decs)==1 and decs[0]: env[decs[0]['id']]=tokens
            elif len(decs)==2:
                if decs[0]: env[decs[0]['id']]=tokens
                if decs[1]: env[decs[1]['id']]={}
            self.values[raw['id']]=tokens
        elif kind=='ExpressionStatement':
            expr=part(raw,'expression'); self.expr(expr,env)
            role=native_call(self.ctx,expr)
            if role and role['role'] in {'require','assert'} and args(expr):
                self.active.append(self.guard(args(expr)[0],role['role']))
            if role and role['role']=='revert':
                return False
        elif kind=='IfStatement':
            condition=part(raw,'condition'); self.expr(condition,env)
            before=list(self.active); branches=[]
            for arm,child in [('true',part(raw,'trueBody',1)),('false',raw.get('falseBody',(_children(raw)+[None]*3)[2]))]:
                branch=dict(env); self.active=before+[self.guard(condition,'if',arm)]
                alive=self.statement(child,branch)
                branches.append((branch,alive,list(self.active)))
            surviving=[(e,controls) for e,alive,controls in branches if alive]
            # A single surviving arm structurally controls the continuation.
            # With two live arms neither sibling's guards dominate the join.
            self.active=surviving[0][1] if len(surviving)==1 else before
            live=[e for e,_ in surviving]
            env.clear()
            if live:
                for ref in set().union(*(e.keys() for e in live)):
                    value=live[0].get(ref)
                    if value is not None and all(e.get(ref)==value for e in live):
                        env[ref]=value
                    else:
                        # Dropping a differing trace is not proof that its source
                        # cannot reach a later consumer. Refuse if it is used.
                        env[ref]={('unknown_join',raw['id']):(raw['id'],)}
            return bool(live)
        elif kind=='Return':
            expression=raw.get('expression',next(iter(_children(raw)),None))
            self.returned.update(k[1] for k in self.expr(expression,env) if k[0]=='success')
            return False
        elif kind=='EmitStatement':
            # Event arguments cannot be guard consumers or state outputs.
            for a in args(part(raw,'eventCall')): self.expr(a,env)
        elif kind=='Throw': return False
        return True

    def witness(self,kind,token,path):
        return dict(kind=kind,source_ast_id=path[0],ast_ids=list(path),
            node_ids=[self.ctx.node_id(self.ctx.view.raw[a]) for a in path if self.ctx.node_id(self.ctx.view.raw[a])],
            basis='source_bound_scalar_def_use')
