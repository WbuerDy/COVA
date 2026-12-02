"""Optional source-bound review of the principal checked for an account-scoped state effect."""
from collections import defaultdict
from dataclasses import dataclass

from contract_evidence.source.alignment_scopes import verified_ast_context
from contract_evidence.source.evidence_slices import _builtin
from contract_evidence.source.source_index import _ast_walk
from .account_operations import _ordered_arguments, _token_types, _transfer
from .static_authority_review import _Authority, _runtime
from .universal_op_index import _expression, _identifier, _kind, _type


def _params(fn):
    return (fn.get('parameters') or {}).get('parameters', [])


def _address(node):
    return _type(node).startswith(('t_address', 't_contract'))


def compiler_builtin(call, names, raw):
    """Recognize a compiler builtin, including older positive references outside the unit."""
    if _builtin(call,names):
        return True
    callee=_expression(call)
    name=callee.get('name')
    ref=callee.get('referencedDeclaration')
    return (_kind(call)=='FunctionCall' and _kind(callee)=='Identifier' and name in names
            and type(ref) is int and ref not in raw
            and _type(callee).startswith('t_function_'+name+'_pure$'))


@dataclass(frozen=True)
class _Effect:
    # An absent principal denotes the shared contract/configuration, not its recipient.
    principal: dict | None
    relation: str
    location: dict
    consumer: dict | None = None


class _Path:
    """Conjunctive evidence along the accepting branch. Unknown policy prevents admission."""
    def __init__(self):
        self.global_guard = False
        self.unknown = False
        self.subjects = []
        self.equal = defaultdict(set)

    def equivalent(self, a, b):
        todo, seen = [a], set()
        while todo:
            item = todo.pop()
            if item == b:
                return True
            if item not in seen:
                seen.add(item)
                todo.extend(self.equal[item] - seen)
        return False


class _Principals(_Authority):
    def __init__(self, index, ctx, path):
        super().__init__(index, ctx, path, None)
        self.reassigned = set()
        for node in self.raw.values():
            if _kind(node) == 'Assignment':
                left = node['leftHandSide']
            elif _kind(node) == 'UnaryOperation' and node.get('operator') in ('--','++','delete'):
                left = node['subExpression']
            else:
                continue
            values = left.get('components', []) if _kind(left) == 'TupleExpression' else [left]
            self.reassigned.update(_identifier(v) for v in values if v)
        self.privileged = self.privilege_consumers()
        self.tokens = _token_types(self.raw)
        self.supply_types = self.supply_interfaces()

    def supply_interfaces(self):
        read_methods = defaultdict(set)
        for fn in self.raw.values():
            if (_kind(fn)!='FunctionDefinition' or fn.get('visibility') not in ('external','public')
                    or fn.get('stateMutability') not in ('view','pure')
                    or [_type(p) for p in (fn.get('returnParameters') or {}).get('parameters',[])]!=['t_uint256']):
                continue
            signature=(fn.get('name'),fn.get('functionSelector'),tuple(_type(p) for p in _params(fn)))
            if signature in {('totalSupply','18160ddd',()),('balanceOf','70a08231',('t_address',))}:
                read_methods[fn['scope']].add(fn['name'])
        return {n['id'] for n in self.raw.values() if _kind(n)=='ContractDefinition'
                and set().union(*(read_methods[i] for i in n.get('linearizedBaseContracts',[])))=={'totalSupply','balanceOf'}}

    def privilege_consumers(self):
        """A privilege declaration must gate a second ABI entry's concrete state update."""
        found = {}
        for slot, checks in self.consumed.items():
            for cond in checks:
                if self.view.owners.get(cond['id']) not in self.view.abi:
                    continue
                stmt = self.raw.get(self.view.parent(cond['id']), {})
                if _kind(stmt) == 'FunctionCall':
                    stmt = self.raw.get(self.view.parent(stmt['id']), {})
                siblings = self.raw.get(self.view.parent(stmt['id']), {}).get('statements', [])
                for guard, following in zip(siblings, siblings[1:]):
                    operation = _expression(following)
                    lhs = operation.get('leftHandSide') or {}
                    if (guard['id'] == stmt['id'] and _kind(operation) == 'Assignment'
                            and self.view.state_roots(lhs)):
                        found[slot] = cond
        return found

    def condition(self, stmt):
        expr=_expression(stmt)
        if compiler_builtin(expr,{'require','assert'},self.raw) and expr.get('arguments'):
            return expr['arguments'][0]
        if _kind(stmt)=='IfStatement' and not stmt.get('falseBody'):
            branch=stmt['trueBody']
            body=branch.get('statements',[branch])
            if len(body)==1 and (_kind(body[0])=='RevertStatement' or compiler_builtin(_expression(body[0]),{'revert'},self.raw)):
                return stmt['condition']

    def event_call(self, call):
        callee=_expression(call)
        target=self.raw.get(callee.get('referencedDeclaration'),{})
        if not (_kind(call)=='FunctionCall' and _kind(target)=='EventDefinition'
                and _type(callee).startswith('t_function_event_')):
            return False
        return not any(n.get('function') or _kind(n) in ('Assignment','NewExpression')
                       or n.get('operator') in ('++','--','delete')
                       or _kind(n)=='FunctionCall' and n.get('kind')!='typeConversion'
                       for arg in call.get('arguments',[]) for n,_ in _ast_walk(arg))

    def address_format_check(self, expr, positive, env):
        if _kind(expr)!='BinaryOperation' or expr.get('operator')!=('!=' if positive else '=='):
            return False
        left,right=expr['leftExpression'],expr['rightExpression']
        for account,zero in ((left,right),(right,left)):
            args=zero.get('arguments') or []
            if (self.identity(account,env) and _address(zero) and zero.get('kind')=='typeConversion'
                    and len(args)==1 and _type(args[0])=='t_rational_0_by_1'):
                return True
        return False

    def actor_free_scalar(self, expr, env):
        """A typed scalar predicate without an account, mapping lookup, or function dispatch."""
        if expr.get('function'):
            return False
        k = _kind(expr)
        if k == 'Literal':
            return expr.get('kind') in ('number','bool')
        if k == 'Identifier':
            ref = _identifier(expr)
            if not _type(expr).startswith(('t_uint','t_int','t_bool')):
                return False
            if ref in self.view.local_value:
                return self.actor_free_scalar(self.view.local_value[ref],env)
            return (env.get(ref)==('scalar',) and ref not in self.reassigned
                    or self.raw.get(ref,{}).get('stateVariable', False))
        if k=='FunctionCall' and expr.get('kind')=='typeConversion' and _type(expr).startswith(('t_uint','t_int')):
            args=expr.get('arguments',[])
            return len(args)==1 and self.actor_free_scalar(args[0],env)
        if k == 'UnaryOperation' and expr.get('operator') in ('!','-','~'):
            return self.actor_free_scalar(expr['subExpression'],env)
        if k == 'BinaryOperation' and expr.get('operator') in ('==','!=','<','<=','>','>=','&&','||','+','-','*','/','%','&','|','^','<<','>>'):
            return all(self.actor_free_scalar(expr[key],env) for key in ('leftExpression','rightExpression'))
        return False

    def identity(self, expr, env):
        if not _address(expr):
            return None
        if self.actor(expr) == 'msg.sender':
            return ('caller',)
        if compiler_builtin(expr,{'ecrecover'},self.raw) and len(expr.get('arguments', ())) == 4:
            return ('signature', expr['id'])
        if _kind(expr) == 'FunctionCall' and expr.get('kind') == 'typeConversion':
            args = expr.get('arguments', [])
            return self.identity(args[0], env) if len(args) == 1 and _address(args[0]) else None
        ref = _identifier(expr)
        if self.raw.get(ref, {}).get('stateVariable'):
            return ('state',ref)
        if ref is None or ref in self.reassigned:
            return None
        if ref in env:
            return env[ref]
        if ref in self.view.local_value:
            return self.identity(self.view.local_value[ref], env)
        return None

    def argument(self, arg, env):
        if _address(arg):
            return self.identity(arg,env)
        if self.actor_free_scalar(arg,env):
            return ('scalar',)
        return None

    def classify(self, expr, positive, env, evidence):
        kind, op = _kind(expr), expr.get('operator')
        if self.actor_free_scalar(expr,env) or self.address_format_check(expr,positive,env):
            return
        if expr.get('function'):
            evidence.unknown = True
            return
        if kind == 'UnaryOperation' and op == '!':
            self.classify(expr['subExpression'],not positive,env,evidence)
            return
        if kind == 'BinaryOperation' and op == ('&&' if positive else '||'):
            self.classify(expr['leftExpression'],positive,env,evidence)
            self.classify(expr['rightExpression'],positive,env,evidence)
            return
        if kind == 'BinaryOperation' and op == ('==' if positive else '!='):
            a,b=(self.identity(expr[k],env) for k in ('leftExpression','rightExpression'))
            if a and b:
                for actor,subject in ((a,b),(b,a)):
                    if actor[0] in ('caller','signature') and subject[0] == 'state':
                        evidence.global_guard = True
                        return
                    if actor[0] in ('caller','signature') and subject[0] == 'input':
                        evidence.subjects.append((subject,expr))
                        return
                if a[0]==b[0]=='input':
                    evidence.equal[a].add(b)
                    evidence.equal[b].add(a)
                    return
        if kind == 'IndexAccess' and _type(expr) == 't_bool' and positive:
            base = expr['baseExpression']
            if (self.identity(expr['indexExpression'],env)==('caller',) and
                    self.raw.get(_identifier(base),{}).get('stateVariable')):
                evidence.global_guard = True
                return
            if (_kind(base)=='IndexAccess' and self.raw.get(_identifier(base['baseExpression']),{}).get('stateVariable')):
                keys=[self.identity(x['indexExpression'],env) for x in (base,expr)]
                if ('caller',) in keys:
                    for subject in keys:
                        if subject and subject[0]=='input':
                            evidence.subjects.append((subject,expr))
                            return
        # A single unresolved acceptance condition can carry an entire authorization policy.
        # In particular an opaque signature verifier or an alternative branch never proves absence.
        evidence.unknown = True

    def scope(self, fn, operation, env, proof):
        body = fn['body']
        hidden_call=any(n.get('id')!=operation['id'] and _kind(n)=='FunctionCall'
                        and n.get('kind','functionCall')=='functionCall' and not compiler_builtin(n,{'ecrecover'},self.raw)
                        for n,_ in _ast_walk(operation))
        if hidden_call or any(_kind(n)=='InlineAssembly' for n,_ in _ast_walk(body)):
            proof.unknown=True

        def inspect(stmt, local_env):
            cond = self.condition(stmt)
            if cond:
                self.classify(cond,_kind(stmt)!='IfStatement',local_env,proof)
                return
            # An earlier account debit can be the entitlement for a subsequent payout.
            # Scanning a straight-line prefix is insufficient to prove those effects unrelated.
            for n,_ in _ast_walk(stmt):
                lhs=n.get('leftHandSide') if _kind(n)=='Assignment' else n.get('subExpression') if n.get('operator') in ('--','++','delete') else None
                if lhs and self.view.state_roots(lhs):
                    proof.unknown=True
            # A checked internal call, an external invocation or branching flow may revert.
            # A discarded builtin recovery yields an address but performs no identity check.
            for n,_ in _ast_walk(stmt):
                if _kind(n) in ('Return','RevertStatement','IfStatement','TryStatement','ForStatement',
                                'WhileStatement','DoWhileStatement','InlineAssembly','Throw'):
                    proof.unknown=True
                if (_kind(n)=='FunctionCall' and n.get('kind','functionCall')=='functionCall'
                        and not compiler_builtin(n,{'ecrecover'},self.raw) and not self.event_call(n)):
                    proof.unknown=True

        for invocation in fn.get('modifiers', []):
            modifier=self.raw.get((invocation.get('modifierName') or {}).get('referencedDeclaration'),{})
            stmts=(modifier.get('body') or {}).get('statements',[])
            if (not stmts or modifier.get('virtual') or _kind(stmts[-1])!='PlaceholderStatement'
                    or any(_kind(s)=='PlaceholderStatement' for s in stmts[:-1])):
                proof.unknown=True
                continue
            formals=_params(modifier)
            args=invocation.get('arguments') or []
            if len(args)!=len(formals):
                proof.unknown=True
                continue
            forwarded={p['id']:self.argument(a,env) for p,a in zip(formals,args)}
            for stmt in stmts[:-1]:
                inspect(stmt,forwarded)

        current=operation
        while current['id'] != fn['id']:
            parent=self.raw.get(self.view.parent(current['id']),{})
            kind=_kind(parent)
            if not parent:
                proof.unknown=True
                return
            if kind in ('Block','UncheckedBlock'):
                after=False
                for stmt in parent['statements']:
                    if stmt['id']==current['id']:
                        after=True
                    elif not after:
                        inspect(stmt,env)
                    else:
                        cond=self.condition(stmt)
                        if cond and (self.actor_free_scalar(cond,env)
                                     or self.address_format_check(cond,_kind(stmt)!='IfStatement',env)):
                            continue
                        if any(_kind(n) in ('RevertStatement','TryStatement','InlineAssembly')
                               or _kind(n)=='FunctionCall' and n.get('kind','functionCall')=='functionCall'
                               and not self.event_call(n) and not compiler_builtin(n,{'ecrecover'},self.raw)
                               for n,_ in _ast_walk(stmt)):
                            # An opaque postcondition can roll back this operation.
                            proof.unknown=True
            elif kind=='IfStatement':
                if current['id']==parent['condition']['id']:
                    proof.unknown=True
                else:
                    self.classify(parent['condition'],current['id']==parent['trueBody']['id'],env,proof)
            elif kind not in ('FunctionDefinition','ExpressionStatement'):
                proof.unknown=True
            current=parent

    def account_effect(self, op, entry, owner, env):
        if _kind(op)=='FunctionCall':
            return self.asset_effect(op,env)
        if _kind(op)=='Assignment':
            lhs=op['leftHandSide']
        elif _kind(op)=='UnaryOperation' and op.get('operator') in ('--','delete'):
            lhs=op['subExpression']
        else:
            return None
        slot=_identifier(lhs)
        if self.raw.get(slot,{}).get('stateVariable') and op['operator']=='=':
            consumer=self.privileged.get(slot)
            rhs=op['rightHandSide']
            if consumer and self.identity(rhs,env) and self.view.owners[consumer['id']]!=entry['id']:
                return _Effect(None,'authority_storage',lhs,consumer)
            dependency=self.input_setter(op,entry,owner)
            if dependency:
                _,_,consuming,_=dependency
                return _Effect(None,'configuration_storage',lhs,consuming)
        if _kind(lhs)!='IndexAccess' or not _address(lhs['indexExpression']):
            return None
        slot=_identifier(lhs['baseExpression'])
        if not self.raw.get(slot,{}).get('stateVariable'):
            return None
        key=lhs['indexExpression']
        consumer=self.privileged.get(slot)
        if _type(lhs)=='t_bool' and consumer and self.view.owners[consumer['id']]!=entry['id']:
            return _Effect(key,'affected_principal',key,consumer)
        if _type(lhs).startswith('t_uint') and op['operator'] in ('-=','--','delete'):
            rhs=op.get('rightHandSide') or {}
            if _kind(rhs)=='Literal' and rhs.get('typeDescriptions',{}).get('typeIdentifier')=='t_rational_0_by_1':
                return None
            return _Effect(key,'affected_principal',key)
        return None

    def asset_effect(self, call, env):
        callee=_expression(call)
        if _kind(callee)!='MemberAccess':
            return None
        delegated=_transfer(call,self.raw,self.tokens)
        if delegated:
            source,destination=delegated
            if self.identity(source,env)==self.identity(destination,env):
                return None
            return _Effect(source,'affected_principal',source)
        # transfer(address,uint256) spends the contract's own token balance. The
        # destination never acts as evidence that the caller owns the source balance.
        decl=self.raw.get(callee.get('referencedDeclaration'),{})
        receiver=_expression(callee)
        token=self.raw.get(_identifier(receiver),{})
        if (token.get('stateVariable') and (token.get('typeName') or {}).get('referencedDeclaration') in self.supply_types
                and self.view.is_external(call) and decl.get('stateMutability') in ('nonpayable','payable')):
            args=_ordered_arguments(call,_params(decl))
            signature=(decl.get('name'),decl.get('functionSelector'),tuple(_type(p) for p in _params(decl)))
            if args and _identifier(args[-1]) in self.view.params and _identifier(args[-1]) not in self.reassigned:
                if signature==('mint','40c10f19',('t_address','t_uint256')) and len(args)==2:
                    return _Effect(None,'token_supply_change',receiver)
                if signature==('burn','42966c68',('t_uint256',)) and len(args)==1:
                    return _Effect(None,'token_supply_change',receiver)
                if signature==('burnFrom','79cc6790',('t_address','t_uint256')) and len(args)==2:
                    return _Effect(args[0],'affected_principal',args[0])
        if (decl.get('functionSelector')!='a9059cbb' or decl.get('scope') not in self.tokens[0]
                or not self.view.is_external(call) or not self.view.state_roots(receiver)):
            return None
        args=_ordered_arguments(call,_params(decl))
        if len(args)==2 and self.identity(args[0],env) and self.identity(args[0],env)[0] in ('caller','input'):
            # A fixed credit, a local entitlement or a balance-derived amount needs a separate review.
            if _identifier(args[1]) in self.view.params and _identifier(args[1]) not in self.reassigned:
                return _Effect(None,'contract_asset_receiver',receiver)
        return None

    def inspect_entry(self, entry, owner, call, entry_env, env):
        for op in self.by_owner[owner['id']]:
            fact=self.account_effect(op,entry,owner,env)
            if not fact:
                continue
            target=self.identity(fact.principal,env) if fact.principal else None
            if fact.principal and (not target or target[0]!='input'):
                continue
            proof=_Path()
            self.scope(owner,op,env,proof)
            if call is not None:
                self.scope(entry,call,entry_env,proof)
            if proof.global_guard or (target and any(proof.equivalent(target,s) for s,_ in proof.subjects)):
                continue
            # A checked user may also have a legitimate entitlement to a shared asset.
            if not target and proof.subjects and fact.relation=='contract_asset_receiver':
                continue
            mismatch=bool(proof.subjects)
            if proof.unknown:
                rule='unresolved_authority_effect'
                strength=.4
            else:
                rule='subject_mismatch' if mismatch else 'missing_auth'
                strength=.88 if mismatch else .82
            if proof.unknown:
                why='The compiler binds this account or shared-state effect to the entry. Its authorization scope is unresolved, so the operation is provided only as a review location.'
            elif mismatch and not target:
                shared=('changes token supply' if fact.relation=='token_supply_change'
                        else 'changes shared configuration consumed by another entry')
                why='A dominating check binds the caller to an entry-supplied account. The operation '+shared+' and the inspected path has no recognized global privilege check.'
            elif mismatch:
                why='A dominating check binds a different entry address from the account affected by this operation.'
            elif target:
                why='The entry supplies the affected account. The inspected path has no recognized principal check.'
            else:
                effect={'token_supply_change':'changes token supply','contract_asset_receiver':'transfers a contract asset'}.get(
                    fact.relation,'changes shared configuration')
                why='The entry '+effect+' without a recognized principal check on the inspected path.'
            why+=' Review the intended authority for this operation.'
            linked=[(fact.relation,fact.location)]
            if mismatch:
                linked.append(('checked_principal',proof.subjects[0][1]))
            if call:
                linked.append(('abi_to_helper_call',call))
            if fact.consumer:
                linked.append(('authority_consumer',fact.consumer))
            if target:
                linked.append(('entry_principal',self.raw[target[1]]))
            else:
                linked.append(('abi_entry_declaration',entry))
            related=[self.point(node['id'],role) for role,node in linked[:4]]
            yield dict(self.point(op['id']),family='access_control',category='access_control',rule=rule,
                       stage_source='structure',strength=strength,score=strength,rank=2 if proof.unknown else 0 if mismatch else 1,
                       admission_eligible=not proof.unknown,location_only=proof.unknown,
                       rationale=why,mechanism=why,guard_status=rule,related=related,related_evidence=related,
                       entry_ast_id=entry['id'],entry_line=self.nodes[entry['id']]['lines'][0],
                       guard_locations=[self.point(g['id'],'checked_principal') for _,g in proof.subjects[:2]],
                       guard_scope_incomplete=proof.unknown,guard_analysis_scope='entry, bound modifier prefixes and one internal call',
                       core_function_ast_id=owner['id'],evidence_role='review_hypothesis',
                       effect_scope='one_hop_helper' if call else 'direct_entry',static_vote=False,
                       evidence_strength='limited' if proof.unknown else 'strong',counterevidence=[])

    def sites(self):
        for fid in sorted(self.view.abi):
            entry=self.raw[fid]
            if not _runtime(entry):
                continue
            env={p['id']:('input',p['id']) if _address(p) else ('scalar',) for p in _params(entry)}
            yield from self.inspect_entry(entry,entry,None,env,env)
            for call,ref in self.calls[fid]:
                fn=self.raw.get(ref,{})
                if (not _runtime(fn) or fn.get('visibility') not in ('private','internal') or fn.get('virtual')
                        or fn.get('scope')!=entry.get('scope') or _kind(_expression(call))!='Identifier'):
                    continue
                params=_params(fn)
                args=_ordered_arguments(call,params)
                if len(params)==len(args):
                    forwarded={p['id']:self.argument(a,env) for p,a in zip(params,args)}
                    yield from self.inspect_entry(entry,fn,call,env,forwarded)


def general_authority_sites(index,ctx,path):
    """Return candidate evidence only for verified compact AST operations in the supplied source."""
    if not ctx:
        raise ValueError('Verified compiler context required')
    # The authority/consumption index crosses function boundaries. Partial trees
    # can lose an ancestor, guard or a separate consumer before a site is built.
    # Empty parameter lists legitimately have zero source width and no normalized node.
    for ident in ctx['raw'].keys()-ctx['nodes'].keys():
        node=ctx['raw'][ident]
        span=node.get('src','').split(':')
        if _kind(node)=='ParameterList' and node.get('parameters')==[] and len(span)==3 and span[1]=='0':
            continue
        if not path or verified_ast_context(index)!=ctx:
            raise ValueError('Incorrect source or compilation identity')
        return []
    view=_Principals(index,ctx,path)
    if _kind(ctx['root'])!='SourceUnit':
        return []
    return sorted(view.sites(),key=lambda row:(row['rank'],row['start'],row['entry_ast_id'],row['ast_id']))
