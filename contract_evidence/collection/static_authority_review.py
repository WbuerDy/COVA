"""Opt-in, source-bound access-control review questions and supplemental context citations."""
from collections import defaultdict

from contract_evidence.source.alignment_scopes import function_owner_id, verified_ast_context
from contract_evidence.source.blind_spots.builtins import magic
from .authorization_review import _guard
from .entry_review import _condition
from .native_review import concrete_operation
from .universal_op_index import _OpIndex, _expression, _identifier, _kind, _type


def _params(fn):
    return {p['id'] for p in (fn.get('parameters') or {}).get('parameters', [])}


def _runtime(fn):
    return (_kind(fn) == 'FunctionDefinition' and fn.get('body') is not None and not fn.get('isConstructor')
            and fn.get('kind', 'function') in ('function', 'fallback', 'receive')
            and fn.get('stateMutability') not in ('view', 'pure') and not fn.get('constant'))


class _Authority:
    def __init__(self, index, ctx, path, operations):
        verified = verified_ast_context(index)
        if not path or verified != ctx:
            raise ValueError('Incorrect source or compilation identity')
        self.raw, self.nodes = ctx['raw'], ctx['nodes']
        self.src, self.path, self.ctx = index['source'], path, ctx
        self.view = _OpIndex(index, ctx, path)
        self.view.prepare()
        self.consumed = defaultdict(list)
        for n in self.raw.values():
            if _kind(n) in ('ExpressionStatement','IfStatement'):
                guard = _guard(n, self.raw)
                if guard and guard.kind == 'state':
                    self.consumed[guard.subject].append(_condition(n))
        self.by_owner = defaultdict(list)
        self.calls = defaultdict(list)
        for i,n in self.raw.items():
            if i in self.nodes:
                owner=self.view.owners[i]
                self.by_owner[owner].append(n)
                callee=self.callee(n)
                if callee:
                    self.calls[owner].append((n,callee))
        self.numeric_reads = self.numeric_consumers()
        # A cache can limit the caller's I/O. Its tags, guards and owner claims never establish a fact.
        if operations is not None:
            for item in operations:
                point = self.point(item['ast_id'])
                if any(item.get(k) != point[k] for k in ('file','snapshot_id','compilation_id','start','end','quote','function_ast_id')):
                    raise ValueError('Cached operation does not bind to the primary file')

    def point(self, ident, role=None):
        node=self.nodes[ident]; owner=self.view.owners[ident]
        point=dict(ast_id=ident,file=self.path,snapshot_id=self.ctx['snapshot_id'],compilation_id=self.ctx['compilation_id'],
                   function_ast_id=owner,owner=owner,start=node['start'],end=node['end'],lines=node['lines'],
                   line=node['lines'][0],citation_lines=[node['lines'][0]],quote=self.src[node['start']:node['end']],
                   concrete=concrete_operation(self.raw[ident]))
        if role:
            point['role']=role
        return point

    def callee(self, n):
        if _kind(n)!='FunctionCall' or n.get('kind','functionCall')!='functionCall':
            return None
        callee=_expression(n); ref=callee.get('referencedDeclaration')
        if type(ref) is not int or ref<0 or not _type(callee).startswith('t_function_internal_'):
            return None
        if _kind(callee)=='Identifier':
            return ref
        target=self.raw.get(ref,{})
        scope=self.raw.get(target.get('scope'),{})
        if _kind(callee)=='MemberAccess' and (scope.get('contractKind')=='library' or 'attached_to' in _type(callee)):
            return ref

    def contextual(self):
        for i,n in self.raw.items():
            if i not in self.nodes:
                continue
            k=_kind(n);role=None;ref=None
            if k in ('ContractDefinition','InheritanceSpecifier') or k=='VariableDeclaration' and n.get('stateVariable'):
                role='state_or_contract_declaration'
            elif k in ('FunctionDefinition','ModifierDefinition'):
                body=n.get('body')
                role='empty_or_unimplemented_signature' if not (body or {}).get('statements') else 'declaration_signature'
            elif self.callee(n) is not None:
                ref=self.callee(n)
                role='internal_library_call' if _kind(_expression(n))=='MemberAccess' else 'direct_internal_call'
            elif k=='Assignment':
                lhs=n.get('leftHandSide',{})
                while _kind(lhs) in ('IndexAccess','MemberAccess'):
                    lhs=lhs.get('baseExpression') or _expression(lhs)
                ref=_identifier(lhs)
                if type(ref) is int and ref>=0 and ref not in self.raw:
                    role='assignment_with_external_declaration'
            if role:
                p=self.point(i,role)
                yield dict(p,context_kind=role,context_only=not p['concrete'],referenced_declaration=ref,
                           declaration_in_primary=ref in self.raw if ref is not None else None)

    def actor(self, obj):
        observed=magic(self.view.bridge,obj)
        if observed in ('msg.sender','tx.origin'):
            return observed
        target=self.raw.get(self.callee(obj),{})
        if target.get('virtual') or target.get('modifiers'):
            return None
        body=(target.get('body') or {}).get('statements',[])
        if len(body)==1 and _kind(body[0])=='Return':
            return magic(self.view.bridge,_expression(body[0]))

    def condition(self, node, positive):
        """Recognize a caller identity required on the relevant accepting branch."""
        if not node or node.get('function'):
            return None
        k=_kind(node);op=node.get('operator')
        if k=='UnaryOperation' and op=='!':
            return self.condition(node['subExpression'],not positive)
        if k=='BinaryOperation' and op==('&&' if positive else '||'):
            roles=[self.condition(node[side],positive) for side in ('leftExpression','rightExpression')]
            return 'msg.sender' if 'msg.sender' in roles else 'tx.origin' if 'tx.origin' in roles else None
        if k=='IndexAccess' and _type(node)=='t_bool' and positive and self.view.state_roots(node['baseExpression']):
            return self.actor(node['indexExpression'])
        if k=='BinaryOperation' and op==('==' if positive else '!='):
            a,b=node['leftExpression'],node['rightExpression']
            for who,stored in ((a,b),(b,a)):
                if _type(stored).startswith(('t_address','t_contract')) and self.view.state_roots(stored):
                    return self.actor(who)
        return None

    def guard_scope(self, fn, operation):
        checks=[];unknown=False
        def inspect(stmt):
            nonlocal unknown
            cond=_condition(stmt)
            if cond:
                recognized=self.condition(cond,_kind(stmt)!='IfStatement')
                if recognized:
                    checks.append((recognized,cond))
                elif self.opaque_guard(cond):
                    unknown=True
            elif _kind(stmt)=='ExpressionStatement' and _kind(_expression(stmt))=='FunctionCall':
                call=_expression(stmt)
                if _type(_expression(call)).startswith('t_function_internal_'):
                    target=self.raw.get(self.callee(call),{})
                    body=(target.get('body') or {}).get('statements',[])
                    if not body or target.get('virtual') or target.get('modifiers'):
                        unknown=True
                    else:
                        for line in body:
                            cc=_condition(line)
                            if not cc:
                                unknown=True
                                break
                            typ=self.condition(cc,_kind(line)!='IfStatement')
                            if typ:
                                checks.append((typ,cc))
                            else:
                                unknown=True
            elif _kind(stmt) in ('IfStatement','TryStatement','InlineAssembly'):
                unknown=True
        for inv in fn.get('modifiers',[]):
            target=self.raw.get((inv.get('modifierName') or {}).get('referencedDeclaration'),{})
            body=(target.get('body') or {}).get('statements',[])
            placeholders=[j for j,s in enumerate(body) if _kind(s)=='PlaceholderStatement']
            if target.get('virtual') or len(placeholders)!=1:
                unknown=True
                continue
            for s in body[:placeholders[0]]:
                inspect(s)
        child=operation['id']
        while child!=fn['id'] and child in self.nodes:
            parent=self.raw.get(self.view.parent(child),{})
            if _kind(parent) in ('Block','UncheckedBlock'):
                for s in parent.get('statements',[]):
                    if s['id']==child:
                        break
                    inspect(s)
            if _kind(parent)=='IfStatement':
                for branch,positive in [('trueBody',True),('falseBody',False)]:
                    if (parent.get(branch) or {}).get('id')==child:
                        cond=parent['condition'];who=self.condition(cond,positive)
                        if who:
                            checks.append((who,cond))
                        elif self.opaque_guard(cond):
                            unknown=True
            child=parent.get('id')
        return checks,unknown

    def opaque_guard(self, condition):
        for ident in self.descendants(condition):
            part=self.raw.get(ident, {})
            if _kind(part)=='FunctionCall' or magic(self.view.bridge,part) in ('msg.sender','tx.origin'):
                return True
        return False

    def descendants(self, node):
        from contract_evidence.source.source_index import _ast_walk
        return (n.get('id') for n,_ in _ast_walk(node))

    def numeric_operands(self, node, *, follow_local=True):
        """Accept numeric state operands reached through built-in arithmetic or one stable local."""
        if not node:
            return
        ref = _identifier(node)
        if follow_local and ref in self.view.local_value:
            yield from self.numeric_operands(self.view.local_value[ref], follow_local=False)
        if self.raw.get(ref, {}).get('stateVariable') and _type(node).startswith(('t_int', 't_uint')):
            yield ref
        if node.get('function'):
            return
        if _kind(node) == 'BinaryOperation' and node.get('operator') in ('+', '-', '*', '/', '%', '**', '<<', '>>'):
            for k in ('leftExpression', 'rightExpression'):
                yield from self.numeric_operands(node[k], follow_local=follow_local)
        elif _kind(node) == 'UnaryOperation' and node.get('operator') == '-':
            yield from self.numeric_operands(node['subExpression'], follow_local=follow_local)
        elif _kind(node) == 'FunctionCall' and node.get('kind') == 'typeConversion' and len(node.get('arguments', [])) == 1:
            yield from self.numeric_operands(node['arguments'][0], follow_local=follow_local)

    def numeric_consumers(self):
        from contract_evidence.source.blind_spots.builtins import native_call
        out = defaultdict(list)
        for ident in sorted(self.view.abi):
            entry = self.raw[ident]
            if not _runtime(entry):
                continue
            for op in self.by_owner[ident]:
                k = _kind(op)
                if k == 'Assignment' and _type(op['leftHandSide']).startswith(('t_int', 't_uint')):
                    destination = self.view.state_roots(op['leftHandSide'])
                    if not destination:
                        continue
                    value = op['rightHandSide']
                    compound = op.get('operator') != '='
                elif k == 'FunctionCall':
                    destination, compound = set(), False
                    native = native_call(self.view.bridge, op) or {}
                    value = native.get('value')
                    if value is None:
                        callee = _expression(op)
                        decl = self.raw.get(callee.get('referencedDeclaration'), {})
                        if not (self.view.is_external(op) and decl.get('functionSelector') in ('a9059cbb','23b872dd')
                                and op.get('arguments')):
                            continue
                        value = op['arguments'][-1]
                else:
                    continue
                evidence = self.view.local_value.get(_identifier(value), value)
                if compound or _kind(evidence) in ('BinaryOperation','UnaryOperation'):
                    for slot in set(self.numeric_operands(value)) - destination:
                        out[entry.get('scope'), slot].append((ident, 'consumed_numeric_value', evidence, op))
                for gid in self.view.guard_ids(op['id'],ident):
                    cond = self.raw.get(gid, {})
                    if _kind(cond) == 'FunctionCall':
                        args = cond.get('arguments', [])
                        if not args or not _condition(dict(nodeType='ExpressionStatement',expression=cond)):
                            continue
                        cond = args[0]
                    if (cond.get('function') or _kind(cond) != 'BinaryOperation'
                            or cond.get('operator') not in ('<','<=','>','>=','==','!=')):
                        continue
                    slots = set(self.numeric_operands(cond['leftExpression'])) | set(self.numeric_operands(cond['rightExpression']))
                    for slot in slots - destination:
                        out[entry.get('scope'), slot].append((ident, 'transition_condition', cond, op))
        return out

    def input_setter(self, op, entry, owner):
        if entry['id'] != owner['id'] or op.get('operator') != '=':
            return None
        lhs, rhs = op['leftHandSide'], op['rightHandSide']
        slot, param = _identifier(lhs), _identifier(rhs)
        if (not self.raw.get(slot, {}).get('stateVariable') or not _type(lhs).startswith(('t_uint','t_int'))
                or param not in _params(entry) or not _type(rhs).startswith(('t_uint','t_int'))):
            return None
        for expr in self.by_owner[entry['id']]:
            left = expr.get('leftHandSide') or {}
            targets = left.get('components', []) if _kind(left)=='TupleExpression' else [left]
            if (any(_identifier(t) == param for t in targets if t)
                    or expr.get('operator') in ('++','--','delete') and _identifier(expr.get('subExpression')) == param):
                return None
        return next((item for item in self.numeric_reads.get((entry.get('scope'),slot), ()) if item[0] != entry['id']), None)

    def effect(self, n, entry, owner):
        from contract_evidence.source.blind_spots.builtins import native_call
        k=_kind(n); target=None
        if k=='Assignment':
            target=n['leftHandSide']
        elif k=='UnaryOperation' and n.get('operator') in ('delete','++','--'):
            target=n['subExpression']
        elif k=='FunctionCall':
            callee=_expression(n)
            if _type(callee).startswith(('t_function_arraypush_','t_function_arraypop_')):
                target=_expression(callee)
            else:
                native=native_call(self.view.bridge,n) or {}
                if native.get('role')=='delegatecall':
                    return 'delegate_target',.90,None
                if native.get('value') is not None and native.get('role') in ('send','transfer','call','callcode'):
                    return 'native_value_effect',.78,None
                decl=self.raw.get(callee.get('referencedDeclaration'),{})
                if self.view.is_external(n) and decl.get('functionSelector') in ('a9059cbb','23b872dd'):
                    return 'typed_asset_effect',.78,None
        roots=self.view.state_roots(target)
        if not roots:
            return None
        if any(self.consumed.get(slot) for slot in roots):
            consumer=next(self.consumed[s][0] for s in sorted(roots) if self.consumed[s])
            return 'authority_state_write',.94,consumer
        if _kind(target)=='IndexAccess' and self.actor(target['indexExpression'])=='msg.sender':
            return 'caller_indexed_storage',.26,target
        if _kind(target)=='IndexAccess' and _type(target)=='t_bool' and _type(target['indexExpression']).startswith('t_address'):
            return 'membership_configuration',.83,target
        if _type(target).startswith(('t_contract','t_address')) and _kind(target)!='IndexAccess':
            return 'address_configuration',.78,target
        if k == 'Assignment':
            linked = self.input_setter(n, entry, owner)
            if linked:
                return 'numeric_configuration_consumer', .77, linked
        if _type(target)=='t_bool' and _kind(target)=='Identifier':
            return 'shared_boolean_configuration',.66,target
        return 'reachable_storage_write',.50,target

    def chain(self, entry, owner, invoke, op):
        fact=self.effect(op,entry,owner)
        if not fact:
            return
        rule,base,context=fact
        checks,unknown=self.guard_scope(owner,op)
        if invoke:
            extra,other=self.guard_scope(entry,invoke)
            checks.extend(extra);unknown|=other
        who={a for a,_ in checks}
        if 'msg.sender' in who:
            status='caller_guard_observed'; strength=min(base,.30)
        elif 'tx.origin' in who:
            status='transaction_origin_guard_observed'; strength=max(base,.82)
        elif unknown:
            status='unresolved_guard_scope'; strength=min(base,.43)
        else:
            status='no_caller_guard_observed_in_scanned_scope'; strength=base
        if rule=='numeric_configuration_consumer':
            strength=min(.80,strength)
        links=[]
        if invoke:
            links.append(('abi_to_helper_call',invoke))
        links.extend(('caller_identity_check',cond) for _,cond in checks)
        if rule=='numeric_configuration_consumer':
            _, role, consuming, effect = context
            links.extend(((role,consuming),('dependent_operation',effect)))
        elif context:
            links.append(('authority_consumer' if rule=='authority_state_write' else 'storage_operand',context))
        links.append(('abi_entry_declaration',entry))
        detail=[];seen={op['id']}
        for role,n in links:
            if n['id'] in self.nodes and n['id'] not in seen and len(detail)<4:
                seen.add(n['id']);detail.append(self.point(n['id'],role))
        p=self.point(op['id'])
        if not p['concrete'] or not detail:
            return
        explanation='The source links this ABI entry to the cited '+rule.replace('_',' ')+'. Caller evidence is limited to the inspected source path.'
        yield dict(p,family='access_control',category='access_control',rule=rule,stage_source='structure',score=strength,
                   strength=strength,evidence_role='review_hypothesis',evidence_strength='strong' if strength>=.8 else 'moderate' if strength>=.55 else 'limited',
                   guard_status=status,guard_analysis_scope='entry and verified modifier prefixes, plus one statically resolved internal call',
                   guard_locations=[self.point(c['id'],'caller_identity_check') for _,c in checks[:2]],
                   guard_scope_incomplete=unknown,entry_ast_id=entry['id'],entry_line=self.nodes[entry['id']]['lines'][0],
                   core_function_ast_id=owner['id'],effect_scope='one_hop_helper' if invoke else 'direct_entry',
                   mechanism=explanation,rationale=explanation,related=detail,related_evidence=detail,
                   static_vote=False,counterevidence=['caller_identity_check'] if 'msg.sender' in who else [])

    def review(self):
        for ident in sorted(self.view.abi):
            entry=self.raw[ident]
            if not _runtime(entry):
                continue
            paths=[(entry,None)]
            for call,ref in self.calls[ident]:
                callee=self.raw.get(ref,{})
                if (_runtime(callee) and not callee.get('virtual')
                        and _kind(_expression(call))=='Identifier' and callee.get('scope')==entry.get('scope')):
                    paths.append((callee,call))
            for owner,invoke in paths:
                for op in self.by_owner[owner['id']]:
                    if _kind(op) in ('Assignment','UnaryOperation','FunctionCall'):
                        yield from self.chain(entry,owner,invoke,op)


def authority_review_chains(index,ctx,path,*,operations=None):
    """Review hypotheses, available only on the verified primary compact compiler AST."""
    view=_Authority(index,ctx,path,operations)
    if _kind(ctx['root'])!='SourceUnit':
        return []
    return sorted(view.review(),key=lambda r:(-r['strength'],r['start'],r['entry_ast_id'],r['ast_id']))


def authority_context_points(index,ctx,path,*,operations=None):
    """Supplemental source-bound citations. Only the first line of each declaration is citeable."""
    view=_Authority(index,ctx,path,operations)
    if _kind(ctx['root'])!='SourceUnit':
        return []
    return sorted(view.contextual(),key=lambda p:(p['start'],p['end'],p['ast_id']))
