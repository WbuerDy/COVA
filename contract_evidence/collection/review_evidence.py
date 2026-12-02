"""Select bounded, compiler-bound evidence chains for the opt-in review shortlist."""
from collections import defaultdict

from contract_evidence.source.alignment_scopes import function_owner_id
from contract_evidence.source.semantic_dependencies import _children
from contract_evidence.source.source_index import _node_kind, _ungroup_expression


def initializer_operations(declaration, ctx):
    """Follow only the assigned value and call arguments to outer arithmetic operations."""
    if _node_kind(declaration) != 'VariableDeclarationStatement':
        return []
    children = _children(declaration)
    value = declaration.get('initialValue') if 'nodeType' in declaration else next(
        (n for n in reversed(children) if _node_kind(n) != 'VariableDeclaration'), None)
    pending = [value] if value else []
    operations = []
    while pending:
        raw = _ungroup_expression(pending.pop())
        kind = _node_kind(raw)
        if kind == 'FunctionCall':
            args = raw.get('arguments') if 'nodeType' in raw else _children(raw)[1:]
            pending.extend(reversed(args or []))
        elif kind in ('UnaryOperation', 'BinaryOperation') and raw.get('id') in ctx['nodes']:
            operations.append(ctx['nodes'][raw['id']])
    return operations


def bound_site(anchor, ctx, path, source):
    node = ctx['nodes'].get(anchor.get('ast_id'))
    if node is None or (anchor['start'], anchor['end']) != (node['start'], node['end']):
        return None
    owner = function_owner_id(node, ctx['nodes'])
    if owner is None:
        return None
    return dict(file=path, snapshot_id=ctx['snapshot_id'], compilation_id=ctx['compilation_id'],
                ast_id=node['id'], function_ast_id=owner, start=node['start'], end=node['end'],
                lines=node['lines'], quote=source[node['start']:node['end']])


def source_review_chains(index, ctx, path, *, localize_policies=False, retrieve_operations=False):
    from .authorization_review import authorization_sites
    from .availability_review import availability_sites
    from .entry_review import entry_sites

    source = index['source']
    collectors = [authorization_sites, availability_sites, entry_sites]
    if localize_policies:
        from .policy_review import policy_sites
        collectors.append(policy_sites)
    if retrieve_operations:
        from .account_operations import account_sites
        from .authority_dependencies import authority_dependency_sites
        from .storage_accounts import storage_account_sites
        from .progress_operations import progress_sites
        collectors.extend((account_sites, storage_account_sites, authority_dependency_sites, progress_sites))
    for collect in collectors:
        for item in collect(index, ctx):
            primary = bound_site(item['anchor'], ctx, path, source)
            if not primary:
                continue
            related = []
            for role, anchor in item['related']:
                detail = bound_site(anchor, ctx, path, source)
                if not detail or detail['ast_id'] == primary['ast_id']:
                    break
                related.append(dict(detail, role=role))
            else:
                if related:
                    yield (item['rank'], dict(primary, category=item['family'], rule=item['rule'],
                           rationale=item['rationale'], related_evidence=related,
                           evidence_role='review_hypothesis', static_vote=False))


def bounded_chains(chains, *, rank_operations=False):
    """Keep three distinct primary operations per family, preferring distinct rules."""
    families = defaultdict(list)
    for rank, site in chains:
        if rank_operations:
            from .operation_ranking import preference
            rank -= preference(site)
        families[site['category']].append((rank, site))
    for family in sorted(families):
        ranked = sorted(families[family], key=lambda item: (item[0], item[1]['file'],
            item[1]['start'], item[1]['end'], item[1]['rule'],
            tuple((r['role'], r['start'], r['end']) for r in item[1]['related_evidence'])))
        used, rules = set(), set()
        for new_rule in (True, False):
            for _, site in ranked:
                key = (site['file'], site['ast_id'])
                if len(used) >= 3:
                    break
                if key in used or (new_rule and site['rule'] in rules):
                    continue
                used.add(key)
                rules.add(site['rule'])
                yield site


def relation_review_chains(index, ctx, path, *, audit=None):
    """Opt-in source-only relations. Does not participate in historical v4 selection."""
    from contract_evidence.common.schema import source_digest

    log = audit if audit is not None else {}
    if (not ctx or ctx.get("snapshot_id") != index.get("snapshot_id")
            or ctx.get("snapshot_id") != source_digest(index.get("source", ""))
            or ctx.get("root") != (index.get("compiler_ast") or {}).get("ast")
            or (ctx.get("root") or {}).get("nodeType") != "SourceUnit"):
        log["unsupported_or_unbound_compact_ast"] = 1
        return
    yield from _ReviewRelations(index, ctx, path, log).review()


class _ReviewRelations:
    """Bounded, compiler-resolved paths from ABI entry points to concrete operations."""

    def __init__(self, index, ctx, path, audit):
        from types import SimpleNamespace
        self.index, self.ctx, self.path, self.audit = index, ctx, path, audit
        self.raw, self.nodes = ctx["raw"], ctx["nodes"]
        self.builtins = SimpleNamespace(index=index, view=SimpleNamespace(raw=self.raw))
        self.trees, self.calls, self.enclosing_guards = {}, {}, {}
        self.defs, self.reassigned = {}, set()
        self.writers, self.authority = defaultdict(list), {}
        self.seen = set()

    def skipped(self, reason):
        self.audit[reason] = self.audit.get(reason, 0) + 1

    def tree(self, obj):
        from contract_evidence.source.source_index import _ast_walk
        if not obj or obj.get("id") not in self.raw:
            return ()
        i = obj["id"]
        if i not in self.trees:
            self.trees[i] = tuple(n for n, _ in _ast_walk(obj) if n.get("id") in self.raw)
        return self.trees[i]

    @staticmethod
    def ref(obj):
        return obj.get("referencedDeclaration") if (obj or {}).get("nodeType") == "Identifier" else None

    def refs(self, obj, *, aliases=True):
        found = {self.ref(n) for n in self.tree(obj) if self.ref(n) in self.raw}
        if aliases:
            for ref in list(found):
                if ref in self.defs:
                    found.update(self.refs(self.defs[ref], aliases=False))
        return found

    def lvalue(self, obj):
        while (obj or {}).get("nodeType") in {"MemberAccess", "IndexAccess", "IndexRangeAccess"}:
            obj = obj.get("baseExpression") or obj.get("expression")
        return self.ref(obj)

    def state(self, ident):
        return self.raw.get(ident, {}).get("stateVariable") is True

    def writable(self, op):
        target = op.get("leftHandSide")
        if op.get("nodeType") == "UnaryOperation" and op.get("operator") in ("delete", "++", "--"):
            target = op.get("subExpression")
        return self.lvalue(target) if target else None

    def external(self, op):
        from contract_evidence.source.blind_spots.builtins import native_call
        if (op or {}).get("nodeType") != "FunctionCall" or op.get("kind") != "functionCall":
            return None
        i = op["id"]
        if i not in self.calls:
            native = native_call(self.builtins, op) or {}
            callee = op.get("expression", {})
            if callee.get("nodeType") == "FunctionCallOptions":
                callee = callee.get("expression", {})
            typ = callee.get("typeDescriptions", {}).get("typeIdentifier", "")
            role = native.get("role")
            result = None
            if role in {"call", "send", "transfer", "delegatecall", "callcode", "staticcall"}:
                result = dict(role=role, amount=native.get("value"), receiver=native.get("recipient"), asset=native.get("value") is not None)
            elif callee.get("nodeType") == "MemberAccess" and typ.startswith("t_function_external_"):
                target = self.raw.get(callee.get("referencedDeclaration"), {})
                selector = target.get("functionSelector")
                transfer = selector in {"a9059cbb","23b872dd"} and len(op.get("arguments", ())) in (2,3)
                result = dict(role="typed_read" if typ.startswith(("t_function_external_view","t_function_external_pure")) else "typed_effect",
                              receiver=callee.get("expression"), asset=transfer, amount=op["arguments"][-1] if transfer else None)
            self.calls[i] = result
        return self.calls[i]

    def point(self, obj):
        if not obj or obj.get("id") not in self.nodes:
            return None
        n = self.nodes[obj["id"]]
        owner = function_owner_id(n,self.nodes)
        if owner is None:
            return None
        concrete = (n["kind"] in {"Assignment","BinaryOperation","UnaryOperation","IndexAccess","IndexRangeAccess","MemberAccess","NewExpression","Conditional"}
                    or n["kind"] == "FunctionCall" and obj.get("kind") == "functionCall")
        return dict(ast_id=n["id"],file=self.path,snapshot_id=self.ctx["snapshot_id"],compilation_id=self.ctx["compilation_id"],
                    function_ast_id=owner,owner=owner,concrete=concrete,line=n["lines"][0],lines=n["lines"],start=n["start"],end=n["end"],
                    quote=self.index["source"][n["start"]:n["end"]])

    def inside(self, a, b):
        n = self.nodes[a["id"]]; outer = self.nodes[b["id"]]
        return outer["start"] <= n["start"] and n["end"] <= outer["end"]

    def paths(self):
        entries = [n for n in self.raw.values() if n.get("nodeType") == "FunctionDefinition" and n.get("body")
                   and n.get("kind", "function") in {"function", "fallback", "receive"} and not n.get("isConstructor")
                   and n.get("visibility") in {"public","external"}]
        paths = []
        for fn in entries:
            paths.append((fn,fn,None))
            for call in self.tree(fn["body"]):
                callee = call.get("expression") or {}
                if call["nodeType"] != "FunctionCall" or callee.get("nodeType") != "Identifier":
                    continue
                target = self.raw.get(callee.get("referencedDeclaration"), {})
                if target.get("nodeType") != "FunctionDefinition" or target.get("visibility") not in ("internal","private"):
                    continue
                if not target.get("body") or target.get("virtual") or target.get("scope") != fn.get("scope"):
                    self.skipped("unresolved_or_dynamic_helper")
                    continue
                paths.append((fn,target,call))
        return paths

    def prepare(self, paths):
        from .authorization_review import _guard
        for obj in self.raw.values():
            if obj.get("nodeType") in ("Assignment","UnaryOperation"):
                slot = self.writable(obj)
                if slot is not None:self.reassigned.add(slot)
            if obj.get("nodeType") == "VariableDeclarationStatement":
                dec = obj.get("declarations") or []
                if len(dec)==1 and dec[0] and obj.get("initialValue"):
                    self.defs[dec[0]["id"]]=obj["initialValue"]
            if obj.get("nodeType") in ("ExpressionStatement","IfStatement"):
                guard = _guard(obj,self.raw)
                if guard and guard.kind=="state":
                    self.authority.setdefault(guard.subject,guard.receipt)
            call = self.external(obj)
            if call and call["role"]=="delegatecall":
                for slot in self.refs(call["receiver"],aliases=False):
                    if self.state(slot):self.authority.setdefault(slot,obj)
        self.defs = {k:v for k,v in self.defs.items() if k not in self.reassigned}
        for entry,fn,invoke in paths:
            for op in self.tree(fn["body"]):
                slot = self.writable(op)
                if self.state(slot):
                    self.writers[entry.get("scope"),slot].append((entry,fn,invoke,op))

    def guards_for(self, fn, op):
        from .entry_review import _condition
        from .authorization_review import _guard
        key=fn["id"],op["id"]
        if key in self.enclosing_guards:return self.enclosing_guards[key]
        gates=[];unknown=False
        def visit(statements):
            nonlocal unknown
            for stmt in statements:
                cond=_condition(stmt)
                if cond:
                    gates.append((stmt,cond,_guard(stmt,self.raw)))
                elif stmt.get("nodeType")=="ExpressionStatement":
                    call=stmt.get("expression",{});callee=call.get("expression",{})
                    target=self.raw.get(callee.get("referencedDeclaration"),{})
                    if call.get("nodeType")=="FunctionCall" and callee.get("nodeType")=="Identifier" and target.get("nodeType")=="FunctionDefinition":
                        body=(target.get("body") or {}).get("statements",[])
                        if target.get("virtual") or target.get("scope")!=fn.get("scope") or not body:
                            unknown=True
                            continue
                        # A check in an arbitrarily branched helper cannot be treated as dominating.
                        found=False
                        for inner in body:
                            inner_condition=_condition(inner)
                            if inner_condition:
                                inner_guard=_guard(inner,self.raw)
                                gates.append((inner,inner_condition,inner_guard))
                                found=found or bool(inner_guard and inner_guard.kind=="state")
                            elif inner.get("nodeType") not in {"VariableDeclarationStatement","EmitStatement"}:break
                        unknown=unknown or not found
                elif stmt.get("nodeType") in {"InlineAssembly","TryStatement"}:unknown=True
        for invocation in fn.get("modifiers",[]):
            mod=self.raw.get(invocation.get("modifierName",{}).get("referencedDeclaration"),{})
            body=(mod.get("body") or {}).get("statements",[])
            placeholders=[i for i,s in enumerate(body) if s.get("nodeType")=="PlaceholderStatement"]
            if mod.get("virtual") or len(placeholders)!=1:
                unknown=True
                continue
            pre=body[:placeholders[0]]
            visit(pre)
            if any(not _condition(s) for s in pre):unknown=True
        child=op
        while child["id"] != fn["id"]:
            pid=self.nodes[child["id"]].get("parent_id")
            if pid not in self.raw:break
            parent=self.raw[pid]
            if parent.get("nodeType") in ("Block","UncheckedBlock"):
                prior=[]
                for stmt in parent.get("statements",[]):
                    if stmt["id"]==child["id"]:break
                    prior.append(stmt)
                visit(prior)
            child=parent
        self.enclosing_guards[key]=gates,unknown
        return gates,unknown

    def guard_scope(self, path, op):
        entry,fn,invoke=path
        local,unknown=self.guards_for(fn,op)
        gates=list(local)
        if invoke:
            before,other=self.guards_for(entry,invoke);gates+=before;unknown|=other
        verified=[guard.receipt for _,_,guard in gates if guard and (guard.kind=="state" or guard.kind=="signature" and self.state(guard.subject[0]))]
        if verified:return "caller_guard_observed",verified,gates
        if unknown or any(not g or g.kind=="parameter" for _,_,g in gates):
            return "other_conditions_or_unresolved_guard",[],gates
        return "no_caller_guard_observed_in_scanned_scope",[],gates

    def emit(self, path, family, rule, primary, links, strength, mechanism, effect_scope, *, counter=()):
        op=self.point(primary)
        if not op or not op["concrete"]:return
        entry,fn,invoke=path
        status,guards,_=self.guard_scope(path,primary)
        items=([("abi_to_helper_call",invoke)] if invoke else [])+list(links)
        if guards:items += [("observed_caller_guard",guards[0])]
        related=[];seen={op["ast_id"]}
        for role,node in items:
            p=self.point(node)
            if p and p["ast_id"] not in seen:
                related.append(dict(p,role=role));seen.add(p["ast_id"])
            if len(related)==4:break
        if not related:return
        key=family,rule,entry["id"],op["ast_id"],tuple((p["role"],p["ast_id"]) for p in related)
        if key in self.seen:return
        self.seen.add(key)
        guard_points=[self.point(g) for g in guards[:2]]
        protection_points=[dict(self.point(n),role=label) for label,n in (counter.items() if isinstance(counter,dict) else ())
                           if self.point(n)]
        yield dict(op,family=family,category=family,rule=rule,mechanism=mechanism,strength=strength,
                   evidence_strength="strong" if strength>=.8 else "moderate" if strength>=.55 else "limited",
                   effect_scope=effect_scope,guard_status=status,guard_analysis_scope="entry, its resolved modifier prefixes and at most one resolved internal helper",
                   guard_locations=[g for g in guard_points if g],counterevidence=list(counter),counterevidence_sites=protection_points,
                   entry_ast_id=entry["id"],entry_line=self.nodes[entry["id"]]["lines"][0],
                   core_function_ast_id=fn["id"],related=related,static_vote=False)

    def shared_read(self, expr, slot):
        direct=[n for n in self.tree(expr) if self.ref(n)==slot]
        if not direct:
            for n in self.tree(expr):
                ref=self.ref(n)
                if ref in self.defs:
                    direct.extend(x for x in self.tree(self.defs[ref]) if self.ref(x)==slot)
        if not direct:return None
        node=direct[0];pid=self.nodes[node["id"]].get("parent_id")
        parent=self.raw.get(pid,{})
        return parent if parent.get("nodeType") in {"BinaryOperation","MemberAccess","IndexAccess","UnaryOperation"} else node

    def expression_identity(self,obj):
        if self.ref(obj) in self.defs:
            obj=self.defs[self.ref(obj)]
        def key(n):
            return (n.get("nodeType"),n.get("operator"),n.get("referencedDeclaration"),n.get("value"),
                    n.get("memberName"),tuple(key(c) for c in _children(n) if c.get("id") in self.raw))
        return key(obj)

    def protections(self, gates, slot, params, entry, quantity):
        from contract_evidence.source.blind_spots.builtins import magic
        from contract_evidence.compiler.compiler_builtins import hash_builtin_role
        result={}
        for stmt,cond,_ in gates:
            if cond.get("nodeType")!="BinaryOperation":continue
            a,b=cond["leftExpression"],cond["rightExpression"]
            compare=cond["operator"];rejected=stmt.get("nodeType")=="IfStatement"
            if rejected:compare={">":"<=","<":">=",">=":"<","<=":">","!=":"==","==":"!="}.get(compare,"")
            for left,right,test in ((a,b,compare),(b,a,{">":"<","<":">",">=":"<=","<=":">="}.get(compare,compare))):
                if self.ref(right) in params:
                    if test in {">",">="} and slot in self.refs(left) and self.expression_identity(left)==self.expression_identity(quantity):
                        result["caller_minimum_on_outcome"]=cond
                    if test in {"<","<="} and any(magic(self.builtins,x)=="block.timestamp" for x in self.tree(left)):
                        result["time_limit"]=cond
                if test=="==" and left.get("nodeType")=="FunctionCall":
                    role=hash_builtin_role(left.get("expression",{}),index=self.index)
                    if role=="keccak256" and any(self.state(k) and any(w[0]["id"]!=entry["id"] for w in self.writers.get((entry.get("scope"),k),[])) for k in self.refs(right)):
                        result["stored_commitment_hash_compared"]=cond
        return result

    def ordering(self, path, op):
        from .entry_review import _condition
        entry,fn,_=path
        ext=self.external(op)
        changed=self.writable(op)
        if ext and ext["asset"]:
            data=ext.get("amount") or ext.get("receiver")
            if not data:return
        elif self.state(changed) and op.get("nodeType")=="Assignment":
            data=op["rightHandSide"]
            # A scalar-to-scalar setter alone does not establish user allocation.
            lhs=op["leftHandSide"]
            if lhs.get("nodeType")!="IndexAccess" and data.get("nodeType") not in ("BinaryOperation","Conditional"):
                return
        else:return
        params={d["id"] for d in (fn.get("parameters") or {}).get("parameters",[])}
        inputs=self.refs(data)
        bound_states={s for s in inputs if self.state(s) and s!=changed}
        conditions=[]
        _,_,gates=self.guard_scope(path,op)
        conditions.extend(cond for _,cond,_ in gates if cond.get("nodeType")=="BinaryOperation")
        anc=self.nodes[op["id"]]
        while anc.get("parent_id") in self.raw:
            parent=self.raw[anc["parent_id"]]
            if parent.get("nodeType")=="IfStatement":
                conditions.append(parent["condition"])
            anc=self.nodes[parent["id"]]
        for cond in conditions:
            if ext and ext["asset"] or op.get("leftHandSide",{}).get("nodeType")=="IndexAccess":
                bound_states.update(s for s in self.refs(cond) if s!=changed and self.state(s))
        for slot in sorted(bound_states):
            typ=self.raw[slot].get("typeDescriptions",{}).get("typeString","")
            if not typ.startswith(("uint","int","address")):continue
            read=self.shared_read(data,slot)
            condition=None
            if not read:
                condition=next((c for c in conditions if slot in self.refs(c)),None)
                read=self.shared_read(condition,slot) if condition else None
            if not read:continue
            for w_entry,w_fn,w_invoke,writer in self.writers[entry.get("scope"),slot]:
                if writer["id"]==op["id"]:continue
                # A configurable scalar must take ABI input, or change with arithmetic state.
                wparams={a["id"] for a in (w_fn.get("parameters") or {}).get("parameters",[])}
                rhs=writer.get("rightHandSide") or writer.get("subExpression") or {}
                if not (self.refs(rhs)&wparams or writer.get("operator") in {"+=","-=","++","--"}):continue
                if self.guard_scope((w_entry,w_fn,w_invoke),writer)[0]=="caller_guard_observed":continue
                protection=self.protections(gates,slot,params,entry,data)
                links=[("shared_state_read",read),("write_to_same_declaration",writer)]
                if condition:links.append(("state_controls_outcome",condition))
                links.extend((key,site) for key,site in protection.items())
                yield from self.emit(path,"front_running","shared_state_to_settlement",op,links,
                    .70 if protection else .84,"An ABI-reachable writer changes the exact persistent scalar consumed by this allocation or settlement.",
                    "ordering_dependency_only",counter=protection)

    def loop(self,path,loop):
        test=loop.get("condition") or {};body=loop.get("body") or {}
        candidate=[]
        if test.get("nodeType")=="BinaryOperation" and test.get("operator") in {"<","<=",">",">="}:
            for side in (test["leftExpression"],test["rightExpression"]):
                if side.get("nodeType")!="MemberAccess" or side.get("memberName")!="length":continue
                var=self.raw.get(self.ref(side.get("expression")),{});typ=var.get("typeName") or {}
                if typ.get("nodeType")=="ArrayTypeName" and typ.get("length") is None:
                    candidate.append(side)
        body_ops=self.tree(body)
        for action in body_ops:
            ext=self.external(action)
            if ext:
                linked=test if self.point(test) and self.point(test)["concrete"] else loop
                yield from self.emit(path,"denial_of_service","loop_external_dependency",action,[("enclosing_loop_test",linked)],
                    .62,"A compiler-resolved external call occurs in a loop body; a bounded loop or caught failure can limit its effect.","loop_body_call")
            if candidate and (ext or self.state(self.writable(action)) or action.get("nodeType")=="IndexAccess"):
                yield from self.emit(path,"denial_of_service","dynamic_loop_work",action,[("dynamic_length_bound",candidate[0]),("loop_test",test)],
                    .77,"Loop work is controlled by a dynamic array length. Actual size, growth and an effective maximum are unproven.","source_size_dependent")

    def external_gate_source(self, node, positive, fn):
        k=node.get("nodeType")
        if k=="UnaryOperation" and node.get("operator")=="!":
            return self.external_gate_source(node["subExpression"],not positive,fn)
        if k=="BinaryOperation":
            operator=node["operator"]
            a,b=node["leftExpression"],node["rightExpression"]
            if operator==("&&" if positive else "||"):
                return self.external_gate_source(a,positive,fn) or self.external_gate_source(b,positive,fn)
            if operator in {"==","!="}:
                for l,r in [(a,b),(b,a)]:
                    if r.get("kind")=="bool":
                        return self.external_gate_source(l,((r.get("value")=="true")==(operator=="=="))==positive,fn)
            if operator in {"<",">","<=",">=","==","!="}:
                for value in (a,b):
                    op=self.defs.get(self.ref(value),value)
                    if self.external(op) and op.get("typeDescriptions",{}).get("typeString","")!="bool":return op
            return None
        if not positive:return None
        if self.external(node) and node.get("typeDescriptions",{}).get("typeString")=="bool":return node
        ref=self.ref(node);op=self.defs.get(ref)
        if op and self.external(op):return op
        if ref in self.reassigned:return None
        for declaration in self.tree(fn["body"]):
            ds=declaration.get("declarations") or []
            if declaration.get("nodeType")=="VariableDeclarationStatement" and ds and ds[0] and ds[0]["id"]==ref:
                value=declaration.get("initialValue") or {}
                if self.external(value) and ds[0].get("typeDescriptions",{}).get("typeString")=="bool":return value
        return None

    def gate_slots(self,cond,positive):
        k=cond.get("nodeType")
        if k=="UnaryOperation" and cond.get("operator")=="!":
            return self.gate_slots(cond["subExpression"],not positive)
        if k=="Identifier":
            if cond.get("typeDescriptions",{}).get("typeString")=="bool":return self.refs(cond)
        elif k=="BinaryOperation":
            op=cond.get("operator")
            if op==("&&" if positive else "||"):
                return self.gate_slots(cond["leftExpression"],positive)|self.gate_slots(cond["rightExpression"],positive)
            if op in {"<",">","<=",">=","==","!="}:
                return {self.ref(n) for n in (cond["leftExpression"],cond["rightExpression"]) if self.state(self.ref(n))}
        return set()

    def gating(self,path,block):
        from .entry_review import _condition
        entry,fn,_=path
        stmts=block.get("statements",())
        for i,stmt in enumerate(stmts):
            cond=_condition(stmt)
            if not cond:continue
            check=stmt.get("expression") if stmt.get("nodeType")=="ExpressionStatement" else cond
            effect=None
            for later in stmts[i+1:]:
                expr=later.get("expression") or {}
                if self.state(self.writable(expr)) or (self.external(expr) or {}).get("role") in {"typed_effect","transfer","send","delegatecall"}:
                    effect=expr;break
                if later["nodeType"] not in {"VariableDeclarationStatement","EmitStatement"}:break
            source=self.external_gate_source(cond,stmt.get("nodeType")!="IfStatement",fn)
            if source:
                links=[("required_external_result",source)]
                if effect:links.append(("following_progress_effect",effect))
                # A direct if-revert with no separate guard operation needs a verifiable second node.
                if check["id"]==source["id"] and not effect:links.append(("rejection_statement",stmt))
                yield from self.emit(path,"denial_of_service","external_result_required",check,links,.82 if effect else .36,
                    "The external result is a required check on this path. A shared subsequent effect is separately identified when directly present.",
                    "shared_progress_effect" if effect else "current_call_only")
            if not effect:continue
            for slot in sorted(self.gate_slots(cond,stmt.get("nodeType")!="IfStatement")):
                if not self.state(slot):continue
                typ=self.raw[slot].get("typeDescriptions",{}).get("typeString","")
                if not (typ=="bool" or typ.startswith(("uint","int","enum "))):continue
                for we,wf,wi,w in self.writers[entry.get("scope"),slot]:
                    if we["id"]==entry["id"]:continue
                    yield from self.emit(path,"denial_of_service","cross_entry_progress_gate",check,
                        [("other_entry_state_write",w),("guarded_progress_effect",effect)],.78,
                        "A different ABI entry writes the same declaration used by a rejection condition before this state or external effect.",
                        "cross_entry_gate_recoverability_unknown")

    def permissions(self,path,op):
        entry,fn,invoke=path
        slot=self.writable(op);call=self.external(op) or {}
        ref=self.authority.get(slot) if self.state(slot) else None
        if not ref and not (call.get("asset") or call.get("role")=="delegatecall"):return
        status,recognized,_=self.guard_scope(path,op)
        links=[]
        if ref:links.append(("same_authority_slot_consumer",ref))
        if call and not invoke:
            params={a["id"] for a in (fn.get("parameters") or {}).get("parameters",[])}
            for role,operand in (("entry_controls_recipient",call.get("receiver")),("entry_controls_amount",call.get("amount"))):
                if operand and self.refs(operand)&params:links.append((role,operand))
        links.extend(("observed_caller_guard",g) for g in recognized[:1])
        if not links and not invoke:return
        strength=.4 if status=="caller_guard_observed" else .55 if status=="other_conditions_or_unresolved_guard" else .80
        yield from self.emit(path,"access_control","abi_helper_sensitive_effect" if invoke else "abi_sensitive_effect",op,links,strength,
            "An ABI-reachable operation changes a declaration used for caller authority or an external delegation target, or executes an asset/delegation effect.",
            "one_hop_helper" if invoke else "direct_entry")

    def review(self):
        paths=self.paths()
        self.prepare(paths)
        for path in paths:
            _,fn,_=path
            for op in self.tree(fn["body"]):
                k=op.get("nodeType")
                if k in {"Assignment","FunctionCall","UnaryOperation"}:
                    yield from self.ordering(path,op)
                    yield from self.permissions(path,op)
                if k in {"ForStatement","WhileStatement","DoWhileStatement"}:
                    yield from self.loop(path,op)
                if k in {"Block","UncheckedBlock"}:
                    yield from self.gating(path,op)


def source_snap_slots(native, structure, semantic, previous):
    """Select a native, structural and source-first operation, then fill any spare slots."""
    def key(s):
        return s['file'],s['snapshot_id'],s['compilation_id'],s['ast_id']

    # Prefer an already reviewed native point when several exact reports map to this family.
    native_by_key={key(s):s for s in reversed(native)}
    first=next((native_by_key[key(s)] for s in previous if key(s) in native_by_key),None)
    selected={}
    for origin,choices in [('native_tool_coordinate',[first or native[0]] if native else []),
                           ('structure',structure),('source_first_14b',semantic)]:
        site=next((s for s in choices if key(s) not in selected),None)
        if site:
            selected[key(site)]=dict(site,stage_source=origin)
    for source,pool in [('archive',previous),('native_tool_coordinate',native),
                        ('structure',structure),('source_first_14b',semantic)]:
        for point in pool:
            if len(selected)==3:
                break
            selected.setdefault(key(point),dict(point,stage_source=source))

    sources=defaultdict(list)
    semantic_keys={key(s) for s in semantic}
    for site in [*previous,*structure,*semantic,*native]:
        sources[key(site)].append(site)

    def bound_details(k):
        linked={}
        for candidate in sources[k]:
            for detail in candidate.get('related_evidence',candidate.get('related',[])):
                if key(detail)!=k:
                    linked.setdefault(key(detail),detail)
        return list(linked.values())[:4]

    def covered(choices):
        return {(p['file'],p['snapshot_id'],p['compilation_id'],p['lines'][0])
                for k,site in choices.items() for p in [site,*bound_details(k)] if p.get('concrete')}

    baseline={key(p):p for p in previous}
    old_lines={(p['file'],p['snapshot_id'],p['compilation_id'],p['lines'][0])
               for s in previous for p in [s,*s.get('related_evidence',s.get('related',[]))]
               if p.get('concrete')}
    if old_lines-covered(selected):
        from itertools import combinations
        # When adding a novelty displaces an existing distinct line, retain the strongest
        # feasible combination from the archived shortlist and the intended three-slot list.
        candidates={**selected,**{k:dict(s,stage_source='archive') for k,s in baseline.items() if k not in selected}}
        forced=next(iter(selected)) if native else None
        alternatives=(c for c in combinations(candidates,min(3,len(candidates))) if forced is None or forced in c)
        for ks in alternatives:
            alternative={k:candidates[k] for k in ks}
            if not old_lines-covered(alternative):
                selected=alternative
                break
    result=[]
    for number,(k,site) in enumerate(selected.items(),1):
        receipts=[]
        if k in semantic_keys:
            for candidate in semantic:
                if key(candidate)!=k:
                    continue
                receipt={n:candidate[n] for n in ('signal_id','proposal_rank','requested_global_line','snap_level')
                         if n in candidate}
                if receipt and receipt not in receipts:
                    receipts.append(receipt)
        linked=bound_details(k)
        out=dict(site,slot=number,related_evidence=linked,related=linked)
        if receipts:
            out['source_first_receipts']=receipts
        native_site=native_by_key.get(k)
        if native_site:
            out['native']={n:native_site[n] for n in ('report_id','tool','basis','source_ast_id') if n in native_site}
        result.append(out)
    return result
