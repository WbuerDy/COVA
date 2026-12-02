"""Source-bound scope inventory; absence is permitted only after a full scan."""
import re
from ...compiler.compiler_failure_paths import _Check
from ..semantic_dependencies import _ASTView, _children, _type, find_dependency_path
from ..source_index import _ast_walk, _attrs, _node_kind, _callee, _call_configuration
from .builtins import part, native_call
from .literals import denomination


class Context:
    def __init__(self, index, file_path, graph):
        self.index, self.graph = index, graph
        self.view = _ASTView(index, file_path)
        self.check = _Check(index['source'], index)
        from ..discovery_ast import DiscoveryAST, SCHEMA
        self.discovery = DiscoveryAST(index, file_path) if graph.get('discovery_basis') == SCHEMA else None
        self.parents = {n.get('id'): self.view.raw.get(p) for n,p in _ast_walk(self.view.root)}
        self.features, self.hits, self.refusals, self.scopes = {}, [], [], {}
        self.valid = self.view.available and (self.discovery.source_unit_complete if self.discovery else self.check.complete())
        self.valid = self.valid and all(n.get('file') == file_path and n.get('snapshot_id') == index['snapshot_id']
            and n.get('ast_id') in self.view.normal and n['id'] == self.view.identity(self.view.raw[n['ast_id']])['id']
            and (n.get('start'), n.get('end')) == (self.view.normal[n['ast_id']]['start'], self.view.normal[n['ast_id']]['end'])
            for n in graph.get('nodes', {}).values())
        version = (index.get('compiler_ast') or {}).get('provenance', {}).get('compiler', {}).get('version')
        match = re.fullmatch(r'(\d+)\.(\d+)\.(\d+)(?:\+[^ ]+)?', version or '')
        self.version = tuple(map(int, match.groups())) if match else None
        if self.valid:
            for raw in self.view.raw.values():
                if _node_kind(raw) == 'FunctionDefinition':
                    self.scopes[raw['id']] = self.scope(raw)

    def reference(self, raw):
        if self.discovery:
            resolution = self.discovery.reference(raw)
            return resolution['declaration_id'] if resolution else None
        ref = _attrs(raw).get('referencedDeclaration')
        return ref if type(ref) is int and ref in self.view.raw else None

    def is_state(self, raw):
        return self.discovery.is_state(raw) if self.discovery else bool(_attrs(raw).get('stateVariable'))

    def configuration(self, raw):
        return self.discovery.call_configuration(raw) if self.discovery else _call_configuration(raw)

    def ancestors(self, raw):
        parent = self.parents.get(raw.get('id'))
        while parent:
            yield parent
            parent = self.parents.get(parent.get('id'))

    def body(self, raw):
        return raw.get('body', next((n for n in _children(raw) if _node_kind(n) in {'Block', 'UncheckedBlock'}), {}))

    def parameters(self, raw):
        return self.check.params(raw)

    def definition(self, raw):
        """Cover the complete header, including resolved modifier invocations."""
        span, body = self.check.span(raw), self.body(raw)
        bspan = self.check.span(body)
        if not span or not bspan:
            return None
        attrs = _attrs(raw)
        if attrs.get('isConstructor') or attrs.get('kind') in {'constructor', 'fallback', 'receive'} or not attrs.get('name'):
            return None
        header = self.check.masked[span[0]:bspan[0]]
        mods = raw.get('modifiers', [n for n in _children(raw) if _node_kind(n) == 'ModifierInvocation'])
        for mod in mods:
            loc = self.check.span(mod)
            if not loc or not span[0] <= loc[0] < loc[1] <= bspan[0]:
                return None
            header = header[:loc[0]-span[0]] + ' '*(loc[1]-loc[0]) + header[loc[1]-span[0]:]
        match = re.match(r'(?:function|modifier)\s+' + re.escape(attrs['name']) + r'\s*\(', header)
        if not match:
            return None
        closing = header.find(')', match.end())
        if closing < 0:
            return None
        params = self.parameters(raw)
        if any(not re.fullmatch(r'(?:address(?: payable)?|u?int(?:[0-9]+)?|bool|bytes(?:[0-9]+)?)', _type(p)) for p in params):
            return None
        if len([x for x in header[match.end():closing].split(',') if x.strip()]) != len(params):
            return None
        tail = header[closing+1:]
        # Return declarations are not body effects. Cover their list explicitly.
        returns = raw.get('returnParameters')
        if returns is None:
            lists = [n for n in _children(raw) if _node_kind(n) == 'ParameterList']
            returns = lists[1] if len(lists)>1 else None
        if returns and self.check.params(raw, True):
            rspan=self.check.span(returns)
            if not rspan:
                return None
            text=self.check.masked[rspan[0]:rspan[1]]
            tail=tail.replace(text, '', 1)
            tail=re.sub(r'\breturns\b', '', tail, count=1)
        if re.sub(r'\b(?:public|external|private|internal|view|pure|payable|constant|virtual|override)\b', '', tail).strip():
            return None
        return mods

    def expression(self, raw):
        """Validate the supported expression syntax against actual source gaps."""
        if not isinstance(raw, dict) or not self.check.span(raw):
            return False
        kind, attrs = _node_kind(raw), _attrs(raw)
        if kind in {'BinaryOperation', 'UnaryOperation'} and attrs.get('function') is not None:
            return False
        children = _children(raw)
        check = self.check
        if kind == 'Identifier':
            if self.discovery:
                if self.reference(raw) is not None or self.discovery.magic(raw) or self.discovery.native_identifier(raw, {'suicide','sha3'}):
                    return True
                parent = self.parents.get(raw.get('id'), {})
                return bool(self.discovery.magic(parent))
            return check.text(raw) == attrs.get('name', attrs.get('value'))
        if kind == 'Literal':
            unit = attrs.get('subdenomination')
            return check.pure(raw) if unit is None or unit == '' else denomination(self, raw) is not None
        if kind == 'ElementaryTypeNameExpression':
            return bool(re.fullmatch(r'(?:address|payable|u?int\d*|bytes\d*|bool)', check.text(raw) or ''))
        if kind == 'MemberAccess':
            base=part(raw,'expression')
            return self.expression(base) and check.expr_parts(raw,[base],[],suffix='.'+attrs.get('memberName',attrs.get('member_name','')))
        if kind == 'IndexAccess':
            base,idx=part(raw,'baseExpression'),part(raw,'indexExpression',1)
            return self.expression(base) and self.expression(idx) and check.expr_parts(raw,[base,idx],['['],suffix=']')
        if kind in {'BinaryOperation','Assignment'}:
            left,right=(part(raw,'leftExpression'),part(raw,'rightExpression',1)) if kind=='BinaryOperation' else (part(raw,'leftHandSide'),part(raw,'rightHandSide',1))
            op=attrs.get('operator')
            return op not in {'&&','||'} and self.expression(left) and self.expression(right) and check.expr_parts(raw,[left,right],[op])
        if kind=='UnaryOperation':
            operand=part(raw,'subExpression'); op=attrs.get('operator','')
            return self.expression(operand) and check.expr_parts(raw,[operand],[],**({'prefix':op} if attrs.get('prefix',True) else {'suffix':op}))
        if kind=='TupleExpression':
            values=raw.get('components',children)
            return len(values)==1 and self.expression(values[0]) and check.expr_parts(raw,values,[],prefix='(',suffix=')')
        if kind=='FunctionCallOptions':
            base=part(raw,'expression'); options=raw.get('options',[]); names=raw.get('names',[])
            return (isinstance(options,list) and isinstance(names,list) and bool(options)
                    and len(options)==len(names) and all(isinstance(n,str) and n for n in names)
                    and len(set(names))==len(names) and self.expression(base) and all(self.expression(n) for n in options)
                    and check.expr_parts(raw,[base,*options],['{'+names[0]+':',*[','+n+':' for n in names[1:]]],suffix='}'))
        if kind=='FunctionCall':
            parts=check.call(raw)
            if not parts or not all(self.expression(n) for n in [parts[0],*parts[1]]):
                return False
            conversion=attrs.get('kind')=='typeConversion' or attrs.get('type_conversion') is True
            return bool(native_call(self,raw) or self.configuration(raw) or conversion and _node_kind(parts[0])=='ElementaryTypeNameExpression')
        return False

    def statements(self, raw, *, modifier=False):
        kind=_node_kind(raw); check=self.check
        span=check.span(raw)
        if not span:
            return False
        if kind in {'Block','UncheckedBlock'}:
            children=raw.get('statements',_children(raw)); text=check.masked
            opening=span[0]+(len('unchecked') if kind=='UncheckedBlock' else 0)
            while opening<span[1] and text[opening].isspace(): opening+=1
            return (text[opening:opening+1]=='{' and text[span[1]-1]=='}' and check.covered(children,opening+1,span[1]-1)
                    and all(self.statements(n,modifier=modifier) for n in children))
        if kind=='IfStatement':
            parts=check.branch(raw)
            return bool(parts and self.expression(parts[0]) and self.statements(parts[1],modifier=modifier)
                and (parts[2] is None or self.statements(parts[2],modifier=modifier)))
        if kind=='ExpressionStatement':
            expr=part(raw,'expression')
            return self.expression(expr) and check.expr_parts(raw,[expr],[],suffix=';' if check.text(raw).endswith(';') else '')
        if kind=='VariableDeclarationStatement':
            decs=raw.get('declarations',[n for n in _children(raw) if _node_kind(n)=='VariableDeclaration'])
            initial=raw.get('initialValue',next((n for n in reversed(_children(raw)) if _node_kind(n)!='VariableDeclaration'),None))
            # Native tuple calls have a specified boolean success slot at index 0;
            # bytes slot 1 cannot consume that boolean.
            if len(decs)==2 and initial:
                if not self.expression(initial):
                    return False
                role=native_call(self,initial)
                if (not role or role['role'] not in {'call','delegatecall','callcode','staticcall'}
                        or decs[0] and _type(decs[0])!='bool'
                        or decs[1] and (_type(decs[1]) not in {'bytes','bytes memory'} or _attrs(decs[1]).get('storageLocation')!='memory')):
                    return False
                present=[d for d in decs if d]
                if not present or any(not check.span(d) for d in present): return False
                prefix='(' + (',' if decs[0] is None else '')
                separators=([','] if len(present)==2 else []) + [(',' if decs[1] is None else '')+')=']
                return check.expr_parts(raw,[*present,initial],separators,prefix=prefix,
                    suffix=';' if check.text(raw).endswith(';') else '')
            if len(decs)!=1 or not decs[0] or ' storage' in _type(decs[0]) or not check.span(decs[0]): return False
            if initial is None: return check.expr_parts(raw,decs,[],suffix=';' if check.text(raw).endswith(';') else '')
            return self.expression(initial) and check.expr_parts(raw,[decs[0],initial],['='],suffix=';' if check.text(raw).endswith(';') else '')
        if kind=='Return':
            expression=raw.get('expression',next(iter(_children(raw)),None))
            return (check.text(raw).strip(';')=='return' if expression is None else self.expression(expression)
                and check.expr_parts(raw,[expression],[],prefix='return',suffix=';' if check.text(raw).endswith(';') else ''))
        if kind=='PlaceholderStatement': return modifier and check.text(raw).strip(';')=='_'
        if kind=='EmitStatement':
            # Known event invocation has no output and cannot hide a guard/helper.
            call=part(raw,'eventCall'); parts=check.call(call)
            target=self.view.raw.get(_attrs(_callee(call)).get('referencedDeclaration'),{})
            return bool(parts and _node_kind(target)=='EventDefinition' and all(self.expression(a) for a in parts[1])
                and check.expr_parts(raw,[call],[],prefix='emit',suffix=';' if check.text(raw).endswith(';') else ''))
        if kind=='Throw': return check.text(raw).strip(';')=='throw'
        return False

    def scope(self, raw):
        mods=self.definition(raw)
        reasons=[]; resolved=[]
        if mods is None or not self.statements(self.body(raw)):
            reasons.append('incomplete_or_unsupported_function_scope')
        for mod in mods or []:
            name=mod.get('modifierName',next(iter(_children(mod)),{}))
            ref=_attrs(name).get('referencedDeclaration')
            target=self.view.raw.get(ref,{})
            if (_node_kind(target)!='ModifierDefinition' or self.definition(target) is None or self.parameters(target)
                    or mod.get('arguments',_children(mod)[1:]) or not self.statements(self.body(target),modifier=True)
                    or sum(_node_kind(n)=='PlaceholderStatement' for n,_ in _ast_walk(target))!=1):
                reasons.append('incomplete_or_unsupported_modifier_scope')
            else: resolved.append(target)
        return dict(function=raw,modifiers=resolved,complete=not reasons,reasons=sorted(set(reasons)))

    def node_id(self, raw):
        return self.graph.get('node_by_ast',{}).get(raw.get('id'))

    def path(self, source, target, kinds=('data',), hops=16):
        return find_dependency_path(dict(self.graph,edges=[e for e in self.graph['edges'] if e['kind'] in kinds]),source,target,hops)

    def refuse(self, rule, scope, reason=None):
        self.refusals.append(dict(rule_id=rule,function_ast_id=scope['function']['id'],file=self.view.file,
            snapshot_id=self.index['snapshot_id'],reasons=[reason] if reason else scope['reasons'],status='unknown'))

    def emit(self, rule, variant, raw, sink_id, swcs, witnesses, scope):
        if not sink_id or sink_id not in self.graph['nodes'] or raw.get('id') not in self.view.normal: return
        feature=self.view.identity(raw,'blind_'+rule+'_'+variant)
        feature.update(kind='structure_'+rule.lower(),rule_id=rule,variant=variant,basis='compiler_ast',reasons=[variant])
        if self.discovery:
            feature['basis']='source_ast_unique_lexical'
        self.features[feature['id']]=feature
        self.hits.append(dict(rule_id=rule,variant=variant,sink_id=sink_id,feature_id=feature['id'],feature_kind=feature['kind'],
            swc_hypotheses=swcs,witnesses=witnesses,basis='source_ast_unique_lexical' if self.discovery else 'compiler_ast',status='pending',
            file=self.view.file,snapshot_id=self.index['snapshot_id'],function_ast_id=scope['function']['id'],
            witness_node_ids=sorted({sink_id,*[w['node_id'] for w in witnesses if w.get('node_id')]}),
            witness_edge_ids=sorted({edge for w in witnesses for edge in w.get('edge_ids',[])}),
            completeness_evidence=dict(status='complete',function_ast_id=scope['function']['id'],
                modifier_ast_ids=[m['id'] for m in scope['modifiers']],basis='independent_source_coverage_scan')))
