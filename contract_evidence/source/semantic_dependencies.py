"""Partial intraprocedural AST data/control dependence, never CFG proximity.

Definitions are keyed by resolved Solidity declarations. Branch joins retain only
identical reaching definitions; loops, aliases and unknown effects deliberately
lose information. A missing path consequently proves neither independence nor
safety. IDs and offsets come from the already validated source index.
"""
from collections import deque
import re
from .source_index import _attrs, _ast_walk, _callee, _call_configuration, _id, _mask, _node_kind, _ungroup_expression


def _children(node):
    if 'nodeType' not in node:
        return [x for x in node.get('children', []) if isinstance(x, dict)]
    result = []
    for key, value in node.items():
        if key in {'typeDescriptions', 'documentation'}:
            continue
        if isinstance(value, dict) and 'nodeType' in value:
            result.append(value)
        elif isinstance(value, list):
            result.extend(x for x in value if isinstance(x, dict) and 'nodeType' in x)
    return result


def _type(node):
    attrs = _attrs(node)
    return attrs.get('type', attrs.get('typeDescriptions', {}).get('typeString', '')) or ''


def _assembly_store(raw):
    return (any(_node_kind(n) == 'YulFunctionCall' and n.get('functionName', {}).get('name') == 'sstore'
                for n, _ in _ast_walk(raw)) or bool(re.search(r'\bsstore\s*\(', _mask(_attrs(raw).get('operations', '')))))


def _call_kind(node, declarations=None):
    """Require native compiler function types; spelling alone is insufficient."""
    if _node_kind(node) != 'FunctionCall' or _call_configuration(node):
        return None
    callee = _ungroup_expression(_callee(node))
    while _node_kind(callee) in {'FunctionCallOptions', 'FunctionCall'}:
        if _node_kind(callee) == 'FunctionCall' and not _call_configuration(callee):
            break
        callee = _ungroup_expression(_callee(callee))
        if _node_kind(callee) == 'MemberAccess' and _attrs(callee).get('memberName', _attrs(callee).get('member_name')) in {'value', 'gas'}:
            callee = _ungroup_expression(_callee(callee))
    attrs, signature = _attrs(callee), _type(callee)
    name = attrs.get('name', attrs.get('value'))
    if (_node_kind(callee) == 'Identifier' and name in {'selfdestruct', 'suicide'}
            and signature.startswith('function (') and (
                str(attrs.get('typeDescriptions', {}).get('typeIdentifier', '')).startswith('t_function_selfdestruct_')
                or declarations is not None and attrs.get('referencedDeclaration') not in declarations
                and signature in {'function (address)', 'function (address payable)'})):
        return 'destruction'
    if signature.startswith('function (') and (' external' in signature or any(
            marker in signature for marker in (' barecall', ' baredelegatecall', ' barestaticcall', ' callcode'))):
        return 'external_call'
    member = attrs.get('memberName', attrs.get('member_name'))
    if (_node_kind(callee) == 'MemberAccess' and member in {'call', 'delegatecall', 'staticcall', 'callcode', 'send', 'transfer'}
            and attrs.get('referencedDeclaration') is None and signature.startswith('function (')
            and _type(_callee(callee)).startswith('address')):
        return 'external_call'
    return None


class _ASTView:
    """Validated raw/normalized correspondence; never key Yul's absent IDs."""
    def __init__(self, index, file_path):
        self.index, self.file = index, file_path
        artifact = index.get('compiler_ast') or {}
        self.root = artifact.get('ast', artifact.get('AST', artifact))
        self.normal = {n['id']: n for n in index.get('ast_nodes', []) if type(n.get('id')) is int}
        self.raw = {n['id']: n for n, _ in _ast_walk(self.root)
                    if type(n.get('id')) is int and n['id'] in self.normal}
        self.declarations = {d['ast_id']: d for d in index.get('declarations', [])
                             if d.get('indexing_mode') == 'ast' and type(d.get('ast_id')) is int}
        self.available = _node_kind(self.root) == 'SourceUnit' and bool(self.raw)

    def owner(self, node):
        span = self.normal.get(node.get('id'))
        if not span:
            return None
        candidates = [d for d in self.declarations.values()
                      if d['start'] <= span['start'] and span['end'] <= d['end']]
        return min(candidates, key=lambda d: d['end'] - d['start']) if candidates else None

    def identity(self, node, prefix='semantic'):
        span, owner = self.normal[node['id']], self.owner(node)
        return dict(id=_id(prefix, self.file, self.index['snapshot_id'], node['id'], span['start'], span['end']),
                    ast_id=node['id'], file=self.file, snapshot_id=self.index['snapshot_id'],
                    declaration_id=owner['id'] if owner else None,
                    function_ast_id=owner['ast_id'] if owner else None,
                    start=span['start'], end=span['end'])


class _Builder:
    def __init__(self, view, discovery=None):
        self.view = view
        self.discovery = discovery
        self.graph = dict(nodes={}, edges=[], sinks=[], node_by_ast={}, statement_aliases={}, status='partial', limitations=[])
        self.limits = {'intraprocedural_only', 'branch_joins_require_identical_definitions'}
        self.edges = {}
        self.state = {i for i, n in view.raw.items() if _node_kind(n) == 'VariableDeclaration'
                      and (discovery.is_state(n) if discovery else _attrs(n).get('stateVariable'))}
        self.alias = {i for i, n in view.raw.items() if _node_kind(n) == 'VariableDeclaration'
                      and i not in self.state and (' storage' in _type(n) or _attrs(n).get('storageLocation') == 'storage')}
        if self.alias:
            self.limits.add('unsupported_storage_alias')
        self.controls = []
        self.branch = []
        self.pending_effects = {}
        self.storage_epochs = {}
        self.unresolved_returns = set()

    def configuration(self, raw):
        return self.discovery.call_configuration(raw) if self.discovery else _call_configuration(raw)

    def call_kind(self, raw):
        if not self.discovery:
            return _call_kind(raw, self.view.raw)
        role = self.discovery.native_call(raw)
        if role:
            if role['role'] == 'suicide': return 'destruction'
            if role['role'] in {'call','callcode','delegatecall','send'}: return 'external_call'
        return None

    def storage_access(self, raw, env):
        """Exact direct access; different mapping keys never share an effect."""
        def fingerprint(node):
            kind, attrs = _node_kind(node), _attrs(node)
            if kind == 'Literal':
                return ('literal', attrs.get('kind'), attrs.get('value'))
            if kind == 'Identifier':
                ref = self.reference(node)
                if ref is not None:
                    return ('declaration', ref, env.get(ref))
                if attrs.get('name', attrs.get('value')) in {'msg', 'tx', 'block'} and _type(node) in {'msg', 'tx', 'block'}:
                    return ('builtin', attrs.get('name', attrs.get('value')))
            if kind == 'MemberAccess':
                base = fingerprint(_callee(node))
                if base:
                    return ('member', base, attrs.get('memberName', attrs.get('member_name')))
            return None
        projections = []
        raw = _ungroup_expression(raw)
        while _node_kind(raw) in {'IndexAccess', 'MemberAccess'}:
            children = _children(raw)
            if _node_kind(raw) == 'IndexAccess':
                idx = raw.get('indexExpression', children[1] if len(children) > 1 else {})
                key = fingerprint(idx)
                if key is None:
                    return None
                projections.append(('index', key))
                raw = raw.get('baseExpression', children[0] if children else {})
            else:
                attrs = _attrs(raw)
                projections.append(('member', attrs.get('referencedDeclaration'), attrs.get('memberName', attrs.get('member_name'))))
                raw = _callee(raw)
        ref = self.target(raw)
        if ref in self.state:
            return (_id('storage_access', self.view.file, self.view.index['snapshot_id'], ref, projections), ref)
        return None

    def reads(self, raw, env):
        if raw.get('id') in self.unresolved_returns:
            return set()
        access = self.storage_access(raw, env)
        if access:
            return {access}
        if _node_kind(raw) == 'IndexAccess':
            return set()
        result = set()
        for child in _children(raw):
            result |= self.reads(child, env)
        return result

    def record_reads(self, key, direct, uses):
        if not key:
            return
        reads = {(a, s, self.storage_epochs.get(s, 0)) for a, s in direct}
        for source, _ in uses:
            reads.update((r['storage_access_id'], r['symbol'], r['version']) for r in self.graph['nodes'][source].get('storage_reads', []))
        self.graph['nodes'][key]['storage_reads'] = [dict(storage_access_id=a, symbol=s, version=v) for a, s, v in sorted(reads)]

    def node(self, raw, sink=None):
        if raw.get('id') not in self.view.normal or not self.view.owner(raw):
            self.limits.add('unmapped_ast_node_or_function')
            return None
        ident = self.view.identity(raw)
        key = ident['id']
        if key not in self.graph['nodes']:
            if len(self.graph['nodes']) >= 4096:
                self.limits.add('node_limit_4096')
                return None
            self.graph['nodes'][key] = dict(ident, kind=_node_kind(raw), sink_kind=sink, branches=list(self.branch))
            self.graph['node_by_ast'][raw['id']] = key
            if sink:
                self.graph['sinks'].append(key)
            for guard, arm in self.controls:
                self.edge(guard, key, 'control', branch=arm)
        return key

    def edge(self, source, target, kind='data', **witness):
        if not source or not target or source == target:
            return
        a, b = self.graph['nodes'][source], self.graph['nodes'][target]
        if a['function_ast_id'] != b['function_ast_id']:
            return
        if len(self.edges) >= 16384:
            self.limits.add('edge_limit_16384')
            return
        key = _id('dependency', source, target, kind, sorted(witness.items()))
        self.edges[key] = dict(id=key, source=source, target=target, kind=kind,
                              basis='source_ast_unique_lexical' if self.discovery else 'compiler_ast', **witness)

    def reference(self, raw):
        if self.discovery:
            resolution = self.discovery.reference(raw)
            return resolution['declaration_id'] if resolution and resolution['declaration_id'] not in self.alias else None
        ref = _attrs(raw).get('referencedDeclaration')
        return ref if type(ref) is int and ref in self.view.raw and ref not in self.alias else None

    def target(self, raw):
        raw = _ungroup_expression(raw)
        if _node_kind(raw) == 'Identifier':
            return self.reference(raw)
        return None

    def storage_target(self, raw):
        raw = _ungroup_expression(raw)
        while _node_kind(raw) in {'IndexAccess', 'MemberAccess'}:
            raw = raw.get('baseExpression', raw.get('expression', (_children(raw) or [{}])[0]))
        return self.target(raw) in self.state

    def expr(self, raw, env):
        if not isinstance(raw, dict):
            return set()
        kind, children, attrs = _node_kind(raw), _children(raw), _attrs(raw)
        if kind == 'Identifier':
            ref = self.reference(raw)
            return {(env[ref], ref)} if ref in env else set()
        if kind in {'Literal', 'ElementaryTypeNameExpression'}:
            return set()
        if kind == 'Assignment' or kind == 'UnaryOperation' and attrs.get('operator') in {'++', '--', 'delete'}:
            lhs = raw.get('leftHandSide', raw.get('subExpression', children[0] if children else {}))
            rhs = raw.get('rightHandSide', children[1] if len(children) > 1 else None)
            uses = self.expr(rhs, env)
            if attrs.get('operator') not in {'=', 'delete'}:
                uses |= self.expr(lhs, env)
            ref = self.target(lhs)
            access = self.storage_access(lhs, env)
            key = self.node(raw, 'storage_write' if self.storage_target(lhs) else None)
            for source, symbol in uses:
                self.edge(source, key, symbol=symbol)
            self.record_reads(key, self.reads(rhs, env) if isinstance(rhs, dict) else set(), uses)
            if access:
                pending = self.pending_effects.pop(access[0], None)
                if pending:
                    self.edge(pending, key, 'effect', symbol=access[1], storage_access_id=access[0],
                              witness='storage_value_call_then_write', ordering='same_structured_branch')
                # Another indexed write may alias this access at runtime. Do
                # not carry a pending effect past any intervening state write.
                self.pending_effects.clear()
                self.storage_epochs[access[1]] = self.storage_epochs.get(access[1], 0) + 1
            if ref is not None and key:
                env[ref] = key
            else:
                self.limits.add('unsupported_aggregate_or_alias_write')
                env.clear()
                if not access:
                    self.pending_effects.clear()
            return {(key, ref)} if key else set()
        if kind in {'Conditional'} or kind == 'BinaryOperation' and attrs.get('operator') in {'&&', '||'}:
            self.limits.add('unsupported_conditional_expression')
            for child in children:
                self.pending_effects.clear()
                self.expr(child, dict(env))
            env.clear()
            self.pending_effects.clear()
            return set()
        uses = set()
        for child in children:
            uses |= self.expr(child, env)
        if kind not in {'BinaryOperation', 'UnaryOperation', 'FunctionCall', 'MemberAccess', 'IndexAccess'}:
            return uses
        sink = self.call_kind(raw)
        key = self.node(raw, sink)
        for source, symbol in uses:
            self.edge(source, key, symbol=symbol)
        self.record_reads(key, self.reads(raw, env), uses)
        if kind == 'FunctionCall':
            callee = _ungroup_expression(_callee(raw))
            callee_attrs = _attrs(callee)
            name = callee_attrs.get('name', callee_attrs.get('value'))
            conversion = attrs.get('kind') == 'typeConversion' or attrs.get('type_conversion') is True
            builtin = (callee_attrs.get('referencedDeclaration') or 0) < 0 and name in {'require', 'assert', 'keccak256', 'sha256', 'ripemd160', 'ecrecover', 'addmod', 'mulmod', 'blockhash'}
            if self.discovery and (self.discovery.native_call(raw) or {}).get('role') == 'sha3':
                # A native hash is pure, but its output is not an argument port.
                self.unresolved_returns.add(raw.get('id'))
                return set()
            if sink:
                self.pending_effects.clear()
                if key:
                    self.pending_effects.update({r['storage_access_id']: key for r in self.graph['nodes'][key].get('storage_reads', [])
                                                 if r['version'] == self.storage_epochs.get(r['symbol'], 0)})
                for ref in self.state:
                    env.pop(ref, None)
            elif not conversion and not builtin and not self.configuration(raw) and not (self.discovery and self.discovery.native_call(raw)):
                self.limits.add('unsupported_call_effects_or_dispatch')
                env.clear()
                self.pending_effects.clear()
                # Arguments are inputs, not a proof of how an unknown callee
                # computes its return value. Do not identify input/output ports.
                self.unresolved_returns.add(raw.get('id'))
                return set()
        return {(key, None)} if key else set()

    def statement(self, raw, env):
        if not isinstance(raw, dict):
            return True
        kind, children = _node_kind(raw), _children(raw)
        if kind in {'Block', 'UncheckedBlock'}:
            if kind == 'UncheckedBlock':
                self.limits.add('unchecked_arithmetic_semantics_not_modeled')
            for child in children:
                if not self.statement(child, env):
                    return False
        elif kind == 'VariableDeclarationStatement':
            declarations = raw.get('declarations', [c for c in children if _node_kind(c) == 'VariableDeclaration'])
            initial = raw.get('initialValue', next((c for c in reversed(children) if _node_kind(c) != 'VariableDeclaration'), None))
            uses = self.expr(initial, env)
            key = self.node(raw)
            for source, symbol in uses:
                self.edge(source, key, symbol=symbol)
            self.record_reads(key, self.reads(initial, env) if isinstance(initial, dict) else set(), uses)
            if len(declarations) == 1 and declarations[0] and declarations[0].get('id') not in self.alias and key:
                env[declarations[0]['id']] = key
            else:
                self.limits.add('unsupported_tuple_or_alias_definition')
                for dec in declarations:
                    if dec:
                        env.pop(dec.get('id'), None)
        elif kind == 'IfStatement':
            condition = raw.get('condition', children[0] if children else {})
            true = raw.get('trueBody', children[1] if len(children) > 1 else None)
            false = raw.get('falseBody', children[2] if len(children) > 2 else None)
            deps = self.expr(condition, env)
            guard = self.node(condition)
            if guard and raw.get('id') in self.view.normal:
                span = self.graph['nodes'][guard]
                self.graph['statement_aliases'][raw['id']] = dict(node_id=guard, statement_ast_id=raw['id'],
                    condition_ast_id=condition.get('id'), basis='if_condition', start=span['start'], end=span['end'])
            for source, symbol in deps:
                self.edge(source, guard, symbol=symbol)
            branches = []
            before_effects = dict(self.pending_effects)
            for label, body in (('true', true), ('false', false)):
                self.pending_effects = dict(before_effects)
                branch = {'condition_ast_id': condition.get('id'), 'arm': label}
                self.branch.append(branch)
                self.controls.append((guard, branch))
                branch_env = dict(env)
                alive = self.statement(body, branch_env)
                branches.append((branch_env, alive))
                self.controls.pop()
                self.branch.pop()
            live = [e for e, alive in branches if alive]
            env.clear()
            self.pending_effects.clear()
            if live:
                env.update({ref: definition for ref, definition in live[0].items()
                            if all(e.get(ref) == definition for e in live)})
            return bool(live)
        elif kind in {'ForStatement', 'WhileStatement', 'DoWhileStatement', 'TryStatement', 'InlineAssembly'}:
            self.limits.add('unsupported_loop' if kind in {'ForStatement', 'WhileStatement', 'DoWhileStatement'} else 'unsupported_' + kind)
            env.clear()
            self.pending_effects.clear()
            if kind == 'InlineAssembly' and _assembly_store(raw):
                self.node(raw, 'storage_write')
        elif kind in {'Return', 'RevertStatement', 'Throw'}:
            for child in children:
                self.expr(child, env)
            return False
        elif kind == 'ExpressionStatement':
            for child in children:
                self.expr(child, env)
        elif kind in {'EmitStatement', 'PlaceholderStatement', 'Break', 'Continue'}:
            self.limits.add('unsupported_statement_' + kind)
            env.clear()
            self.pending_effects.clear()
        else:
            self.limits.add('unsupported_statement_' + kind)
            env.clear()
            self.pending_effects.clear()
        return True

    def build(self):
        for ast_id in sorted(self.view.declarations):
            self.pending_effects.clear()
            self.storage_epochs.clear()
            function = self.view.raw.get(ast_id, {})
            if _node_kind(function) != 'FunctionDefinition':
                self.limits.add('modifier_execution_not_modeled')
                continue
            if any(_node_kind(c) == 'ModifierInvocation' for c in _children(function)):
                self.limits.add('modifier_execution_not_modeled')
                continue
            body = function.get('body', next((c for c in _children(function) if _node_kind(c) == 'Block'), None))
            env = {}
            if self.discovery:
                for parameter in self.discovery.check.params(function):
                    key = self.node(parameter)
                    if key: env[parameter['id']] = key
            self.statement(body, env)
        # Inventory verified sinks even inside unsupported flow. Such isolated
        # nodes carry no invented dependence edges through the omitted region.
        for raw in self.view.raw.values():
            kind = _node_kind(raw)
            sink = self.call_kind(raw)
            if kind in {'Assignment', 'UnaryOperation'}:
                children = _children(raw)
                lhs = raw.get('leftHandSide', raw.get('subExpression', children[0] if children else {}))
                if self.storage_target(lhs) and (kind == 'Assignment' or _attrs(raw).get('operator') in {'++', '--', 'delete'}):
                    sink = 'storage_write'
            if kind == 'InlineAssembly' and _assembly_store(raw):
                sink = 'storage_write'
            if sink:
                self.node(raw, sink)
        self.graph['edges'] = sorted(self.edges.values(), key=lambda e: e['id'])
        self.graph['sinks'].sort()
        self.graph['limitations'] = sorted(self.limits)
        self.graph['blind_spots'] = _blind_spots(self.view, self.graph)
        if self.discovery:
            from .discovery_ast import SCHEMA
            self.graph['discovery_basis'] = SCHEMA
            self.graph['discovery_resolutions'] = [r for n in self.view.raw.values() if (r := self.discovery.reference(n))]
        return self.graph


def _blind_spots(view, graph):
    """Risk sinks plus actual structural features in a bounded resolved chain."""
    from .opaque_regions import detect_opaque_regions
    regions = detect_opaque_regions(view.index, view.file)
    calls = {}
    for raw in view.raw.values():
        if _node_kind(raw) != 'FunctionCall':
            continue
        callee = _ungroup_expression(_callee(raw))
        ref = _attrs(callee).get('referencedDeclaration')
        owner = view.owner(raw)
        # Only direct internal calls, with a known implementation in this file.
        if (_node_kind(callee) == 'Identifier' and ref in view.declarations and owner
                and ' external' not in _type(callee)):
            calls.setdefault(owner['ast_id'], []).append((ref, view.identity(raw)['id']))
    result = []
    for sink_id in graph['sinks']:
        owner = graph['nodes'][sink_id]['function_ast_id']
        queue = deque([(owner, [], [owner])])
        visited = set()
        while queue:
            function, path, functions = queue.popleft()
            if function in visited:
                continue
            visited.add(function)
            for region in regions:
                if region['function_ast_id'] == function:
                    result.append(dict(sink_id=sink_id, feature_id=region['id'], feature_kind=region['kind'],
                                       call_path=path, function_ast_ids=functions, basis='compiler_ast'))
            if len(path) >= 4:
                if calls.get(function):
                    graph['limitations'].append('blind_feature_call_depth_limit_4')
                continue
            for target, call_id in sorted(calls.get(function, [])):
                if target not in functions:
                    queue.append((target, path + [call_id], functions + [target]))
    graph['limitations'] = sorted(set(graph['limitations']))
    return sorted(result, key=lambda b: (b['sink_id'], b['feature_id'], b['call_path']))


def build_semantic_graph(index, file_path):
    """Build a bounded, explicitly partial graph from a validated program index."""
    view = _ASTView(index, file_path)
    if not view.available:
        return dict(nodes={}, edges=[], sinks=[], node_by_ast={}, statement_aliases={}, status='unavailable', blind_spots=[],
                    limitations=['validated_source_unit_ast_unavailable'])
    return _Builder(view).build()


def build_discovery_semantic_graph(index, file_path):
    """Explicit discovery-only legacy recovery; native graph API is unchanged."""
    from .discovery_ast import DiscoveryAST
    discovery = DiscoveryAST(index, file_path)
    if not discovery.available or not discovery.source_unit_complete:
        graph = build_semantic_graph(index, file_path)
        graph['limitations'] = sorted(set(graph['limitations']) | {discovery.reason})
        return graph
    return _Builder(_ASTView(index, file_path), discovery).build()


def find_dependency_path(graph, source_id, target_id, max_hops):
    """Return a directed witness; incompatible branch constraints are refused."""
    if type(max_hops) is not int or max_hops < 0:
        raise ValueError('max_hops must be a nonnegative integer')
    nodes = graph.get('nodes', {})
    if source_id not in nodes or target_id not in nodes:
        return None
    source, target = nodes[source_id], nodes[target_id]
    scope = ('file', 'snapshot_id', 'function_ast_id')
    if any(source.get(key) != target.get(key) for key in scope) or source.get('function_ast_id') is None:
        return None
    outgoing = {}
    for edge in graph.get('edges', []):
        if edge.get('kind') in {'data', 'control', 'effect'}:
            outgoing.setdefault(edge['source'], []).append(edge)
    queue = deque([(source_id, [source_id], [], {})])
    seen = set()
    while queue:
        current, path, edge_ids, constraints = queue.popleft()
        constraints = dict(constraints)
        compatible = True
        for branch in nodes[current].get('branches', []):
            condition, arm = branch['condition_ast_id'], branch['arm']
            if condition in constraints and constraints[condition] != arm:
                compatible = False
            constraints[condition] = arm
        if not compatible:
            continue
        if current == target_id:
            return dict(node_ids=path, edge_ids=edge_ids, hops=len(edge_ids))
        state = (current, tuple(sorted(constraints.items())))
        if state in seen or len(edge_ids) >= max_hops:
            continue
        seen.add(state)
        for edge in sorted(outgoing.get(current, []), key=lambda e: e['id']):
            nxt = edge['target']
            if nxt not in path and nxt in nodes and all(nodes[nxt].get(k) == source.get(k) for k in scope):
                queue.append((nxt, path + [nxt], edge_ids + [edge['id']], constraints))
    return None
