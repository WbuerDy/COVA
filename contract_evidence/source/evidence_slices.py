"""Bounded source evidence under a finite intraprocedural structural policy.

No categories, reports, annotations or truth enter this module. A complete closure
means only that the supported structural obligations were included, never that
all semantic protection or possible execution paths have been proved.
"""
from collections import deque
from dataclasses import asdict, dataclass
import hashlib
from contract_evidence.common.schema import digest

from .source_index import _attrs, _ast_walk, _callee, _node_kind, _mask, build_program_index
from .semantic_dependencies import _ASTView, _children, _call_kind, build_semantic_graph, build_discovery_semantic_graph
from .slice_boundaries import STATEMENTS, syntax_boundary


@dataclass(frozen=True)
class SlicePolicy:
    max_segments: int = 24
    max_unique_chars: int = 4096
    max_hops: int = 3
    max_segment_chars: int = 4096

    def __post_init__(self):
        for name, value in asdict(self).items():
            if type(value) is not int or value < (0 if name == 'max_hops' else 1):
                raise ValueError(name + ' must be a ' + ('nonnegative' if name == 'max_hops' else 'positive') + ' integer')
        if self.max_segments > 24 or self.max_unique_chars > 4096 or self.max_hops > 3 or self.max_segment_chars > 4096:
            raise ValueError('slice policy cannot exceed the frozen structural-policy bounds')


DEFAULT_POLICY = SlicePolicy()
POLICY_ID = 'structural-intraprocedural-v2'
_COARSE = {'SourceUnit', 'ContractDefinition', 'FunctionDefinition', 'ModifierDefinition', 'Block',
           'UncheckedBlock', 'IfStatement', 'ForStatement', 'WhileStatement', 'DoWhileStatement',
           'TryStatement', 'InlineAssembly'}
_SUPPORTED = {'Block', 'ExpressionStatement', 'VariableDeclarationStatement', 'VariableDeclaration',
              'IfStatement', 'Return', 'RevertStatement', 'Throw', 'EmitStatement', 'ParameterList',
              'Identifier', 'IdentifierPath', 'Literal', 'Assignment', 'BinaryOperation', 'UnaryOperation',
              'FunctionCall', 'FunctionCallOptions', 'MemberAccess', 'IndexAccess', 'ElementaryTypeNameExpression',
              'ElementaryTypeName', 'Mapping', 'ArrayTypeName', 'UserDefinedTypeName'}
_PURE_BUILTINS = {'require', 'assert', 'revert', 'keccak256', 'sha256', 'ripemd160', 'ecrecover',
                  'addmod', 'mulmod', 'blockhash'}


def policy_metadata(policy=DEFAULT_POLICY):
    if not isinstance(policy, SlicePolicy):
        raise ValueError('policy must be SlicePolicy')
    return dict(policy_id=POLICY_ID, policy_sha256=digest(dict(id=POLICY_ID, **asdict(policy))))


def _builtin(raw, names):
    if raw is None:
        return False
    callee = _callee(raw)
    attrs = _attrs(callee)
    ref = attrs.get('referencedDeclaration')
    return (_node_kind(raw) == 'FunctionCall' and _node_kind(callee) == 'Identifier'
            and type(ref) is int and ref < 0 and attrs.get('name', attrs.get('value')) in names)


def _statement_expression(raw):
    return raw.get('expression', (_children(raw) or [{}])[0]) if _node_kind(raw) == 'ExpressionStatement' else raw


def _terminal(raw):
    # Compact solc emits falseBody: null for an absent, live empty else arm.
    if not isinstance(raw, dict):
        return False
    kind = _node_kind(raw)
    if kind in {'Return', 'RevertStatement', 'Throw'}:
        return True
    if kind == 'ExpressionStatement':
        return _builtin(_statement_expression(raw), {'revert'})
    if kind == 'Block':
        return bool(_children(raw)) and _terminal(_children(raw)[-1])
    return False


def _union_size(segments):
    total = 0
    for file in {s['file'] for s in segments}:
        end = -1
        for left, right in sorted((s['start'], s['end']) for s in segments if s['file'] == file):
            total += max(0, right - max(left, end))
            end = max(end, right)
    return total


def _plan(files, graphs, seeds, policy):
    """Construct obligations from raw AST relationships, independently of slice flags."""
    requests, unknown, invalid = {}, [], []
    seed_ast_ids = {(s.get('file'),s.get('ast_id')) for s in seeds}
    views = {path: _ASTView(file.get('index', {}), path) for path, file in files.items()}
    parents = {path: {child.get('id'): raw for raw in view.raw.values() for child in _children(raw)}
               for path, view in views.items()}
    queue = deque()
    checked = set()
    def unresolved(reason, path=None, ast_id=None):
        item = dict(reason=reason, file=path, ast_id=ast_id)
        if item not in unknown:
            unknown.append(item)
    def put(path, raw, role, witnesses, start, end):
        view = views[path]
        source = files[path]['source']
        key = (path, raw['id'], role)
        if key not in requests:
            owner = view.owner(raw)
            quote = source[start:end]
            requests[key] = dict(id='segment-' + digest([path, files[path]['snapshot_id'], raw['id'], start, end, role])[:24],
                file=path, snapshot_id=files[path]['snapshot_id'], ast_id=raw['id'],
                function_ast_id=owner['ast_id'] if owner else None, start=start, end=end, quote=quote,
                quote_sha256=hashlib.sha256(quote.encode()).hexdigest(), role=role, witnesses=[])
        for witness in witnesses:
            if witness not in requests[key]['witnesses']:
                requests[key]['witnesses'].append(witness)
    def add(path, raw, role, witness, *, whole_statement=False):
        view, source = views[path], files[path]['source']
        span = view.normal.get(raw.get('id'))
        if not span or _node_kind(raw) in _COARSE:
            unresolved('unsupported_segment_boundary', path, raw.get('id'))
            return
        start, end = span.get('start'), span.get('end')
        if type(start) is not int or type(end) is not int or not 0 <= start < end <= len(source):
            unresolved('invalid_segment_boundary', path, raw.get('id')); return
        boundary = syntax_boundary(raw, view, parents[path], source,
            on_invalid=lambda ast_id: unresolved('invalid_control_header_binding', path, ast_id))
        if whole_statement and boundary:
            selected, start, end, syntax_witness = boundary
            put(path, selected, role, [witness, syntax_witness], start, end)
            return
        # Some compiler versions omit the immediately adjacent semicolon.
        if _node_kind(raw) in STATEMENTS and source[end:end+1] == ';':
            end += 1
        put(path, raw, role, [witness], start, end)
        # Preserve existing condition evidence and its role. Header evidence is
        # a distinct obligation, with the same whole-segment budget rules.
        if boundary and boundary[3]['kind'] == 'control_header':
            selected, start, end, syntax_witness = boundary
            put(path, selected, 'control_header', [witness, syntax_witness], start, end)
    for seed in seeds:
        path = seed.get('file'); view = views.get(path)
        raw = view.raw.get(seed.get('ast_id')) if view else None
        file = files.get(path, {})
        if not raw or not view.available:
            invalid.append(dict(reason='source_ast_unavailable', node_id=seed.get('id'))); continue
        source = file.get('source', '')
        ident = view.identity(raw)
        owner = view.owner(raw)
        if (seed.get('kind') in _COARSE or _node_kind(raw) in _COARSE or not owner
                or file.get('snapshot_id') != hashlib.sha256(source.encode()).hexdigest()
                or view.index.get('source') != source
                or any(seed.get(k) != ident.get(k) for k in ('ast_id','file','snapshot_id','function_ast_id','start','end'))
                or seed.get('kind', _node_kind(raw)) != _node_kind(raw)):
            invalid.append(dict(reason='invalid_seed_binding', node_id=seed.get('id'))); continue
        add(path, raw, 'seed', dict(kind='seed', node_id=seed.get('id')), whole_statement=True)
        queue.append((path, raw, 0, seed.get('id')))
    while queue:
        path, raw, hops, seed_id = queue.popleft()
        key = (path, raw['id'], seed_id)
        if key in checked:
            continue
        checked.add(key)
        view, graph = views[path], graphs.get(path, {})
        owner = view.owner(raw)
        if not owner:
            unresolved('function_owner_unavailable', path, raw['id']); continue
        function = view.raw.get(owner['ast_id'], {})
        for child, _ in _ast_walk(function):
            kind = _node_kind(child)
            if child is function:
                continue
            if kind == 'ModifierInvocation':
                unresolved('modifier_execution_unresolved', path, child.get('id'))
            elif kind not in _SUPPORTED:
                unresolved('unsupported_scope_syntax', path, child.get('id'))
            if kind == 'FunctionCall' and not (_builtin(child, _PURE_BUILTINS)
                    or _attrs(child).get('kind') == 'typeConversion' or _attrs(child).get('type_conversion') is True
                    or (path,child.get('id')) in seed_ast_ids and _call_kind(child, view.raw)):
                unresolved('helper_or_call_execution_unresolved', path, child.get('id'))
            # Validate full statement coverage; an incomplete AST cannot prove
            # an empty guard set. Comments/whitespace and braces are not code.
            if kind == 'Block' and child.get('id') in view.normal:
                span = view.normal[child['id']]
                masked = list(_mask(files[path]['source'])[span['start']:span['end']])
                for stmt in _children(child):
                    sub = view.normal.get(stmt.get('id'))
                    if sub:
                        for i in range(max(0, sub['start']-span['start']), min(len(masked), sub['end']-span['start'])):
                            masked[i] = ' '
                        after = sub['end']-span['start']
                        if 0 <= after < len(masked) and masked[after] == ';':
                            masked[after] = ' '
                if ''.join(masked).strip().strip('{}').strip():
                    unresolved('incomplete_statement_coverage', path, child.get('id'))
        target = raw
        # Walk only the AST ancestry path; sibling-branch guards never dominate.
        while target.get('id') in parents[path]:
            parent = parents[path][target['id']]
            kind, children = _node_kind(parent), _children(parent)
            if parent.get('id') == function.get('id'):
                break
            if kind in {'IfStatement', 'ForStatement', 'WhileStatement', 'DoWhileStatement'}:
                condition = parent.get('condition', children[0] if children else {})
                if condition.get('id') != target.get('id'):
                    arm = 'postcondition' if kind == 'DoWhileStatement' else 'true'
                    false = parent.get('falseBody', children[2] if kind == 'IfStatement' and len(children)>2 else {})
                    if false and false.get('id') == target.get('id'):
                        arm = 'false'
                    add(path, condition, 'enclosing_condition', dict(kind='enclosing_condition', controlled_ast_id=raw['id'], branch=arm))
                    queue.append((path, condition, hops, seed_id))
            if kind in {'Block','UncheckedBlock'}:
                for previous in children:
                    if previous.get('id') == target.get('id'):
                        break
                    expression = _statement_expression(previous)
                    if _builtin(expression, {'require','assert'}):
                        add(path, expression, 'early_guard', dict(kind='structured_prefix', target_ast_id=raw['id']), whole_statement=True)
                        queue.append((path, expression, hops, seed_id))
                    elif _node_kind(previous) == 'IfStatement':
                        parts = _children(previous)
                        condition = previous.get('condition', parts[0] if parts else {})
                        true = previous.get('trueBody', parts[1] if len(parts)>1 else {})
                        false = previous.get('falseBody', parts[2] if len(parts)>2 else {})
                        if _terminal(true) != _terminal(false):
                            add(path, condition, 'early_exit_guard', dict(kind='continuation_condition', target_ast_id=raw['id'], branch='false' if _terminal(true) else 'true'))
                            queue.append((path, condition, hops, seed_id))
                        else:
                            unresolved('preceding_branch_reachability_unknown', path, previous.get('id'))
                    elif _node_kind(previous) in _COARSE or _terminal(previous):
                        unresolved('prefix_reachability_unknown', path, previous.get('id'))
            target = parent
        nid = graph.get('node_by_ast', {}).get(raw['id'])
        for edge in sorted(graph.get('edges', []), key=lambda e: e.get('id', '')):
            if edge.get('target') != nid or edge.get('kind') not in {'data','control','effect'}:
                continue
            dependency = graph.get('nodes', {}).get(edge.get('source'), {})
            dep = view.raw.get(dependency.get('ast_id'))
            if dep is None or dependency.get('function_ast_id') != owner['ast_id']:
                unresolved('dependency_binding_unavailable', path, dependency.get('ast_id')); continue
            if hops >= policy.max_hops:
                unresolved('dependency_hop_budget', path, dep['id']); continue
            add(path, dep, 'dependency', dict(kind=edge['kind'], edge_id=edge['id'], source=edge['source'], target=edge['target'], hops=hops+1), whole_statement=True)
            queue.append((path, dep, hops+1, seed_id))
    return requests, unknown, invalid


def _materialize(files, graphs, seeds, policy):
    metadata = policy_metadata(policy)
    if any(graph.get('discovery_basis') for graph in graphs.values()):
        metadata['graph_policy'] = 'source_bound_discovery_v1'
    requests, unresolved, invalid = _plan(files, graphs, seeds, policy)
    priority = {'seed':0, 'enclosing_condition':1, 'control_header':1, 'early_guard':2, 'early_exit_guard':2, 'dependency':3}
    ordered = sorted(requests.values(), key=lambda s:(priority[s['role']],s['file'],s['start'],s['end'],s['id']))
    segments, obligations = [], []
    for segment in ordered:
        segment['witnesses'].sort(key=digest)
        obligations.append(dict(segment_id=segment['id'], role=segment['role'], ast_id=segment['ast_id'], file=segment['file']))
        if (len(segments) >= policy.max_segments or segment['end']-segment['start'] > policy.max_segment_chars
                or _union_size(segments+[segment]) > policy.max_unique_chars):
            unresolved.append(dict(reason='segment_budget', segment_id=segment['id'], file=segment['file'], ast_id=segment['ast_id']))
        else:
            segments.append(segment)
    unresolved.extend(invalid)
    status = 'unavailable' if not requests else 'partial' if unresolved else 'complete'
    return dict(schema='evidence-slice-v1', **metadata, seed_ids=sorted(s.get('id','') for s in seeds),
        segments=segments, budgets=asdict(policy), usage=dict(segments=len(segments), unique_chars=_union_size(segments)),
        guard_closure=dict(status=status, policy_id=POLICY_ID, obligations=obligations,
                           included_segment_ids=[s['id'] for s in segments], unresolved=sorted(unresolved, key=digest)))


def extract_evidence_slice(files, graphs, seeds, *, policy=DEFAULT_POLICY):
    """Extract exact bounded segments from source-bound graph/AST seed operations."""
    return _materialize(files, graphs, list(seeds), policy)


class EvidenceSliceValidator:
    """Per-record trusted reconstruction; never retains producer graphs or flags."""
    def __init__(self, trusted_files, *, policy=DEFAULT_POLICY):
        self.policy = policy
        self.files, self.graphs = {}, {}
        self.discovery_graphs = None
        for path, original in trusted_files.items():
            source = original.get('source', '')
            snapshot = hashlib.sha256(source.encode()).hexdigest()
            index = build_program_index(source, snapshot, original.get('index', {}).get('compiler_ast'))
            self.files[path] = dict(source=source, snapshot_id=snapshot, index=index)
            self.graphs[path] = build_semantic_graph(index, path)

    def graphs_for(self, slice_value):
        """Select an allowed policy, always reconstructed from trusted inputs."""
        graphs = self.graphs
        if slice_value.get('graph_policy') == 'source_bound_discovery_v1':
            if self.discovery_graphs is None:
                self.discovery_graphs = {path: build_discovery_semantic_graph(file['index'], path) for path, file in self.files.items()}
            graphs = self.discovery_graphs
        return graphs

    def validate(self, slice_value, seeds):
        expected = _materialize(self.files, self.graphs_for(slice_value), list(seeds), self.policy)
        issues = []
        if expected != slice_value:
            issues.append('slice_does_not_match_independent_structural_reconstruction')
        if any(x['reason'] in {'invalid_seed_binding','source_ast_unavailable'} for x in expected['guard_closure']['unresolved']):
            issues.append('seed_not_bound_to_trusted_ast')
        valid = not issues
        return dict(valid=valid, issues=issues, status=expected['guard_closure']['status'] if valid else 'unavailable',
                    ranges=[dict(file=s['file'], start=s['start'], end=s['end']) for s in expected['segments']] if valid else [])


def validate_evidence_slice(slice_value, trusted_files, seeds, *, policy=DEFAULT_POLICY):
    """Rebuild from original inputs, not returned producer-owned indices.

    The reusable EvidenceSliceValidator amortizes reconstruction across groups.
    Shared policy planning defines obligations; source structures and expected
    contents are reconstructed independently from trusted input artifacts.
    """
    return EvidenceSliceValidator(trusted_files, policy=policy).validate(slice_value, seeds)
