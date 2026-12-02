"""Optional source-bound facts for reviewing an existing family outside the native sink protocol."""
from collections import defaultdict

from contract_evidence.collection.category_candidates import _direct_reports, _source_questions
from contract_evidence.compiler.compiler_builtins import hash_builtin_role
from contract_evidence.compiler.compiler_local_references import local_reference_metadata
from contract_evidence.evidence.model.family_judgment import _File
from contract_evidence.source.alignment_scopes import function_owner_id
from contract_evidence.source.blind_spots import structure_blind_spots
from contract_evidence.source.blind_spots.builtins import asset_exit, magic, native_call, part
from contract_evidence.source.semantic_dependencies import _children
from contract_evidence.source.source_index import _ast_walk, _attrs, _callee, _node_kind, _ungroup_expression


def _ref(unit, ident, role):
    node = unit.ast['nodes'][ident]
    a, b = node['start'], node['end']
    return dict(role=role, file=unit.alias, ast_id=ident, start=a, end=b, line=unit.line(a),
                end_line=unit.line(b-1), code=unit.code[a:b])


class _Collector:
    def __init__(self, unit, candidates, out):
        self.unit, self.out = unit, out
        self.nodes, self.raw = unit.ast['nodes'], unit.ast['raw']
        self.by_category = defaultdict(set)
        for row in candidates:
            for category in row['categories']:
                self.by_category[category].add(row['family'])
        self.by_owner = defaultdict(list)
        self.uses = defaultdict(list)
        for node in self.nodes.values():
            self.by_owner[function_owner_id(node, self.nodes)].append(node)
            if node['kind'] == 'Identifier':
                self.uses[node.get('referenced_declaration')].append(node)
        self.call_roles = {i: role for i, raw in self.raw.items()
                           if _node_kind(raw) == 'FunctionCall' and (role := native_call(unit.ctx, raw))}
        self.graph = {n['id']:n for n in unit.by_ast.values()
                      if n.get('file') == unit.path and n.get('snapshot_id') == unit.snapshot
                      and n.get('ast_id') in self.nodes and
                      (n['start'], n['end']) == (self.nodes[n['ast_id']]['start'], self.nodes[n['ast_id']]['end'])}

    def add(self, categories, ident, typ, basis, related=(), metadata=None, *, priority=1):
        families = set().union(*(self.by_category[c] for c in categories))
        if not families or ident not in self.nodes:
            return
        fact = _ref(self.unit, ident, 'operation')
        fact.update(type=typ, basis=basis, priority=priority, related=[_ref(self.unit, i, r)
                    for r, i in dict.fromkeys(related) if i in self.nodes], metadata=metadata or {})
        for family in families:
            self.out[family][(self.unit.alias, ident, typ)] = fact

    def branch_context(self, ident):
        """Source-bound predicates on this operation, with the original control role."""
        rows = self.unit.checks(ident)
        if not rows:
            return []
        owner = function_owner_id(self.nodes[ident], self.nodes)
        related = []
        for row in rows:
            matches = [n['id'] for n in self.by_owner[owner]
                       if self.unit.line(n['start']) == row['line']
                       and self.unit.code[n['start']:n['end']] == row['code']
                       and (row['role'] not in {'check_evaluates_operation', 'prefix_check'}
                            or n['kind'] == 'FunctionCall')]
            if len(matches) == 1:
                related.append((row['role'], matches[0]))
        return related

    def call_facts(self):
        for ident, role in self.call_roles.items():
            name, raw = role['role'], self.raw[ident]
            parents = list(self.unit.ctx.ancestors(raw))
            context = self.branch_context(ident)
            if name in {'call', 'send', 'delegatecall', 'callcode', 'staticcall'}:
                statement = next((p for p in parents if _node_kind(p) in {'ExpressionStatement',
                                  'VariableDeclarationStatement', 'Return', 'IfStatement'}), None)
                discarded = (statement and _node_kind(statement) == 'ExpressionStatement'
                             and _ungroup_expression(part(statement, 'expression')).get('id') == ident)
                typ = 'native_result_discarded' if discarded else 'native_result_consumed'
                related = ([('result_use', statement['id'])] if statement else []) + context
                self.add(['SWC-104'], ident, typ, 'compiler_native_return_use', related,
                         dict(call=name, use=_node_kind(statement or {})), priority=0 if discarded else 1)
            if name in {'delegatecall', 'selfdestruct', 'suicide'}:
                target = role.get('recipient') or {}
                category = 'SWC-112' if name == 'delegatecall' else 'SWC-106'
                self.add([category], ident, 'authority_sensitive_native_operation', 'compiler_native_call',
                         [('target',target.get('id')), *context], dict(call=name))
            payment = asset_exit(self.unit.ctx, raw)
            if not payment:
                continue
            args = [(k, payment[k]['id']) for k in ('recipient','value') if payment.get(k)]
            self.add(['SWC-105'], ident, 'value_transfer_operands', 'compiler_native_asset_exit',
                     args + context, dict(call=name), priority=2)
            if name in {'transfer', 'send', 'call', 'callcode'}:
                self.add(['SWC-107'], ident, 'interaction_and_controls', 'compiler_native_asset_exit',
                         args + context, dict(call=name), priority=2)
            for p in parents:
                if _node_kind(p) in {'ForStatement', 'WhileStatement', 'DoWhileStatement'}:
                    condition = p.get('condition')
                    if condition is None and _node_kind(p) != 'ForStatement':
                        members = _children(p)
                        condition = members[-1] if _node_kind(p) == 'DoWhileStatement' else members[0]
                    self.add(['SWC-113','SWC-128'], ident, 'external_payment_in_loop', 'compiler_loop_containment',
                             args + [('loop_condition',(condition or {}).get('id'))] + context, dict(call=name))
                    break
        for e in self.unit.graph.get('edges', ()):
            left, right = self.graph.get(e['source']), self.graph.get(e['target'])
            if (e.get('kind') == 'effect' and e.get('witness') == 'storage_value_call_then_write'
                    and left and right and left['function_ast_id'] == right['function_ast_id']):
                self.add(['SWC-107'], left['ast_id'], 'external_call_then_same_storage_write',
                         'compiler_same_storage_effect_edge', [('storage_write',right['ast_id']),
                         *self.branch_context(left['ast_id'])], dict(order=e.get('ordering')), priority=0)

    def local_references(self):
        if not self.by_category['SWC-109']:
            return
        for decl in self.nodes.values():
            if decl['kind'] != 'VariableDeclaration':
                continue
            parent = self.nodes.get(decl['parent_id'])
            if not parent or parent['kind'] != 'VariableDeclarationStatement':
                continue
            uses = self.uses[decl['id']]
            status = local_reference_metadata(self.raw[decl['id']], self.raw[parent['id']],
                [self.raw[n['id']] for n in uses], self.unit.code[parent['start']:parent['end']])
            if not status or status['local_reference']['data_location'] != 'storage':
                continue
            for use in uses:
                expr = self.raw[use['id']]
                for root in self.unit.ctx.ancestors(expr):
                    if _node_kind(root) not in {'IndexAccess', 'MemberAccess'} or _callee(root).get('id') != expr['id']:
                        break
                    expr = root
                if expr['id'] == use['id']:
                    continue
                holder = self.nodes.get(self.nodes[expr['id']]['parent_id'])
                if not holder or holder['kind'] != 'Assignment':
                    continue
                if part(self.raw[holder['id']], 'leftHandSide').get('id') != expr['id']:
                    continue
                init = status['local_reference']['declaration_initializer_status']
                rebindings = []
                for prev in uses:
                    if not parent['end'] <= prev['start'] < holder['start']:
                        continue
                    stmt = self.nodes.get(prev['parent_id'], {})
                    if (stmt.get('kind') == 'Assignment' and
                            part(self.raw[stmt['id']], 'leftHandSide').get('id') == prev['id']):
                        rebindings.append(('earlier_reference_assignment',stmt['id']))
                self.add(['SWC-109'], holder['id'], 'local_storage_reference_write', 'compiler_local_reference',
                         [('declaration', parent['id']), *rebindings],
                         dict(initializer=init, type=status['type_family']), priority=0)

    def environment(self):
        if not (self.by_category['SWC-116'] or self.by_category['SWC-120']):
            return
        for ident, raw in self.raw.items():
            role = magic(self.unit.ctx, raw)
            if self.call_roles.get(ident, {}).get('role') == 'blockhash':
                role = 'blockhash'
            if role not in {'block.timestamp', 'block.number', 'blockhash'}:
                continue
            ref = self.nodes[ident]
            related, selection = [], False
            for parent in self.unit.ctx.ancestors(raw):
                kind, pid = _node_kind(parent), parent['id']
                if kind == 'BinaryOperation':
                    op = _attrs(parent).get('operator')
                    selection |= op == '%'
                    related.append(('comparison' if op in {'==','!=','<','<=','>','>='} else 'derived_value',pid))
                elif kind == 'FunctionCall':
                    if hash_builtin_role(_callee(parent), index=self.unit.index) == 'keccak256':
                        selection = True
                        related.append(('hash_of_environment_input',pid))
                    if self.call_roles.get(pid, {}).get('role') in {'require','assert'}:
                        related.append(('checked_predicate',pid))
                elif kind == 'IfStatement':
                    cond = part(parent,'condition')
                    span = self.nodes.get(cond.get('id'), {})
                    if span and span['start'] <= ref['start'] and ref['end'] <= span['end']:
                        related.append(('branch_condition',cond['id']))
                        branches = [part(parent,'trueBody',1),part(parent,'falseBody',2)]
                        for arm, body in zip(('true','false'), branches):
                            if not body:
                                continue
                            for node, _ in _ast_walk(body):
                                graph_node = self.unit.by_ast.get(node.get('id'), {})
                                if graph_node.get('id') in self.graph and graph_node.get('sink_kind'):
                                    related.append((arm+'_branch_operation',node['id']))
                    break
                elif kind in {'Assignment','Return','VariableDeclarationStatement','ExpressionStatement'}:
                    related.append(('containing_'+kind,pid))
                    break
                elif kind in {'Block','FunctionDefinition','ModifierDefinition'}:
                    break
            categories = ['SWC-116'] if role == 'block.timestamp' else []
            if selection or role == 'blockhash':
                categories.append('SWC-120')
            # Time reads can implement routine deadlines. The operation and branch remain a question.
            self.add(categories, ident,'environment_in_outcome_expression','compiler_builtin_and_ast_parents',
                     related, dict(value_origin=role), priority=1)

    def structural(self):
        bound = structure_blind_spots(self.unit.index, self.unit.path, self.unit.graph)
        features = {f['id']:f for f in bound['features']}
        for hit in bound['hits']:
            feature = features.get(hit['feature_id'])
            sink = self.graph.get(hit['sink_id'])
            if (not feature or not sink or hit['basis'] != 'compiler_ast' or
                    hit['completeness_evidence']['status'] != 'complete'):
                continue
            related = [('dependent_operation',sink['ast_id'])]
            for witness in hit['witnesses']:
                for k in ('ast_id','guard_ast_id','recipient_ast_id','source_ast_id','target_ast_id'):
                    if type(witness.get(k)) is int:
                        related.append((witness['kind'],witness[k]))
                for nid in witness.get('node_ids', ()):
                    if nid in self.graph:
                        related.append((witness['kind'], self.graph[nid]['ast_id']))
            self.add(hit['swc_hypotheses'], feature['ast_id'], hit['variant'], 'compiler_complete_scope_scan',
                     related, dict(witnesses=[w['kind'] for w in hit['witnesses']]), priority=0)

    def matching_site(self, site):
        node = self.nodes.get(site.get('ast_id'))
        return (node and site.get('file') == self.unit.path and site.get('snapshot_id') == self.unit.snapshot
                and site.get('compilation_id', self.unit.ast['compilation_id']) == self.unit.ast['compilation_id']
                and (site.get('start'), site.get('end')) == (node['start'], node['end']))

    def nominated(self, candidates, reports, locations):
        known = {(cat,rule,anchor['ast_id']) for cat,rule,anchor in _source_questions(self.unit.index,self.unit.ast)}
        for row in candidates:
            for site in row.get('source_sites', ()):
                if self.matching_site(site) and (site['category'],site['rule'],site['ast_id']) in known:
                    self.add([site['category']], site['ast_id'], site['rule'], 'replayed_source_rule',
                             self.branch_context(site['ast_id']), priority=0)
            for rid in row.get('report_ids', ()):
                category = reports.get(rid)
                if category not in row['categories']:
                    continue
                loc = locations.get(rid, {})
                for site in loc.get('anchors') or [loc]:
                    if self.matching_site(site) and site.get('association_precision') == 'native_exact':
                        self.site_details(category, site['ast_id'], 'candidate_exact_tool_site')
            for site in row.get('neural_sites', ()):
                if site.get('category') in row['categories'] and self.matching_site(site):
                    self.site_details(site['category'],site['ast_id'],'candidate_verified_ast_site')

    def site_details(self, category, ident, basis):
        raw = self.raw[ident]
        owner = function_owner_id(self.nodes[ident], self.nodes)
        metadata = {'kind': _node_kind(raw)}
        fn = self.raw.get(owner, {})
        if fn:
            metadata['visibility'] = _attrs(fn).get('visibility')
        for key in ('operator','type'):
            value = _attrs(raw).get(key)
            if isinstance(value, str):
                metadata[key] = value
        related = self.branch_context(ident)
        if fn:
            for mod in fn.get('modifiers', [v for v in _children(fn) if _node_kind(v)=='ModifierInvocation']):
                related.append(('modifier_application', mod.get('id')))
        parsed = self.call_roles.get(ident, {})
        if parsed:
            metadata['native_call'] = parsed['role']
        self.add([category], ident, 'nominated_operation', basis, related, metadata, priority=3)


def build_family_supplement(aligned, candidates):
    """Build additional source evidence; this view conveys no native-cluster or tool eligibility."""
    out = {r['family']:{} for r in candidates}
    if len(out) != len(candidates):
        raise ValueError('Duplicate candidate family')
    sem = aligned.get('semantic_alignment', {})
    reports = _direct_reports(aligned)
    sources, gaps = [], set()
    offset = 0
    for i,(path,file) in enumerate(sorted(aligned['files'].items()),1):
        unit = _File(path,file,f'F{i}',offset,sem.get('graphs',{}).get(path,{}))
        offset += len(unit.lines)
        sources.append(dict(file=unit.alias,snapshot=unit.snapshot,compiler=unit.info()['compiler']))
        if not unit.ast:
            gaps.add('compiler_evidence_unavailable')
            continue
        c = _Collector(unit, candidates, out)
        c.nominated(candidates, reports, sem.get('report_locations', {}))
        c.local_references()
        c.environment()
        c.call_facts()
        c.structural()
    families = {}
    for family, by_site in out.items():
        facts = sorted(by_site.values(), key=lambda f:(f['priority'],f['file'],f['start'],f['type']))
        families[family] = dict(facts=facts, limitations=sorted(gaps | (set() if facts else {'no_bound_family_fact'})))
    return dict(schema='family-supplement-v1', sources=sources, families=families)
