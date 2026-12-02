"""Bind each review family to its own Stage 1 sites and verified native cluster sinks."""
from collections import defaultdict
from functools import lru_cache
import re

from contract_evidence.collection.category_candidates import _check_pool_binding, _direct_reports
from contract_evidence.evidence.model.family_judgment import _File
from contract_evidence.source.alignment_scopes import function_owner_id
from contract_evidence.source.semantic_dependencies import _children, find_dependency_path
from contract_evidence.source.source_index import _attrs


class _Source(_File):
    def __init__(self, path, file, alias, offset, graph):
        super().__init__(path, file, alias, offset, graph)
        self.valid = {nid: n for nid, n in graph.get('nodes', {}).items()
                      if n['id'] == nid and self.matches(n)}
        self.sinks = {sid for sid in graph.get('sinks', ()) if sid in self.valid and self.valid[sid].get('sink_kind')}
        self.edges = {e['id']: e for e in graph.get('edges', ())
                      if e['source'] in self.valid and e['target'] in self.valid
                      and e.get('kind') in {'control', 'effect', 'data'}}
        self.checked_graph = {'nodes': self.valid, 'edges': list(self.edges.values())}
        self.by_ast = {n['ast_id']: n for n in self.valid.values()}
        # Keep traversal caches local to one contract.
        self.path_to = lru_cache(maxsize=None)(self._path_to)
        self.context = lru_cache(maxsize=None)(self._context)
        self.by_decl = {d['id']: d for d in self.decls.values()}
        self.scalar_refs = self._scalar_references()

    def matches(self, span):
        if not self.ast or span.get('file') != self.path or span.get('snapshot_id') != self.snapshot:
            return False
        node = self.ast['nodes'].get(span.get('ast_id'))
        if not node or (node['start'], node['end']) != (span.get('start'), span.get('end')):
            return False
        if span.get('compilation_id', self.ast['compilation_id']) != self.ast['compilation_id']:
            return False
        owner = function_owner_id(node, self.ast['nodes'])
        return owner is not None and span.get('function_ast_id', owner) == owner

    def _scalar_references(self):
        """Resolve direct scalar storage reads/writes without assuming alias or call order."""
        refs = defaultdict(list)
        if not self.ast:
            return refs
        nodes = self.ast['nodes']
        for ident in nodes.values():
            if ident['kind'] != 'Identifier':
                continue
            decl = nodes.get(ident.get('referenced_declaration'))
            if not decl or not decl.get('state_variable'):
                continue
            typ = decl.get('type')
            typ = typ.get('typeString') if isinstance(typ, dict) else typ
            if not re.fullmatch(r'(?:u?int\d*|bool|address(?: payable)?|bytes\d+)', typ or ''):
                continue
            owner = function_owner_id(ident, nodes)
            if owner is None:
                continue
            parent = nodes.get(ident['parent_id'], {})
            raw = self.ast['raw'].get(ident['parent_id'], {})
            mode, span = 'read', ident
            if parent.get('kind') == 'Assignment':
                children = _children(raw)
                lhs = raw.get('leftHandSide') or (children[0] if children else {})
                if lhs.get('id') == ident['id']:
                    mode, span = 'write', parent
            elif parent.get('kind') == 'UnaryOperation' and _attrs(raw).get('operator') in {'++', '--', 'delete'}:
                mode, span = 'write', parent
            refs[decl['id']].append((owner, mode, span, ident))
        return refs

    def storage_relations(self, owner_id, dependency_spans):
        """One direct, resolved location in each function; this relation conveys no execution order."""
        for symbol, refs in self.scalar_refs.items():
            local = [(mode, span) for owner, mode, span, ident in refs if owner == owner_id
                     and any(a <= ident['start'] and ident['end'] <= b for a, b in dependency_spans)]
            for mode, span in local:
                for other_owner, other_mode, other, _ in refs:
                    if other_owner == owner_id or mode == other_mode:
                        continue
                    w, r = (span, other) if mode == 'write' else (other, span)
                    left, right = (self.by_ast.get(n['id'], {}).get('id', f"{self.alias}/ast/{n['id']}")
                                   for n in (w, r))
                    yield self.span_lines(other), dict(id=f'slot/{symbol}/{left}/{right}', kind='storage_reference',
                            basis='compiler_state_declaration', from_node=left, to_node=right,
                            **{'from':self.line(w['start']), 'to':self.line(r['start'])})

    def _path_to(self, source, sink, hops):
        return find_dependency_path(self.checked_graph, source, sink, hops)

    def _context(self, seed_id, hops):
        """Use only directed, branch-compatible paths leading to or out of this seed."""
        connected = {seed_id}
        frontier = {seed_id}
        for _ in range(hops):
            frontier = {n for curr in frontier for e in self.adjacent.get(curr, ())
                        if e['id'] in self.edges for n in (e['source'], e['target'])} - connected
            if not frontier:
                break
            connected.update(frontier)
        edge_ids = set()
        for node_id in connected - {seed_id}:
            for a, b in ((node_id, seed_id), (seed_id, node_id)):
                path = self.path_to(a, b, hops)
                if path:
                    edge_ids.update(path['edge_ids'])
        return edge_ids

    def span_lines(self, span):
        return {i for i in range(self.line(span['start']), self.line(span['end']-1)+1)
                if self.lines[i-self.offset-1].strip()}

    def edge_view(self, e):
        left, right = (self.valid[e[k]] for k in ('source', 'target'))
        return dict(id=e['id'], from_node=left['id'], to_node=right['id'], kind=e['kind'],
                    basis=e.get('basis'), **{'from':self.line(left['start']), 'to':self.line(right['start'])})

    def guard_edges(self, node):
        """A preceding require or branch predicate may lack an edge in the partial graph."""
        guards = self.checks(node['ast_id'])
        if not guards:
            return []
        by_line = defaultdict(list)
        for guard in guards:
            by_line[guard['line']].append(guard)
        matched = defaultdict(list)
        for ast in self.ast['nodes'].values():
            line = self.line(ast['start'])
            for guard in by_line.get(line, ()):
                if guard['role'] in {'check_evaluates_operation', 'prefix_check'} and ast['kind'] != 'FunctionCall':
                    continue
                if (self.code[ast['start']:ast['end']] == guard['code']
                        and function_owner_id(ast, self.ast['nodes']) == node['function_ast_id']):
                    matched[(line, guard['role'])].append(ast['id'])
        result = []
        for (line, role), ids in matched.items():
            if len(ids) != 1:
                continue
            ast_id, = ids
            guard = self.by_ast.get(ast_id, {}).get('id', f'{self.alias}/ast/{ast_id}')
            if guard == node['id']:
                continue
            left, right = guard, node['id']
            start, end = line, self.line(node['start'])
            kind = 'control'
            if role == 'check_evaluates_operation':
                left, right, start, end, kind = right, left, end, start, 'data'
            result.append(dict(id=f'{role}/{left}/{right}', from_node=left, to_node=right, guard_ast_id=ast_id,
                               kind=kind, basis=role, **{'from':start, 'to':end}))
        return result

    def related_declarations(self, owner):
        """Follow compiler-resolved direct references only; retain the particular call site."""
        for relation in self.index.get('declaration_relations', ()):
            if (relation.get('basis') != 'ast_referenced_declaration'
                    or relation.get('resolution') != 'resolved'
                    or relation.get('kind') not in {'call_reference', 'modifier_application'}):
                continue
            caller = self.by_decl.get(relation.get('source_declaration_id'))
            target = self.by_decl.get(relation.get('target_declaration_id'))
            if not caller or not target or target['ast_id'] != relation.get('referenced_declaration'):
                continue
            pos = relation.get('start')
            if type(pos) is not int or not caller['start'] <= pos < caller['end']:
                continue
            if owner['id'] not in (caller['id'], target['id']):
                continue
            line, decl_line = self.line(pos), self.line(target['start'])
            scope = {line, decl_line}
            if caller['id'] == owner['id']:
                scope.update(self.span_lines(target))
            # A call relation locates related code, without establishing dynamic value flow.
            edge = dict(id=relation['id'], kind=relation['kind'], basis=relation['basis'],
                        from_node=f"{self.alias}/call/{relation['id']}",
                        to_node=f"{self.alias}/ast/{target['ast_id']}", **{'from':line, 'to':decl_line})
            yield scope, edge


def _span_key(s):
    return tuple(s.get(k) for k in ('file', 'snapshot_id', 'ast_id', 'start', 'end'))


def _original_location(loc, node):
    return any(_span_key(span) == _span_key(node) and
               span.get('association_precision', loc.get('association_precision')) == 'native_exact'
               for span in loc.get('anchors') or [loc])


def _anchor(unit, node, origin, ref, binding, *, sink=False, path=()):
    return dict(id=node['id'], node_id=node['id'], ast_id=node['ast_id'], file=unit.alias,
                line=unit.line(node['start']), end_line=unit.line(node['end']-1),
                start=node['start'], end=node['end'], code=unit.code[node['start']:node['end']],
                kind=node['kind'], sink_kind=node.get('sink_kind'), eligible=sink, is_sink=sink,
                origin=origin, origin_ref=ref, binding=binding, tool=origin == 'tool', path=list(path))


def _group_view(group, seeds, hops):
    anchors, scope, edges, uncertainties = {}, set(), {}, set()
    order = {'tool':0, 'source_rule':1, 'model_proposal':2, 'cluster_hypothesis':3}

    def keep(anchor):
        nid = anchor['id']
        score = (not anchor['eligible'], order[anchor['origin']], len(anchor['path']), anchor['origin_ref'])
        if nid not in anchors or score < anchors[nid][0]:
            anchors[nid] = score, anchor

    for unit, node, origin, ref, binding in seeds:
        sink_ids = set(group.get('sink_ids', ())) & unit.sinks
        if not unit.matches(node):
            uncertainties.add('unverified_compiler_site')
            continue
        keep(_anchor(unit, node, origin, ref, binding))
        scope.update(unit.span_lines(node))
        for sid in sorted(sink_ids):
            witness = unit.path_to(node['id'], sid, hops)
            if not witness:
                continue
            sink = unit.valid[sid]
            keep(_anchor(unit, sink, origin, ref, binding, sink=True, path=witness['edge_ids']))
            edge_ids = unit.context(sid, hops) | set(witness['edge_ids'])
            connected_spans = {(sink['start'], sink['end'])}
            for eid in edge_ids:
                edge = unit.edges[eid]
                edges[eid] = unit.edge_view(edge)
                for endpoint in ('source', 'target'):
                    span = unit.valid[edge[endpoint]]
                    scope.update(unit.span_lines(span))
                    connected_spans.add((span['start'], span['end']))
            for edge in unit.guard_edges(sink):
                edges[edge['id']] = edge
                scope.update((edge['from'], edge['to']))
                guard = unit.ast['nodes'][edge['guard_ast_id']]
                connected_spans.add((guard['start'], guard['end']))
            owner = unit.decls.get(sink['function_ast_id'])
            if owner:
                scope.update(unit.span_lines(owner))
                for extra, edge in unit.related_declarations(owner):
                    scope.update(extra)
                    edges[edge['id']] = edge
                for extra, edge in unit.storage_relations(owner['ast_id'], connected_spans):
                    scope.update(extra)
                    edges[edge['id']] = edge
    if not any(a['eligible'] for _, a in anchors.values()):
        uncertainties.add('no_witnessed_native_sink')
    if group.get('uncertain_association_count'):
        uncertainties.add('partial_report_association')
    return dict(id=group['id'], scope_lines=sorted(scope),
                anchors=[a for _, a in sorted(anchors.values(), key=lambda item:(item[1]['line'], item[1]['id']))],
                edges=sorted(edges.values(), key=lambda e:(e['from'], e['to'], e['id'])),
                uncertainties=sorted(uncertainties))


def build_cluster_ledger(aligned, candidates, *, pool=None):
    """Build the sealed Stage 1 cluster view. All line numbers use the model's global source table."""
    sem = aligned.get('semantic_alignment', {})
    groups = {g['id']:g for g in sem.get('groups', ())}
    if pool is not None:
        _check_pool_binding(aligned, pool)
    entry_groups = {g:g for g in groups}
    for entry in (pool or {}).get('entries', ()):
        if entry.get('native_group_id') in groups:
            entry_groups[entry['id']] = entry['native_group_id']
    units, offset = {}, 0
    for i, (path, file) in enumerate(sorted(aligned['files'].items()), 1):
        unit = _Source(path, file, f'F{i}', offset, sem.get('graphs', {}).get(path, {}))
        units[path] = unit
        offset += len(unit.lines)
    hops = sem.get('k_hop', 3)
    if type(hops) is not int or hops < 0:
        raise ValueError('Invalid Stage 1 dependency radius')
    native, sinks_by_file = {}, defaultdict(list)
    group_sites = defaultdict(set)
    for gid, group in groups.items():
        nodes = {}
        for n in group.get('anchor_nodes', ()):
            unit = units.get(n.get('file'))
            if unit and unit.matches(n):
                nodes[n['id']] = n
                group_sites[_span_key(n)].add(gid)
        for unit in units.values():
            for sid in set(group.get('sink_ids', ())) & unit.sinks:
                nodes[sid] = unit.valid[sid]
                sinks_by_file[unit.path].append((gid, sid))
                group_sites[_span_key(nodes[sid])].add(gid)
        native[gid] = nodes

    reports = _direct_reports(aligned)
    locations = sem.get('report_locations', {})
    families = {}
    for candidate in candidates:
        family = candidate['family']
        if family in families:
            raise ValueError('Duplicate candidate family')
        categories = set(candidate['categories'])
        group_ids = {entry_groups[e] for e in candidate.get('entry_ids', ()) if e in entry_groups}
        by_group, unbound = defaultdict(list), []
        for gid in sorted(group_ids):
            group = groups[gid]
            owned = set(group.get('record_ids', ())) & set(candidate.get('report_ids', group.get('record_ids', ())))
            for site in group.get('initial_sites', ()):
                rid, nid = site['report_id'], site.get('node_id')
                if rid not in owned or reports.get(rid) not in categories:
                    continue
                node = native[gid].get(nid)
                if not node:
                    unbound.append(dict(origin='tool', origin_ref=rid, group_id=gid, reason='unresolved_report_site'))
                    continue
                exact = (site.get('association_precision') == 'native_exact' and
                         _original_location(locations.get(rid, {}), node))
                origin = 'tool' if exact else 'cluster_hypothesis'
                by_group[gid].append((units[node['file']], node, origin, rid, site['association_precision']))
            for feature in group.get('blind_feature_links', ()):
                n = native[gid].get(feature.get('sink_id'))
                if (n and categories.intersection(feature.get('swc_hypotheses', ()))
                        and (feature.get('file'), feature.get('snapshot_id')) == (n['file'], n['snapshot_id'])):
                    by_group[gid].append((units[n['file']], n, 'cluster_hypothesis', feature['feature_id'], 'compiler_feature'))

        for field, origin in (('source_sites', 'source_rule'), ('neural_sites', 'model_proposal')):
            for site in candidate.get(field, ()):
                if site.get('category') not in categories:
                    continue
                unit = units.get(site.get('file'))
                ref = site.get('signal_id') or site.get('rule') or origin
                reason = dict(origin=origin, origin_ref=ref, reason='no_witnessed_native_cluster')
                if (unit and site.get('snapshot_id') == unit.snapshot
                        and type(site.get('start')) is int and type(site.get('end')) is int
                        and 0 <= site['start'] < site['end'] <= len(unit.code)):
                    reason.update(file=unit.alias, line=unit.line(site['start']), end_line=unit.line(site['end']-1))
                if not unit or not unit.matches(site):
                    unbound.append(dict(reason, reason='unverified_compiler_site'))
                    continue
                exact_groups = group_sites.get(_span_key(site), set())
                node = unit.by_ast.get(site['ast_id'])
                bindings = {gid:'same_native_operation' for gid in exact_groups}
                if node:
                    for gid, sid in sinks_by_file[unit.path]:
                        if gid not in bindings and unit.path_to(node['id'], sid, hops):
                            bindings[gid] = 'directed_dependency_path'
                for gid, binding in bindings.items():
                    site_node = node or next(n for n in native[gid].values() if _span_key(n) == _span_key(site))
                    by_group[gid].append((unit, site_node, origin, ref, binding))
                if not bindings:
                    unbound.append(reason)
        if not by_group and not unbound:
            unbound.append(dict(reason='no_bound_candidate_site'))
        families[family] = dict(groups=[_group_view(groups[gid], seeds, hops)
                                       for gid, seeds in sorted(by_group.items())], unbound=unbound)
    return dict(schema='cluster-ledger-v1', families=families,
                sources=[dict(file=u.alias, snapshot=u.snapshot) for u in units.values()])
