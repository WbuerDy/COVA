"""Canonical semantic sites, distinct from category-specific proof questions.

Only compiler-bound endpoints and typed directed witnesses establish grouping.
Complete-link partitioning prevents a proximity bridge becoming equivalence.
"""
from itertools import combinations
import re

from contract_evidence.common.schema import digest
from contract_evidence.source.semantic_dependencies import build_discovery_semantic_graph, find_dependency_path
from contract_evidence.source.opaque_regions import detect_opaque_regions
from .alignment_routing import routing_plan
from .alignment_context import report_context, coverage_markers
from .alignment_blind_spots import uncovered_partitions
from contract_evidence.source.blind_spots import structure_blind_spots
from contract_evidence.source.evidence_slices import extract_evidence_slice
from contract_evidence.source.alignment_scopes import verified_ast_context
from contract_evidence.source.atomic_spans import group_atomic_statement_spans

SCHEMA = 'semantic_anchor_v1'
RELATED = {frozenset(p) for p in [('SWC-107', 'SWC-124'), ('SWC-105', 'SWC-112'), ('SWC-107', 'SWC-105')]}
GENERATED = {'source_patterns', 'small_model', 'small-model', 'small_model_candidates'}


def validate_k(value):
    if type(value) is not int or value < 0:
        raise ValueError('alignment_k_hop must be a nonnegative integer')
    return value


def compatible(a, b):
    return bool(re.fullmatch(r'SWC-\d{3}', a) and re.fullmatch(r'SWC-\d{3}', b)
                and (a == b or frozenset((a, b)) in RELATED))


def _node_order(node):
    return (node.get('file', ''), node.get('start', -1), node.get('end', -1), node.get('id', ''))


def _core(nodes):
    """Exact interval union, never convex source/function expansion."""
    ranges = []
    for node in sorted(nodes, key=_node_order):
        if ranges and (ranges[-1]['file'], ranges[-1]['snapshot_id']) == (node['file'], node['snapshot_id']) and node['start'] <= ranges[-1]['end']:
            ranges[-1]['end'] = max(ranges[-1]['end'], node['end'])
            ranges[-1]['node_ids'].append(node['id'])
        else:
            ranges.append(dict(file=node['file'], snapshot_id=node['snapshot_id'], start=node['start'],
                               end=node['end'], node_ids=[node['id']]))
    for span in ranges:
        span['node_ids'] = sorted(set(span['node_ids']))
    return dict(ranges=ranges)


def _neural_origin(value):
    return bool(value.get('neural_signal') or value.get('model_identity') or
                any(str(value.get(key, '')).lower().startswith(
                    ('neural', 'qwen', 'llm', 'small_model', 'small-model', 'source_pattern'))
                    for key in ('source', 'tool')))


def _origin_tools(reports, runs):
    run_tools = {r['id']: r['tool'] for r in runs}
    neural_runs = {r['id'] for r in runs if _neural_origin(r)}
    def origin(report):
        parents = report.get('parents', []) + report.get('reused_from', [])
        if parents or _neural_origin(report) or report.get('tool_run_id') in neural_runs:
            # Copies never transport their ancestor's vote to a different
            # site. The independent original votes only in its own groups.
            return set()
        tool = run_tools.get(report.get('tool_run_id'), report['source'])
        if tool in GENERATED or report['source'] in GENERATED or str(tool).startswith(('source_pattern', 'small_model')):
            return set()
        return {tool}
    return {r['id']: origin(r) for r in reports}


def _provenance(runs, members, categories, files, origin):
    result = []
    for run in sorted(runs, key=lambda r: (r['tool'], r['id'])):
        if _neural_origin(run):
            continue
        reported = sorted(r['id'] for r in members if r.get('tool_run_id') == run['id'])
        supports = run.get('supports')
        capable = bool(categories) and all((run.get('capabilities', {}).get(c) == 'supported'
                    if 'capabilities' in run else supports is not None and c in supports) for c in categories)
        scope = run.get('scope') or {}
        covered = bool(files) and set(files) <= set(scope.get('files', []))
        silent = not reported and run['status'] == 'ok' and capable and covered
        observation = ('REPORTED' if reported else 'NONE' if silent else 'TIMEOUT' if run['status'] == 'timeout'
                       else 'UNKNOWN' if run['status'] in {'failed', 'unsupported'}
                       else 'UNKNOWN')
        result.append(dict(run_id=run['id'], tool=run['tool'], status=run['status'], observation=observation,
                           report_ids=reported, support='supported' if capable else 'unknown',
                           scope='covered' if covered else 'unknown', independent_vote=any(run['tool'] in origin[r] for r in reported)))
    return result


def build_alignment(files, evidence, locations, candidates, runs, *, alignment_k_hop=3, original_reports=None):
    k = validate_k(alignment_k_hop)
    graphs = {path: build_discovery_semantic_graph(file['index'], path) for path, file in sorted(files.items())}
    regions = [r for path, file in sorted(files.items()) for r in detect_opaque_regions(file['index'], path)]
    legacy_regions = list(regions)
    structural = {path: structure_blind_spots(file['index'], path, graphs[path]) for path, file in sorted(files.items())}
    regions += [feature for result in structural.values() for feature in result['features']]
    nodes = {key: dict(node, basis='compiler_ast_dependency') for graph in graphs.values() for key, node in graph['nodes'].items()}
    regions_by_id = {r['id']: r for r in regions}
    by_id = {r['id']: r for r in evidence}
    originals = {r['id']: r for r in original_reports or evidence}
    origin = _origin_tools(evidence, runs)
    contexts = {r['id']: report_context(r, files, locations.get(r['id'], {}), graphs) for r in evidence}
    markers = coverage_markers(runs, evidence, contexts)
    ast_contexts = {}
    units = []
    for report in evidence:
        location = locations.get(report['id'], {})
        sites = location.get('anchors', []) if location.get('status') == 'expanded' else [location] if location.get('status') == 'mapped' else []
        if contexts[report['id']]['tier'] in {'NOISE', 'BOUNDARY'}:
            sites = []
        for site in sites:
            graph = graphs.get(site.get('file'), {})
            nid = graph.get('node_by_ast', {}).get(site.get('ast_id'))
            alias = graph.get('statement_aliases', {}).get(site.get('ast_id'))
            if nid is None and alias:
                nid = alias['node_id']
            # Binding can be valid while graph syntax is unsupported. Preserve
            # the exact AST site, but never invent outgoing dependency edges.
            if nid is None:
                if site['file'] not in ast_contexts:
                    ast_contexts[site['file']] = verified_ast_context(files[site['file']]['index'])
                ast_node = ast_contexts[site['file']]['nodes'][site['ast_id']]
                nid = 'site' + digest([site.get(f) for f in ('file', 'snapshot_id', 'ast_id', 'start', 'end')])[:24]
                nodes[nid] = {key: site.get(key) for key in ('file', 'snapshot_id', 'ast_id', 'function_ast_id', 'declaration_id', 'start', 'end')}
                nodes[nid].update(id=nid, kind=ast_node['kind'], semantic_role=site.get('kind'),
                                  sink_kind=None, basis='compiler_ast_location')
            units.append(dict(report_id=report['id'], node_id=nid, origin_status=location['status'],
                              association_precision=site.get('association_precision', location.get('association_precision', 'native_exact')),
                              is_expanded=bool(site.get('is_expanded', location.get('is_expanded', False))),
                              category_agnostic=bool(site.get('category_agnostic', location.get('category_agnostic', False))),
                              is_ambiguous_expansion=bool(site.get('is_ambiguous_expansion', location.get('is_ambiguous_expansion', False)))))
        if not sites:
            units.append(dict(report_id=report['id'], node_id=None, origin_status=location.get('status', 'unresolved'),
                              association_precision='unresolved', is_ambiguous_expansion=False))

    path_cache = {}
    def path(graph, a, b, bound=k, data_only=False):
        key = (a, b, bound, data_only)
        if key not in path_cache:
            selected = dict(graph, edges=[e for e in graph['edges'] if e['kind'] == 'data']) if data_only else graph
            path_cache[key] = find_dependency_path(selected, a, b, bound)
        return path_cache[key]

    def reachable(graph, node, data_only=False):
        return {sink: witness for sink in graph['sinks']
                if (witness := path(graph, node, sink, data_only=data_only)) is not None}

    def relation(a, b):
        left, right = a['node_id'], b['node_id']
        if left is None or right is None:
            return None
        ln, rn = nodes[left], nodes[right]
        if (ln['file'], ln['snapshot_id'], ln['function_ast_id']) != (rn['file'], rn['snapshot_id'], rn['function_ast_id']):
            return None
        graph = graphs[ln['file']]
        record_ids = sorted({a['report_id'], b['report_id']})
        if left == right and left in graph['sinks']:
            return dict(basis='same_sink', record_ids=record_ids, source_id=left, sink_id=left,
                        node_ids=[left], edge_ids=[], hops=0)
        if not k or not compatible(by_id[a['report_id']]['category'], by_id[b['report_id']]['category']):
            return None
        for source, target in ((left, right), (right, left)):
            witness = path(graph, source, target)
            downstream = reachable(graph, target)
            if source != target and witness and witness['hops'] > 0 and downstream:
                sink = min(downstream, key=lambda s: (downstream[s]['hops'], _node_order(nodes[s])))
                return dict(basis='dependency_path', record_ids=record_ids, source_id=source,
                            sink_id=sink, target_id=target, **witness,
                            sink_path=downstream[sink])
        lpaths, rpaths = reachable(graph, left, True), reachable(graph, right, True)
        if len(lpaths) == len(rpaths) == 1 and set(lpaths) == set(rpaths):
            sink = next(iter(lpaths))
            paths = [dict(lpaths[sink], report_id=a['report_id']),
                     dict(rpaths[sink], report_id=b['report_id'])]
            return dict(basis='unique_sink_convergence', record_ids=record_ids, source_id=None,
                        sink_id=sink, node_ids=sorted(set(paths[0]['node_ids'] + paths[1]['node_ids'])),
                        edge_ids=sorted(set(paths[0]['edge_ids'] + paths[1]['edge_ids'])),
                        hops=max(p['hops'] for p in paths), paths=paths)
        return None

    def order(unit):
        report = by_id[unit['report_id']]
        return (_node_order(nodes[unit['node_id']]) if unit['node_id'] else (report.get('file', ''), -1, -1, ''),
                report['category'], report['source'], unit['report_id'])
    partitions = []
    for unit in sorted(units, key=order):
        eligible = next((part for part in partitions if all(relation(unit, other) is not None for other in part)), None)
        if eligible is None:
            partitions.append([unit])
        else:
            eligible.append(unit)

    # Scope equivalence is context deduplication, never a semantic path witness.
    contextual = {}
    kept = []
    for part in partitions:
        if len(part) == 1 and part[0]['node_id'] is None:
            contextual.setdefault(contexts[part[0]['report_id']]['key'], []).extend(part)
        else:
            kept.append(part)
    partitions = kept + list(contextual.values())

    def finalize(part, blind_sink=None, blind_hits=()):
        report_ids = sorted({u['report_id'] for u in part})
        members = [by_id[r] for r in report_ids]
        matches = [r for a, b in combinations(part, 2) if (r := relation(a, b))]
        matches.sort(key=lambda r: (r['basis'], r['source_id'] or '', r['sink_id'], r['record_ids']))
        node_ids = {u['node_id'] for u in part if u['node_id']}
        if blind_sink:
            node_ids.add(blind_sink)
        node_ids.update(h['sink_id'] for h in blind_hits)
        node_ids.update(n for h in blind_hits for n in h.get('witness_node_ids', []) if n in nodes
                        and nodes[n]['file'] == h['file'] and nodes[n]['function_ast_id'] == h['function_ast_id'])
        for match in matches:
            node_ids.update(match['node_ids'])
            node_ids.update(match.get('sink_path', {}).get('node_ids', []))
        anchors = sorted((nodes[n] for n in node_ids), key=_node_order)
        sinks = node_ids & {s for g in graphs.values() for s in g['sinks']}
        sinks.update(h['sink_id'] for h in blind_hits)
        feature_links = [dict(f, file=path) for path, graph in graphs.items()
                         for f in graph.get('blind_spots', []) if f['sink_id'] in sinks]
        feature_links += list(blind_hits)
        features = [regions_by_id[key] for key in sorted({f['feature_id'] for f in feature_links}) if key in regions_by_id]
        categories = sorted({r['category'] for r in members} if members else {c for h in blind_hits for c in h['swc_hypotheses']})
        known = [c for c in categories if re.fullmatch(r'SWC-\d{3}', c)]
        tools = sorted(set().union(*(origin[r] for r in report_ids))) if report_ids else []
        precise_units = [u for u in part if u['node_id'] and u['association_precision'] == 'native_exact' and not u['is_ambiguous_expansion']]
        precise_nodes = {u['node_id'] for u in precise_units}
        for a, b in combinations(precise_units, 2):
            match = relation(a, b)
            if match:
                precise_nodes.update(match['node_ids'])
                precise_nodes.update(match.get('sink_path', {}).get('node_ids', []))
        # Exact geometry supplied by generated reports or copies has no native
        # coverage ownership. Derive this subset from native exact units and
        # paths whose two endpoints both have independent native provenance.
        native_precise_units = [u for u in precise_units if origin[u['report_id']]]
        native_precise_nodes = {u['node_id'] for u in native_precise_units}
        for a, b in combinations(native_precise_units, 2):
            match = relation(a, b)
            if match:
                native_precise_nodes.update(match['node_ids'])
                native_precise_nodes.update(match.get('sink_path', {}).get('node_ids', []))
        votes = sorted(set().union(*(origin[u['report_id']] for u in native_precise_units))) if native_precise_units else []
        uncertain = any(u['is_ambiguous_expansion'] or u['association_precision'] != 'native_exact' for u in part)
        provenance = _provenance(runs, members, known, {n['file'] for n in anchors} | {r['file'] for r in members}, origin)
        for observation in provenance:
            observation['independent_vote'] = observation['tool'] in votes
        opaque = sorted({reason for f in features for reason in f['reasons']})
        if any(u['origin_status'] not in {'mapped', 'expanded'} for u in part):
            opaque.append('unresolved_report_location')
        if len(known) != len(categories):
            opaque.append('unresolved_category')
        if members and not tools:
            opaque.append('generated_hypotheses_only')
        if len(tools) > 1 and uncertain and len(votes) < 2:
            opaque.append('uncertain_source_association')
        polarities = {r.get('polarity', 'support') for r in members} - {'neutral'}
        if not members and (blind_sink or blind_hits):
            channel = 'blind_spot'
        elif members and any(u['node_id'] is None or u.get('category_agnostic') for u in part):
            channel = 'opaque'
        elif members and not tools:
            channel = 'opaque'
        elif len(known) > 1 or len(polarities) > 1 or len(tools) == 1 and any(p['observation'] == 'NONE' and p['tool'] not in tools for p in provenance):
            channel = 'conflict'
        elif not tools or not known or len(known) != len(categories) or any(u['node_id'] is None for u in part):
            channel = 'opaque'
        elif len(tools) > 1:
            channel = 'consensus' if len(votes) > 1 else 'conflict'
            if len(votes) < 2:
                opaque.append('uncertain_source_association')
        else:
            channel = 'single_tool'
        categories = sorted(set(categories) | {c for h in blind_hits for c in h['swc_hypotheses']})
        # Proven sink/path identity excludes report IDs, run status and copies.
        # An unproved site is not a canonical equivalence class: retaining its
        # report origin prevents identical coordinates from joining partitions
        # for which relation() explicitly refused a semantic witness.
        unresolved = sorted({digest({key: r.get(key) for key in ('source', 'category', 'file', 'lines', 'quotes', 'location_range', 'detector')})
                             for r in members}) if not anchors else []
        identity = [SCHEMA, k, sorted(node_ids), categories, unresolved]
        if blind_hits:
            identity.append(sorted({h['rule_id'] for h in blind_hits}))
        if not matches and not sinks:
            identity.append(['unproved_report_origins', report_ids])
        ident = 'A' + digest(identity)[:24]
        question_ids = sorted(c['id'] for c in candidates if set(c['record_ids']) & set(report_ids))
        tier = None
        if members and all(contexts[r['id']]['tier'] == 'NOISE' for r in members):
            channel, tier = 'opaque', 'NOISE'
        elif channel == 'opaque':
            tier = 'BOUNDARY' if members and all(contexts[r['id']]['tier'] == 'BOUNDARY' for r in members) else 'HIGH'
        route = routing_plan(channel, features, tier)
        context_nodes = {n['id']: n for r in members for n in contexts[r['id']]['risk_nodes']} if tier == 'HIGH' and not anchors else {}
        seeds = anchors or sorted(context_nodes.values(), key=_node_order)
        evidence_slice = extract_evidence_slice(files, graphs, seeds) if seeds and tier not in {'NOISE', 'BOUNDARY'} else None
        fallback = (dict(ranges=[{key: segment[key] for key in ('file', 'snapshot_id', 'start', 'end')}
                                  for segment in evidence_slice['segments']],
                         character_limit=evidence_slice['budgets']['max_unique_chars'],
                         truncated=bool([o for o in evidence_slice['guard_closure']['unresolved'] if o['reason'] == 'segment_budget'])) if route['fallback_slice'] and evidence_slice else None)
        attached = [m['id'] for m in markers if not m['files'] or set(m['files']) & ({n['file'] for n in anchors} | {r['file'] for r in members})]
        result = dict(id=ident, candidate_id=ident, classification=channel, alignment_status='OPAQUE_' + tier if tier else channel.upper(), opaque_tier=tier,
                    structural_pending=bool(blind_hits),
                    record_ids=report_ids, candidate_ids=question_ids, categories=categories,
                    candidate_swc_hypotheses=categories, independent_tools=tools, independent_tool_count=len(tools), tool_provenance=provenance,
                    consensus_vote_tools=votes if tier not in {'NOISE','BOUNDARY'} else [],
                    consensus_vote_count=len(votes) if tier not in {'NOISE','BOUNDARY'} else 0,
                    counts_for_consensus=bool(votes) and tier not in {'NOISE','BOUNDARY'},
                    association_precisions=sorted({u['association_precision'] for u in part}),
                    uncertain_association_count=sum(u['is_ambiguous_expansion'] for u in part),
                    precise_anchor=_core([nodes[n] for n in precise_nodes]),
                    native_precise_anchor=_core([nodes[n] for n in native_precise_nodes]),
                    scope_contexts=[contexts[r]['scope'] for r in report_ids],
                    context_dedup_witness=dict(basis='verified_scope_context', report_ids=report_ids) if len(part)>1 and not anchors else None,
                    report_multiplicity=len(report_ids), reported_lines=sorted({line for r in members for line in (originals[r['id']].get('lines') or []) if type(line) is int}),
                    report_audit=[dict(report_id=r['id'],reported_lines=originals[r['id']].get('lines'),reasons=locations.get(r['id'],{}).get('reasons',[])) for r in members],
                    coverage_marker_ids=attached, context_seed_nodes=list(context_nodes.values()),
                    tier_uncertainty=sorted({reason for r in members for reason in contexts[r['id']]['uncertainty']}) if tier else [],
                    anchor_nodes=anchors, core_anchor=_core(anchors), source_ids=sorted({m['source_id'] for m in matches if m['source_id']}),
                    sink_ids=sorted(sinks), matches=matches, opaque_reasons=sorted(set(opaque)),
                    opaque_features=features, blind_feature_links=feature_links,
                    initial_sites=[dict(u, **({'statement_alias': graphs[nodes[u['node_id']]['file']]['statement_aliases'].get(locations[u['report_id']].get('ast_id'))}
                                              if u['node_id'] else {})) for u in sorted(part, key=order)],
                    routing_policy=route, fallback_slice=fallback, evidence_slice=evidence_slice)
        if context_nodes:
            result['slice_seed_nodes'] = seeds
        return result

    groups = [finalize(part) for part in partitions]
    reported_sinks = {sink for g in groups if g['independent_tools'] for sink in g['sink_ids']}
    for sink in sorted({f['sink_id'] for graph in graphs.values() for f in graph.get('blind_spots', [])} - reported_sinks):
        # Generated hypotheses already cover this semantic site for question
        # purposes, but never erase its independent structural inventory.
        if not any(sink in g['sink_ids'] for g in groups):
            groups.append(finalize([], sink))
    hits = [hit for result in structural.values() for hit in result['hits']]
    blind_parts, suppressed_hits = uncovered_partitions(hits, groups, graphs, k)
    # A source-bound sink has one canonical candidate even when its native
    # association is uncertain. Add pending structural evidence, never pretend
    # that co-location assessed/suppressed that evidence or earned native votes.
    part_by_id = {group['id']: part for group, part in zip(groups, partitions)}
    additions, free_hits = {}, []
    for hit in [hit for part in blind_parts for hit in part]:
        existing = next((g for g in groups if hit['sink_id'] in g['sink_ids']
                         and g['opaque_tier'] not in {'NOISE', 'BOUNDARY'}), None)
        if existing is None:
            free_hits.append(hit)
        else:
            additions.setdefault(existing['id'], []).append(hit)
    for index, group in enumerate(groups):
        added = additions.get(group['id'])
        if added:
            groups[index] = finalize(part_by_id.get(group['id'], []), blind_hits=added)
    free_parts, _ = uncovered_partitions(free_hits, [], graphs, k)
    groups.extend(finalize([], blind_hits=part) for part in free_parts)
    groups.sort(key=lambda g: (_node_order(g['anchor_nodes'][0]) if g['anchor_nodes'] else ('', -1, -1, ''), not bool(g['record_ids']), g['id']))
    for group in groups:
        group['atomic_statement_spans'] = group_atomic_statement_spans(files, group['anchor_nodes'])
    for candidate in candidates:
        candidate['alignment_metadata'] = dict(group_ids=sorted(g['id'] for g in groups if candidate['id'] in g['candidate_ids']))
    statuses = {g['status'] for g in graphs.values()}
    return dict(schema=SCHEMA, k_hop=k, groups=groups, report_locations=locations,
                graphs=graphs, graph_status='unavailable' if statuses == {'unavailable'} else 'partial' if 'partial' in statuses or 'unavailable' in statuses else 'available',
                pending_structural_candidate_ids=sorted(g['id'] for g in groups if g['classification'] == 'blind_spot' or g['structural_pending']),
                canonical_candidate_inventory=[dict(candidate_id=g['id'], classification=g['classification'],
                    opaque_tier=g['opaque_tier'], proof_question_ids=g['candidate_ids'],
                    status='pending' if g['routing_policy']['samples'] else g['routing_policy']['status']) for g in groups],
                coverage_markers=markers, structural_refusals=[r for result in structural.values() for r in result['refusals']],
                suppressed_blind_hits=suppressed_hits,
                legacy_opaque_region_count=len(legacy_regions),
                # A neighboring known-category question cannot assess an
                # unknown report, even when both share a verified sink group.
                unresolved_gap_count=len(legacy_regions) + len(markers) + sum(g['structural_pending'] for g in groups) + sum(
                    g['opaque_tier'] == 'HIGH' and ('unresolved_category' in g['opaque_reasons'] or not g['candidate_ids'])
                    for g in groups),
                routed_candidate_ids=sorted({cid for g in groups if g['routing_policy']['samples'] for cid in g['candidate_ids']}),
                limitations=sorted({r for graph in graphs.values() for r in graph['limitations']}), opaque_regions=regions)
