"""Strict source-free projection of local semantic alignment metadata."""
import copy
import re

from contract_evidence.collection.alignment_routing import routing_plan

CHANNELS = {'consensus', 'conflict', 'single_tool', 'blind_spot', 'opaque'}
FEATURES = {'inline_assembly', 'unchecked', 'complex_loop', 'cryptographic_precompile',
            'structure_bs1', 'structure_bs2', 'structure_bs3', 'structure_bs4'}
PRECISIONS = {'native_exact', 'coarse_function_refinement', 'ambiguous_line_expansion', 'adjacent_line_snap',
              'category_agnostic_expansion', 'unresolved'}
BOUNDARIES = {'analyzer_failed', 'analyzer_timeout', 'analyzer_unsupported', 'unresolved_bytecode_location'}
REASONS = {'structural_analysis_gap', 'generated_hypotheses_only', 'unresolved_report_location', 'unresolved_category', 'uncertain_source_association'}


def project(projection, packet):
    from .evidence_packet import _CATEGORY
    alignment = projection.aligned.get('semantic_alignment')
    if alignment is None:
        return
    selected = {c['id'] for c in projection.candidates}
    public_candidates = {c['id'] for c in packet['candidates']}
    reports = {f['id'] for f in packet['evidence'] if f['kind'] == 'report'}
    groups = []
    for group in alignment['groups']:
        ident = projection.ident('A', group['id'])
        candidate_ids = sorted(projection.ident('C', key) for key in group['candidate_ids'] if key in selected)
        report_ids = sorted(projection.maps['R'][key] for key in group['record_ids']
                            if key in projection.maps['R'] and projection.maps['R'][key] in reports)
        reasons = sorted(set(group['opaque_reasons']) & REASONS)
        if group['opaque_features']:
            reasons = sorted(set(reasons) | {'structural_analysis_gap'})
        groups.append(dict(id=ident, classification=group['classification'], alignment_status=group['alignment_status'],
                           categories=[c for c in group['categories'] if _CATEGORY.fullmatch(c)],
                           candidate_ids=candidate_ids, report_ids=report_ids,
                           independent_tool_count=len(group['independent_tools']), opaque_reasons=reasons,
                           opaque_tier=group['opaque_tier'], consensus_vote_count=group['consensus_vote_count'],
                           counts_for_consensus=group['counts_for_consensus'],
                           association_precisions=group['association_precisions'],
                           uncertain_association_count=group['uncertain_association_count'],
                           coverage_marker_ids=[projection.ident('B', key) for key in group['coverage_marker_ids']],
                           opaque_features=sorted({f['kind'] for f in group['opaque_features']} & FEATURES),
                           routing_policy=copy.deepcopy(group['routing_policy'])))
    packet['semantic_alignment'] = dict(schema=alignment['schema'], k_hop=alignment['k_hop'],
        max_ambiguity_sinks=alignment['max_ambiguity_sinks'], groups=groups,
        coverage_markers=[dict(id=projection.ident('B', m['id']), reason=m['reason'], observation=m['observation'])
                          for m in alignment['coverage_markers']])
    for local in projection.candidates:
        cid = projection.ident('C', local['id'])
        if cid in public_candidates:
            candidate = next(c for c in packet['candidates'] if c['id'] == cid)
            candidate['alignment_metadata'] = dict(group_ids=sorted(projection.ident('A', key)
                for key in local['alignment_metadata']['group_ids']))
    packet['coverage']['unassessed_opaque_region_count'] = alignment['legacy_opaque_region_count']
    packet['coverage']['unresolved_gap_count'] = alignment['unresolved_gap_count']


def restrict(packet):
    """Prune references when a packet selects a subset; retain global gaps."""
    if 'semantic_alignment' not in packet:
        return
    candidates = {c['id'] for c in packet['candidates']}
    reports = {f['id'] for f in packet['evidence'] if f['kind'] == 'report'}
    for group in packet['semantic_alignment']['groups']:
        group['candidate_ids'] = sorted(set(group['candidate_ids']) & candidates)
        group['report_ids'] = sorted(set(group['report_ids']) & reports)


def validate(packet, category_pattern):
    alignment = packet.get('semantic_alignment')
    if alignment is None:
        if any('alignment_metadata' in c for c in packet.get('candidates', [])):
            raise ValueError('Missing semantic alignment groups')
        return
    if (not isinstance(alignment, dict) or set(alignment) != {'schema', 'k_hop', 'max_ambiguity_sinks', 'groups', 'coverage_markers'}
            or alignment['schema'] != 'semantic_anchor_v1' or type(alignment['k_hop']) is not int
            or alignment['k_hop'] < 0 or type(alignment['max_ambiguity_sinks']) is not int
            or alignment['max_ambiguity_sinks'] <= 0 or not isinstance(alignment['groups'], list)):
        raise ValueError('Invalid semantic alignment policy')
    count = packet.get('coverage', {}).get('unassessed_opaque_region_count')
    if type(count) is not int or count < 0:
        raise ValueError('Invalid structural gap coverage')
    unresolved = packet.get('coverage', {}).get('unresolved_gap_count')
    if type(unresolved) is not int or unresolved < count:
        raise ValueError('Invalid unresolved gap coverage')
    markers = {}
    if not isinstance(alignment['coverage_markers'], list):
        raise ValueError('Invalid coverage boundaries')
    for marker in alignment['coverage_markers']:
        if (not isinstance(marker, dict) or set(marker) != {'id', 'reason', 'observation'}
                or not isinstance(marker['id'], str) or not re.fullmatch(r'B\d+', marker['id'])
                or marker['id'] in markers or not isinstance(marker['reason'], str) or marker['reason'] not in BOUNDARIES
                or marker['observation'] != ('TIMEOUT' if marker['reason'] == 'analyzer_timeout' else 'UNKNOWN')):
            raise ValueError('Invalid coverage boundary')
        markers[marker['id']] = marker
    if unresolved < len(markers):
        raise ValueError('Boundary coverage cannot disappear')
    candidates = {c['id']: c for c in packet.get('candidates', [])}
    reports = {f['id'] for f in packet.get('evidence', []) if f['kind'] == 'report'}
    groups = {}
    for group in alignment['groups']:
        if not isinstance(group, dict) or set(group) != {'id', 'classification', 'alignment_status', 'categories',
                'candidate_ids', 'report_ids', 'independent_tool_count', 'opaque_reasons', 'opaque_features', 'routing_policy',
                'opaque_tier', 'consensus_vote_count', 'counts_for_consensus', 'association_precisions',
                'uncertain_association_count', 'coverage_marker_ids'}:
            raise ValueError('Invalid semantic group fields')
        ident, channel = group['id'], group['classification']
        if (not isinstance(ident, str) or not re.fullmatch(r'A\d+', ident) or ident in groups
                or not isinstance(channel, str) or channel not in CHANNELS
                or type(group['independent_tool_count']) is not int or group['independent_tool_count'] < 0):
            raise ValueError('Invalid semantic group identity or votes')
        tier = group['opaque_tier']
        if (tier is not None and (not isinstance(tier, str) or tier not in {'HIGH', 'BOUNDARY', 'NOISE'})
                or (channel == 'opaque') != (tier is not None)
                or group['alignment_status'] != ('OPAQUE_' + tier if tier else channel.upper())
                or type(group['consensus_vote_count']) is not int or not 0 <= group['consensus_vote_count'] <= group['independent_tool_count']
                or type(group['counts_for_consensus']) is not bool or group['counts_for_consensus'] != bool(group['consensus_vote_count'])
                or type(group['uncertain_association_count']) is not int or group['uncertain_association_count'] < 0
                or tier in {'NOISE','BOUNDARY'} and group['consensus_vote_count']):
            raise ValueError('Invalid semantic precision or tier')
        if (channel == 'consensus' and group['consensus_vote_count'] < 2
                or channel == 'single_tool' and group['independent_tool_count'] != 1
                or channel == 'blind_spot' and group['independent_tool_count'] != 0):
            raise ValueError('Semantic channel contradicts tool votes')
        for field, allowed in (('candidate_ids', candidates), ('report_ids', reports),
                               ('opaque_reasons', REASONS), ('opaque_features', FEATURES),
                               ('association_precisions', PRECISIONS), ('coverage_marker_ids', markers)):
            values = group[field]
            if not isinstance(values, list) or any(not isinstance(v, str) or v not in allowed for v in values) or len(values) != len(set(values)):
                raise ValueError('Invalid semantic group references')
        if (not isinstance(group['categories'], list) or any(not isinstance(c, str) or not category_pattern.fullmatch(c) for c in group['categories'])
                or len(group['categories']) != len(set(group['categories']))):
            raise ValueError('Invalid semantic categories')
        inferred = set(group['association_precisions']) - {'native_exact', 'unresolved'}
        if (bool(inferred) != bool(group['uncertain_association_count'])
                or group['consensus_vote_count'] and 'native_exact' not in group['association_precisions']):
            raise ValueError('Contradictory association precision')
        possible_plans = [routing_plan(channel, opaque_tier=tier), routing_plan(channel, [dict(kind='cryptographic_precompile')], tier)]
        if group['routing_policy'] not in possible_plans:
            raise ValueError('Invalid semantic routing plan')
        # Equality alone admits bool==int; enforce concrete primitive types.
        plan = group['routing_policy']
        if (type(plan['samples']) is not int or type(plan['conditional_max_samples']) is not int
                or type(plan['guard_review']) is not bool or type(plan['fallback_slice']) is not bool):
            raise ValueError('Invalid semantic routing types')
        groups[ident] = group
    structural_count = sum(bool(set(group['opaque_features']) & {'structure_bs1', 'structure_bs2', 'structure_bs3', 'structure_bs4'})
                           for group in groups.values())
    category_gap_count = sum(group['opaque_tier'] == 'HIGH' and 'unresolved_category' in group['opaque_reasons']
                             for group in groups.values())
    if unresolved != count + len(markers) + structural_count + category_gap_count:
        raise ValueError('Unresolved gap coverage contradicts pending sites')
    for cid, candidate in candidates.items():
        metadata = candidate.get('alignment_metadata')
        if not isinstance(metadata, dict) or set(metadata) != {'group_ids'} or not isinstance(metadata['group_ids'], list):
            raise ValueError('Missing controlled candidate alignment metadata')
        ids = metadata['group_ids']
        if not ids or any(not isinstance(k, str) or k not in groups or cid not in groups[k]['candidate_ids'] for k in ids) or len(ids) != len(set(ids)):
            raise ValueError('Broken candidate semantic group link')
        if set(ids) != {k for k, g in groups.items() if cid in g['candidate_ids']}:
            raise ValueError('Asymmetric semantic group links')
