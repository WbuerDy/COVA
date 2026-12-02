"""Opt-in structural review with a batch budget and the original tool floor."""
from collections import defaultdict
from itertools import zip_longest

from contract_evidence.source.alignment_scopes import ScopeIdentityError, verified_ast_context

from .native_review import reserve_native_operations
from .static_stage1_candidates import (
    _chain, _node_key, _ranked_sites, prepare_static_stage1, static_stage1_rows, valid_families,
)


MODE = 'static-stage1-general-v8'
BUDGET_NUMERATOR = 14
BUDGET_DENOMINATOR = 5


def prepare_general_stage1(aligned):
    """Augment the frozen structural base using compiler-bound hypotheses."""
    from .general_authority_review import general_authority_sites
    from .general_impact_review import general_impact_sites
    from .general_ordering_review import general_ordering_sites

    book = prepare_static_stage1(aligned)
    observations = defaultdict(list)
    for path, file in sorted(aligned['files'].items()):
        index, source = file['index'], file['source']
        try:
            context = verified_ast_context(index, source=source, snapshot_id=file['snapshot_id'])
        except ScopeIdentityError:
            continue
        for analyze in (general_authority_sites, general_impact_sites, general_ordering_sites):
            for proposal in analyze(index, context, path):
                observations[proposal['family']].append(_chain(proposal, context, source))
    return dict(book, general=dict(observations))


def general_families(book):
    structure = {
        family for family, observations in book['general'].items()
        if any(point.get('admission_eligible', True) for point in observations)
    }
    return valid_families(book) | structure


def _priority(book, family, legacy):
    if book['native'].get(family):
        return 0
    if book['core'].get(family, {}).get('report_ids'):
        return 1
    return 2 if family in legacy else 3


def allocate_general_stage1(books):
    cap = BUDGET_NUMERATOR * len(books) // BUDGET_DENOMINATOR
    ranked = []
    for uid, book in books.items():
        legacy = valid_families(book)
        for family in general_families(book):
            level = _priority(book, family, legacy)
            evidence = (
                *book['restored'].get(family, ()), *book['extras'].get(family, ()),
                *(p for p in book['general'].get(family, ()) if p.get('admission_eligible', True)),
            )
            signal = max((point.get('strength', 0) for point in evidence), default=0)
            ranked.append((level, -signal, uid, family))
    if sum(level == 0 for level, _, _, _ in ranked) > cap:
        raise ValueError('Exact native families exceed the general static review budget')
    selected = {uid: [] for uid in books}
    for _, _, uid, family in sorted(ranked)[:cap]:
        selected[uid].append(family)
    return selected


def _location_order(point):
    return (-point.get('strength', 0), not point['concrete'], point['file'],
            point['start'], point['end'], point['ast_id'])


def _general_slots(book, family, legacy_row):
    proposals = sorted(book['general'][family], key=_location_order)
    strong = [p for p in proposals if p.get('admission_eligible', True)]
    hint = next((p for p in proposals if not p.get('admission_eligible', True)), None)
    prior = legacy_row.get('source_snap_operations', [])
    if not strong:
        # An unresolved authorization path can fill an unused slot only.
        if hint and len(prior) < 3 and _node_key(hint) not in {_node_key(p) for p in prior}:
            return [*prior, hint]
        return prior

    native = book['native'].get(family, [])
    previous = _ranked_sites(book, family, 'selected')
    pinned = prior[:1] if native else []
    mixed = [*pinned]
    for new, old in zip_longest(strong, previous):
        mixed.extend(point for point in (new, old) if point is not None)
    if hint:
        mixed.append(hint)

    diverse, repeated, seen = [], [], set()
    for point in mixed:
        line = (point['file'], point['snapshot_id'], point['line'])
        (repeated if line in seen else diverse).append(point)
        seen.add(line)
    chosen = reserve_native_operations(diverse + repeated, native)
    if pinned and _node_key(chosen[0]) != _node_key(pinned[0]):
        raise ValueError('Original exact tool coordinate lost its first slot')
    return chosen


def general_stage1_rows(book, families):
    """Retain old slots without new evidence and interleave new and prior ranks elsewhere."""
    permitted = general_families(book)
    legacy = valid_families(book)
    rows = []
    for family in families:
        if family not in permitted:
            raise ValueError('Family has no source-bound general static evidence')
        prior = static_stage1_rows(book, [family])[0] if family in legacy else {}
        if not book['general'].get(family):
            rows.append(prior)
            continue

        sites = []
        for slot, point in enumerate(_general_slots(book, family, prior), 1):
            links = point.get('related_evidence', [])
            source = 'native_tool_coordinate' if point.get('native') else 'structure'
            sites.append(dict(point, slot=slot, stage_source=source, related_evidence=links, related=links))
        categories = {family, *prior.get('categories', ()), *(point['category'] for point in sites)}
        rows.append(dict(
            family=family, categories=sorted(categories), entry_ids=prior.get('entry_ids', []),
            report_ids=prior.get('report_ids', []), neural_sites=[], source_sites=sites,
            source_snap_operations=sites,
            operation_shortlist=[{key: p[key] for key in ('file', 'snapshot_id', 'ast_id')} for p in sites],
        ))
    return rows
