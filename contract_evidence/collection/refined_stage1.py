"""Three cumulative, separately replayable static review modes."""
from collections import defaultdict

from contract_evidence.source.alignment_scopes import ScopeIdentityError, verified_ast_context

from .general_stage1_candidates import (
    BUDGET_DENOMINATOR, BUDGET_NUMERATOR, allocate_general_stage1, general_families,
    general_stage1_rows, prepare_general_stage1,
)
from .static_stage1_candidates import _chain, _node_key, _ranked_sites

MODES = {'static-stage1-families-v9': 1, 'static-stage1-inventory-v9': 2, 'static-stage1-ranked-v9': 3}
INVENTORY_FAMILIES = {'access_control', 'denial_of_service'}


def prepare_refined(aligned, step):
    from .refined_arithmetic_review import refined_arithmetic_sites
    from .refined_ordering_review import refined_ordering_sites

    if step not in MODES.values():
        raise ValueError('Unknown static refinement step')
    book = prepare_general_stage1(aligned)
    old = book['general']
    admission, inventory = defaultdict(list, {f: list(ps) for f, ps in old.items()}), defaultdict(list)
    for path, file in sorted(aligned['files'].items()):
        index, source = file['index'], file['source']
        try:
            ctx = verified_ast_context(index, source=source, snapshot_id=file['snapshot_id'])
        except ScopeIdentityError:
            continue
        for extract in (refined_arithmetic_sites, refined_ordering_sites):
            for site in extract(index, ctx, path):
                admission[site['family']].append(_chain(site, ctx, source))
        if step >= 2:
            from .refined_inventory_review import refined_inventory_sites
            for site in refined_inventory_sites(index, ctx, path):
                if site['family'] not in INVENTORY_FAMILIES or site.get('admission_eligible') is not False:
                    raise ValueError('Inventory-only evidence crossed the nomination boundary')
                inventory[site['family']].append(_chain(site, ctx, source))
    return dict(book, general=dict(admission), previous_general=old, inventory=dict(inventory), step=step)


def allocate_refined(books):
    previous = {uid: dict(book, general=book['previous_general']) for uid, book in books.items()}
    selected = allocate_general_stage1(previous)
    remaining = BUDGET_NUMERATOR * len(books) // BUDGET_DENOMINATOR - sum(map(len, selected.values()))
    offers = []
    for uid, book in books.items():
        for family in general_families(book) - general_families(previous[uid]):
            score = max(p.get('strength', 0) for p in book['general'][family] if p.get('admission_eligible', True))
            offers.append((-score, uid, family))
    for _, uid, family in sorted(offers)[:remaining]:
        selected[uid].append(family)
    return selected


def family_pool(book, row, *, expanded):
    family = row['family']
    existing = row['source_snap_operations']
    # Previously selected chains are the stable tie breaker. The pool preserves distinct
    # links to the same primary so that the scorer can separate retrieval from ranking.
    points = [*existing, *_ranked_sites(book, family, 'selected'), *book['general'].get(family, ()),
              *book['native'].get(family, ())]
    if expanded:
        points.extend(book['inventory'].get(family, ()))
    seen = set()
    for site in points:
        links = site.get('related_evidence', site.get('related', []))
        key = (_node_key(site), site.get('rule'), tuple((_node_key(p), p.get('role')) for p in links))
        if key not in seen:
            seen.add(key)
            yield dict(site, related=links, related_evidence=links)


def refined_rows(book, families):
    rows = general_stage1_rows(book, families)
    if book['step'] == 1:
        return rows
    from .refined_ranking import select_sites
    for row in rows:
        family = row['family']
        if family not in INVENTORY_FAMILIES:
            continue
        pool = family_pool(book, row, expanded=True)
        chosen = select_sites(family, row, pool, impact=book['step'] == 3)
        sites = [dict(site, slot=i, stage_source='native_tool_coordinate' if site.get('native')
                      else 'structure') for i, site in enumerate(chosen, 1)]
        row.update(source_snap_operations=sites, source_sites=sites,
                   categories=sorted(set(row['categories']) | {p['category'] for p in sites}),
                   operation_shortlist=[{k: p[k] for k in ('file', 'snapshot_id', 'ast_id')} for p in sites])
    return rows
