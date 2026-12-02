"""Review confirmed floating Solidity pragmas against the supplied build."""
from copy import deepcopy

from contract_evidence.collection.declaration_witnesses import collect_declaration_witnesses
from contract_evidence.compiler.compiler_ast import SCHEMA
from . import diagnostic_publication as publication
from .diagnostic_confirmation import _bound_fragment


CATEGORY = 'SWC-103'


def _supported_sites(raw, material, entry, audit):
    artifact = raw.get('compiler_ast') or {}
    if artifact.get('schema') != SCHEMA:
        return
    native = collect_declaration_witnesses(raw, [CATEGORY])
    sites = publication.assemble(raw, material, native, []).get(CATEGORY, [])
    if not sites:
        return
    version = artifact['provenance']['compiler']['version']
    if any(unit.get('compiler') != version for unit in material['sources']):
        raise ValueError('Judgment material describes a different compiler')

    archived = {site['site_id']: site for site in audit['sites'].get(CATEGORY, [])}
    candidate_sites = {site['signal_id']: site for site in entry['source_sites']}
    confirmed = {}
    for decision in audit['confirmed'].get(CATEGORY, []):
        confirmed.setdefault(decision.get('site_id'), []).append(decision)
    for site in sites:
        sid = site['site_id']
        old = archived.get(sid)
        if (not old or sid not in entry['entry_ids']
                or candidate_sites.get(sid) != publication._candidate_site(site)):
            continue
        # The earlier targeted prompt saw these exact coordinates and build facts.
        # Its optional blind-source nomination is independent of this proof.
        if any(old.get(k) != v for k, v in site.items() if k != 'source_model'):
            continue
        for decision in confirmed.get(sid, []):
            quote = decision.get('quote')
            if (isinstance(decision.get('reason'), str) and decision['reason'].strip()
                    and publication._matches(site, quote) and _bound_fragment(site, quote)
                    and all(decision.get(k, site[k]) == site[k] for k in ('category', 'file', 'line', 'snapshot'))):
                yield site, decision
                break


def review(raw, material, candidate, report, audit, scope):
    """Return a report augmented by independently confirmed, compilation-bound pragmas."""
    updated = deepcopy(report)
    if CATEGORY not in scope:
        return updated
    if (not raw.get('id') or raw['id'] != candidate['id'] or raw['id'] != report['id']
            or report['snapshots'] != [unit['snapshot'] for unit in material['sources']]):
        raise ValueError('Different source identities in candidate, report, or judgment material')
    entry = next((c for c in candidate['categories'] if c['family'] == CATEGORY), None)
    if entry is None:
        return updated
    finding = updated['findings'].get(CATEGORY)
    existing = {item.get('witness', {}).get('site_id') for item in (finding or {}).get('admissible_witnesses', [])}
    for site, decision in _supported_sites(raw, material, entry, audit):
        sid = site['site_id']
        if sid in existing:
            continue
        if finding is None:
            finding = dict(basis='verified_floating_pragma_and_targeted_review',
                           views=['native', 'targeted'], citations=[], admissible_witnesses=[])
            updated['findings'][CATEGORY] = finding
            updated['retained'].append(CATEGORY)
            if CATEGORY in updated['unconfirmed']:
                updated['unconfirmed'].remove(CATEGORY)
            updated.get('pending', {}).pop(CATEGORY, None)
        citation = dict(file=site['file'], line=site['line'], local_line=site['local_line'],
                        snapshot=site['snapshot'], quote=site['quote'], claim=decision['reason'],
                        origin='targeted_diagnostic_review', site_id=sid)
        witness = dict(site_id=sid, native=site['native'], confirmation=deepcopy(decision))
        finding.setdefault('citations', []).append(citation)
        finding.setdefault('admissible_witnesses', []).append(dict(origin='verified_floating_pragma', witness=witness))
        existing.add(sid)
    return updated
