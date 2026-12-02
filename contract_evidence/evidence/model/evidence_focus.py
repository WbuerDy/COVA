"""Candidate-local first pass with explicit, reversible context deferral.

Facts remain immutable. Deferral is a permission boundary, never an assertion
that a function, write or protection does not exist.
"""
import copy

from contract_evidence.evidence.model.evidence_groups import _FACT_FIELDS, _order, expand_packet, references, select_packet
from contract_evidence.evidence.model.evidence_packet import validate_packet


def closure(facts, wanted):
    wanted = set(wanted)
    pending = list(wanted)
    while pending:
        key = pending.pop()
        if key not in facts:
            raise ValueError('Broken focus dependency')
        for ref in references(facts[key], fields=_FACT_FIELDS) - wanted:
            wanted.add(ref)
            pending.append(ref)
    return wanted


def focus_packet(packet):
    packet = expand_packet(packet)
    validate_packet(packet)
    result = copy.deepcopy(packet)
    facts = {f['id']: f for f in packet['evidence']}
    for candidate in result['candidates']:
        own = set(candidate['evidence_ids'])
        reports = {k for k in own if facts[k]['kind'] == 'report'}
        operations = {k for r in reports for k in facts[r].get('operation_ids', [])}
        roots = {facts[k]['function_id'] for k in operations}
        # Internal/unknown entry points need caller restrictions. Some categories
        # intrinsically depend on cross-transaction state setters.
        if (not roots or any(facts[r].get('visibility') not in ('public', 'external') for r in roots)
                or candidate['category'] in ('SWC-105', 'SWC-114', 'SWC-120', 'benchmark_other')):
            candidate['deferred_evidence_ids'] = []
            continue
        functions = set(roots)
        while True:
            extra = set()
            for key in own:
                fact = facts[key]
                if fact.get('function_id') not in functions:
                    continue
                if fact.get('guard_kind') == 'modifier_application':
                    extra.update(a['target_function_id'] for a in fact.get('alternatives', []))
                if fact['kind'] == 'call_relation':
                    extra.update(t for t in fact.get('target_function_ids', [])
                                 if facts[t].get('visibility') in ('internal', 'private')
                                 or fact.get('resolution') == 'resolved')
            extra -= functions
            if not extra:
                break
            functions.update(extra)
        wanted = reports | operations | functions | {
            k for k in own if facts[k].get('function_id') in functions}
        symbols = references([facts[k] for k in wanted])
        wanted.update(k for k in own if facts[k]['kind'] == 'state_relation'
                      and facts[k].get('state_id') in symbols)
        # Unknowns are retained even if conservative: no missing information is
        # silently converted to a negative fact by shortening the first pass.
        wanted.update(k for k in own if facts[k]['kind'] == 'missing_fact')
        visible = closure(facts, wanted) & own
        candidate['evidence_ids'] = sorted(visible, key=_order)
        candidate['deferred_evidence_ids'] = sorted(own - visible, key=_order)
    return select_packet(result, [c['id'] for c in result['candidates']])


def reveal_context(packet, full_packet, candidate_id):
    """Restore one candidate's deferred permissions and their fact closure."""
    result = copy.deepcopy(expand_packet(packet))
    full = expand_packet(full_packet)
    candidate = next((c for c in result['candidates'] if c['id'] == candidate_id), None)
    original = next((c for c in full['candidates'] if c['id'] == candidate_id), None)
    if candidate is None or original is None:
        raise ValueError('Unknown context candidate')
    added = list(candidate.get('deferred_evidence_ids', []))
    if set(added) - set(original['evidence_ids']):
        raise ValueError('Unverified deferred evidence')
    by_id = {f['id']: f for f in full['evidence']}
    existing = {f['id']: f for f in result['evidence']}
    needed = closure(by_id, added)
    for key in needed:
        if key in existing and existing[key] != by_id[key]:
            raise ValueError('Changed evidence during context reveal')
    result['evidence'].extend(copy.deepcopy(by_id[k]) for k in sorted(needed-existing.keys(), key=_order))
    candidate['evidence_ids'] = sorted(set(candidate['evidence_ids']) | set(added), key=_order)
    candidate['deferred_evidence_ids'] = []
    types = {t['id']: t for t in result.get('symbol_types', [])}
    for t in full.get('symbol_types', []):
        if t['id'] in references(result['evidence']):
            types.setdefault(t['id'], copy.deepcopy(t))
    if 'symbol_types' in full:
        result['symbol_types'] = sorted(types.values(), key=lambda t: _order(t['id']))
    validate_packet(result)
    return result, added
