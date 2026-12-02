"""Advisory, candidate-scoped diagnostics projected from validated runtime records.

Call validate_history and, with source, validate_versions at the model boundary
before trusting this projection. Without source, provider outcome provenance is
limited to internal consistency; recomputation is not execution authentication.

Acquisition outcomes are historical observations, not semantic verdicts. This
module never schedules retries, changes checks or infers that evidence suffices.
"""
import copy


def _rechecked(event, candidate_id, row):
    if event.get('status') != 'rechecked':
        return False
    if 'rechecked_candidate_ids' in event:
        return candidate_id in event['rechecked_candidate_ids']
    groups = row.get('request_plan', {}).get('groups', row.get('groups', []))
    index = event.get('group_index')
    if type(index) is int and 0 <= index < len(groups):
        return candidate_id in groups[index]['candidate_ids']
    return any(r['candidate_id'] == candidate_id for r in event.get('requests', []))


def _reviewed_view(row, candidate_id, reviewed):
    versions = row.get('evidence_versions', [])
    if not versions:
        return row.get('final_evidence_packet') or row.get('evidence_packet', {}), None
    number = 0
    if reviewed:
        for event in row.get('supplements', []):
            if _rechecked(event, candidate_id, row):
                number = event['to_version']
    return versions[number]['packet'], number if reviewed else None


def _history(row, candidate_id):
    history = []
    for event_index, event in enumerate(row.get('supplements', [])):
        outcomes = {(o['candidate_id'], o['kind'], o['evidence_id']): o
                    for o in event.get('outcomes', [])}
        for request in event.get('requests', []):
            if request['candidate_id'] != candidate_id:
                continue
            outcome = outcomes.get((candidate_id, request['kind'], request['evidence_id']), {})
            history.append(dict(
                event_index=event_index, group_index=event.get('group_index'),
                round=event.get('round'), kind=request['kind'], evidence_id=request['evidence_id'],
                event_status=event.get('status'), provider_status=outcome.get('status'),
                added_evidence_ids=copy.deepcopy(outcome.get('added_evidence_ids', [])),
                from_version=event.get('from_version'), to_version=event.get('to_version'),
                rechecked=_rechecked(event, candidate_id, row)))
    return history


def _stops(history):
    if not history:
        return ['unresolved_evidence']
    last = [h for h in history if h['event_index'] == history[-1]['event_index']]
    status = last[0]['event_status']
    if status in ('supplement_no_new_facts', 'supplement_unavailable'):
        reasons = {'supplement_' + h['provider_status'] for h in last
                   if h['provider_status'] in ('no_new_facts', 'unavailable')}
        return sorted(reasons) or ['unresolved_evidence']
    if status == 'rechecked':
        return ['unresolved_evidence']
    if status in (None, 'facts_added'):
        return ['awaiting_recheck']
    return [status]


def _actions(missing, history, stops, deferred):
    actions = set()
    kinds = {r['kind'] for r in missing}
    if deferred:
        actions.add('inspect_deferred_context')
    if kinds & {'compiler_semantics', 'type_semantics', 'source_location'}:
        actions.add('inspect_evidence_extraction')
    if kinds & {'call_target', 'modifier_binding', 'dependency_source'}:
        actions.add('inspect_dependency_binding')
    if kinds & {'risk_relation', 'loss_mechanism', 'reentry_mechanism'}:
        actions.add('review_existing_evidence')
    current_gaps = {(r['kind'], r['evidence_id']) for r in missing}
    if any(h['provider_status'] == 'no_new_facts' and
           (h['kind'], h['evidence_id']) in current_gaps for h in history):
        actions.add('review_existing_evidence')
    if set(stops) & {'supplement_round_limit', 'supplement_budget_or_context_exhausted'}:
        actions.add('review_budget_or_round_limit')
    if 'awaiting_recheck' in stops:
        actions.add('complete_pending_recheck')
    if not actions:
        actions.add('inspect_supplement_provider')
    return sorted(actions)


def candidate_diagnostics(row):
    """Describe active gaps and historical attempts, preserving accepted checks.

    Missing/deferred context is taken from the last *reviewed* evidence version
    where recorded, not an expanded packet whose model call failed. Historical
    provider outcomes never certify whether a current gap has been resolved.
    Old rows without attempts simply report unresolved evidence.
    """
    initial = row.get('evidence_packet') or {}
    candidates = initial.get('candidates', [])
    checks = {c['candidate_id']: c for c in row.get('checks', [])}
    result = []
    for candidate in candidates:
        cid = candidate['id']
        check = checks.get(cid, {})
        verdict = check.get('verdict', 'unreviewed')
        view, version = _reviewed_view(row, cid, bool(check))
        visible = next(c for c in view['candidates'] if c['id'] == cid)
        deferred = len(visible.get('deferred_evidence_ids', []))
        history = _history(row, cid)
        missing, stops, actions = [], [], []
        if verdict == 'insufficient':
            missing = copy.deepcopy(check.get('missing', []))
            affects = {(m['kind'], m['evidence_id']): m.get('affects')
                       for m in check.get('assessment', {}).get('missing', [])}
            for gap in missing:
                effect = affects.get((gap['kind'], gap['evidence_id']))
                if effect is not None:
                    gap['affects'] = effect
            stops = _stops(history)
            actions = _actions(missing, history, stops, deferred)
        elif verdict == 'unreviewed':
            stops, actions = ['not_reviewed'], ['complete_initial_review']
        result.append(dict(candidate_id=cid, category=candidate['category'], verdict=verdict,
                           reviewed_evidence_version=version, deferred_evidence_count=deferred,
                           missing=missing, stop_reasons=stops, next_actions=actions, history=history))
    return result


def validate_diagnostics(row):
    """Legacy rows may omit diagnostics; recorded derived values must match."""
    if 'candidate_diagnostics' in row and row['candidate_diagnostics'] != candidate_diagnostics(row):
        raise ValueError('Candidate diagnostics differ from accepted checks and supplement history')
