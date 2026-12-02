"""Rank source-bound operations inside an admitted family, preserving native slot one."""
from .static_stage1_candidates import _node_key

LOOP_RULES = {
    'loop_external_dependency', 'dynamic_loop_work', 'loop_with_resolved_helper_dependency',
    'cross_entry_dynamic_array_work', 'storage_array_loop_external_dependency',
    'cross_entry_collection_growth_loop_effect', 'input_grown_storage_loop_work',
    'storage_sized_iteration_with_effect',
}
BLOCK_RULES = {
    'cross_entry_state_gate_core_effect', 'cross_entry_required_external_status',
    'external_result_required', 'entry_requires_resolved_helper_result',
    'cross_entry_progress_gate', 'cross_entry_phase_dependency',
    'shared_phase_release_external_dependency', 'mutable_service_gates_shared_phase',
    'dependency_result_gates_keyed_progress', 'state_commit_and_mandatory_external_call',
}


def select_sites(family, prior_row, pool, *, impact=False):
    """Rerank DoS only in the final arm. Use previous order within an impact tier."""
    prior = prior_row['source_snap_operations']
    pinned = prior[:1] if prior and prior[0].get('native') else []
    ordered = list(pool)
    if impact and family == 'denial_of_service':
        def tier(point):
            rule = point.get('rule')
            if rule in LOOP_RULES:
                return 0
            if rule in BLOCK_RULES and point.get('effect_scope') != 'current_call_only':
                return 1
            return 2
        ordered.sort(key=tier)
    result, seen = [], set()
    for point in [*pinned, *ordered]:
        key = _node_key(point)
        if key not in seen:
            result.append(point)
            seen.add(key)
            if len(result) == 3:
                break
    return result
