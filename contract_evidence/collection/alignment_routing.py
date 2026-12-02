"""Actionable review plans; constructing a plan never executes a model."""


def routing_plan(classification, features=(), opaque_tier=None):
    crypto = any('cryptographic' in f.get('kind', '') or any(
        'cryptographic' in r for r in f.get('reasons', [])) for f in features)
    plan = dict(status='planned_only', guard_review=True, samples=1,
                conditional_max_samples=1, sampling_condition='none',
                stages=['read_evidence', 'evaluate_trigger', 'review_protection'],
                review_depth='standard', zkp_assistance='not_required', fallback_slice=False)
    if opaque_tier in {'NOISE', 'BOUNDARY'}:
        plan.update(status='ARCHIVE_ONLY' if opaque_tier == 'NOISE' else 'COVERAGE_MARKER_ONLY',
                    guard_review=False, samples=0, conditional_max_samples=0, stages=[],
                    review_depth='none', fallback_slice=False)
        return plan
    if classification == 'consensus':
        plan['stages'] = ['guard_counterexample_check']
    elif classification == 'conflict':
        plan.update(conditional_max_samples=3, sampling_condition='unresolved_after_guard_review')
    elif classification == 'blind_spot':
        plan.update(review_depth='deep', fallback_slice=True,
                    zkp_assistance='requires_explicit_configuration' if crypto else 'not_required')
    elif classification == 'opaque':
        plan.update(review_depth='limited', fallback_slice=True)
    return plan
