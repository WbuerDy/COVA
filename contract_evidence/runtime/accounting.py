"""Shared accounting publication for the direct single-request baselines."""
import copy


def refresh_direct(result, budget, *, total_budget, context_window, on_progress):
    result['ledger'] = copy.deepcopy(budget.ledger)
    result['calls'] = len(budget.ledger)
    unknown = any(entry['usage'] is None for entry in budget.ledger)
    result['usage'] = None if unknown else {
        key: sum(entry['usage'][key] for entry in budget.ledger)
        for key in ('input_tokens', 'output_tokens')}
    result['all_calls_total_tokens'] = None if unknown else sum(result['usage'].values())
    result['budget'] = dict(limit=total_budget, context_window=context_window,
                            charged_tokens=budget.charged, upstream_known=True)
    if on_progress is not None:
        on_progress(copy.deepcopy(result))
