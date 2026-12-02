"""Rank source-bound review chains using a small historical preference model."""
import re

from contract_evidence.source.source_index import _mask

_PATTERNS = {
    'asset_operation': r'\b(?:safeTransferFrom|transferFrom|safeTransfer|transfer|safeApprove|approve|(?:safe)?[Ii]ncreaseAllowance|(?:safe)?[Dd]ecreaseAllowance)\s*\(',
    'explicit_actor': r'\b(?:msg\s*\.\s*sender|tx\s*\.\s*origin|_msgSender\s*\()',
    'length': r'\.\s*length\b',
    'ordered_comparison': r'(?<![<>])(?:<=|>=|<|>)(?![<>=])',
    'equality': r'==|!=',
    'indexed_read_or_write': r'\[',
    'compound_write': r'[+*/%-]=|\+\+|--',
    'assignment': r'(?<![!=<>+*/%-])=(?!=|>)',
    'member_call': r'\.\s*[A-Za-z_$][\w$]*\s*\(',
    'clock': r'\b(?:block\s*\.\s*(?:timestamp|number)|now)\b',
    'logical': r'&&|\|\|',
}


def operation_features(code):
    text = _mask(code)
    return {key for key, value in _PATTERNS.items() if re.search(value, text)}


def preference(site):
    from .operation_rank_weights import WEIGHTS
    weights = WEIGHTS.get(site['category'], {})
    # Bound the effect relative to structural confidence, independently of quote length.
    score = sum(weights.get(k, 0.0) for k in sorted(operation_features(site['quote'])))
    return max(-3.0, min(3.0, score))


def top_operations(category):
    """Up to three distinct primary sites; related nodes stay attached to their primary."""
    if 'source_snap_operations' in category:
        return category['source_snap_operations']
    rules = category.get('source_sites', ())
    groups = ([s for s in rules if s.get('evidence_role') == 'review_hypothesis'],
              [s for s in rules if s.get('evidence_role') != 'review_hypothesis'],
              category.get('neural_sites', ()))
    if 'native_sites' in category:
        from itertools import chain
        from .native_review import reserve_native_operations
        return reserve_native_operations(chain.from_iterable(groups), category['native_sites'])
    chosen = {}
    for group in groups:
        for site in group:
            key = (site['file'], site['snapshot_id'], site['ast_id'])
            chosen.setdefault(key, site)
            if len(chosen) == 3:
                return list(chosen.values())
    return list(chosen.values())
