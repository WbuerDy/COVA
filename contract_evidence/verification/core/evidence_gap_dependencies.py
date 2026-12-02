"""Assessment permissions for typed missing relationships, never verdict proofs.

These are upper bounds on relevance. Source-bound dependencies, resolved state
facts and mechanism-specific claim validators can further narrow each option.
Provider availability and no-new-facts outcomes do not settle semantic gaps.
"""

_RISK_ONLY = frozenset(('risk_relation', 'loss_mechanism'))
_SHARED = frozenset((
    'library_body', 'control_flow', 'call_target', 'modifier_binding',
    'expression_structure', 'source_location', 'state_binding',
    'dependency_source', 'compiler_semantics', 'type_semantics',
    'candidate_context',
    # Native unresolved_reentry claims explicitly leave protection_relation
    # unestablished. Their bound claim validator, not this generic permission,
    # decides the legal assessment side and risk/protection state combination.
    'reentry_mechanism',
))


def gap_assessment_sides(kind: str) -> tuple[str, ...]:
    """Return the assessment sides this known gap kind may affect."""
    if not isinstance(kind, str):
        raise ValueError('unsupported_gap_kind')
    if kind in _RISK_ONLY:
        return ('risk',)
    if kind in _SHARED:
        return ('risk', 'protection')
    raise ValueError('unsupported_gap_kind')


def filter_gap_options(options, affects: str):
    """Keep relevant options in their original order without changing inputs."""
    if affects not in ('risk', 'protection'):
        raise ValueError('unsupported_gap_assessment')
    return [option for option in options
            if affects in gap_assessment_sides(option['kind'])]
