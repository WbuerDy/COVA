"""Source-verified context overlay over an unchanged candidate claim set.

Neither signatures nor initialization context are promoted to vulnerability
claims, native votes, graph edges, or historical atomic operation anchors.
"""
import copy
import hashlib
import json

from contract_evidence.evaluations.candidate_precision import audit_preserved_candidate_set
from contract_evidence.source.atomic_spans import policy_metadata

_POLICY = dict(id='structural-evidence-extraction-v1',
    typed_metric_id='typed-structural-evidence-v1',
    envelope_metric_id='diagnostic-evidence-envelope-v1',
    coordinate_system='half-open-python-characters',
    typed_roles=['function_signature', 'global_initializer', 'modifier_invocation'],
    diagnostic_roles=['closing_delimiter_context'],
    original_hypotheses_unchanged=True, whole_function_body_credit=False,
    contexts_are_vulnerability_claims=False, contexts_supply_native_edges_or_votes=False,
    mutable_initializer_epoch='unproven',
    interpretation='Source evidence support only; distinct from atomic candidate recall or detector accuracy')


def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False)


def _hash(value):
    return hashlib.sha256(_canonical(value).encode()).hexdigest()


def overlay_digest(value):
    return _hash({k:v for k,v in value.items() if k != 'integrity_sha256'})


def structural_policy_metadata():
    return dict(copy.deepcopy(_POLICY), sha256=_hash(_POLICY))


def build_structural_evidence(record, native, pool, atomic):
    """Derive contexts solely from retained, independently bound operations.

    Parent objects remain comparison authorities, never mutation targets. Every
    actual AST binding and subregion is freshly reconstructed from original
    source/compiler inputs. The global initializer layer certifies source
    declaration dependencies, not arbitrary transaction-history value flow.
    """
    from contract_evidence.source.structural_context import (
        source_catalog, selected_origins, build_scope_contexts, merge_context_items)
    from contract_evidence.source.initializer_context import build_initializer_contexts
    before = _hash(dict(record=record, native=native, pool=pool, atomic=atomic))
    frozen_pool = copy.deepcopy(pool)
    preserved = audit_preserved_candidate_set(frozen_pool, pool)
    if not preserved['valid']:
        raise ValueError('Invalid frozen candidate inventory: ' + repr(preserved['issues']))
    if any(atomic.get(k) != v for k,v in policy_metadata().items()):
        raise ValueError('Historical atomic policy changed')
    catalog = source_catalog(record, native)
    origins = selected_origins(record, native, pool, atomic, catalog=catalog)
    scope = build_scope_contexts(record, native, pool, atomic)
    initializer = build_initializer_contexts(record, native, pool, atomic)
    items = merge_context_items(scope['items'] + initializer['items'])
    roles = set(_POLICY['typed_roles'] + _POLICY['diagnostic_roles'])
    if any(item.get('role') not in roles or item.get('context_only') is not True
           or item.get('static_vote') is not False or item.get('hypothesis_added') is not False for item in items):
        raise ValueError('Structural context attempted to add a claim, vote or unknown role')
    preserved = audit_preserved_candidate_set(frozen_pool, pool)
    if not preserved['valid'] or before != _hash(dict(record=record, native=native, pool=pool, atomic=atomic)):
        raise ValueError('Structural extraction mutated frozen input/claims')
    source_identities = {path: dict(snapshot_id=file['snapshot_id'], compilation_id=file['compilation_id'])
                         for path,file in sorted(catalog['files'].items())}
    value = dict(schema='structural-evidence-overlay-v1', policy=structural_policy_metadata(),
        source_identities=source_identities, parent_binding=dict(pool_sha256=_hash(pool),
            native_sha256=_hash(native), atomic_sha256=_hash(atomic)),
        selected_origins_sha256=_hash(origins), selected_origin_count=len(origins),
        items=items, unavailable=sorted(scope['unavailable'] + initializer['unavailable'], key=_canonical),
        preservation=dict(preserved, numeric_precision_certified=False,
            guarantee='identical_complete_candidate_claim_set; context-only overlay adds no candidates or SWCs'))
    value['integrity_sha256'] = overlay_digest(value)
    return value


def validate_structural_evidence(record, native, pool, atomic, evidence):
    """Reject forged source context and derive only independently checked ranges."""
    issues = []
    try:
        expected = build_structural_evidence(record, native, pool, atomic)
        if not isinstance(evidence, dict) or evidence.get('integrity_sha256') != overlay_digest(evidence):
            issues.append('overlay_integrity_invalid')
        if evidence != expected:
            issues.append('overlay_differs_from_independent_source_reconstruction')
    except (ValueError, TypeError, KeyError, AttributeError) as error:
        return dict(valid=False, issues=['source_reconstruction_failed:' + str(error)], ranges={})
    if issues:
        return dict(valid=False, issues=issues, ranges={})
    typed = copy.deepcopy(atomic['spans'])
    envelope = copy.deepcopy(atomic['spans'])
    roles = {}
    for item in expected['items']:
        role = item['role']; roles[role] = roles.get(role, 0) + 1
        span = dict(file=item['file'], snapshot_id=item['snapshot_id'],
                    start=item['projection']['start'], end=item['projection']['end'],
                    context_id=item['id'], role=role, context_only=True)
        envelope.append(span)
        if role in _POLICY['typed_roles']:
            typed.append(copy.deepcopy(span))
    return dict(valid=True, issues=[], policy=structural_policy_metadata(), roles=roles,
        preservation=expected['preservation'], ranges=dict(atomic=copy.deepcopy(atomic['spans']),
            typed=typed, envelope=envelope),
        interpretation='Typed/envelope ranges are evidence support, not new operation anchors or vulnerability claims')
