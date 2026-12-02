"""Source-owned geometry and external policy selection for neural recall.

No annotation is accepted by the geometry builder. The atomic policy is the
same one used in the previous frozen experiment, including unsupported scopes.
"""
from collections import Counter

from .alignment_validation import _trusted_files
from .neural_candidate_validation import validate_pool, pool_counts, _operation
from contract_evidence.source.alignment_scopes import verified_ast_context
from contract_evidence.source.atomic_spans import group_atomic_statement_spans
from contract_evidence.source.evidence_slices import EvidenceSliceValidator


def select_external_budget(candidates):
    """Choose on external recall, then the larger predeclared bounded budget."""
    if not isinstance(candidates, list) or not candidates:
        raise ValueError('External validation candidates required')
    budgets = set()
    for item in candidates:
        k = item.get('max_new_proposals')
        recall = item.get('recall')
        if (type(k) is not int or not 0 <= k <= 3 or k in budgets
                or type(recall) not in (int, float) or not 0 <= recall <= 1):
            raise ValueError('Invalid external recall or proposal budget')
        budgets.add(k)
    return dict(max(candidates, key=lambda item: (item['recall'], item['max_new_proposals'])))


def build_pool_geometry(record, native, pool, baseline):
    """Validate a frozen pool and derive the unchanged atomic statement proof."""
    audit = validate_pool(record, native, pool, baseline)
    if audit['issues']:
        raise ValueError('Pool integration/source binding failed: ' + repr(audit['issues']))
    validator = EvidenceSliceValidator(_trusted_files(record))
    groups = {g['id']: g for g in native['semantic_alignment']['groups']}
    native_issues = audit['native_structure_audit']['issues']
    invalid_groups = {item['group_id'] for item in native_issues}
    contexts, anchors, unsupported = {}, [], []
    excluded = Counter()
    for entry in pool['entries']:
        for origin in ('native', 'neural'):
            for anchor in entry.get(origin + '_anchors', []):
                gid = entry.get('native_group_id')
                if origin == 'native' and gid in invalid_groups:
                    excluded['native_invalid_group'] += 1
                    continue
                if origin == 'native' and groups.get(gid, {}).get('opaque_tier') in {'NOISE', 'BOUNDARY'}:
                    excluded['native_ineligible_tier'] += 1
                    continue
                if not _operation(anchor):
                    excluded[origin + '_context_or_declaration'] += 1
                    continue
                bound = dict(anchor)
                if origin == 'neural':
                    bound['ast_id'] = anchor['ast_node_id']
                    bound['id'] = 'neural:' + anchor['signal_id']
                path = bound['file']
                if path not in contexts:
                    contexts[path] = verified_ast_context(validator.files[path]['index'])
                context = contexts[path]
                node = context['nodes'].get(bound.get('ast_id'))
                if (node is None or bound.get('snapshot_id') != context['snapshot_id']
                        or (node['start'], node['end'], node['kind']) !=
                        (bound.get('start'), bound.get('end'), bound.get('kind'))):
                    raise ValueError('Atomic origin differs from original source AST')
                owner, ancestry, seen = node, [], set()
                while owner and owner['id'] not in seen:
                    seen.add(owner['id'])
                    ancestry.append(owner['id'])
                    if owner['kind'] in {'FunctionDefinition', 'ModifierDefinition'}:
                        break
                    owner = context['nodes'].get(owner.get('parent_id'))
                owner_id = owner['id'] if owner else None
                if bound.get('function_ast_id') != owner_id:
                    raise ValueError('Atomic origin owner differs from original source AST')
                if owner is None or owner['kind'] == 'ModifierDefinition':
                    reason = ('unsupported_atomic_scope_global' if owner is None
                              else 'unsupported_atomic_scope_modifier')
                    excluded[reason] += 1
                    unsupported.append(dict(origin_node_id=bound['id'], origin_ast_id=bound['ast_id'],
                        file=path, snapshot_id=bound['snapshot_id'], reason=reason,
                        actual_owner_ast_id=owner_id, ancestry_ast_ids=ancestry))
                else:
                    anchors.append(bound)
    atomic = group_atomic_statement_spans(validator.files, anchors)
    if any(item['reason'] == 'invalid_origin_binding' for item in atomic['unavailable']):
        raise ValueError('Atomic policy rejected an independently bound origin')
    atomic['unavailable'].extend(unsupported)
    atomic['unavailable'].sort(key=lambda item: (str(item.get('file')), str(item.get('origin_node_id')), item['reason']))
    atomic.update(operation_origin_count=len(anchors) + len(unsupported), excluded=dict(excluded),
                  unavailable_count=len(atomic['unavailable']), native_structure_issues=native_issues,
                  invalid_native_group_ids=sorted(invalid_groups),
                  source_binding='independent_original_input_ast')
    return dict(validation=audit, atomic=atomic, counts=pool_counts(pool))
