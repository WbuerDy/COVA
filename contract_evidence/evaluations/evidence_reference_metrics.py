"""Paired target-level diagnostics conditional on external reference reviews.

This is not full-contract detection evaluation and never issues qualification.
An accepted verdict must already have passed the runtime's normal validation.
Missing predictions remain unfinished; source-scope mismatches fail closed.
"""
from collections import Counter


UNRESOLVED = {'insufficient', 'unfinished'}
DETERMINATE = {'supported', 'refuted'}


def _rate(numerator, denominator):
    return dict(numerator=numerator, denominator=denominator,
                rate=numerator / denominator if denominator else None,
                status='available' if denominator else 'not_applicable')


def _predictions(rows, cases):
    if not isinstance(rows, list):
        raise ValueError('Predictions must be a list')
    result = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {'case_id', 'scope_sha256', 'verdict'}:
            raise ValueError('Invalid prediction fields')
        identifier = row['case_id']
        if not isinstance(identifier, str) or identifier not in cases or identifier in result:
            raise ValueError('Duplicate or unexpected predicted target')
        if row['scope_sha256'] != cases[identifier]['scope_sha256']:
            raise ValueError('Prediction source scope differs from frozen reference')
        if not isinstance(row['verdict'], str) or row['verdict'] not in UNRESOLVED | DETERMINATE:
            raise ValueError('Invalid prediction verdict')
        result[identifier] = row['verdict']
    missing = sorted(set(cases) - set(result))
    result.update({identifier: 'unfinished' for identifier in missing})
    return result, missing


def _binary(cases, predictions):
    tp = sum(c['world_truth'] == 'supported' and predictions[c['id']] == 'supported' for c in cases)
    fp = sum(c['world_truth'] == 'refuted' and predictions[c['id']] == 'supported' for c in cases)
    fn = sum(c['world_truth'] == 'supported' and predictions[c['id']] != 'supported' for c in cases)
    return dict(cases=len(cases), true_positives=tp, false_positives=fp, false_negatives=fn,
        precision=tp / (tp + fp) if tp + fp else None,
        recall=tp / (tp + fn) if tp + fn else None,
        f1=2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
        correct_explicit_refutations=sum(c['world_truth'] == 'refuted' and predictions[c['id']] == 'refuted' for c in cases),
        negative_abstentions=sum(c['world_truth'] == 'refuted' and predictions[c['id']] == 'insufficient' for c in cases))


def _detection(cases, predictions, families):
    missing = sorted(c['id'] for c in cases if c['world_truth'] is None)
    if missing:
        return dict(available=False, reason='world_truth_incomplete', missing_gold_case_ids=missing,
                    precision=None, recall=None, f1=None, nine_family_macro_f1=None, families={})
    result = dict(_binary(cases, predictions), available=True, missing_gold_case_ids=[])
    result['families'] = {family: _binary([c for c in cases if c['family'] == family], predictions)
                          for family in families}
    values = [r['f1'] for r in result['families'].values()]
    result['nine_family_macro_f1'] = sum(values) / len(values) if all(v is not None for v in values) else None
    result['macro_unavailable_families'] = [family for family, row in result['families'].items() if row['f1'] is None]
    return result


def _arm(cases, predictions, families):
    resolvable = [c for c in cases if c['decidability'] == 'resolvable']
    unknown = [c for c in cases if c['decidability'] == 'genuinely_insufficient']
    counts = Counter(predictions[c['id']] for c in resolvable)
    resolved = sum(predictions[c['id']] == c['world_truth'] for c in resolvable)
    wrong = sum(predictions[c['id']] in DETERMINATE and predictions[c['id']] != c['world_truth'] for c in resolvable)
    retained = sum(predictions[c['id']] == 'insufficient' for c in unknown)
    forced = sum(predictions[c['id']] in DETERMINATE for c in unknown)
    return dict(detection=_detection(cases, predictions, families),
        resolvable=dict(count=len(resolvable), correct=resolved, incorrect_determinate=wrong,
            insufficient=counts['insufficient'], unfinished=counts['unfinished'],
            remaining_unresolved=_rate(counts['insufficient'] + counts['unfinished'], len(resolvable))),
        genuinely_insufficient=dict(count=len(unknown), retained=retained, unjustified_determinate=forced,
            unfinished=sum(predictions[c['id']] == 'unfinished' for c in unknown),
            retention=_rate(retained, len(unknown)), forced_determination=_rate(forced, len(unknown))),
        unreviewed=sum(c['decidability'] == 'unreviewed' for c in cases),
        verdict_counts=dict(sorted(Counter(predictions.values()).items())))


def compare_references(audit, baseline, current):
    """Compare the full frozen target inventory, conditional on declared review.

    The caller obtains ``audit`` directly from audit_reference. This function
    does not authenticate a serialized audit or convert model claims into gold.
    """
    if not isinstance(audit, dict) or audit.get('schema') != 'evidence-reference-audit-v1':
        raise ValueError('An audited reference is required')
    cases = {c['id']: c for c in audit['cases']}
    if not cases or len(cases) != len(audit['cases']):
        raise ValueError('Reference target inventory is empty or ambiguous')
    before, missing_before = _predictions(baseline, cases)
    after, missing_after = _predictions(current, cases)
    unresolved = [c for c in cases.values() if before[c['id']] in UNRESOLVED]
    eligible = [c for c in unresolved if c['decidability'] == 'resolvable']
    correct = [c['id'] for c in eligible if after[c['id']] == c['world_truth']]
    prior_correct = [c for c in cases.values() if c['decidability'] == 'resolvable'
                     and before[c['id']] == c['world_truth']]
    retained = [c['id'] for c in prior_correct if after[c['id']] == c['world_truth']]
    transitions = Counter((before[i], after[i]) for i in cases)
    return dict(schema='evidence-reference-comparison-v1', reference_sha256=audit['reference_sha256'],
        matching_unit='frozen_source_scoped_target_case', full_contract_performance=False,
        semantic_truth_verified=False, project_independence_verified=False,
        eligible_for_training=False, eligible_for_full_run=False,
        protocol_complete=not missing_before and not missing_after,
        missing_prediction_ids=dict(baseline=missing_before, current=missing_after),
        case_count=len(cases), arms=dict(
            baseline=_arm(list(cases.values()), before, audit['families']),
            current=_arm(list(cases.values()), after, audit['families'])),
        paired=dict(eligible_case_ids=sorted(c['id'] for c in eligible),
            correctly_resolved_case_ids=sorted(correct),
            resolvable_correct_resolution=_rate(len(correct), len(eligible)),
            all_unresolved_descriptive_resolution=_rate(len(correct), len(unresolved)),
            original_correct_retention=_rate(len(retained), len(prior_correct)),
            regressed_case_ids=sorted(c['id'] for c in prior_correct if c['id'] not in retained)),
        transitions=[dict(before=b, after=a, count=n) for (b, a), n in sorted(transitions.items())],
        interpretation='Descriptive target-case scores conditional on external references; no new model inference or generalization qualification.')
