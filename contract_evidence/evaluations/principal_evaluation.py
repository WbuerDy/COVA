"""Score a preselected native finding as one benchmark family, without reselecting."""
import copy

from contract_evidence.evaluations.evaluation import evaluate
from contract_evidence.evaluations.report_evaluation import evaluate_reports, project_supported_report
from contract_evidence.common.schema import validate_labels
from contract_evidence.common.taxonomy import expand_native_labels, family_policy_metadata


def evaluate_principal_reports(records, rows, labels, *, family_policy):
    """Keep native outputs intact; truth is used only after selection for scoring.

    The full supported report is supplementary, with the same call costs. Its
    metrics and costs must not be added to the principal result.
    """
    labels = validate_labels(labels)
    policy = family_policy_metadata(family_policy)
    mapping = dict(policy['category_to_family'], no_target='no_target')
    native_labels = expand_native_labels(labels, family_policy=family_policy)

    def family(category):
        return mapping.get(category, 'unmapped:'+category)

    target_classes = sorted({family(label) for label in labels if label != 'no_target'})
    scoring_labels = {family(label): description for label, description in native_labels.items()}
    projected_records = []
    for record in records:
        if record.get('truth') not in labels or record['truth'] == 'no_target':
            raise ValueError('Principal-family evaluation requires one positive target label')
        if record.get('truth_labels', [record['truth']]) != [record['truth']]:
            raise ValueError('Principal-family evaluation cannot flatten multiple truth labels')
        projected_records.append(dict(record, truth=family(record['truth'])))

    reports, projected_rows, predictions = [], [], []
    for row in rows:
        supported = project_supported_report(row)
        reports.append(supported)
        selected = copy.deepcopy(row)
        prediction = row.get('prediction') if row.get('status') == 'ok' else None
        if prediction is not None:
            category = prediction.get('label')
            if category not in native_labels:
                raise ValueError('Principal prediction is outside the frozen native vocabulary')
            if category == 'no_target':
                if (not row.get('checks') or any(c['verdict'] != 'refuted' for c in row['checks'])
                        or prediction.get('location') != []):
                    raise ValueError('No-target selection lacks complete candidate refutation')
            else:
                locations, refs = prediction.get('location'), prediction.get('evidence')
                finding = next((f for f in supported['findings'] if locations == [f['id']]), None)
                if (finding is None or category != finding['category'] or not isinstance(refs, list)
                        or not refs or not all(isinstance(ref, str) for ref in refs)
                        or not set(refs) <= set(finding['evidence'])):
                    raise ValueError('Principal prediction must cite its selected supported finding')
            selected['prediction'] = dict(prediction, label=family(category))
        else:
            selected['prediction'] = None
        projected_rows.append(selected)
        predictions.append(dict(id=row['id'], status=row['status'],
                                native_prediction=copy.deepcopy(prediction),
                                prediction=copy.deepcopy(selected['prediction'])))

    result = evaluate(projected_records, projected_rows, scoring_labels)
    macro = sum(result['per_class'][label]['f1'] for label in target_classes) / len(target_classes)
    result.update(primary_metric='accuracy', prediction_unit='one_selected_family_per_sample',
                  macro_labels=target_classes, macro_f1=macro, target_macro_f1=macro,
                  scoring_labels=scoring_labels, taxonomy_policy=policy,
                  principal_predictions=predictions)
    extras = sorted(set(native_labels) - set(labels))
    result['full_report_supplement'] = evaluate_reports(
        records, reports, labels, additional_labels=extras, family_policy=family_policy)
    outputs = {row['id']: row for row in rows}
    supported_by_id = {row['id']: {family(f['category']) for f in row['findings']} for row in reports}
    selected_by_id = {row['id']: (row.get('prediction') or {}).get('label') for row in projected_rows}
    stages = []
    for record in projected_records:
        row = outputs.get(record['id'], {})
        candidates = (row.get('evidence_packet') or {}).get('candidates', [])
        target = record['truth']
        stages.append(dict(id=record['id'],
            candidate_truth_hit=target in {family(c['category']) for c in candidates},
            supported_truth_hit=target in supported_by_id.get(record['id'], set()),
            selected_truth_hit=target == selected_by_id.get(record['id'])))
    result['stage_coverage'] = dict(samples=len(records),
        candidate_truth_hits=sum(r['candidate_truth_hit'] for r in stages),
        supported_truth_hits=sum(r['supported_truth_hit'] for r in stages),
        selected_truth_hits=sum(r['selected_truth_hit'] for r in stages), per_sample=stages,
        interpretation='Diagnostic label membership; not vulnerability-location correctness or Top-1 oracle selection.')
    return result
