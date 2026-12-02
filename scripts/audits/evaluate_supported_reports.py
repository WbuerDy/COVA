#!/usr/bin/env python3
"""Offline report evaluation from a frozen evidence-only experiment.

Creates new artifacts; never edits the experiment or invokes any model.
"""
import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import script_sources
from contract_evidence.common.paths import package_sources
from contract_evidence.baselines.direct_baseline import source_material_sha256
from contract_evidence.evaluations.report_evaluation import evaluate_reports, project_supported_report
from contract_evidence.common.schema import digest, strict_json
from contract_evidence.common.taxonomy import expand_native_labels
from contract_evidence.evaluations.principal_evaluation import evaluate_principal_reports
from contract_evidence.evaluations.regression_evaluation import regression_snapshot, compare_regressions


def _read(path):
    return strict_json(path.read_text())


def _hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + '\n')


def _compact_principal_row(row):
    """Retain scoring evidence, never hundreds of MB of request/response copies."""
    result = {key: row[key] for key in ('id', 'status', 'prediction', 'execution_state', 'calls',
        'usage', 'ledger', 'upstream_cost', 'checks') if key in row}
    for key in ('evidence_packet', 'final_evidence_packet'):
        packet = row.get(key)
        result[key] = None if packet is None else dict(
            candidates=[{k: c[k] for k in ('id', 'category', 'evidence_ids', 'location', 'locations',
                'native_category', 'native_subtype') if k in c} for c in packet['candidates']],
            evidence=[dict(id=e['id']) for e in packet['evidence']])
    return result


def _evaluate_experiment(experiment, dataset):
    records_path = experiment / 'inputs' / dataset / 'records.json'
    labels_path = experiment / 'inputs' / dataset / 'labels.json'
    records, labels = _read(records_path), _read(labels_path)
    config_path = experiment/'config.json'
    config = _read(config_path) if config_path.exists() else {}
    family_policy = config.get('family_policy')
    if family_policy is not None and config.get('evaluation_labels') != labels:
        raise ValueError('Evaluation labels differ from frozen original labels')
    native_labels = expand_native_labels(labels, family_policy=family_policy)
    inputs = {r['id']: r for r in records}
    rows, principal_rows, terminal_ids, sources = [], [], [], {}
    run_dir = experiment / 'runs' / dataset / 'evidence_only'
    if not run_dir.is_dir():
        raise ValueError('Frozen evidence-only result directory is missing')
    for path in sorted(run_dir.glob('[0-9]*.json')):
        row = _read(path)
        identifier = row.get('id')
        if identifier not in inputs or identifier in sources:
            raise ValueError('Unexpected or duplicate result ID: ' + str(identifier))
        if row.get('source_material_sha256') != source_material_sha256(inputs[identifier]):
            raise ValueError('Source identity mismatch for ' + identifier)
        if row.get('labels_sha256') != digest(native_labels):
            raise ValueError('Label configuration mismatch for ' + identifier)
        # A streaming pass validates source/label identity and report evidence,
        # retaining only accounting needed by the evaluators, not model payloads.
        row['ledger'] = [dict(usage=e.get('usage')) for e in row.get('ledger', [])]
        pending_preparation = (row.get('execution_state') == 'running' and row.get('status') == 'incomplete'
            and row.get('evidence_packet') is None and row.get('final_evidence_packet') is None
            and row.get('checks') in (None, []) and row.get('prediction') is None
            and type(row.get('calls')) is int and row['calls'] == 0 and row['ledger'] == []
            and row.get('usage') == dict(input_tokens=0, output_tokens=0))
        if pending_preparation:
            # execute_once persists this explicit zero-call state before preparation.
            # It has no candidate inventory yet; do not relabel it a terminal failure.
            row = dict(row, evidence_packet=dict(candidates=[], evidence=[]),
                       final_evidence_packet=None, checks=[])
        projected = project_supported_report(row)
        if pending_preparation:
            projected.update(candidate_inventory_available=False, projection='pending_preparation_v1')
        # Keep the original principal result only to audit the old error definition.
        projected['legacy_principal_label'] = ((row.get('prediction') or {}).get('label')
                                                if row.get('status') == 'ok' else None)
        rows.append(projected)
        if family_policy is not None:
            principal_rows.append(_compact_principal_row(row))
        if row.get('execution_state') == 'terminal':
            terminal_ids.append(identifier)
        sources[identifier] = dict(path=str(path), sha256=_hash(path))
    report = evaluate_reports(records, rows, labels,
        additional_labels=sorted(set(native_labels)-set(labels)), family_policy=family_policy)
    if family_policy is not None:
        principal = evaluate_principal_reports(records, principal_rows, labels, family_policy=family_policy)
        report['regression_snapshot'] = regression_snapshot(records, labels, family_policy, report, principal, terminal_ids)
        principal.pop('full_report_supplement')
        report['principal_diagnostic'] = principal
        contract = report['family_metrics']['contract_metrics']
        report.update(primary_metric='elsa_contract_f1', elsa_contract_f1=contract['f1'],
                      elsa_contract_metrics=contract)
    metrics = report.get('family_metrics', report)
    outputs = {r['id']: r for r in rows}
    legacy_mismatches = []
    for detail in metrics['per_sample']:
        identifier = detail['id']
        scalar = inputs[identifier].get('truth')
        principal = outputs.get(identifier, {}).get('legacy_principal_label')
        detail['legacy_principal_label'] = principal
        detail['legacy_single_label_mismatch'] = scalar is not None and principal != scalar
        detail['source_result'] = sources.get(identifier)
        if detail['legacy_single_label_mismatch']:
            legacy_mismatches.append(detail)
    report['legacy_mismatch_reassessment'] = dict(
        samples=len(legacy_mismatches),
        contract_bucket_counts={b: sum(d['bucket'] == b for d in legacy_mismatches) for b in ('TP', 'FP', 'FN')},
        truth_present_in_supported_reports=[d['id'] for d in legacy_mismatches if not d['missing_categories']],
        interpretation='Raw native principal labels compared with scalar truth, without family normalization; '
                       'not the family principal error count. Reclassification under a different metric, '
                       'not newly fixed detections.')
    report['provenance'] = dict(experiment=str(experiment), dataset=dataset,
        created_at=datetime.now(timezone.utc).isoformat(), model_calls=0,
        records=dict(path=str(records_path), sha256=_hash(records_path)),
        labels=dict(path=str(labels_path), sha256=_hash(labels_path)),
        config=dict(path=str(config_path), sha256=_hash(config_path)) if config_path.exists() else None,
        code={str(p.relative_to(ROOT)): _hash(p) for p in (
            Path(__file__), *package_sources(ROOT), *script_sources(ROOT))},
        result_files=sources)
    return report, rows


def evaluate_experiment(experiment, dataset, output, *, reference_experiment=None):
    experiment, output = Path(experiment).resolve(), Path(output).resolve()
    protected = [experiment]
    if reference_experiment is not None:
        protected.append(Path(reference_experiment).resolve())
    if any(output == path or path in output.parents for path in protected):
        raise ValueError('Output must be separate from the frozen experiments')
    if output.exists():
        raise ValueError('Output already exists; use a new directory to preserve prior evaluations')
    report, rows = _evaluate_experiment(experiment, dataset)
    if reference_experiment is not None:
        reference, _ = _evaluate_experiment(Path(reference_experiment).resolve(), dataset)
        if 'regression_snapshot' not in report or 'regression_snapshot' not in reference:
            raise ValueError('Regression comparison requires explicit family scoring policies')
        report['regression_audit'] = compare_regressions(reference, report)
        report['regression_audit']['reference_provenance'] = reference['provenance']
    metrics = report.get('family_metrics', report)
    output.mkdir(parents=True)
    _save(output/'report.json', report)
    # Raw ledger and accepted assessments remain in hashed immutable source rows.
    _save(output/'supported-reports.json', [{k: v for k, v in row.items() if k != 'ledger'} for row in rows])
    fields = ('id', 'bucket', 'truth_categories', 'reported_categories', 'missing_categories',
              'extra_categories', 'raw_findings', 'extra_raw_findings', 'status', 'reason',
              'insufficient_candidates', 'unfinished_candidates', 'legacy_principal_label',
              'legacy_single_label_mismatch')
    with (output/'per-contract.csv').open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for detail in metrics['per_sample']:
            writer.writerow({key: json.dumps(detail[key], ensure_ascii=False) if isinstance(detail[key], list)
                              else detail[key] for key in fields})
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--experiment', required=True, type=Path)
    parser.add_argument('--dataset', default='SmartBugs-curated')
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--reference-experiment', type=Path,
                        help='Audit exact-report, detected-family and principal-correct protected sets')
    args = parser.parse_args(argv)
    result = evaluate_experiment(args.experiment, args.dataset, args.output,
                                reference_experiment=args.reference_experiment)
    metrics = result.get('family_metrics', result)
    print(json.dumps(dict(samples=result['samples'], contract_metrics=metrics['contract_metrics'],
        standard_metrics={k: v for k, v in metrics['standard_metrics'].items() if k != 'per_class'},
        regression_acceptance=result.get('regression_audit', {}).get('acceptance'),
        legacy_mismatch_reassessment=result['legacy_mismatch_reassessment'],
        all_calls_total_tokens=result['all_calls_total_tokens'],
        output=str(args.output)), ensure_ascii=False))


if __name__ == '__main__':
    main()
