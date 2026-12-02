import copy
import json
from pathlib import Path
import tempfile
import unittest

from contract_evidence.evaluations.report_evaluation import evaluate_reports, project_supported_report
from contract_evidence.baselines.direct_baseline import source_material_sha256
from contract_evidence.common.schema import digest
from scripts.audits.evaluate_supported_reports import evaluate_experiment


LABELS = {'A': 'A vulnerability', 'B': 'B vulnerability', 'C': 'C vulnerability',
          'no_target': 'No confirmed target'}


def output(identifier, categories, **overrides):
    row = dict(id=identifier, status='ok', findings=[dict(id=str(i), category=c)
        for i, c in enumerate(categories)], calls=2,
        usage=dict(input_tokens=20, output_tokens=4),
        upstream_cost=dict(calls=1, usage=dict(input_tokens=3, output_tokens=1)))
    row.update(overrides)
    return row


class ReportEvaluationTests(unittest.TestCase):
    def test_registered_extra_categories_count_without_changing_target_macro(self):
        import inspect
        self.assertIn('additional_labels', inspect.signature(evaluate_reports).parameters)
        records = [dict(id='exact', truth='A'), dict(id='extra', truth='A'),
                   dict(id='wrong', truth='A'), dict(id='missing', truth='A')]
        rows = [output('exact', ['A']), output('extra', ['A', 'SWC-115']),
                output('wrong', ['SWC-115'], status='incomplete')]
        report = evaluate_reports(records, rows, LABELS, additional_labels=['SWC-115'])
        self.assertEqual(report['contract_metrics']['counts'], dict(TP=1, FP=1, FN=2))
        metrics = report['standard_metrics']
        self.assertEqual(metrics['per_class']['SWC-115']['false_positives'], 2)
        self.assertEqual(metrics['micro_precision'], .5)
        self.assertEqual(metrics['macro_labels'], ['A', 'B', 'C'])
        self.assertAlmostEqual(metrics['macro_f1'], (2 / 3) / 3)
        self.assertEqual(report['per_sample'][2]['extra_categories'], ['SWC-115'])
        for invalid in (['A'], ['no_target'], ['SWC-115', 'SWC-115'], [''], [None], 'SWC-115'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                evaluate_reports(records, rows, LABELS, additional_labels=invalid)
        with self.assertRaises(ValueError):
            evaluate_reports([dict(id='x', truth='SWC-115')], [], LABELS,
                             additional_labels=['SWC-115'])

    def test_paper_buckets_use_complete_report_and_fn_has_priority(self):
        records = [dict(id='exact', truth_labels=['A', 'B']),
                   dict(id='extra', truth_labels=['A']),
                   dict(id='wrong', truth_labels=['A']),
                   dict(id='partial', truth_labels=['A', 'B']),
                   dict(id='none', truth_labels=['A'])]
        rows = [output('exact', ['A', 'B']), output('extra', ['A', 'C']),
                output('wrong', ['C']), output('partial', ['A', 'C']), output('none', [])]
        before = copy.deepcopy((records, rows))
        report = evaluate_reports(records, rows, LABELS)
        paper = report['contract_metrics']
        self.assertEqual(paper['counts'], dict(TP=1, FP=1, FN=3))
        self.assertEqual(paper['shares'], dict(TP=.2, FP=.2, FN=.6))
        self.assertEqual(paper['precision'], .5)
        self.assertEqual(paper['recall'], .25)
        self.assertAlmostEqual(paper['f1'], 1 / 3)
        self.assertEqual(paper['detection_coverage'], .4)
        self.assertEqual(paper['afpc'], 1)
        self.assertAlmostEqual(report['standard_metrics']['micro_precision'], 4 / 7)
        self.assertAlmostEqual(report['standard_metrics']['micro_recall'], 4 / 7)
        self.assertEqual(report['per_sample'][3]['bucket'], 'FN')
        self.assertEqual(report['per_sample'][3]['extra_categories'], ['C'])
        self.assertEqual((records, rows), before)

    def test_duplicate_candidates_are_retained_but_categories_count_once(self):
        result = evaluate_reports([dict(id='x', truth='A')], [output('x', ['A', 'B', 'B'])], LABELS)
        self.assertEqual(result['contract_metrics']['afpc'], 1)
        self.assertEqual(result['per_sample'][0]['raw_findings'], 3)
        self.assertEqual(result['per_sample'][0]['extra_raw_findings'], 2)
        self.assertEqual(result['standard_metrics']['per_class']['B']['predicted'], 1)
        self.assertEqual(result['standard_metrics']['macro_f1'], 1 / 3)

    def test_missing_and_partial_runs_stay_in_denominator_with_all_costs(self):
        records = [dict(id='partial', truth='A'), dict(id='missing', truth='A')]
        result = evaluate_reports(records, [output('partial', ['A'], status='incomplete',
            reason='budget_exceeded', unfinished_candidate_ids=['C2'])], LABELS)
        self.assertEqual(result['samples'], 2)
        self.assertEqual(result['contract_metrics']['counts'], dict(TP=1, FP=0, FN=1))
        self.assertEqual(result['non_ok_samples'], 2)
        self.assertEqual(result['per_sample'][0]['unfinished_candidates'], ['C2'])
        self.assertEqual(result['cost']['known_tokens'], 24)
        self.assertEqual(result['upstream_cost']['known_tokens'], 4)
        self.assertIsNone(result['all_calls_total_tokens'])
        self.assertIsNone(result['contract_metrics']['afpc'])

    def test_complete_cost_includes_selection_retry_and_upstream(self):
        result = evaluate_reports([dict(id='x', truth='A')], [output('x', ['A'])], LABELS)
        self.assertEqual(result['cost']['calls'], 2)
        self.assertEqual(result['all_calls_total_tokens'], 28)

    def test_unknown_usage_retains_known_ledger_as_separate_lower_bound(self):
        row = output('x', [], usage=None, ledger=[dict(usage=dict(input_tokens=5, output_tokens=2)),
                                                dict(usage=None)])
        result = evaluate_reports([dict(id='x', truth='A')], [row], LABELS)
        self.assertIsNone(result['all_calls_total_tokens'])
        self.assertEqual(result['ledger_known_partial_cost']['known_tokens'], 7)
        self.assertEqual(result['ledger_known_partial_cost']['unknown_usage_entries'], 1)

    def test_invalid_truth_and_unexpected_rows_fail_closed(self):
        for records in ([], [dict(id='x', truth_labels=[])], [dict(id='x', truth='no_target')],
                        [dict(id='x', truth='A', truth_labels=['B'])],
                        [dict(id='x', truth_labels=['A', 'A'])],
                        [dict(id='x', truth='A'), dict(id='x', truth='A')]):
            with self.subTest(records=records), self.assertRaises(ValueError):
                evaluate_reports(records, [], LABELS)
        for rows in ([output('unexpected', [])], [output('x', ['D'])],
                     [output('x', ['no_target'])], [output('x', []), output('x', [])],
                     [output('x', [], findings=None)],
                     [output('x', [], findings=[dict(id='a', category='A'), dict(id='a', category='B')])]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                evaluate_reports([dict(id='x', truth='A')], rows, LABELS)

    def test_supplemental_multilabel_scores_have_no_singleton_recall_ceiling(self):
        result = evaluate_reports([dict(id='x', truth_labels=['A', 'B'])],
                                  [output('x', ['A', 'B'])], LABELS)
        standard = result['standard_metrics']
        self.assertEqual(standard['micro_recall'], 1)
        self.assertEqual(standard['macro_f1_supported_classes'], 1)
        self.assertEqual(standard['macro_f1'], 2 / 3)
        self.assertFalse(result['paper_alignment']['matched_reproduction'])


class SupportedReportProjectionTests(unittest.TestCase):
    def row(self):
        packet = dict(candidates=[dict(id='C1', category='A', evidence_ids=['F1']),
                                  dict(id='C2', category='B', evidence_ids=['F1']),
                                  dict(id='C3', category='C', evidence_ids=['F1'])],
                      evidence=[dict(id='F1', kind='operation')])
        return dict(id='x', status='incomplete', prediction=dict(label='C'),
            evidence_packet=packet, final_evidence_packet=copy.deepcopy(packet),
            checks=[dict(candidate_id='C1', verdict='supported', evidence=['F1']),
                    dict(candidate_id='C2', verdict='supported', evidence=['F1']),
                    dict(candidate_id='C3', verdict='insufficient', evidence=[])])

    def test_all_supported_findings_survive_null_or_different_principal(self):
        row = self.row()
        before = copy.deepcopy(row)
        projected = project_supported_report(row)
        self.assertEqual([f['category'] for f in projected['findings']], ['A', 'B'])
        self.assertEqual(projected['insufficient_candidate_ids'], ['C3'])
        self.assertEqual(row, before)
        row['prediction'] = None
        self.assertEqual(project_supported_report(row)['findings'], projected['findings'])

    def test_bad_check_identity_and_evidence_cannot_become_a_finding(self):
        for change in ('duplicate', 'unknown_candidate', 'absent_evidence', 'empty_evidence',
                       'outside_scope', 'invalid_verdict', 'category_changed'):
            row = self.row()
            if change == 'duplicate':
                row['checks'].append(copy.deepcopy(row['checks'][0]))
            elif change == 'unknown_candidate':
                row['checks'][0]['candidate_id'] = 'C999'
            elif change == 'absent_evidence':
                row['checks'][0]['evidence'] = ['F999']
            elif change == 'empty_evidence':
                row['checks'][0]['evidence'] = []
            elif change == 'outside_scope':
                row['final_evidence_packet']['candidates'][0]['evidence_ids'] = []
            elif change == 'invalid_verdict':
                row['checks'][0]['verdict'] = 'probably'
            else:
                row['final_evidence_packet']['candidates'][0]['category'] = 'B'
            with self.subTest(change=change), self.assertRaises(ValueError):
                project_supported_report(row)

    def test_empty_checks_are_not_filled_from_principal_prediction(self):
        row = self.row()
        row['checks'] = []
        self.assertEqual(project_supported_report(row)['findings'], [])

    def test_missing_evidence_packet_is_not_a_valid_candidate_report(self):
        with self.assertRaises(ValueError):
            project_supported_report(dict(id='x', status='ok', prediction=dict(label='A')))

    def test_explicit_failure_before_packet_creation_remains_empty_report(self):
        row = dict(id='x', status='failed', execution_state='terminal', prediction=None,
                   calls=0, ledger=[], usage=dict(input_tokens=0, output_tokens=0),
                   reason='ValueError: prepare failed')
        result = project_supported_report(row)
        self.assertEqual(result['findings'], [])
        report = evaluate_reports([dict(id='x', truth='A')], [result], LABELS)
        self.assertEqual(report['contract_metrics']['counts'], dict(TP=0, FP=0, FN=1))
        self.assertEqual(report['cost']['total_tokens'], 0)
        self.assertEqual(report['non_ok_samples'], 1)
        for override in (dict(status='ok'), dict(calls=1), dict(checks=[dict(verdict='supported')]),
                         dict(prediction=dict(label='A')), dict(ledger=[dict(usage=None)]),
                         dict(usage=None), dict(calls=False)):
            with self.subTest(override=override), self.assertRaises(ValueError):
                project_supported_report(dict(row, **override))


class OfflineReportCommandTests(unittest.TestCase):
    def fixture(self, root):
        experiment = root/'frozen'
        inputs = experiment/'inputs/SmartBugs-curated'
        runs = experiment/'runs/SmartBugs-curated/evidence_only'
        inputs.mkdir(parents=True)
        runs.mkdir(parents=True)
        records = [dict(id='x', filename='test.sol', source='contract X {}', truth='A'),
                   dict(id='missing', filename='test.sol', source='contract Y {}', truth='B')]
        row = SupportedReportProjectionTests().row()
        row.update(source_material_sha256=source_material_sha256(records[0]), labels_sha256=digest(LABELS))
        (inputs/'records.json').write_text(json.dumps(records))
        (inputs/'labels.json').write_text(json.dumps(LABELS))
        (runs/'000000.json').write_text(json.dumps(row))
        return experiment, runs/'000000.json'

    def test_offline_command_preserves_inputs_and_retains_missing_sample(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            experiment, row_path = self.fixture(root)
            before = {str(p): p.read_bytes() for p in experiment.rglob('*.json')}
            report = evaluate_experiment(experiment, 'SmartBugs-curated', root/'report')
            self.assertEqual(report['samples'], 2)
            self.assertEqual(report['contract_metrics']['counts'], dict(TP=0, FP=1, FN=1))
            self.assertEqual(report['provenance']['model_calls'], 0)
            self.assertEqual(report['legacy_mismatch_reassessment']['samples'], 2)
            self.assertTrue((root/'report/per-contract.csv').exists())
            self.assertEqual({str(p): p.read_bytes() for p in experiment.rglob('*.json')}, before)
            with self.assertRaises(ValueError):
                evaluate_experiment(experiment, 'SmartBugs-curated', root/'report')
            with self.assertRaises(ValueError):
                evaluate_experiment(experiment, 'SmartBugs-curated', experiment/'new')

    def test_source_and_label_identity_mismatches_abort_before_output(self):
        for field in ('source_material_sha256', 'labels_sha256'):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                experiment, row_path = self.fixture(root)
                row = json.loads(row_path.read_text())
                row[field] = 'incorrect'
                row_path.write_text(json.dumps(row))
                with self.assertRaises(ValueError):
                    evaluate_experiment(experiment, 'SmartBugs-curated', root/'report')
                self.assertFalse((root/'report').exists())

    def test_real_runner_preparation_failure_is_scored_without_deleting_sample(self):
        from scripts.experiments.run_paired_experiment import execute_once
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            experiment, row_path = self.fixture(root)
            original = json.loads(row_path.read_text())
            row_path.unlink()
            def fail_before_publish(publish):
                raise ValueError('preparation failed')
            execute_once(row_path, 'x', fail_before_publish, initial={k: original[k] for k in (
                'source_material_sha256', 'labels_sha256')})
            result = evaluate_experiment(experiment, 'SmartBugs-curated', root/'result')
            self.assertEqual(result['contract_metrics']['counts'], dict(TP=0, FP=0, FN=2))
            self.assertEqual(result['statuses'], dict(failed=1, missing=1))
