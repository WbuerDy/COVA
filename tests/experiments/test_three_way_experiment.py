import copy
import importlib
import importlib.util
import csv
import json
from pathlib import Path
import tempfile
import unittest

from contract_evidence.baselines.direct_baseline import source_material_sha256


class ThreeWayTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('scripts.experiments.run_three_way_experiment'))
        self.runner = importlib.import_module('scripts.experiments.run_three_way_experiment')
        self.record = dict(id='x', source='contract X {}', truth='A')
        self.config = dict(model='fixed', tokenizer_sha256='tokenizer', total_budget=100,
                           context_window=80, max_output_tokens=10)

    def row(self, **changes):
        row = dict(id='x', model='fixed', tokenizer_sha256='tokenizer', execution_state='terminal',
            status='incomplete', reason='no_candidate_evidence', calls=0, ledger=[],
            usage=dict(input_tokens=0, output_tokens=0), findings=[],
            source_material_sha256=source_material_sha256(self.record),
            upstream_cost=dict(calls=0, usage=dict(input_tokens=0, output_tokens=0)))
        row.update(changes)
        return row

    def test_zero_call_failures_are_terminal_results_not_dropped(self):
        self.runner.validate_terminal_row(self.row(), self.record, self.config)
        rows = {arm: [self.row()] for arm in self.runner.METHODS}
        comparison = self.runner.score_three_way([self.record], rows, {'A': 'A', 'no_target': 'none'})
        for report in comparison['reports'].values():
            self.assertEqual(report['samples'], 1)
            self.assertEqual(report['contract_metrics']['counts'], dict(TP=0, FP=0, FN=1))

    def test_same_evaluator_preserves_extra_categories_for_each_method(self):
        rows = {arm: [self.row(findings=[dict(id='1', category='A'), dict(id='2', category='SWC-115')])]
                for arm in self.runner.METHODS}
        comparison = self.runner.score_three_way([self.record], rows, {'A': 'A', 'no_target': 'none'})
        for report in comparison['reports'].values():
            self.assertEqual(report['contract_metrics']['counts'], dict(TP=0, FP=1, FN=0))
            self.assertEqual(report['standard_metrics']['macro_f1'], 1)
            self.assertEqual(report['standard_metrics']['micro_precision'], .5)

    def test_family_comparison_uses_same_projection_and_retains_native_extras_for_all_methods(self):
        records = [dict(self.record, truth='SWC-105')]
        labels = {'SWC-105': 'Access control', 'benchmark_other': 'Mixed other', 'no_target': 'None'}
        rows = {arm: [self.row(findings=[dict(id='native', category='SWC-106', location=['L1']),
                                        dict(id='short', category='short_address')])]
                for arm in self.runner.METHODS}
        before = copy.deepcopy((records, rows, labels))
        comparison = self.runner.score_three_way(records, rows, labels,
            family_policy='smartbugs-elsa-families-v1')
        self.assertEqual(comparison['protocol']['matching_unit'], 'distinct_family_per_contract')
        self.assertEqual(comparison['protocol']['target_macro_labels'], ['access_control', 'historical_other'])
        self.assertIn('short_address', comparison['protocol']['additional_output_labels'])
        for report in comparison['reports'].values():
            self.assertEqual(report['family_metrics']['contract_metrics']['counts'], dict(TP=0, FP=1, FN=0))
            self.assertEqual(report['family_metrics']['standard_metrics']['macro_f1'], .5)
            self.assertEqual(report['family_projection'][0]['findings'][0]['category'], 'SWC-106')
            self.assertEqual(report['family_projection'][0]['findings'][0]['location'], ['L1'])
            self.assertEqual(report['cost']['total_tokens'], 0)
        self.assertEqual((records, rows, labels), before)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.runner.write_comparison(root, comparison)
            with (root/'per-contract.csv').open(encoding='utf-8-sig') as stream:
                csv_row = next(csv.DictReader(stream))
            self.assertEqual(csv_row['truth'], 'access_control')
            self.assertEqual(csv_row['ours_bucket'], 'FP')
            self.assertEqual(csv_row['ours_categories'], 'access_control|short_addresses')
            with (root/'per-class.csv').open(encoding='utf-8-sig') as stream:
                classes = list(csv.DictReader(stream))
            self.assertEqual({r['category'] for r in classes}, {'access_control', 'short_addresses'})

    def test_runner_native_scope_reaches_real_direct_request_and_replay_identity(self):
        from contract_evidence.baselines.direct_report import analyze_direct_report, project_direct_report
        from contract_evidence.common.schema import digest
        from tests.baselines.test_direct_baseline import ByteTokenizer
        from tests.baselines.test_direct_report import Responses, finding
        tokenizer = ByteTokenizer()
        labels = {'SWC-105': 'Historical access', 'benchmark_other': 'Mixed other', 'no_target': 'None'}
        config = dict(self.config, api_base='http://unused/v1', total_budget=50000,
            context_window=45000, max_output_tokens=4096, timeout=20, temperature=1,
            tokenizer_sha256=tokenizer.fingerprint, family_policy='smartbugs-elsa-families-v1')
        remote = Responses(tokenizer, {'findings': [finding('SWC-106')]})
        row = analyze_direct_report(self.record, **self.runner.call_args(config, tokenizer, labels), transport=remote)
        self.assertEqual(row['status'], 'ok')
        material = json.loads(remote.requests[0]['messages'][1]['content'])
        self.assertIn('SELFDESTRUCT', material['labels']['SWC-106'])
        self.assertIn('SWC-109', material['labels'])
        self.assertEqual(labels['SWC-105'], 'Historical access')
        self.assertEqual(project_direct_report(row)['findings'][0]['category'], 'SWC-106')
        config['native_labels_sha256'] = digest(material['labels'])
        row['execution_state'] = 'terminal'
        self.runner.validate_terminal_row(row, self.record, config)
        row['labels_sha256'] = digest(labels)
        with self.assertRaises(ValueError):
            self.runner.validate_terminal_row(row, self.record, config)

    def test_historical_union_scores_native_reports_and_author_other_equally(self):
        labels = {'benchmark_other': 'Storage references and short-address / ABI input-length issues',
                  'no_target': 'None'}
        rows = {arm: [self.row(findings=[dict(id='F1', category=category)])]
                for arm, category in [('ours', 'SWC-109'), ('direct', 'short_address'),
                                       ('elsa', 'benchmark_other')]}
        comparison = self.runner.score_three_way([dict(self.record, truth='benchmark_other')], rows,
            labels, family_policy='smartbugs-elsa-legacy-union-v1')
        for arm, report in comparison['reports'].items():
            self.assertEqual(report['family_metrics']['contract_metrics']['counts'], dict(TP=1, FP=0, FN=0))
            self.assertEqual(report['family_metrics']['standard_metrics']['macro_f1'], 1)
            self.assertEqual(report['family_projection'][0]['findings'][0]['category'],
                             rows[arm][0]['findings'][0]['category'])

    def test_missing_or_duplicate_final_rows_cannot_claim_complete(self):
        rows = {arm: [self.row()] for arm in self.runner.METHODS}
        for change in ('missing_arm', 'missing_row', 'duplicate'):
            altered = copy.deepcopy(rows)
            if change == 'missing_arm': del altered['elsa']
            elif change == 'missing_row': altered['elsa'] = []
            else: altered['elsa'].append(self.row())
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.runner.score_three_way([self.record], altered, {'A': 'A', 'no_target': 'none'})

    def test_unknown_usage_pending_mismatch_or_over_budget_stops(self):
        bad = [dict(execution_state='running'), dict(calls=1), dict(model='wrong'),
               dict(usage=None), dict(source_material_sha256='wrong'), dict(tokenizer_sha256='wrong'),
               dict(calls=1, ledger=[dict(status='pending', usage=None)], usage=None),
               dict(calls=1, ledger=[dict(status='failed', input_tokens=95, output_limit=10,
                    usage=dict(input_tokens=95, output_tokens=9))], usage=dict(input_tokens=95, output_tokens=9))]
        for changes in bad:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.runner.validate_terminal_row(self.row(**changes), self.record, self.config)

    def test_known_failed_call_is_counted_and_model_usage_mismatch_is_rejected(self):
        entry = dict(status='failed', input_tokens=20, output_limit=10,
            usage=dict(input_tokens=20, output_tokens=4),
            response=dict(model='fixed', usage=dict(prompt_tokens=20, completion_tokens=4)))
        row = self.row(status='failed', calls=1, ledger=[entry], usage=entry['usage'])
        self.runner.validate_terminal_row(row, self.record, self.config)
        row['ledger'][0]['response']['model'] = 'wrong'
        with self.assertRaises(ValueError):
            self.runner.validate_terminal_row(row, self.record, self.config)

    def test_frozen_files_detect_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root/'one').write_text('one')
            files = {'one': self.runner.sha(root/'one')}
            self.runner.verify_files(root, files)
            (root/'one').write_text('two')
            with self.assertRaises(ValueError):
                self.runner.verify_files(root, files)

    def test_evidence_launch_claim_rejects_reuse_before_paid_work(self):
        self.assertTrue(callable(getattr(self.runner, 'claim_evidence', None)))
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / 'ours'; evidence.mkdir()
            self.runner.save(evidence/'progress.json', dict(state='prepared'))
            runs = evidence/'runs/SmartBugs-curated/evidence_only'; runs.mkdir(parents=True)
            self.runner.claim_evidence(evidence, Path(directory)/'first')
            self.assertEqual((evidence/'launch.started').read_text(), str(Path(directory)/'first')+'\n')
            with self.assertRaises(ValueError):
                self.runner.claim_evidence(evidence, Path(directory)/'second')
        for change in ('running', 'started', 'result'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                evidence = Path(directory)
                self.runner.save(evidence/'progress.json', dict(state='running' if change=='running' else 'prepared'))
                runs = evidence/'runs/SmartBugs-curated/evidence_only'; runs.mkdir(parents=True)
                if change == 'started': (evidence/'driver.started').write_text('started')
                if change == 'result': (runs/'000000.json').write_text('{}')
                with self.assertRaises(ValueError):
                    self.runner.claim_evidence(evidence, evidence/'comparison')


if __name__ == '__main__':
    unittest.main()
