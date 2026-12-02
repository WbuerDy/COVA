"""Scoring cannot change inference or hide regressions behind aggregate gains."""
import copy
import importlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts.experiments import run_smartbugs_evidence as runner
from scripts.audits.evaluate_supported_reports import evaluate_experiment
from contract_evidence.common.taxonomy import expand_native_labels
from tests.experiments.test_smartbugs_evidence_runner import configuration, source_record, CountingTokenizer
from tests.evaluations.test_principal_family_evaluation import row, LABELS, POLICY

EVALUATION = 'elsa_supported_family_v1'


def config():
    return dict(configuration(), output_policy='principal_family_v1', full_report=False,
                family_policy=POLICY, evaluation_labels=LABELS, evaluation_policy=EVALUATION)


class ElsaEvaluationPolicyTests(unittest.TestCase):
    def test_complete_family_reports_do_not_require_principal_selection(self):
        cfg = dict(config(), output_policy='supported_families_v1', full_report=True,
                   execution_steps=True, reasoning_method='grounded_evidence_v2')
        runner.validate_config(cfg)
        self.assertEqual(runner.protocol(cfg)['output_policy'], 'supported_families_v1')
        with self.assertRaises(ValueError):
            runner.validate_config(dict(cfg, full_report=False))

    def test_extra_supported_family_beats_correct_principal_in_primary_metric(self):
        cfg = config()
        record = dict(source_record(), id='x', truth='SWC-105')
        missing = dict(source_record(), id='missing', truth='SWC-107')
        native = expand_native_labels(LABELS, family_policy=POLICY)
        output = dict(runner.initial_row(record, native, cfg), **row('x', ['SWC-106', 'SWC-101'], 0))
        before = copy.deepcopy(output)
        result = runner.build_comparison([record, missing], native, cfg, {}, [output])
        self.assertEqual(result['primary_metric'], 'elsa_contract_f1')
        self.assertEqual(result['evidence_only']['elsa_contract_metrics']['counts'], dict(TP=0, FP=1, FN=1))
        self.assertEqual(result['evidence_only']['elsa_contract_f1'], 0)
        self.assertEqual(result['evidence_only']['accuracy'], .5)
        self.assertFalse(result['evidence_only']['full_report_supplement']['paper_alignment']['matched_reproduction'])
        self.assertEqual(output, before)
        del cfg['evaluation_policy']
        self.assertEqual(runner.build_comparison([record], native, cfg, {}, [output])['primary_metric'], 'accuracy')

    def test_policy_is_validated_and_preserved_in_protocol(self):
        cfg = config()
        runner.validate_config(cfg)
        self.assertEqual(runner.protocol(cfg).get('evaluation_policy'), EVALUATION)
        for changes in (dict(evaluation_policy='typo'), dict(family_policy=None), dict(output_policy=None)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                runner.validate_config(dict(cfg, **changes))

    def test_policy_does_not_change_real_inference_preparation(self):
        cfg = dict(config(), execution_steps=True, reasoning_method='grounded_evidence_v2')
        item = dict(source_record(), truth='SWC-104')
        native = expand_native_labels(LABELS, family_policy=POLICY)
        without = dict(cfg); without.pop('evaluation_policy')
        a = runner.call_evidence(item, native, CountingTokenizer(), without, dry_run=True)
        b = runner.call_evidence(item, native, CountingTokenizer(), cfg, dry_run=True)
        for key in ('messages', 'request_plan', 'budget', 'planned_calls', 'input_tokens'):
            self.assertEqual(a.get(key), b.get(key), key)

    def test_human_report_names_primary_and_diagnostic(self):
        cfg = config(); record = dict(source_record(), id='x', truth='SWC-105')
        native = expand_native_labels(LABELS, family_policy=POLICY)
        output = dict(runner.initial_row(record, native, cfg), **row('x', ['SWC-106', 'SWC-101'], 0))
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            runner.save(out/'runs/SmartBugs-curated/evidence_only/000000.json', output)
            runner.write_report(out, cfg, [record], native, {}, 'completed')
            text = (out/'report.txt').read_text()
            self.assertIn('ELSA contract F1', text)
            self.assertIn('Principal-family accuracy (diagnostic)', text)
            self.assertIn('"FP": 1', text)


class OfflineFamilyAndRegressionTests(unittest.TestCase):
    def fixture(self, root, name, categories, selected, *, terminal=True):
        experiment = root/name
        cfg = config()
        records = [dict(id='x', filename='x.sol', source='contract X {}', truth='SWC-105'),
                   dict(id='y', filename='y.sol', source='contract Y {}', truth='SWC-107')]
        runner.save(experiment/'config.json', cfg)
        runner.save(experiment/'inputs/SmartBugs-curated/records.json', records)
        runner.save(experiment/'inputs/SmartBugs-curated/labels.json', LABELS)
        native = expand_native_labels(LABELS, family_policy=POLICY)
        for i, (cats, selection) in enumerate(zip(categories, selected)):
            if cats is None:
                continue
            value = dict(runner.initial_row(records[i], native, cfg), **row(records[i]['id'], cats, selection),
                         execution_state='terminal' if terminal else 'running')
            runner.save(experiment/f'runs/SmartBugs-curated/evidence_only/{i:06}.json', value)
        return experiment

    def test_offline_family_hashes_and_csv_use_frozen_original_taxonomy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            experiment = self.fixture(root, 'run', [['SWC-106'], ['SWC-107', 'SWC-101']], [0, 0])
            before = {p: p.read_bytes() for p in experiment.rglob('*.json')}
            try:
                result = evaluate_experiment(experiment, 'SmartBugs-curated', root/'report')
            except ValueError as error:
                self.fail('Family runs must validate expanded inference labels: '+str(error))
            self.assertEqual(result['family_metrics']['contract_metrics']['counts'], dict(TP=1, FP=1, FN=0))
            self.assertAlmostEqual(result['elsa_contract_f1'], 2/3)
            self.assertEqual(result['regression_snapshot']['sets']['principal_correct'], ['x', 'y'])
            self.assertIn('access_control', (root/'report/per-contract.csv').read_text())
            self.assertEqual({p: p.read_bytes() for p in experiment.rglob('*.json')}, before)

    def comparator(self):
        try:
            module = importlib.import_module('contract_evidence.evaluations.regression_evaluation')
        except ImportError:
            self.fail('An explicit protected-set regression comparator is required')
        return module.compare_regressions

    def test_gains_never_hide_lost_ids_and_missing_or_nonterminal_stays_pending(self):
        compare = self.comparator()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = self.fixture(root, 'base', [['SWC-106'], ['SWC-101']], [0, 0])
            candidate = self.fixture(root, 'candidate', [['SWC-101'], ['SWC-107']], [0, 0])
            partial = self.fixture(root, 'partial', [['SWC-106'], None], [0, None])
            running = self.fixture(root, 'running', [['SWC-106'], ['SWC-107']], [0, 0], terminal=False)
            reports = [evaluate_experiment(p, 'SmartBugs-curated', root/(p.name+'-report'))
                       for p in (base, candidate, partial, running)]
            audit = compare(reports[0], reports[1])
            self.assertEqual(audit['acceptance'], 'failed')
            for key in ('exact_report', 'detected_family', 'principal_correct'):
                self.assertEqual(audit['protected_sets'][key]['lost_ids'], ['x'])
                self.assertEqual(audit['protected_sets'][key]['new_ids'], ['y'])
            self.assertEqual(audit.get('per_family', {}).get('access_control', {}).get('lost_detection_ids'), ['x'])
            self.assertEqual(audit['per_family']['reentrancy']['new_detection_ids'], ['y'])
            self.assertEqual(audit['per_family']['access_control']['delta']['true_positives'], -1)
            self.assertEqual(audit['per_family']['reentrancy']['delta']['recall'], 1)
            self.assertEqual(compare(reports[0], reports[2])['acceptance'], 'pending')
            self.assertEqual(compare(reports[0], reports[3])['acceptance'], 'pending')
            self.assertEqual(compare(reports[2], reports[0])['acceptance'], 'pending')
            self.assertEqual(compare(reports[0], reports[0])['acceptance'], 'passed')
            for field in ('records', 'labels', 'taxonomy'):
                changed = copy.deepcopy(reports[1])
                changed['regression_snapshot']['identity'][field] = 'different'
                with self.subTest(field=field), self.assertRaises(ValueError):
                    compare(reports[0], changed)

    def test_offline_reference_argument_writes_regression_audit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = self.fixture(root, 'base', [['SWC-106'], ['SWC-107']], [0, 0])
            try:
                report = evaluate_experiment(base, 'SmartBugs-curated', root/'report', reference_experiment=base)
            except TypeError as error:
                self.fail('Offline evaluation must support a frozen reference: '+str(error))
            self.assertEqual(report['regression_audit']['acceptance'], 'passed')
            self.assertEqual(report['regression_audit']['protected_sets']['exact_report']['retained_ids'], ['x', 'y'])

    def test_initial_running_preparation_is_pending_without_fabricating_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = self.fixture(root, 'base', [['SWC-106'], ['SWC-107']], [0, 0])
            candidate = self.fixture(root, 'candidate', [['SWC-106'], ['SWC-107']], [0, 0])
            path = candidate/'runs/SmartBugs-curated/evidence_only/000001.json'
            pending = json.loads(path.read_text())
            for key in ('evidence_packet', 'final_evidence_packet', 'checks'):
                pending.pop(key)
            pending.update(status='incomplete', execution_state='running', prediction=None,
                           calls=0, ledger=[], usage=dict(input_tokens=0, output_tokens=0))
            runner.save(path, pending)
            try:
                report = evaluate_experiment(candidate, 'SmartBugs-curated', root/'report', reference_experiment=base)
            except ValueError as error:
                self.fail('A persisted pre-preparation row must keep the audit pending: '+str(error))
            self.assertEqual(report['regression_audit']['acceptance'], 'pending')
            self.assertEqual(report['regression_audit']['pending_ids'], ['y'])
            self.assertEqual(report['family_metrics']['contract_metrics']['counts'], dict(TP=1, FP=0, FN=1))
            self.assertEqual(report['statuses'], dict(ok=1, incomplete=1))


if __name__ == '__main__':
    unittest.main()
