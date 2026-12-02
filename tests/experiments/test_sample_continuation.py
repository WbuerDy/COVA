import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from contract_evidence.evidence.runtime import evidence_inference
from contract_evidence.evidence.model.evidence_groups import expand_packet
from scripts.experiments import run_smartbugs_evidence as runner
from tests.experiments.test_smartbugs_evidence_runner import configuration, source_record, CountingTokenizer, LABELS
from tests.evaluations.test_principal_family_evaluation import row as principal_row, LABELS as FAMILY_LABELS, POLICY


class SampleContinuationTests(unittest.TestCase):
    def test_control_transport_failure_is_recorded_under_explicit_continuation_policy(self):
        config = dict(configuration(), sample_failure_policy='record_and_continue')
        tokenizer = CountingTokenizer()
        controls = [dict(source_record(), id='control'+str(i)) for i in range(6)]
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            runner.save(out/'controls/records.json', controls)
            runner.save(out/'controls/labels.json', LABELS)
            runner.save(out/'controls/expected.json', dict(cases=[dict(id=r['id'], status='ok', label='SWC-104')
                                                                 for r in controls]))
            with patch.object(evidence_inference, '_request', side_effect=TimeoutError('response lost')):
                runner.run_controls(out, config, tokenizer, lambda **kw: None)
            completed = runner.read(out/'controls/completed.json')
            self.assertEqual(len(completed['protocol_failure_ids']), 6)
            self.assertFalse(completed['all_protocol_valid'])
            report = runner.read(out/'controls/report.json')
            self.assertEqual(report['ledger_cost']['calls'], 6)
            self.assertEqual(report['ledger_cost']['unknown_usage_calls'], 6)
            self.assertIsNone(report['ledger_cost']['total_tokens'])

    def test_principal_configuration_rejects_full_report_and_unknown_policy(self):
        good = dict(configuration(), output_policy='principal_family_v1', full_report=False,
                    family_policy=POLICY, evaluation_labels=FAMILY_LABELS,
                    sample_failure_policy='record_and_continue')
        runner.validate_config(good)
        for changes in (dict(full_report=True), dict(output_policy='truth_selected'),
                        dict(sample_failure_policy='ignore_everything'), dict(family_policy=None)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                runner.validate_config(dict(good, **changes))

    def test_runner_primary_metric_uses_selected_family_and_keeps_full_report(self):
        config = dict(configuration(), output_policy='principal_family_v1', full_report=False,
                      family_policy=POLICY, evaluation_labels=FAMILY_LABELS)
        record = dict(source_record(), id='x', truth='SWC-105')
        labels = runner.validate_labels(FAMILY_LABELS)
        from contract_evidence.common.taxonomy import expand_native_labels
        native = expand_native_labels(labels, family_policy=POLICY)
        value = dict(runner.initial_row(record, native, config),
                     **principal_row('x', ['SWC-106', 'SWC-101'], 0))
        report = runner.build_comparison([record], native, config, {}, [value])
        self.assertEqual(report['evidence_only']['accuracy'], 1)
        self.assertEqual(report['primary_metric'], 'accuracy')
        self.assertEqual(len(report['evidence_only']['macro_labels']), 9)
        self.assertEqual(report['evidence_only']['full_report_supplement']['family_metrics'][
            'contract_metrics']['counts']['FP'], 1)
        self.assertEqual(runner.protocol(config)['output_policy'], 'principal_family_v1')

    def test_terminal_semantic_and_unknown_usage_failures_do_not_stop_next_sample(self):
        tokenizer = CountingTokenizer()
        config = dict(configuration(), smoke=False, sample_failure_policy='record_and_continue')
        config['datasets'][0]['count'] = 3
        data = [dict(source_record(), id='case'+str(i), truth='SWC-104') for i in range(3)]
        calls = []

        def transport(url, payload, timeout):
            calls.append(copy.deepcopy(payload))
            if len(calls) <= 2:
                text = '{}'
            elif len(calls) == 3:
                raise TimeoutError('sample transport response lost')
            else:
                packet = expand_packet(json.loads(payload['messages'][1]['content'])['evidence'])
                c = packet['candidates'][0]
                operation = next(f['id'] for f in packet['evidence']
                                 if f['kind'] == 'operation' and f['id'] in c['evidence_ids'])
                text = json.dumps(dict(checks={c['id']: dict(verdict='supported', evidence=[operation],
                    reason='Unchecked external call', missing=[])},
                    prediction=dict(label='SWC-104', evidence=[operation], location=[c['id']])))
            return dict(model=config['model'], usage=dict(prompt_tokens=tokenizer.count(payload['messages']),
                completion_tokens=10), choices=[dict(finish_reason='stop', message=dict(content=text))])

        with tempfile.TemporaryDirectory() as directory, patch.dict(runner.DATASETS,
                {'SmartBugs-curated': dict(name='SmartBugs-curated', count=3, label_sets=False)}):
            out = Path(directory)
            runner.save(out/'inputs/SmartBugs-curated/records.json', data)
            runner.save(out/'inputs/SmartBugs-curated/labels.json', LABELS)
            runner.preflight(out, config, data, LABELS, tokenizer)
            with patch.object(runner, 'verify_frozen'), patch.object(runner, 'read_comparators', return_value={}), \
                    patch('contract_evidence.runtime.budget.LocalTokenizer', return_value=tokenizer), \
                    patch.object(evidence_inference, '_request', side_effect=transport):
                try:
                    runner.worker(out, config)
                except RuntimeError as error:
                    self.fail('A terminal sample failure must not abort the remaining records: '+str(error))
            progress = runner.read(out/'worker-progress.json')
            self.assertEqual((progress['state'], progress['finished']), ('completed', 3))
            outputs = [runner.read(out/'runs/SmartBugs-curated/evidence_only'/f'{i:06}.json') for i in range(3)]
            self.assertEqual([r['status'] for r in outputs], ['failed', 'failed', 'ok'])
            self.assertEqual(len(calls), 4, 'An unknown-cost call must not be retried')
            self.assertIsNone(outputs[1]['usage'])
            self.assertIn('sample_failure', outputs[1])
            self.assertEqual(outputs[2]['prediction']['label'], 'SWC-104')
            report = runner.read(out/'comparison.json')['evidence_only']
            self.assertEqual(report['samples'], 3)
            self.assertAlmostEqual(report['accuracy'], 1/3)
            self.assertEqual(report['ledger_cost']['unknown_usage_calls'], 1)
            self.assertIsNone(report['ledger_cost']['total_tokens'])


if __name__ == '__main__':
    unittest.main()
