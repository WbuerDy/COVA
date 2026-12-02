import copy
import unittest

from contract_evidence.evaluations import evaluation


LABELS = {'A': 'First vulnerability', 'B': 'Second vulnerability', 'no_target': 'No target'}


def prediction(identifier, label, **overrides):
    value = dict(id=identifier, status='ok', prediction=dict(label=label), calls=1,
                 usage=dict(input_tokens=10, output_tokens=2),
                 upstream_cost=dict(calls=0, usage=dict(input_tokens=0, output_tokens=0)))
    value.update(overrides)
    return value


class LabelSetEvaluationTests(unittest.TestCase):
    def evaluate(self, records, predictions):
        self.assertTrue(callable(getattr(evaluation, 'evaluate_label_sets', None)),
                        'A separate evaluator must score authoritative truth label sets')
        return evaluation.evaluate_label_sets(records, predictions, LABELS)

    def test_multilabel_hit_is_distinct_from_singleton_recall(self):
        records = [dict(id='multi', truth=None, truth_labels=['A', 'B']),
                   dict(id='single', truth='B', truth_labels=['B'])]
        outputs = [prediction('multi', 'A'), prediction('single', 'B')]
        before = copy.deepcopy((records, outputs))
        result = self.evaluate(records, outputs)
        self.assertNotIn('accuracy', result)
        self.assertEqual(result['samples'], 2)
        self.assertEqual(result['multilabel_samples'], 1)
        self.assertEqual(result['annotated_coverage'], 1)
        self.assertEqual(result['set_hit_denominator'], 2)
        self.assertEqual(result['set_hit_rate'], 1)
        self.assertEqual(result['per_class']['A']['recall'], 1)
        self.assertEqual(result['per_class']['B']['recall'], .5)
        self.assertEqual(result['per_class']['B']['false_negatives'], 1)
        self.assertEqual(result['micro_precision'], 1)
        self.assertAlmostEqual(result['micro_recall'], 2 / 3)
        self.assertAlmostEqual(result['single_label_micro_recall_ceiling'], 2 / 3)
        self.assertEqual((records, outputs), before)

    def test_failures_and_missing_outputs_remain_in_the_annotated_denominator(self):
        records = [dict(id=i, truth_labels=['A']) for i in ('hit', 'failed', 'missing', 'invalid')]
        outputs = [prediction('hit', 'A'), prediction('failed', 'A', status='incomplete'),
                   prediction('invalid', 'OUTSIDE_TAXONOMY')]
        result = self.evaluate(records, outputs)
        self.assertEqual(result['samples'], 4)
        self.assertEqual(result['set_hit_denominator'], 4)
        self.assertEqual(result['set_hit_rate'], .25)
        self.assertEqual(result['failures'], 3)
        self.assertEqual(result['annotated_failures'], 3)
        self.assertEqual(result['failure_counts'], dict(missing=1, non_ok=1, invalid_prediction=1))
        self.assertEqual(result['per_class']['A']['support'], 4)
        self.assertEqual(result['per_class']['A']['recall'], .25)
        self.assertIsNone(result['cost']['total_tokens'])
        self.assertIsNone(result['cost']['calls'])

    def test_unlabeled_records_have_explicit_coverage_and_are_not_negative_truth(self):
        records = [dict(id='known', truth_labels=['A']),
                   dict(id='unknown', truth=None, truth_labels=[], label_status='unlabeled'),
                   dict(id='missing', truth_labels=[], label_status='unlabeled')]
        result = self.evaluate(records, [prediction('known', 'A'), prediction('unknown', 'no_target')])
        self.assertEqual(result['samples'], 3)
        self.assertEqual(result['annotated_samples'], 1)
        self.assertEqual(result['unlabeled_samples'], 2)
        self.assertEqual(result['unlabeled_ids'], ['unknown', 'missing'])
        self.assertAlmostEqual(result['annotated_coverage'], 1 / 3)
        self.assertEqual(result['set_hit_denominator'], 1)
        self.assertEqual(result['set_hit_rate'], 1)
        self.assertEqual(result['failures'], 1)
        self.assertEqual(result['annotated_failures'], 0)
        self.assertEqual(result['per_class']['no_target']['support'], 0)
        self.assertEqual(result['per_class']['no_target']['predicted'], 0)
        self.assertEqual(result['cost']['known_tokens'], 24)

    def test_no_annotated_records_produce_no_scored_rate(self):
        result = self.evaluate([dict(id='unknown', truth_labels=[], label_status='unlabeled')],
                               [prediction('unknown', 'no_target')])
        self.assertEqual(result['set_hit_denominator'], 0)
        self.assertEqual(result['annotated_coverage'], 0)
        for field in ('set_hit_rate', 'macro_f1', 'micro_precision', 'micro_recall', 'micro_f1',
                      'single_label_micro_recall_ceiling'):
            self.assertIsNone(result[field])

    def test_truth_sets_must_be_valid_explicit_and_consistent_with_scalar_truth(self):
        invalid_records = [
            dict(id='x', truth='A'),
            dict(id='x', truth_labels='A'),
            dict(id='x', truth_labels=[]),
            dict(id='x', truth_labels=[], label_status='annotated_positive'),
            dict(id='x', truth_labels=['A'], label_status='unlabeled'),
            dict(id='x', truth_labels=['A', 'A']),
            dict(id='x', truth_labels=['OUTSIDE_TAXONOMY']),
            dict(id='x', truth_labels=[None]),
            dict(id='x', truth_labels=['A'], truth='B'),
            dict(id='x', truth_labels=[], label_status='unlabeled', truth='no_target'),
            dict(id='x', truth_labels=['A', 'no_target']),
        ]
        for record in invalid_records:
            with self.subTest(record=record), self.assertRaises(ValueError):
                self.evaluate([record], [])
        result = self.evaluate([dict(id='x', truth='B', truth_labels=['A', 'B'])],
                               [prediction('x', 'A')])
        self.assertEqual(result['set_hit_rate'], 1)

    def test_invalid_duplicate_and_unexpected_ids_are_rejected(self):
        valid = dict(id='x', truth_labels=['A'])
        for records, outputs in [([], []), ([valid, valid], []),
                ([dict(valid, id='')], []), ([dict(valid, id=[])], []),
                ([valid], [prediction('x', 'A'), prediction('x', 'A')]),
                ([valid], [prediction('unexpected', 'A')])]:
            with self.subTest(records=records, outputs=outputs), self.assertRaises(ValueError):
                self.evaluate(records, outputs)

    def test_partial_ledger_cost_is_separate_and_never_completes_unknown_totals(self):
        records = [dict(id=i, truth_labels=['A']) for i in ('complete', 'partial')]
        outputs = [prediction('complete', 'A', ledger=[dict(usage=dict(input_tokens=10, output_tokens=2))]),
            prediction('partial', None, status='failed', calls=2, usage=None, ledger=[
                dict(usage=dict(input_tokens=20, output_tokens=3)), dict(usage=None)])]
        result = self.evaluate(records, outputs)
        self.assertEqual(result['cost']['known_tokens'], 12)
        self.assertEqual(result['cost']['unknown_usage_records'], 1)
        self.assertIsNone(result['cost']['total_tokens'])
        self.assertIsNone(result['all_calls_total_tokens'])
        partial = result['ledger_known_partial_cost']
        self.assertEqual(partial['sample_ids'], ['partial'])
        self.assertEqual(partial['known_tokens'], 23)
        self.assertEqual(partial['known_usage_entries'], 1)
        self.assertEqual(partial['unknown_usage_entries'], 1)
        self.assertNotIn('total_tokens', partial)

    def test_existing_scalar_evaluation_semantics_are_unchanged(self):
        result = evaluation.evaluate([dict(id='x', truth='A')], [prediction('x', 'A')], LABELS)
        self.assertEqual(result['accuracy'], 1)
        self.assertNotIn('set_hit_rate', result)


if __name__ == '__main__':
    unittest.main()
