import copy
from pathlib import Path
import tempfile
import unittest

from contract_evidence.evaluations.evidence_reference import audit_reference
from tests.evaluations.test_evidence_reference import fixture, review

try:
    from contract_evidence.evaluations.evidence_reference_metrics import compare_references
except ImportError:
    compare_references = None


class ReferenceMetricTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(callable(compare_references), 'paired reference metrics are not implemented')
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        bundle = fixture(self.root)
        template = bundle['cases'][0]
        bundle['cases'] = []
        for name, state, gold in [('positive', 'resolvable', 'supported'),
                                  ('negative', 'resolvable', 'refuted'),
                                  ('unknown', 'genuinely_insufficient', 'supported')]:
            case = copy.deepcopy(template)
            case.update(id=name, decidability=state, world_truth=gold)
            bundle['cases'].append(case)
            review(self.root, bundle, len(bundle['cases']) - 1)
        self.audit = audit_reference(bundle, self.root)

    def predictions(self, *verdicts):
        return [dict(case_id=c['id'], scope_sha256=c['scope_sha256'], verdict=v)
                for c, v in zip(self.audit['cases'], verdicts)]

    def test_correct_resolution_retains_genuine_unknown_and_full_detection_denominator(self):
        baseline = self.predictions('insufficient', 'insufficient', 'insufficient')
        current = self.predictions('supported', 'refuted', 'insufficient')
        result = compare_references(self.audit, baseline, current)
        closed = result['paired']['resolvable_correct_resolution']
        self.assertEqual((closed['numerator'], closed['denominator'], closed['rate']), (2, 2, 1))
        arm = result['arms']['current']
        self.assertEqual(arm['genuinely_insufficient']['retained'], 1)
        self.assertEqual(arm['detection']['false_negatives'], 1)
        self.assertEqual(arm['detection']['recall'], .5)
        self.assertEqual(arm['detection']['precision'], 1)
        self.assertAlmostEqual(arm['detection']['f1'], 2 / 3)
        self.assertFalse(result['eligible_for_full_run'])

    def test_wrong_hard_decisions_do_not_count_as_successful_unknown_reduction(self):
        result = compare_references(self.audit,
            self.predictions('insufficient', 'insufficient', 'insufficient'),
            self.predictions('refuted', 'supported', 'supported'))
        self.assertEqual(result['paired']['resolvable_correct_resolution']['numerator'], 0)
        arm = result['arms']['current']
        self.assertEqual(arm['resolvable']['incorrect_determinate'], 2)
        self.assertEqual(arm['genuinely_insufficient']['unjustified_determinate'], 1)
        self.assertEqual(arm['resolvable']['insufficient'], 0)

    def test_missing_outputs_are_unfinished_with_protocol_deficit_not_dropped(self):
        result = compare_references(self.audit,
            self.predictions('insufficient', 'insufficient', 'insufficient'), [])
        self.assertEqual(result['paired']['resolvable_correct_resolution']['denominator'], 2)
        self.assertEqual(result['arms']['current']['resolvable']['unfinished'], 2)
        self.assertEqual(result['arms']['current']['genuinely_insufficient']['retained'], 0)
        self.assertEqual(result['arms']['current']['detection']['false_negatives'], 2)
        self.assertFalse(result['protocol_complete'])
        self.assertEqual(result['missing_prediction_ids']['current'], ['negative', 'positive', 'unknown'])

    def test_new_duplicate_or_wrong_scope_predictions_fail_instead_of_inner_joining(self):
        base = self.predictions('insufficient', 'insufficient', 'insufficient')
        for kind in ('new', 'duplicate', 'scope', 'invalid_verdict', 'extra_field'):
            rows = copy.deepcopy(base)
            if kind == 'new': rows[0]['case_id'] = 'new-case'
            if kind == 'duplicate': rows.append(copy.deepcopy(rows[0]))
            if kind == 'scope': rows[0]['scope_sha256'] = '0' * 64
            if kind == 'invalid_verdict': rows[0]['verdict'] = 'likely'
            if kind == 'extra_field': rows[0]['reference_answer'] = 'supported'
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                compare_references(self.audit, base, rows)

    def test_zero_baseline_unresolved_is_not_applicable_not_perfect(self):
        rows = self.predictions('supported', 'refuted', 'insufficient')
        result = compare_references(self.audit, rows, rows)
        rate = result['paired']['resolvable_correct_resolution']
        self.assertEqual(rate['denominator'], 0)
        self.assertIsNone(rate['rate'])
        self.assertEqual(rate['status'], 'not_applicable')

    def test_original_correct_retention_does_not_hide_a_regression(self):
        result = compare_references(self.audit,
            self.predictions('supported', 'insufficient', 'insufficient'),
            self.predictions('insufficient', 'refuted', 'insufficient'))
        self.assertEqual(result['paired']['resolvable_correct_resolution']['rate'], 1)
        self.assertEqual(result['paired']['original_correct_retention']['rate'], 0)
        self.assertEqual(result['paired']['regressed_case_ids'], ['positive'])

    def test_missing_gold_withholds_complete_scope_metrics_and_not_unknown_truth(self):
        bundle = fixture(self.root, state='unreviewed', truth=None)
        audit = audit_reference(bundle, self.root)
        predictions = [dict(case_id='case', scope_sha256=audit['cases'][0]['scope_sha256'], verdict='supported')]
        result = compare_references(audit, predictions, predictions)
        self.assertFalse(result['arms']['current']['detection']['available'])
        self.assertIsNone(result['arms']['current']['detection']['f1'])
        self.assertEqual(result['arms']['current']['unreviewed'], 1)
        self.assertEqual(result['paired']['resolvable_correct_resolution']['denominator'], 0)

    def test_scope_and_native_family_are_independent_of_case_names(self):
        result = compare_references(self.audit, self.predictions('insufficient', 'insufficient', 'insufficient'),
            self.predictions('supported', 'refuted', 'insufficient'))
        self.assertEqual(result['matching_unit'], 'frozen_source_scoped_target_case')
        self.assertEqual(result['arms']['current']['detection']['families']['unchecked_low_level_calls']['recall'], .5)
        self.assertIsNone(result['arms']['current']['detection']['nine_family_macro_f1'])


if __name__ == '__main__':
    unittest.main()
