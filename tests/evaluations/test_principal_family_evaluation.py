import copy
import unittest

from contract_evidence.common import taxonomy
try:
    from contract_evidence.evaluations.principal_evaluation import evaluate_principal_reports
except ImportError:
    evaluate_principal_reports = None


LABELS = {'SWC-101': 'Arithmetic', 'SWC-104': 'Unchecked calls', 'SWC-105': 'Access',
          'SWC-107': 'Reentrancy', 'SWC-114': 'Ordering', 'SWC-116': 'Time',
          'SWC-120': 'Randomness', 'SWC-128': 'DoS', 'benchmark_other': 'Other',
          'no_target': 'No supported target'}
POLICY = taxonomy.SMARTBUGS_LEGACY_UNION_FAMILY_POLICY


def row(identifier, categories, selected=None, **changes):
    packet = dict(candidates=[dict(id='C'+str(i), category=c, evidence_ids=['O'+str(i)])
                              for i, c in enumerate(categories)],
                  evidence=[dict(id='O'+str(i), kind='operation') for i in range(len(categories))])
    checks = [dict(candidate_id=c['id'], verdict='supported', evidence=c['evidence_ids'])
              for c in packet['candidates']]
    prediction = (dict(label=categories[selected], location=['C'+str(selected)],
                       evidence=['O'+str(selected)]) if selected is not None else None)
    value = dict(id=identifier, status='ok', prediction=prediction, evidence_packet=packet,
                 final_evidence_packet=copy.deepcopy(packet), checks=checks,
                 calls=1, usage=dict(input_tokens=10, output_tokens=5), ledger=[],
                 upstream_cost=dict(calls=0, usage=dict(input_tokens=0, output_tokens=0)))
    value.update(changes)
    return value


class PrincipalFamilyEvaluationTests(unittest.TestCase):
    def evaluate(self, records, rows):
        self.assertTrue(callable(evaluate_principal_reports), 'Explicit principal-family evaluator is required')
        return evaluate_principal_reports(records, rows, LABELS, family_policy=POLICY)

    def test_native_selection_maps_family_without_scoring_all_supported_as_top1(self):
        records = [dict(id='access', truth='SWC-105'), dict(id='wrong', truth='SWC-107')]
        rows = [row('access', ['SWC-106', 'SWC-101'], 0), row('wrong', ['SWC-107', 'SWC-101'], 1)]
        before = copy.deepcopy((records, rows))
        result = self.evaluate(records, rows)
        self.assertEqual(result['accuracy'], .5)
        self.assertEqual(result['confusion_matrix']['access_control']['access_control'], 1)
        self.assertEqual(result['confusion_matrix']['reentrancy']['arithmetic'], 1)
        self.assertEqual(len(result['macro_labels']), 9)
        self.assertNotIn('no_target', result['macro_labels'])
        self.assertAlmostEqual(result['target_macro_f1'], 1 / 9)
        self.assertEqual(result['stage_coverage']['candidate_truth_hits'], 2)
        self.assertEqual(result['stage_coverage']['supported_truth_hits'], 2)
        self.assertEqual(result['stage_coverage']['selected_truth_hits'], 1)
        self.assertEqual(result['full_report_supplement']['family_metrics']['standard_metrics']['true_category_hits'], 2)
        self.assertEqual((records, rows), before)

    def test_projection_never_chooses_a_different_candidate_using_truth(self):
        output = row('x', ['SWC-107', 'SWC-101'], 1)
        a = self.evaluate([dict(id='x', truth='SWC-107')], [output])
        b = self.evaluate([dict(id='x', truth='SWC-101')], [output])
        self.assertEqual(a['principal_predictions'], b['principal_predictions'])
        self.assertEqual(a['accuracy'], 0)
        self.assertEqual(b['accuracy'], 1)

    def test_failed_missing_and_unselected_rows_remain_in_denominator(self):
        records = [dict(id=x, truth='SWC-107') for x in ('ok', 'failed', 'missing', 'unselected')]
        outputs = [row('ok', ['SWC-107'], 0), row('failed', ['SWC-107'], 0, status='failed', usage=None),
                   row('unselected', ['SWC-107'], status='incomplete')]
        result = self.evaluate(records, outputs)
        self.assertEqual(result['samples'], 4)
        self.assertEqual(result['accuracy'], .25)
        self.assertEqual(result['failures'], 3)
        self.assertIsNone(result['cost']['total_tokens'])
        self.assertEqual(result['stage_coverage']['supported_truth_hits'], 3)
        self.assertEqual(result['stage_coverage']['selected_truth_hits'], 1)

    def test_unsupported_or_mismatched_selected_category_is_rejected(self):
        output = row('x', ['SWC-107'], 0)
        for change in (dict(label='SWC-101'), dict(location=['missing']), dict(evidence=['missing'])):
            mutated = copy.deepcopy(output)
            mutated['prediction'].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.evaluate([dict(id='x', truth='SWC-107')], [mutated])

    def test_zero_call_preparation_failure_is_an_empty_failed_prediction(self):
        failed = dict(id='x', status='failed', execution_state='terminal', prediction=None,
                      evidence_packet=None, final_evidence_packet=None, calls=0, ledger=[],
                      usage=dict(input_tokens=0, output_tokens=0), checks=[])
        try:
            result = self.evaluate([dict(id='x', truth='SWC-107')], [failed])
        except (AttributeError, TypeError) as error:
            self.fail('Preparation failures must still produce a full-denominator report: '+str(error))
        self.assertEqual(result['accuracy'], 0)
        self.assertEqual(result['stage_coverage']['candidate_truth_hits'], 0)


if __name__ == '__main__':
    unittest.main()
