"""Family scoring must never manufacture subtype truth or discard report extras."""
import copy
import inspect
import unittest

from contract_evidence.common import taxonomy
from contract_evidence.evaluations.report_evaluation import evaluate_reports, project_supported_report
from tests.evaluations.test_report_evaluation import output
from tests.evaluations import test_report_evaluation


POLICY = 'smartbugs-elsa-families-v1'
LEGACY_UNION_POLICY = 'smartbugs-elsa-legacy-union-v1'
LABELS = {'SWC-105': 'Historical access control', 'SWC-128': 'Historical DoS',
          'short_address': 'Short address', 'no_target': 'No confirmed target'}


class BenchmarkFamilyTests(unittest.TestCase):
    def setUp(self):
        self.assertIn('family_policy', inspect.signature(evaluate_reports).parameters,
                      'Scoring must expose an explicit family policy before using this protocol')

    def test_explicit_family_scope_admits_native_subtypes_with_true_descriptions(self):
        expand = getattr(taxonomy, 'expand_native_labels', None)
        self.assertTrue(callable(expand), 'The explicit native-label expansion is required')
        labels = {'SWC-105': 'Historical access control', 'no_target': 'No finding'}
        before = copy.deepcopy(labels)
        expanded = expand(labels, family_policy=POLICY)
        self.assertEqual(set(expanded), {'SWC-100', 'SWC-105', 'SWC-106', 'SWC-112',
                                        'SWC-115', 'SWC-118', 'SWC-124', 'no_target'})
        self.assertIn('SELFDESTRUCT', expanded['SWC-106'])
        self.assertIn('withdrawal', expanded['SWC-105'])
        self.assertIn('storage', expanded['SWC-124'])
        self.assertEqual(labels, before)
        self.assertEqual(expand(labels), before)
        self.assertEqual(set(expand({'SWC-128': 'DoS'}, family_policy=POLICY)),
                         {'SWC-113', 'SWC-128'})

    def test_subtype_report_matches_family_without_claiming_subtype_truth(self):
        records = [dict(id='x', truth='SWC-105')]
        row = output('x', ['SWC-106'])
        row['findings'][0].update(location=dict(file='code.sol', start_line=7),
                                  native_subtype='SWC-106', evidence=['O2'])
        before = copy.deepcopy((records, row))
        report = evaluate_reports(records, [row], LABELS, family_policy=POLICY)
        family = report['family_metrics']
        self.assertEqual(family['contract_metrics']['counts'], dict(TP=1, FP=0, FN=0))
        self.assertEqual(report['contract_metrics']['counts'], dict(TP=0, FP=0, FN=1))
        self.assertEqual(report['primary_metrics'], 'family_metrics')
        self.assertFalse(report['native_subtype_metrics']['available'])
        self.assertEqual(family['per_sample'][0]['reported_categories'], ['access_control'])
        projected = report['family_projection'][0]['findings'][0]
        self.assertEqual(projected, dict(row['findings'][0], family='access_control'))
        self.assertEqual(report['all_calls_total_tokens'], 28)
        self.assertEqual((records, row), before)

    def test_arbitrary_storage_write_never_matches_denial_of_service(self):
        rows = [output('storage', ['SWC-124']), output('failed_call', ['SWC-113'])]
        report = evaluate_reports([dict(id='storage', truth='SWC-128'),
                                   dict(id='failed_call', truth='SWC-128')],
                                  rows, LABELS, family_policy=POLICY)
        family = report['family_metrics']
        self.assertEqual(family['contract_metrics']['counts'], dict(TP=1, FP=0, FN=1))
        self.assertEqual(family['per_sample'][0]['extra_categories'], ['access_control'])
        self.assertEqual(family['per_sample'][0]['missing_categories'], ['denial_of_service'])

    def test_all_nine_families_score_with_nine_predeclared_macro_classes(self):
        labels = {'SWC-105': 'Access', 'SWC-101': 'Arithmetic', 'SWC-120': 'Random',
                  'SWC-128': 'DoS', 'SWC-114': 'Ordering', 'SWC-107': 'Reentry',
                  'short_address': 'Short', 'SWC-116': 'Time', 'SWC-104': 'Call'}
        records = [dict(id=str(i), truth=k) for i, k in enumerate(labels)]
        rows = [output(str(i), [k]) for i, k in enumerate(labels)]
        report = evaluate_reports(records, rows, labels, family_policy=POLICY)
        metrics = report['family_metrics']['standard_metrics']
        self.assertEqual(metrics['macro_labels'], ['access_control', 'arithmetic', 'bad_randomness',
            'denial_of_service', 'front_running', 'reentrancy', 'short_addresses',
            'time_manipulation', 'unchecked_low_level_calls'])
        self.assertEqual(metrics['macro_f1'], 1)
        self.assertEqual(report['family_metrics']['contract_metrics']['counts'], dict(TP=9, FP=0, FN=0))

    def test_multilabel_reports_deduplicate_family_hits_but_keep_unknown_extras(self):
        records = [dict(id='extra', truth_labels=['SWC-105', 'SWC-128']),
                   dict(id='missing', truth_labels=['SWC-105', 'SWC-128'])]
        rows = [output('extra', ['SWC-106', 'SWC-112', 'SWC-113', 'SWC-109', 'SWC-999']),
                output('missing', ['SWC-124', 'SWC-109'])]
        report = evaluate_reports(records, rows, LABELS,
                                  additional_labels=['SWC-109', 'SWC-999'], family_policy=POLICY)
        family = report['family_metrics']
        self.assertEqual(family['contract_metrics']['counts'], dict(TP=0, FP=1, FN=1))
        metrics = family['standard_metrics']
        self.assertEqual(metrics['macro_labels'], ['access_control', 'denial_of_service', 'short_addresses'])
        self.assertEqual(metrics['reported_categories'], 6)
        self.assertEqual(metrics['true_category_hits'], 3)
        self.assertEqual(metrics['micro_precision'], .5)
        self.assertEqual(metrics['micro_recall'], .75)
        self.assertAlmostEqual(metrics['macro_f1'], (1 + 2 / 3) / 3)
        self.assertEqual(metrics['per_class']['unmapped:SWC-109']['false_positives'], 2)
        self.assertEqual(metrics['per_class']['unmapped:SWC-999']['false_positives'], 1)
        self.assertEqual(family['per_sample'][0]['raw_findings'], 5)
        self.assertEqual(family['per_sample'][0]['extra_raw_findings'], 2)
        self.assertEqual(family['contract_metrics']['afpc'], 2)

    def test_mixed_historical_other_has_no_short_address_or_storage_alias(self):
        labels = dict(LABELS, benchmark_other='Historical mixed other')
        rows = [output('short', ['short_address']), output('storage', ['SWC-109']),
                output('other', ['benchmark_other'])]
        records = [dict(id=k, truth='benchmark_other') for k in ('short', 'storage', 'other')]
        report = evaluate_reports(records, rows, labels, additional_labels=['SWC-109'], family_policy=POLICY)
        family = report['family_metrics']
        self.assertEqual(family['contract_metrics']['counts'], dict(TP=1, FP=0, FN=2))
        self.assertEqual(family['per_sample'][0]['reported_categories'], ['short_addresses'])
        self.assertEqual(family['per_sample'][1]['reported_categories'], ['unmapped:SWC-109'])
        self.assertEqual(family['per_sample'][2]['reported_categories'], ['historical_other'])
        self.assertEqual(report['taxonomy_policy']['legacy_other_policy'], 'separate_mixed_historical_class')
        self.assertEqual(set(taxonomy.expand_native_labels(
            {'benchmark_other': 'Other'}, family_policy=POLICY)),
            {'benchmark_other', 'SWC-109', 'short_address'})

    def test_expanded_other_scope_preserves_native_reports_through_legacy_normalizer(self):
        from contract_evidence.evidence.model.evidence_normalization import normalize_record
        from contract_evidence.evidence.model.evidence_packet import prepare_evidence
        from tests.evidence.model.test_evidence_packet import record
        labels = {'benchmark_other': 'Historical mixed other'}
        expanded = taxonomy.expand_native_labels(labels, family_policy=POLICY)
        self.assertEqual(taxonomy.expand_native_labels(expanded, family_policy=POLICY), expanded)
        for category in ('SWC-109', 'short_address'):
            with self.subTest(category=category):
                value = record('contract C {function f() public {}}', [(category, 'function f()')])
                normalized, _ = normalize_record(value, expanded)
                self.assertEqual(normalized['evidence'][0]['category'], category)
                self.assertEqual(prepare_evidence(normalized, expanded)['packet']['candidates'][0]['category'], category)
                report = evaluate_reports([dict(id='x', truth='benchmark_other')],
                    [output('x', [category])], labels, family_policy=POLICY)
                self.assertEqual(report['family_metrics']['contract_metrics']['counts'], dict(TP=0, FP=0, FN=1))
                self.assertEqual(report['family_projection'][0]['findings'][0]['category'], category)

    def test_missing_samples_and_out_of_target_families_keep_denominators(self):
        labels = {'SWC-105': 'Access'}
        rows = [output('x', ['SWC-106', 'SWC-113'])]
        report = evaluate_reports([dict(id='x', truth='SWC-105'), dict(id='absent', truth='SWC-105')],
                                  rows, labels, family_policy=POLICY)
        family = report['family_metrics']
        self.assertEqual(family['contract_metrics']['counts'], dict(TP=0, FP=1, FN=1))
        self.assertEqual(family['standard_metrics']['macro_labels'], ['access_control'])
        self.assertAlmostEqual(family['standard_metrics']['macro_f1'], 2 / 3)
        self.assertEqual(family['standard_metrics']['per_class']['denial_of_service']['false_positives'], 1)
        self.assertEqual(family['samples'], 2)

    def test_no_explicit_policy_retains_historical_exact_category_scoring(self):
        records, rows = [dict(id='x', truth='SWC-105')], [output('x', ['SWC-106'])]
        report = evaluate_reports(records, rows, LABELS, additional_labels=['SWC-106'])
        self.assertEqual(report['schema'], 'supported-report-evaluation-v1')
        self.assertEqual(report['contract_metrics']['counts'], dict(TP=0, FP=0, FN=1))
        self.assertNotIn('family_metrics', report)
        self.assertEqual(evaluate_reports(records, rows, LABELS, additional_labels=['SWC-106'],
                                          family_policy=None), report)
        with self.assertRaises(ValueError):
            evaluate_reports(records, rows, LABELS)

    def test_policy_rejects_unregistered_truth_and_unregistered_unknown_reports(self):
        for policy in ('unknown-policy', {}, False):
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                evaluate_reports([dict(id='x', truth='SWC-105')], [], LABELS, family_policy=policy)
        with self.assertRaises(ValueError):
            evaluate_reports([dict(id='x', truth='A')], [], {'A': 'Unregistered dataset'}, family_policy=POLICY)
        with self.assertRaises(ValueError):
            evaluate_reports([dict(id='x', truth='SWC-105')], [output('x', ['arbitrary'])],
                             LABELS, family_policy=POLICY)

    def test_supported_projection_preserves_existing_native_identity_and_location(self):
        row = test_report_evaluation.SupportedReportProjectionTests().row()
        row['temperature'] = 1
        for packet in (row['evidence_packet'], row['final_evidence_packet']):
            packet['candidates'][0].update(location=dict(start_line=11), native_subtype='SWC-106')
        projected = project_supported_report(row)
        self.assertEqual(projected['findings'][0]['location'], dict(start_line=11))
        self.assertEqual(projected['findings'][0]['native_subtype'], 'SWC-106')
        self.assertEqual(projected['findings'][0]['id'], 'C1')
        self.assertEqual(projected['findings'][0]['category'], 'A')
        self.assertEqual(projected['temperature'], 1)

    def test_supported_projection_rejects_changed_native_identity_or_location(self):
        for field, original, changed in (
                ('location', dict(start_line=11), dict(start_line=12)),
                ('native_subtype', 'SWC-106', 'SWC-105')):
            row = test_report_evaluation.SupportedReportProjectionTests().row()
            row['evidence_packet']['candidates'][0][field] = original
            row['final_evidence_packet']['candidates'][0][field] = changed
            with self.subTest(field=field), self.assertRaises(ValueError):
                project_supported_report(row)

    def test_explicit_historical_other_union_matches_native_members_only(self):
        labels = {'benchmark_other': 'Storage references and short-address / ABI input-length issues'}
        native = ['SWC-109', 'short_address', 'benchmark_other', 'SWC-110', 'SWC-124']
        records = [dict(id=str(i), truth='benchmark_other') for i in range(len(native))]
        rows = [output(str(i), [category]) for i, category in enumerate(native)]
        before = copy.deepcopy((records, rows, labels))
        result = evaluate_reports(records, rows, labels, family_policy=LEGACY_UNION_POLICY,
                                  additional_labels=['SWC-110'])
        families = result['family_metrics']
        self.assertEqual(families['contract_metrics']['counts'], dict(TP=3, FP=0, FN=2))
        self.assertEqual(families['standard_metrics']['macro_labels'], ['historical_other'])
        self.assertAlmostEqual(families['standard_metrics']['macro_f1'], .75)
        self.assertEqual(families['per_sample'][3]['extra_categories'], ['unmapped:SWC-110'])
        self.assertEqual(families['per_sample'][4]['extra_categories'], ['access_control'])
        self.assertEqual([r['findings'][0]['category'] for r in result['family_projection']], native)
        self.assertFalse(result['native_subtype_metrics']['available'])
        self.assertFalse(result['location_metrics']['available'])
        self.assertEqual((records, rows, labels), before)

    def test_union_policy_cannot_merge_independently_separate_native_truth_classes(self):
        for category in ('short_address', 'SWC-109'):
            with self.subTest(category=category), self.assertRaises(ValueError):
                evaluate_reports([dict(id='x', truth=category)], [],
                    {category: 'Independent native truth'}, family_policy=LEGACY_UNION_POLICY)

    def test_union_policy_has_identical_detection_vocabulary_and_preserves_v1_semantics(self):
        labels = {'SWC-101': 'Arithmetic', 'SWC-104': 'Calls', 'SWC-105': 'Access',
            'SWC-107': 'Reentry', 'SWC-114': 'Ordering', 'SWC-116': 'Time',
            'SWC-120': 'Randomness', 'SWC-128': 'DoS', 'benchmark_other': 'Mixed other',
            'no_target': 'No target'}
        self.assertEqual(taxonomy.expand_native_labels(labels, family_policy=LEGACY_UNION_POLICY),
                         taxonomy.expand_native_labels(labels, family_policy=POLICY))
        metadata = taxonomy.family_policy_metadata(LEGACY_UNION_POLICY)
        self.assertEqual(metadata['category_to_family']['SWC-109'], 'historical_other')
        self.assertEqual(metadata['category_to_family']['short_address'], 'historical_other')
        self.assertEqual(taxonomy.family_policy_metadata(POLICY)['category_to_family']['short_address'],
                         'short_addresses')
        self.assertEqual(taxonomy.SMARTBUGS_FAMILIES['short_addresses'], ('short_address',))
        reports = [output('x', ['SWC-109']), output('y', ['short_address'])]
        records = [dict(id='x', truth='benchmark_other'), dict(id='y', truth='benchmark_other')]
        result = evaluate_reports(records, reports, labels, family_policy=LEGACY_UNION_POLICY)
        self.assertEqual(result['family_metrics']['contract_metrics']['counts'], dict(TP=2, FP=0, FN=0))
        self.assertEqual(len(result['family_metrics']['standard_metrics']['macro_labels']), 9)
        strict = evaluate_reports(records, reports, labels, family_policy=POLICY)
        self.assertEqual(strict['family_metrics']['contract_metrics']['counts'], dict(TP=0, FP=0, FN=2))


if __name__ == '__main__':
    unittest.main()
