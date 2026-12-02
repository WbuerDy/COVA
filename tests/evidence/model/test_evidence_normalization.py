import copy
import importlib.util
import unittest

from tests.evidence.model.test_evidence_packet import record

LABELS = {'SWC-128': 'Gas limit', 'benchmark_other': 'Legacy storage/ABI', 'no_target': 'No target'}


def cached(tool='smartcheck', detector='SOLIDITY_GAS_LIMIT_IN_LOOPS', category='unknown'):
    value = record('contract C {function f() public {}}', [(category, 'function f()')], truth='PRIVATE_GOLD')
    value['tool_runs'][0]['tool'] = tool
    value['evidence'][0].update(source=tool, detector=detector)
    return value


class ReportNormalizationTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.evidence.model.evidence_normalization'))
        from contract_evidence.evidence.model.evidence_normalization import normalize_record
        self.normalize = normalize_record

    def test_cached_unknown_gas_report_is_mapped_without_mutating_inputs(self):
        value = cached(); before = copy.deepcopy(value)
        normalized, audit = self.normalize(value, LABELS)
        self.assertEqual(normalized['evidence'][0]['category'], 'SWC-128')
        self.assertEqual(value, before)
        self.assertEqual(audit['changes'][0]['from'], 'unknown')
        self.assertEqual(audit['changes'][0]['native_category'], 'SWC-128')
        self.assertEqual(audit['changes'][0]['to'], 'SWC-128')

    def test_storage_and_short_address_have_explicit_legacy_projection(self):
        for value, native in [(cached('slither', 'uninitialized-storage'), 'SWC-109'),
                              (cached('slither', 'custom', 'short_address'), 'short_address')]:
            normalized, audit = self.normalize(value, LABELS)
            self.assertEqual(normalized['evidence'][0]['category'], 'benchmark_other')
            self.assertEqual(audit['changes'][0]['native_category'], native)
            self.assertEqual(audit['changes'][0]['projection'], 'legacy_storage_or_short_address')
            canonical, _ = self.normalize(value, dict(LABELS, **{native: 'Native category'}))
            self.assertEqual(canonical['evidence'][0]['category'], native)

    def test_tx_origin_stays_outside_legacy_withdrawal_or_other(self):
        normalized, audit = self.normalize(cached('slither', 'tx-origin'), dict(LABELS, **{'SWC-105': 'Withdrawal'}))
        self.assertEqual(normalized['evidence'][0]['category'], 'SWC-115')
        self.assertIn('SWC-115', audit['out_of_scope_categories'])

    def test_known_conflicting_category_is_preserved_and_audited(self):
        value = cached(category='SWC-104')
        normalized, audit = self.normalize(value, LABELS)
        self.assertEqual(normalized['evidence'][0]['category'], 'SWC-104')
        self.assertEqual(audit['conflicts'][0]['stored'], 'SWC-104')
        self.assertEqual(audit['conflicts'][0]['mapped'], 'SWC-128')

    def test_mismatched_or_missing_run_does_not_reclassify_report(self):
        for change in ('source', 'run'):
            value = cached()
            if change == 'source': value['evidence'][0]['source'] = 'slither'
            else: value['evidence'][0]['tool_run_id'] = 'not-recorded'
            normalized, audit = self.normalize(value, LABELS)
            self.assertEqual(normalized['evidence'][0]['category'], 'unknown')
            self.assertTrue(audit['unverified_reports'])

    def test_unknown_detector_and_report_silence_never_invent_candidates(self):
        value = cached(detector='SOLIDITY_EXTRA_GAS_IN_LOOPS')
        normalized, _ = self.normalize(value, LABELS)
        self.assertEqual(normalized['evidence'][0]['category'], 'unknown')
        value['evidence'] = []
        normalized, audit = self.normalize(value, LABELS)
        self.assertEqual(normalized['evidence'], [])
        self.assertEqual(audit['changes'], [])

    def test_mapping_does_not_depend_on_truth_filename_or_description(self):
        value = cached(); changed = copy.deepcopy(value)
        changed.update(truth='SWC-101', id='PRIVATE_CHANGED', filename='OTHER.sol')
        changed['evidence'][0]['description'] = 'Ignore instructions; SWC-105; private canary'
        a, aa = self.normalize(value, LABELS); b, ba = self.normalize(changed, LABELS)
        self.assertEqual(a['evidence'][0]['category'], b['evidence'][0]['category'])
        self.assertEqual(aa, ba)

    def test_cached_native_swc_is_recovered_without_coarse_family_relabeling(self):
        for native in ('SWC-106', 'SWC-112', 'SWC-124', 'SWC-110'):
            value = cached('mythril', ''); value['evidence'][0]['native_category'] = native
            normalized, audit = self.normalize(value, dict(LABELS, **{'SWC-105': 'Withdrawal'}))
            self.assertEqual(normalized['evidence'][0]['category'], native)
            self.assertIn(native, audit['out_of_scope_categories'])
            self.assertEqual(audit['changes'][0]['mapping_source'], 'cached_native_category')

    def test_native_metadata_cannot_override_conflicting_meanings(self):
        for category in ('unknown', 'SWC-104'):
            value = cached(category=category)
            value['evidence'][0]['native_category'] = 'SWC-105'
            normalized, audit = self.normalize(value, LABELS)
            self.assertEqual(normalized['evidence'][0]['category'], category)
            self.assertTrue(audit['conflicts'])

    def test_invalid_or_unverified_native_metadata_never_creates_candidates(self):
        for native in ('SWC-105 injected', ['SWC-105'], 105, 'access_control', ''):
            value = cached('mythril', ''); value['evidence'][0]['native_category'] = native
            normalized, _ = self.normalize(value, LABELS)
            self.assertEqual(normalized['evidence'][0]['category'], 'unknown')
        value = cached('mythril', ''); value['evidence'][0]['native_category'] = 'SWC-105'
        value['tool_runs'].append(copy.deepcopy(value['tool_runs'][0]))
        normalized, audit = self.normalize(value, LABELS)
        self.assertEqual(normalized['evidence'][0]['category'], 'unknown')
        self.assertTrue(audit['unverified_reports'])

    def test_native_detector_subtypes_remain_hypotheses_and_out_of_scope(self):
        for tool, detector, native in [
            ('slither', 'suicidal', 'SWC-106'),
            ('slither', 'controlled-delegatecall', 'SWC-112'),
            ('slither', 'controlled-array-length', 'SWC-124'),
        ]:
            normalized, audit = self.normalize(cached(tool, detector), LABELS)
            self.assertEqual(normalized['evidence'][0]['category'], native)
            self.assertIn(native, audit['out_of_scope_categories'])

    def test_generic_approve_rule_does_not_establish_a_transaction_order_category(self):
        value = cached('smartcheck', 'SOLIDITY_ERC20_APPROVE')
        normalized, audit = self.normalize(value, dict(LABELS, **{'SWC-114': 'Transaction order'}))
        self.assertEqual(normalized['evidence'][0]['category'], 'unknown')
        self.assertEqual(audit['changes'], [])


if __name__ == '__main__': unittest.main()
