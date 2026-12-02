import copy
import importlib.util
import json
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.evidence.model.evidence_packet import prepare_evidence


SOURCE = 'contract C { function f(address a) public { a.call(""); } }'
VERSION = {'stdout': '1.0\n', 'stderr': ''}
COMMAND = ['analyzer', '{source}', '--all']
LABELS = {'SWC-104': 'Unchecked return', 'SWC-107': 'Reentrancy', 'no_target': 'None found'}


class CapabilityTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.collection.capabilities'),
                             'Versioned capability profiles must be implemented')
        from contract_evidence.collection import capabilities
        self.api = capabilities

    def profile(self):
        return self.api.build_profile('slither', VERSION, COMMAND, [
            {'category': 'SWC-104', 'status': 'supported', 'basis': [
                {'kind': 'installed_rule', 'reference': 'LOCAL_PATH_CANARY/rule.py', 'sha256': 'a' * 64}]},
            {'category': 'SWC-128', 'status': 'unsupported', 'basis': [
                {'kind': 'explicit_exclusion', 'reference': 'EXCLUSION_CANARY', 'sha256': 'b' * 64}]},
        ])

    def tool_run(self, **changes):
        run = dict(id='s', tool='slither', status='ok', supports=None,
                   scope={'files': ['contract.sol']}, version=copy.deepcopy(VERSION),
                   argv=['analyzer', '/tmp/contract.sol', '--all'], capability_profile=self.profile())
        run.update(changes)
        return run

    def record(self, run, category='SWC-104', reported=False):
        report = dict(id='r', source='slither' if reported else 'mythril', category=category,
                      lines=[1], tool_run_id='s' if reported else 'm')
        return dict(source=SOURCE, evidence=[report], tool_runs=[run,
            dict(id='m', tool='mythril', status='ok', supports=None)])

    def observation(self, run, category='SWC-104', reported=False):
        result = align_candidates(self.record(run, category, reported))
        return result['tool_matrix'][result['candidates'][0]['id']][0]

    def test_partial_profile_does_not_turn_missing_category_into_unsupported(self):
        observed = self.observation(self.tool_run(), 'SWC-107')
        self.assertEqual((observed['support'], observed['observation'], observed['polarity']),
                         ('unknown', 'unknown', 'neutral'))

    def test_known_support_silence_is_neutral_not_refutation(self):
        observed = self.observation(self.tool_run())
        self.assertEqual((observed['support'], observed['observation'], observed['polarity']),
                         ('supported', 'silent', 'neutral'))

    def test_explicit_exclusion_is_not_a_refutation(self):
        observed = self.observation(self.tool_run(), 'SWC-128')
        self.assertEqual((observed['support'], observed['observation'], observed['polarity']),
                         ('unsupported', 'unsupported', 'neutral'))

    def test_version_tool_and_invocation_mismatch_invalidate_profile(self):
        for changes in ({'version': {'stdout': '2.0'}}, {'tool': 'mythril'},
                        {'argv': ['analyzer', '/tmp/x.sol', '--exclude', 'unchecked']},
                        {'argv': ['different-analyzer', '/tmp/x.sol', '--all']}, {'version': None}):
            with self.subTest(changes=changes):
                observed = self.observation(self.tool_run(**changes))
                self.assertEqual(observed['support'], 'unknown')

    def test_failure_preserves_known_capability_and_prior_report(self):
        observed = self.observation(self.tool_run(status='timeout', scope=None), reported=True)
        self.assertEqual((observed['support'], observed['status'], observed['scope'], observed['observation']),
                         ('supported', 'timeout', 'unknown', 'reported'))
        self.assertEqual(observed['record_ids'], ['r'])

    def test_unknown_or_outside_scope_never_becomes_silence_with_confirmed_coverage(self):
        for scope in (None, {'files': ['elsewhere.sol']}):
            observed = self.observation(self.tool_run(scope=scope))
            self.assertEqual(observed['support'], 'supported')
            self.assertEqual(observed['observation'], 'unknown')

    def test_paper_summary_or_missing_rule_is_not_runtime_capability_proof(self):
        for kind, status in [('paper_summary', 'supported'), ('missing_rule', 'unsupported'),
                             ('observed_no_warning', 'unsupported')]:
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                self.api.build_profile('slither', VERSION, COMMAND, [dict(
                    category='SWC-107', status=status,
                    basis=[dict(kind=kind, reference='paper', sha256='a' * 64)])])

    def test_packet_carries_tristate_but_no_profile_paths_or_versions(self):
        record = self.record(self.tool_run())
        before = copy.deepcopy(record)
        prepared = prepare_evidence(record, LABELS)
        self.assertEqual(record, before)
        packet = prepared['packet']
        observed = next(o for o in packet['candidates'][0]['tool_observations'] if o['run_id'] == 'T1')
        self.assertEqual(observed['support'], 'supported')
        text = json.dumps(packet)
        self.assertNotIn('LOCAL_PATH_CANARY', text)
        self.assertNotIn('EXCLUSION_CANARY', text)
        self.assertNotIn('stdout', text)
        self.assertEqual(packet['tool_runs'][0]['capabilities'], [
            {'category': 'SWC-104', 'support': 'supported'}])

    def test_profile_cannot_fall_back_to_legacy_claims_after_mismatch(self):
        observed = self.observation(self.tool_run(version={'stdout': 'changed'}, supports=['SWC-104']))
        self.assertEqual(observed['support'], 'unknown')

    def test_ambiguous_native_projection_does_not_claim_disambiguation_capability(self):
        labels = {'solidifi_unchecked_send': 'Unchecked send',
                  'solidifi_unhandled_exceptions': 'Unhandled exception', 'no_target': 'None'}
        packet = prepare_evidence(self.record(self.tool_run()), labels)['packet']
        self.assertEqual(len(packet['candidates']), 2)
        self.assertTrue(all(c['tool_observations'][0]['support'] == 'unknown'
                            for c in packet['candidates']))

    def test_selecting_one_native_label_does_not_remove_swc104_ambiguity(self):
        labels = {'solidifi_unchecked_send': 'Unchecked send', 'no_target': 'None'}
        packet = prepare_evidence(self.record(self.tool_run()), labels)['packet']
        self.assertEqual(len(packet['candidates']), 1)
        self.assertEqual(packet['candidates'][0]['tool_observations'][0]['support'], 'unknown')

