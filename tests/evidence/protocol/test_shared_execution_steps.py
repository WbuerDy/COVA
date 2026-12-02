"""Execution builders use the caller's version policies and observation hooks."""
import importlib
import importlib.util
import unittest
from unittest.mock import patch


class SharedExecutionStepTests(unittest.TestCase):
    def shared(self):
        name = 'contract_evidence.evidence.protocol._execution_steps'
        self.assertIsNotNone(importlib.util.find_spec(name), 'shared execution assembly is not implemented')
        return importlib.import_module(name)

    def test_observations_use_the_supplied_array_policy_for_complete_fields(self):
        shared = self.shared()
        candidate = {'id': 'C1', 'category': 'SWC-101', 'evidence_ids': ['O1', 'G1', 'L1', 'OTHER']}
        packet = {'candidates': [candidate], 'evidence': [
            {'id': 'O1', 'kind': 'operation', 'operation': 'arithmetic'},
            {'id': 'G1', 'kind': 'guard'}, {'id': 'L1', 'kind': 'library_summary'},
            {'id': 'O2', 'kind': 'operation', 'operation': 'arithmetic'}]}
        def policy(ids, *, complete=False):
            return {'ids': sorted(ids), 'complete': complete}
        self.assertEqual(shared.observations(packet, candidate, policy), {
            'arithmetic_operations': {'ids': ['O1'], 'complete': True},
            'operand_checks': {'ids': ['G1'], 'complete': True},
            'library_summaries': {'ids': ['L1'], 'complete': True}})

    def test_versions_keep_independent_array_and_observation_patch_points(self):
        self.shared()
        v5 = importlib.import_module('contract_evidence.evidence.protocol.evidence_steps')
        v4 = importlib.import_module('contract_evidence.evidence.protocol.evidence_steps_v4')
        candidate = {'category': 'SWC-105', 'evidence_ids': ['M1']}
        packet = {'candidates': [candidate], 'evidence': [{'id': 'M1', 'kind': 'guard', 'guard_kind': 'modifier_application'}]}
        self.assertEqual(v5._observations(packet, candidate)['applied_modifiers']['prefixItems'], [{'type': 'string', 'enum': ['M1']}])
        self.assertNotIn('prefixItems', v4._observations(packet, candidate)['applied_modifiers'])
        with patch.object(v4, '_array', side_effect=lambda ids, **kw: {'version': 4}):
            self.assertEqual(v4._observations(packet, candidate)['applied_modifiers'], {'version': 4})
            self.assertIn('prefixItems', v5._observations(packet, candidate)['applied_modifiers'])
        call_packet = {'candidates': [{'category': 'SWC-104'}]}
        with patch.object(v4, '_observations', return_value={}):
            self.assertNotIn('condition_dependency_ids identifies', v4.instruction(call_packet))
        with patch.object(v4, '_observations', return_value={'condition_calls': {}}):
            self.assertIn('condition_dependency_ids identifies', v4.instruction(call_packet))

    def test_reserve_uses_supplied_observations_without_losing_large_inventory(self):
        shared = self.shared()
        packet = {'candidates': [{'category': 'SWC-101'}, {'category': 'SWC-107'}]}
        def observations(packet, candidate):
            return {'required': {'minItems': 5, 'items': {'enum': ['A', 'BB', 'CCC', 'DDDD', 'EEEEE']}}}
        # Largest three encoded IDs cost 8+7+6; the remaining two cost 5+4.
        self.assertEqual(shared.output_reserve(packet, observations), 361)
        self.assertEqual(shared.output_reserve({'candidates': []}, observations), 224)
