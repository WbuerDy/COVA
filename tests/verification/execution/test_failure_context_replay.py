"""Independent controls for candidate-owned inherited continuation replay."""
import copy
import unittest

from contract_evidence.verification.execution.evidence_failure_context import failure_contexts
from contract_evidence.verification.core.evidence_grounding import bindings, constraints
from contract_evidence.evidence.model.evidence_groups import select_packet
from contract_evidence.evidence.model.evidence_packet import validate_packet
from tests.compiler.test_compiler_failure_context import SOURCE
from tests.verification.execution.test_failure_entry_scope import compiled
from tests.verification.execution.test_failure_scope_protocol import old_case


QUOTE = 'token.call(bytes4(sha3("transfer(address,uint256)")), to, amount)'


class FailureContextReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packet, _, _ = old_case('c022-1', 73)

    def actual(self):
        packet = copy.deepcopy(self.packet)
        candidate = next(c for c in packet['candidates'] if c['id'] == 'C9')
        return packet, candidate, {f['id']: f for f in packet['evidence']}

    def test_actual_closure_survives_grouping_without_changing_permissions(self):
        packet, candidate, _ = self.actual()
        permissions = copy.deepcopy(candidate['evidence_ids'])
        before = copy.deepcopy(packet)
        result = failure_contexts(packet, candidate)
        self.assertEqual(packet, before)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['evidence_ids'], ['G3', 'G6', 'G7', 'G8', 'O10', 'O2', 'O3', 'O4', 'O9'])
        self.assertEqual(result[0]['closed_gaps'], [dict(kind='call_target', evidence_id='D6', affects='protection')])
        grouped = select_packet(packet, ['C9'])
        validate_packet(grouped)
        self.assertEqual(grouped['candidates'][0]['evidence_ids'], permissions)
        self.assertEqual(failure_contexts(grouped, grouped['candidates'][0]), result)

    def test_missing_candidate_permission_inventory_or_deferred_context_grants_no_exclusion(self):
        for mode in ('D6', 'G8', 'G6', 'O9', 'O3', 'F2', 'inventory', 'deferred'):
            packet, candidate, _ = self.actual()
            if mode == 'inventory':
                candidate['operation_inventory'] = [r for r in candidate['operation_inventory'] if r['function_id'] != 'F7']
            elif mode == 'deferred':
                candidate['deferred_evidence_ids'] = ['O9']
            else:
                candidate['evidence_ids'].remove(mode)
            with self.subTest(mode=mode):
                self.assertEqual(failure_contexts(packet, candidate), [])

    def test_tampered_argument_order_paths_and_placeholder_suffix_withhold_context(self):
        for mode in ('call_argument', 'binding_argument', 'argument_order', 'parameter_identity', 'return_use', 'callee_parameter',
                     'modifier_count', 'repeat_placeholder', 'modifier_suffix', 'caller_suffix',
                     'caller_branch', 'missing_trace_caller', 'conflicting_failure_revert'):
            packet, candidate, facts = self.actual()
            edge = facts['D6']['alternatives'][0]
            if mode == 'call_argument':
                facts['O10']['expression']['arguments'][0] = dict(kind='literal', literal_kind='integer', value=1)
            elif mode == 'binding_argument':
                edge['argument_bindings'][0]['argument'] = dict(kind='literal', literal_kind='integer', value=1)
            elif mode == 'argument_order':
                edge['argument_bindings'].reverse()
            elif mode == 'parameter_identity':
                edge['argument_bindings'][0]['parameter']['id'] = 'V999'
            elif mode == 'return_use':
                edge['return_ids'] = ['G3']
            elif mode == 'callee_parameter':
                facts['O10']['expression']['callee'] = dict(kind='symbol', id='V11', role='parameter')
            elif mode == 'modifier_count':
                facts['F7']['modifier_count'] = 2
            elif mode == 'repeat_placeholder':
                facts['G7']['alternatives'][0]['placeholder_count'] = 2
            elif mode == 'modifier_suffix':
                facts['G7']['alternatives'][0]['segments'][1]['operation_ids'] = ['O9']
            elif mode == 'caller_suffix':
                facts['O9']['order'] = facts['O10']['order'] + 1
            elif mode == 'caller_branch':
                facts['O10']['control_path'][0]['branch'] = 'false_branch'
                facts['D6']['control_path'][0]['branch'] = 'false_branch'
            elif mode == 'missing_trace_caller':
                facts['O2']['failure_context']['callers'] = []
            else:
                facts['O2']['failure_check']['status'] = 'all_failure_paths_revert'
            with self.subTest(mode=mode):
                self.assertEqual(failure_contexts(packet, candidate), [])

    def test_real_source_postchecks_repeated_calls_and_modifier_suffixes_remain_unknown(self):
        changes = {
            'target_postcheck': ('to, amount);', 'to, amount); require(amount == 0);'),
            'caller_postcheck': ('withdraw(token, amount, to);', 'withdraw(token, amount, to); require(amount == 0);'),
            'repeat_call': ('withdraw(token, amount, to);', 'withdraw(token, amount, to); withdraw(token, amount, to);'),
            'modifier_suffix': ('owner) _;', 'owner) _; require(false);'),
            'repeat_placeholder': ('owner) _;', 'owner) { _; _; }'),
        }
        for mode, (old, new) in changes.items():
            source = SOURCE.partition('\n')[2].replace(old, new)
            packet, candidate = compiled(source, (QUOTE,))
            with self.subTest(mode=mode):
                self.assertEqual(failure_contexts(packet, candidate), [])
                self.assertFalse(any(f.get('failure_context') for f in packet['evidence']))
                self.assertTrue(any(f.get('guard_kind') in ('if', 'require', 'modifier_application')
                                    and f['id'] in bindings(packet, candidate)['blocking_protection_scope']
                                    for f in packet['evidence']))

    def test_mixed_report_keeps_other_operation_scope_and_gap_unresolved(self):
        packet, candidate, facts = self.actual()
        facts['R6']['operation_ids'].append('O9')
        bound = bindings(packet, candidate)
        self.assertNotIn('G6', bound['operation_protection_scopes']['O2'])
        self.assertIn('G6', bound['operation_protection_scopes']['O9'])
        self.assertIn('G6', bound['blocking_protection_scope'])
        self.assertNotIn(dict(kind='call_target', evidence_id='D6', affects='protection'),
                         constraints(packet, candidate).get('completed_assessment_gaps', []))


if __name__ == '__main__':
    unittest.main()
