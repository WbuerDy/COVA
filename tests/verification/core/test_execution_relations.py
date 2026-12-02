import copy
import unittest
from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from contract_evidence.evidence.model.evidence_groups import select_packet
from scripts.analysis.validate_evidence_controls import controls, LABELS
from tests.source.test_condition_calls import prepare


class ExecutionRelationTests(unittest.TestCase):
    def test_write_order_index_targets_interactions_not_every_arithmetic_or_write_report(self):
        from tests.evidence.model.test_evidence_packet import record
        source = 'contract C {uint n;function f() public {n=1;n=2;n=n-1;}}'
        packet = prepare_evidence(record(source, [('SWC-101', 'n=n-1')]), LABELS)['packet']
        writes = [f for f in packet['evidence'] if f.get('operation') == 'state_write']
        self.assertTrue(writes)
        self.assertTrue(all(f.get('operation_relations') == [] for f in writes))

    def test_state_write_order_is_explicit_without_claiming_execution_or_safety(self):
        packet = prepare_evidence(controls()[0][3], LABELS)['packet']
        write = next(f for f in packet['evidence'] if f['id'] == 'O6')
        self.assertEqual(write.get('operation_relations'), [dict(
            operation_id='O5', source_order='after', scope_relation='same_function')])
        for relation in (dict(operation_id='O2', source_order='after', scope_relation='same_function'),
                         dict(operation_id='O5', source_order='before', scope_relation='same_function')):
            bad = copy.deepcopy(packet)
            next(f for f in bad['evidence'] if f['id'] == 'O6')['operation_relations'] = [relation]
            with self.assertRaises(ValueError): validate_packet(bad)

    def test_modifier_segments_name_operations_within_their_own_function_and_range(self):
        packet = prepare_evidence(controls()[0][3], LABELS)['packet']
        application = next(f for f in packet['evidence'] if f.get('guard_kind') == 'modifier_application')
        segments = application['alternatives'][0]['segments']
        self.assertEqual([s.get('operation_ids') for s in segments], [['O1', 'O2'], ['O3']])
        for wrong in ('O3', 'O5', 'G1'):
            bad = copy.deepcopy(packet)
            next(f for f in bad['evidence'] if f['id'] == application['id'])['alternatives'][0]['segments'][0]['operation_ids'] = [wrong]
            with self.assertRaises(ValueError): validate_packet(bad)

    def test_ordinary_call_return_links_preserve_callee_identity_and_citation_scope(self):
        _, data = prepare('require(valid(ok));', 'function valid(bool x) internal returns(bool){return true;}')
        packet = data['packet']
        call = next(f for f in packet['evidence'] if f['id'] == 'D2')
        self.assertEqual(call['alternatives'][0].get('return_ids'), ['G2'])
        packet['candidates'][0]['evidence_ids'].remove('G2')
        subset = select_packet(packet, ['C1'])
        self.assertIn('G2', {f['id'] for f in subset['evidence']})
        self.assertNotIn('G2', subset['candidates'][0]['evidence_ids'])
        for wrong in (['G1'], ['O2'], ['G2', 'G2']):
            bad = copy.deepcopy(packet)
            next(f for f in bad['evidence'] if f['id'] == 'D2')['alternatives'][0]['return_ids'] = wrong
            with self.assertRaises(ValueError): validate_packet(bad)
