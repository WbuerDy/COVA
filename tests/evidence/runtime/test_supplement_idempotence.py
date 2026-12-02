"""No-addition acquisition must not mutate evidence or unrelated candidates."""
import copy
import unittest

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from tests.evidence.runtime.test_evidence_supplement_providers import state_record


class GroundedSupplementIdempotenceTests(unittest.TestCase):
    def setUp(self):
        self.record = state_record()
        self.labels = {'SWC-107': 'Reentry', 'no_target': 'None'}
        initial = grounded.prepare_evidence(self.record, self.labels)
        candidate = initial['packet']['candidates'][0]
        self.request = dict(candidate_id=candidate['id'], **next(
            gap for gap in grounded.gap_options(initial['packet'], candidate)
            if gap['kind'] == 'state_binding'))
        expanded = grounded.supplement_evidence(
            self.record, self.labels, initial['packet'], initial['audit']['id_maps'],
            [self.request])
        self.assertEqual(expanded['outcomes'][0]['status'], 'added')
        self.packet = expanded['packet']
        self.identity = expanded['identity']
        # Ordering is representation, and legal packets need not sort these refs.
        for candidate in self.packet['candidates']:
            candidate['evidence_ids'].reverse()

    def test_repeated_no_addition_preserves_exact_packet_and_input(self):
        before = copy.deepcopy(self.packet)
        identity_before = copy.deepcopy(self.identity)
        result = grounded.supplement_evidence(
            self.record, self.labels, self.packet, self.identity, [self.request])
        self.assertEqual(result['outcomes'][0]['status'], 'no_new_facts')
        self.assertEqual(result['outcomes'][0]['added_evidence_ids'], [])
        self.assertEqual(result['packet'], before)
        self.assertEqual(self.packet, before)
        self.assertEqual(self.identity, identity_before)

    def test_empty_acquisition_preserves_unrelated_candidates(self):
        before = copy.deepcopy(self.packet)
        result = grounded.supplement_evidence(
            self.record, self.labels, self.packet, self.identity, [])
        self.assertEqual(result['outcomes'], [])
        self.assertEqual(result['packet'], before)

    def test_preserving_order_does_not_accept_changed_source_fact(self):
        modified = copy.deepcopy(self.packet)
        operation = next(fact for fact in modified['evidence']
                         if fact['kind'] == 'operation' and fact['id'] == 'O1')
        operation['order'] += 1
        with self.assertRaisesRegex(ValueError, 'source differs'):
            grounded.supplement_evidence(
                self.record, self.labels, modified, self.identity, [self.request])


if __name__ == '__main__':
    unittest.main()
