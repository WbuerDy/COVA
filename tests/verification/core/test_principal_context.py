"""A prior check must not hide uncited local protection from principal review."""
import copy
import json
import unittest

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.evidence.model.test_evidence_packet import record


class PrincipalContextTests(unittest.TestCase):
    labels = ['SWC-101', 'no_target']

    def accepted_claim(self):
        # The accepted model claim overlooks the guard. The final comparison
        # must see the guard itself rather than only that claim's chosen cites.
        source = ('contract Vault {function f(uint x) public returns(uint) {'
                  'require(x < 100);return x+1;}'
                  'function unrelated(uint y) public {require(y>9);}}')
        packet = prepare_evidence(record(source, [('SWC-101', 'x+1')]), self.labels)['packet']
        value = answer(packet, protection='does_not_block')
        value['checks']['C1']['protection_evidence'] = value['checks']['C1']['evidence']
        checks, _ = grounded.parse_checks(json.dumps(value), packet, self.labels)
        return packet, checks

    def test_selection_contains_uncited_local_guard_and_its_actual_condition(self):
        packet, checks = self.accepted_claim()
        data = grounded.selection_data(packet, checks, self.labels)
        facts = {fact['id']: fact for fact in data['evidence']}
        self.assertIn('G1', facts)
        self.assertEqual(facts['G1'], next(f for f in packet['evidence'] if f['id'] == 'G1'))
        self.assertIn('G1', data['comparison_context']['C1']['potential_protection_ids'])
        self.assertEqual(data['comparison_context']['C1']['reported_operation_ids'], ['O2'])

    def test_comparison_does_not_rewrite_accepted_verdict_or_expand_source_permissions(self):
        packet, checks = self.accepted_claim()
        before = copy.deepcopy((packet, checks))
        data = grounded.selection_data(packet, checks, self.labels)
        self.assertEqual((packet, checks), before)
        self.assertEqual(data['group_checks']['C1']['verdict'], 'supported')
        self.assertEqual(data['group_checks']['C1']['assessment'], checks[0]['assessment'])
        self.assertLessEqual({f['id'] for f in data['evidence']}, set(packet['candidates'][0]['evidence_ids']))
        self.assertNotIn('function unrelated', json.dumps(data))


if __name__ == '__main__':
    unittest.main()
