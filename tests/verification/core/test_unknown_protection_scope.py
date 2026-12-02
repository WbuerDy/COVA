"""An unlocated report cannot prove that all supplied protection is unrelated."""
import json
import unittest

from contract_evidence.evidence.protocol import evidence_grounded as g
from contract_evidence.verification.core.evidence_grounding import bindings
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.verification.effects.test_loss_witness import clock_packet
import tests.verification.effects.test_loss_witness as loss_fixture
from tests.compiler.test_storage_identity import LABELS


class UnknownProtectionScopeTests(unittest.TestCase):
    def test_unlocated_clock_claim_can_explain_an_ineffective_value_guard(self):
        _, packet = clock_packet('function play() public payable{require(msg.value==1 ether);'
                                 'if(now%15==0){msg.sender.transfer(this.balance);}}')
        candidate = packet['candidates'][0]
        self.assertEqual(bindings(packet, candidate)['reported_operations'], [])
        guard = next(f['id'] for f in packet['evidence'] if f.get('guard_kind') == 'require')
        value = answer(packet)
        review = value['checks'][candidate['id']]
        review['loss_claim'] = loss_fixture.LossWitnessTests().claim(packet)
        review['protection_evidence'] = [guard]
        checks, _ = g.parse_checks(json.dumps(value), packet, LABELS)
        self.assertEqual(checks[0]['verdict'], 'supported')


if __name__ == '__main__':
    unittest.main()
