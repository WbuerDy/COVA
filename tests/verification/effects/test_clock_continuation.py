"""Clock-dependent termination must retain the possible continuation effect."""
import unittest

from contract_evidence.verification.effects.evidence_loss import clock_effects, policy
from tests.compiler.test_storage_identity import compiled


class ClockContinuationTests(unittest.TestCase):
    def packet(self, body):
        _, packet = compiled('contract C{' + body + '}', [('SWC-116', 'now')])
        return packet

    def payments(self, packet):
        return {f['id'] for f in packet['evidence'] if f.get('operation') == 'external_call'}

    def test_conditional_function_exit_controls_later_payment(self):
        for exit_statement in ('return;', 'throw;', 'revert();'):
            with self.subTest(exit_statement=exit_statement):
                p = self.packet('function f() public {if(now<60){' + exit_statement +
                                '}msg.sender.transfer(1);}')
                self.assertEqual(set(clock_effects(p['evidence'])) & self.payments(p), self.payments(p))
                self.assertTrue(policy(p, p['candidates'][0])['witness_available'])

    def test_clock_require_or_assert_controls_later_payment(self):
        for check in ('require', 'assert'):
            with self.subTest(check=check):
                p = self.packet('function f() public {' + check + '(now>=60);msg.sender.transfer(1);}')
                self.assertEqual(set(clock_effects(p['evidence'])) & self.payments(p), self.payments(p))

    def test_exit_does_not_taint_earlier_payment(self):
        p = self.packet('function f() public {msg.sender.transfer(1);if(now<60){return;}}')
        self.assertFalse(set(clock_effects(p['evidence'])) & self.payments(p))

    def test_sibling_branch_exit_does_not_taint_payment(self):
        p = self.packet('function f(bool b) public {if(b){if(now<60){return;}}else{msg.sender.transfer(1);}}')
        self.assertFalse(set(clock_effects(p['evidence'])) & self.payments(p))

    def test_loop_break_does_not_become_a_function_exit(self):
        p = self.packet('function f() public {while(true){if(now<60){break;}break;}msg.sender.transfer(1);}')
        self.assertFalse(set(clock_effects(p['evidence'])) & self.payments(p))

    def test_unrelated_function_exit_does_not_taint_payment(self):
        p = self.packet('function f() public {if(now<60){return;}}function g() public {msg.sender.transfer(1);}')
        # Include g through a second report; no call edge connects the functions.
        _, p = compiled('contract C{function f() public {if(now<60){return;}}'
                        'function g() public {msg.sender.transfer(1);}}',
                        [('SWC-116', 'now'), ('SWC-104', 'msg.sender.transfer(1)')])
        self.assertFalse(set(clock_effects(p['evidence'])) & self.payments(p))


if __name__ == '__main__':
    unittest.main()
