"""Sequential native balances are conditional facts, never payout verdicts."""
import copy
import json
import unittest

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import constraints
from contract_evidence.verification.effects.evidence_payout import payout_constraints
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.verification.effects.test_modern_payout_context import LABELS, source_packet


FIRST = 'recipient.transfer(this.balance)'
SECOND = 'msg.sender.transfer(this.balance)'


def packet(body, quote=SECOND, declarations='address recipient;', extra='', compiler='0.4.24'):
    source = ('pragma solidity ^0.4.24; contract C {' + declarations +
              'function f(bool choose,uint amount,address target) public payable {' + body + '}' + extra + '}')
    return source_packet(source, quote, compiler)


def payout_rows(value):
    return payout_constraints(value, value['candidates'][0])['payout_context']


class PayoutBalanceFlowTests(unittest.TestCase):
    def test_preceding_full_balance_transfer_binds_exact_native_path_and_conditions(self):
        # Losing the earlier transfer, its success semantics or callback premise
        # would again describe the later balance as the starting balance.
        p = packet('if(choose){' + FIRST + ';' + SECOND + ';}')
        before = copy.deepcopy(p)
        row = payout_rows(p)[0]
        relation = row.get('preceding_native_balance_exit')
        self.assertIsNotNone(relation)
        facts = {f['id']: f for f in p['evidence']}
        previous = facts[relation['prior_operation_id']]
        following = facts[row['operation_id']]
        self.assertEqual(relation['rule'], 'preceding_full_native_balance_transfer')
        self.assertEqual(relation['function_id'], 'F1')
        self.assertEqual(relation['prior_receiver'], dict(kind='symbol', id='V1', role='state'))
        self.assertEqual(relation['prior_amount'], row['amount'])
        self.assertEqual(relation['prior_order'], previous['order'])
        self.assertEqual(relation['operation_order'], following['order'])
        self.assertLess(relation['prior_order'], relation['operation_order'])
        self.assertEqual(relation['control_path'], [dict(guard_id='G1', branch='true_branch')])
        self.assertEqual(relation['prior_failure_behavior'], 'revert_on_failure')
        self.assertEqual(relation['balance_if_prerequisites_hold'], 0)
        self.assertEqual(relation['prerequisites'], {
            'prior_transfer_success': 'required_for_later_operation_to_execute',
            'prior_receiver_differs_from_current_contract': 'not_proven',
            'no_replenishment_during_prior_call_or_before_later_balance_read': 'not_proven',
        })
        self.assertEqual(relation['intervening_balance_effects'], 'none_in_bound_local_operations')
        for key in ('prior_call_relation_id', 'call_relation_id'):
            self.assertEqual(facts[relation[key]]['external_boundary']['operation'], 'transfer')
        self.assertLessEqual(set(relation['evidence_ids']), set(p['candidates'][0]['evidence_ids']))
        self.assertEqual(p, before)
        self.assertFalse(constraints(p, p['candidates'][0])['blocking_proofs'])

    def test_reversed_order_does_not_assign_prior_zero_balance_to_first_caller_payout(self):
        # A receiver-name heuristic or unordered search would fail this pair.
        forward = packet(FIRST + ';' + SECOND + ';')
        reverse = packet(SECOND + ';' + FIRST + ';')
        self.assertIn('preceding_native_balance_exit', payout_rows(forward)[0])
        self.assertNotIn('preceding_native_balance_exit', payout_rows(reverse)[0])
        recipient_last = packet(SECOND + ';' + FIRST + ';', quote=FIRST)
        relation = payout_rows(recipient_last)[0]['preceding_native_balance_exit']
        self.assertEqual(relation['prior_receiver'], dict(kind='builtin', role='message_sender'))

    def test_optional_opposite_branch_loop_and_unknown_intervention_are_not_sequences(self):
        # Source order cannot establish execution through an optional exit,
        # repeated body or an intervening callback/refill/helper.
        bodies = [
            'if(choose){' + FIRST + ';}' + SECOND + ';',
            'if(choose){' + FIRST + ';}else{' + SECOND + ';}',
            'while(choose){' + FIRST + ';' + SECOND + ';}',
            FIRST + ';target.call("");' + SECOND + ';',
            FIRST + ';target.call.value(amount)("");' + SECOND + ';',
            FIRST + ';refill();' + SECOND + ';',
        ]
        for body in bodies:
            with self.subTest(body=body):
                p = packet(body, extra='function refill() internal {recipient.call("");}')
                self.assertNotIn('preceding_native_balance_exit', payout_rows(p)[0])

    def test_scalar_or_foreign_balance_amount_is_not_a_full_current_balance_exit(self):
        # Treating every native transfer as full balance would erase real funds.
        for first, second in ((FIRST.replace('this.balance', 'amount'), SECOND),
                (FIRST, SECOND.replace('this.balance', 'amount')),
                (FIRST.replace('this.balance', 'target.balance'), SECOND)):
            with self.subTest(first=first, second=second):
                p = packet(first + ';' + second + ';', quote=second)
                self.assertNotIn('preceding_native_balance_exit', payout_rows(p)[0])

    def test_user_defined_transfer_send_and_missing_native_binding_are_not_native_transfer_proofs(self):
        # A method named transfer and send's false-return continuation do not
        # imply successful depletion before the reported payout.
        source = ('pragma solidity ^0.4.24; contract Token {function transfer(uint) public {}}'
                  'contract C {Token recipient;function f() public payable {' + FIRST + ';' + SECOND + ';}}')
        p = source_packet(source, SECOND, '0.4.24')
        self.assertNotIn('preceding_native_balance_exit', payout_rows(p)[0])
        p = packet(FIRST.replace('.transfer(', '.send(') + ';' + SECOND + ';')
        self.assertNotIn('preceding_native_balance_exit', payout_rows(p)[0])
        for mutation in ('dynamic', 'lexical', 'conflicting_boundary'):
            p = packet(FIRST + ';' + SECOND + ';')
            boundary = next(f for f in p['evidence'] if f['kind'] == 'call_relation')
            if mutation == 'dynamic':
                boundary['resolution'] = 'dynamic'
            elif mutation == 'lexical':
                boundary['binding_basis'] = 'lexical'
            else:
                boundary['external_boundary']['failure_reporting'] = 'success_flag'
            with self.subTest(mutation=mutation):
                self.assertNotIn('preceding_native_balance_exit', payout_rows(p)[0])

    def test_relation_cannot_borrow_unowned_operations_boundaries_guards_or_inventory(self):
        # Complete packet evidence owned by another candidate is unavailable.
        base = packet('if(choose){' + FIRST + ';' + SECOND + ';}')
        for kind in ('operation', 'call_relation', 'guard', 'function', 'inventory'):
            p = copy.deepcopy(base)
            if kind == 'inventory':
                p['candidates'][0].pop('operation_inventory')
            else:
                removed = next(f['id'] for f in p['evidence'] if f['kind'] == kind)
                p['candidates'][0]['evidence_ids'].remove(removed)
            with self.subTest(kind=kind):
                self.assertNotIn('preceding_native_balance_exit', payout_rows(p)[0])

    def test_compiler_address_casts_keep_the_same_contract_balance_relation(self):
        # Compiler-indexed address casts are pure expression operations; they
        # must not be mistaken for an intervening unknown external call.
        source = ('pragma solidity ^0.8.20; contract C {address payable recipient;'
                  'function f() public payable {recipient.transfer(address(this).balance);'
                  'payable(msg.sender).transfer(address(this).balance);}}')
        p = source_packet(source, 'payable(msg.sender).transfer(address(this).balance)', '0.8.28')
        relation = payout_rows(p)[0].get('preceding_native_balance_exit')
        self.assertIsNotNone(relation)
        self.assertEqual(relation['balance_if_prerequisites_hold'], 0)

    def test_selection_retains_relation_without_changing_the_accepted_check(self):
        # The new typed relation must reach principal comparison while the
        # original accepted verdict and citation contract stay untouched.
        p = packet(FIRST + ';' + SECOND + ';')
        checks, _ = grounded.parse_checks(json.dumps(answer(p)), p, LABELS)
        before = copy.deepcopy(checks)
        data = grounded.selection_data(p, checks, LABELS)
        relation = data['payout_context']['C1'][0].get('preceding_native_balance_exit')
        self.assertIsNotNone(relation)
        self.assertLessEqual(set(relation['evidence_ids']), {f['id'] for f in data['evidence']})
        self.assertEqual(checks, before)
        self.assertEqual(data['group_checks']['C1']['verdict'], 'supported')


if __name__ == '__main__':
    unittest.main()
