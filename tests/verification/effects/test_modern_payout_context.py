"""Modern Ether exits retain exact operands without certifying authority."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import tempfile
import unittest

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import constraints, validate_assessment
from contract_evidence.verification.effects.evidence_payout import payout_constraints
from scripts.analysis.prepare_compiler_ast import prepare_record
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.evidence.model.test_evidence_packet import record


ROOT = PROJECT_ROOT
LABELS = {'SWC-105': 'Unauthorized withdrawal', 'no_target': 'No retained target'}
SENDER = {'kind': 'builtin', 'role': 'message_sender'}
CALL_VALUE = {'kind': 'builtin', 'role': 'message_value'}
RECIPIENT = {'kind': 'symbol', 'id': 'V1', 'role': 'parameter'}
AMOUNT = {'kind': 'symbol', 'id': 'V2', 'role': 'parameter'}
# Unchanged source from the historical 27B checked_negative control. The local
# report below asks SWC-105 solely to exercise payout context for this exit.
CHECKED_NEGATIVE = '''pragma solidity ^0.8.20;
contract Caller {
    function pay(address payable to) external payable {
        (bool ok,) = to.call{value: msg.value}("");
        require(ok, "call failed");
    }
}
'''


def source_packet(source, quote, compiler=None):
    item = record(source, [('SWC-105', quote)])
    if compiler:
        binary = ROOT / '.local-runtime/solcx' / ('solc-v' + compiler)
        if not binary.is_file():
            raise unittest.SkipTest('Local solc ' + compiler + ' required')
        with tempfile.TemporaryDirectory() as directory:
            item = prepare_record(item, binary.parent, Path(directory) / 'ast', compiler=binary)
        if item['compiler_ast']['status'] != 'ok':
            raise AssertionError(item['compiler_ast'])
    return grounded.prepare_evidence(item, LABELS)['packet']


def modern_call(receiver=RECIPIENT, amount=AMOUNT):
    return dict(kind='call', callee=dict(kind='call_options',
        callee=dict(kind='member', base=copy.deepcopy(receiver), role='call'),
        options=[dict(role='call_value', operand=copy.deepcopy(amount))]),
        arguments=[dict(kind='literal', literal_kind='string_literal')])


def typed_packet(expression):
    # This typed fact boundary allows malformed/ambiguous options that a real
    # compiler refuses, without mocking either projection or payout reasoning.
    return dict(candidates=[dict(id='C1', category='SWC-105', evidence_ids=['D1', 'F1', 'O1', 'R1'])],
        evidence=[dict(id='F1', kind='function', visibility='public'),
            dict(id='D1', kind='call_relation', function_id='F1', order=0,
                 resolution='external_boundary', external_boundary=dict(operation='call',
                    receiver_basis='address_declaration', execution_context='callee_context')),
            dict(id='O1', kind='operation', operation='external_call', function_id='F1',
                 order=0, control_path=[], expression=expression),
            dict(id='R1', kind='report', operation_ids=['O1'])])


class ModernPayoutContextTests(unittest.TestCase):
    def test_modern_call_binds_receiver_and_value_independent_of_option_order(self):
        # Dropping call_options or accidentally using gas as the amount breaks
        # the consumer-visible exit operands.
        for gas_first in (False, True):
            with self.subTest(gas_first=gas_first):
                call = modern_call()
                gas = dict(role='call_gas', operand=dict(kind='literal', literal_kind='integer', value=9000))
                call['callee']['options'].insert(0 if gas_first else 1, gas)
                p = typed_packet(call)
                before = copy.deepcopy(p)
                actual = payout_constraints(p, p['candidates'][0])
                self.assertEqual(actual, dict(payout_context=[dict(operation_id='O1', function_id='F1',
                    receiver=RECIPIENT, amount=AMOUNT, current_call_value_refund=False)],
                    protection_obligations=[]))
                self.assertEqual(p, before)

    def test_refund_flag_requires_exact_sender_and_current_call_value(self):
        # Widening the flag to any sender payout or any msg.value transfer would
        # misdescribe the recipient-funded checked_negative control.
        for receiver, amount, expected in ((SENDER, CALL_VALUE, True),
                (RECIPIENT, CALL_VALUE, False), (SENDER, AMOUNT, False)):
            with self.subTest(receiver=receiver, amount=amount):
                p = typed_packet(modern_call(receiver, amount))
                rows = payout_constraints(p, p['candidates'][0])['payout_context']
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]['receiver'], receiver)
                self.assertEqual(rows[0]['amount'], amount)
                self.assertEqual(rows[0]['current_call_value_refund'], expected)

    def test_non_native_or_unbound_options_do_not_create_payout_context(self):
        # Accepting any call-options wrapper, choosing the first duplicate, or
        # treating an unknown amount as bound would fabricate an Ether exit.
        mutations = {
            'delegatecall': lambda c: c['callee']['callee'].update(role='delegatecall'),
            'staticcall': lambda c: c['callee']['callee'].update(role='staticcall'),
            'token_method': lambda c: c['callee'].update(callee=dict(kind='member', base=RECIPIENT, member_id='X1')),
            'wrong_callee_kind': lambda c: c['callee'].update(callee=dict(kind='builtin', role='call', base=RECIPIENT)),
            'missing_value': lambda c: c['callee'].update(options=[]),
            'duplicate_value': lambda c: c['callee']['options'].append(dict(role='call_value', operand=CALL_VALUE)),
            'unknown_amount': lambda c: c['callee']['options'][0].update(operand=dict(kind='unknown_expression')),
            'nested_unknown_amount': lambda c: c['callee']['options'][0].update(operand=dict(kind='binary', operator='+',
                operands=[AMOUNT, dict(kind='unknown_expression')])),
            'missing_amount': lambda c: c['callee']['options'][0].pop('operand'),
            'unknown_receiver': lambda c: c['callee']['callee'].update(base=dict(kind='unknown_expression')),
            'missing_receiver': lambda c: c['callee']['callee'].pop('base'),
        }
        for name, mutate in mutations.items():
            with self.subTest(mutation=name):
                call = modern_call()
                mutate(call)
                p = typed_packet(call)
                self.assertEqual(payout_constraints(p, p['candidates'][0]),
                                 dict(payout_context=[], protection_obligations=[]))

    def test_missing_or_conflicting_native_boundary_keeps_modern_call_unbound(self):
        # A spelling-only lexical .call on an unknown object cannot establish
        # that the actual target is the native address call operation.
        for mutation in ('missing', 'dynamic', 'delegatecall', 'foreign_function', 'other_call'):
            with self.subTest(mutation=mutation):
                p = typed_packet(modern_call())
                boundary = next(f for f in p['evidence'] if f['id'] == 'D1')
                if mutation == 'missing':
                    p['evidence'].remove(boundary)
                elif mutation == 'dynamic':
                    boundary['resolution'] = 'dynamic'
                elif mutation == 'delegatecall':
                    boundary['external_boundary']['operation'] = 'delegatecall'
                elif mutation == 'foreign_function':
                    boundary['function_id'] = 'F2'
                else:
                    boundary['order'] = 1
                self.assertFalse(payout_constraints(p, p['candidates'][0])['payout_context'])

    def test_contract_method_named_call_is_not_a_native_payout_but_address_cast_is(self):
        # Lexical member spelling is shared by Token.call and address.call;
        # only the latter has a native boundary. A cast keeps its actual target.
        for compiler in (None, '0.8.28', '0.8.33'):
            for cast in (False, True):
                with self.subTest(compiler=compiler, address_cast=cast):
                    quote = ('address(token)' if cast else 'token') + '.call{value:amount}("")'
                    source = ('pragma solidity ^0.8.20; interface Token {'
                              'function call(bytes calldata) external payable returns(bool);}'
                              'contract C {function f(Token token,uint amount) public payable {' + quote + ';}}')
                    p = source_packet(source, quote, compiler)
                    rows = payout_constraints(p, p['candidates'][0])['payout_context']
                    self.assertEqual(len(rows), int(cast))
                    if cast:
                        receiver = rows[0]['receiver']
                        self.assertEqual(receiver['kind'], 'type_conversion' if compiler else 'call')
                        self.assertEqual(receiver['callee'], dict(kind='builtin', role='address'))
                        self.assertEqual(receiver['arguments'][0]['kind'], 'symbol')
                        self.assertEqual(rows[0]['amount']['kind'], 'symbol')
                        self.assertNotEqual(receiver['arguments'][0]['id'], rows[0]['amount']['id'])
                        self.assertFalse(rows[0]['current_call_value_refund'])

    def test_sender_refund_context_does_not_create_a_blocking_proof(self):
        # A true descriptive refund flag must not become an entitlement proof.
        quote = 'msg.sender.call{value:msg.value}("")'
        source = 'pragma solidity ^0.8.20; contract C {function f() public payable {' + quote + ';}}'
        for compiler in (None, '0.8.28', '0.8.33'):
            with self.subTest(compiler=compiler):
                p = source_packet(source, quote, compiler)
                rules = constraints(p, p['candidates'][0])
                self.assertTrue(rules['payout_context'][0]['current_call_value_refund'])
                self.assertEqual(rules['payout_context'][0]['receiver'], SENDER)
                self.assertEqual(rules['payout_context'][0]['amount'], CALL_VALUE)
                self.assertFalse(rules['blocking_proofs'])

    def test_checked_negative_preserves_current_value_and_supplied_recipient(self):
        # Missing AST FunctionCallOptions support or a payout receiver rewrite
        # loses the concrete funding/recipient distinction in this real control.
        for compiler in (None, '0.8.28', '0.8.33'):
            with self.subTest(compiler=compiler):
                p = source_packet(CHECKED_NEGATIVE, 'to.call{value: msg.value}("")', compiler)
                rules = constraints(p, p['candidates'][0])
                rows = rules.get('payout_context', [])
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]['amount'], CALL_VALUE)
                self.assertEqual(rows[0]['receiver']['kind'], 'symbol')
                self.assertEqual(rows[0]['receiver']['role'], 'parameter' if compiler else 'unknown_symbol')
                self.assertFalse(rows[0]['current_call_value_refund'])
                self.assertFalse(rules['blocking_proofs'])
                self.assertFalse([o for o in rules.get('protection_obligations', [])
                                  if o['rule'] == 'payout_authority_guard'])

    def test_actual_caller_guard_cannot_be_replaced_by_call_success_check(self):
        # Recognizing modern exits must also make their caller restriction an
        # assessment obligation, while require(ok) supplies no authority.
        quote = 'recipient.call{value: amount}("")'
        source = ('pragma solidity ^0.8.20; contract C {address owner; '
                  'function f(address payable recipient,uint amount) public payable {'
                  'require(msg.sender==recipient);(bool ok,)=' + quote + ';require(ok);}}')
        for compiler in (None, '0.8.28', '0.8.33'):
            with self.subTest(compiler=compiler):
                p = source_packet(source, quote, compiler)
                c = p['candidates'][0]
                rules = constraints(p, c)
                obligations = [o for o in rules.get('protection_obligations', [])
                               if o['rule'] == 'payout_authority_guard']
                self.assertEqual(len(obligations), 1)
                caller = next(f for f in p['evidence'] if f['id'] == obligations[0]['guard_id'])
                self.assertEqual(caller['condition']['operands'][1], rules['payout_context'][0]['receiver'])
                failure = next(f for f in p['evidence'] if f['kind'] == 'guard' and f['id'] != caller['id'])
                value = answer(p, protection='does_not_block')['checks']['C1']
                value['protection_evidence'] = [failure['id']]
                with self.assertRaises(ValueError):
                    validate_assessment(p, c, value)
                value['protection_evidence'] = [caller['id']]
                validate_assessment(p, c, value)
                self.assertFalse(rules['blocking_proofs'])

    def test_unguarded_and_false_branch_modern_exits_remain_supported(self):
        # A discovered payout or enclosing caller comparison is not a blocker;
        # in particular its false branch remains a representable unsafe path.
        quote = 'recipient.call{value: amount}("")'
        for body, obligation_count in ((quote + ';', 0),
                ('if(msg.sender==recipient){}else{' + quote + ';}', 1)):
            with self.subTest(body=body):
                source = ('pragma solidity ^0.8.20; contract C {'
                          'function f(address payable recipient,uint amount) public payable {' + body + '}}')
                p = source_packet(source, quote, '0.8.28')
                rules = constraints(p, p['candidates'][0])
                self.assertEqual(len(rules.get('payout_context', [])), 1)
                self.assertFalse(rules['blocking_proofs'])
                obligations = [o for o in rules.get('protection_obligations', [])
                               if o['rule'] == 'payout_authority_guard']
                self.assertEqual(len(obligations), obligation_count)
                value = answer(p, protection='does_not_block' if obligations else 'not_applicable')
                if obligations:
                    value['checks']['C1']['protection_evidence'] = [obligations[0]['guard_id']]
                self.assertEqual(grounded.parse_checks(json.dumps(value), p, LABELS)[0][0]['verdict'], 'supported')


if __name__ == '__main__':
    unittest.main()
