"""The compiler's magic block object distinguishes native blockhash from methods."""
import copy
import unittest

from contract_evidence.compiler.compiler_builtins import hash_builtin_role
from tests.compiler.test_builtin_expression_projection import compiler_packet, reported_call


class LegacyBlockhashProjectionTests(unittest.TestCase):
    def test_native_member_hash_retains_builtin_identity_in_modern_and_legacy_ast(self):
        for legacy in (False, True):
            packet = compiler_packet('contract C{function f(address a)public{'
                'a.call(block.blockhash(block.number-1));}}', legacy=legacy)
            hashed = reported_call(packet)['expression']['arguments'][0]
            self.assertEqual(hashed['callee'], {'kind': 'builtin', 'role': 'blockhash'})
            self.assertFalse(any(f.get('kind') == 'call_relation'
                                 and f.get('resolution') == 'unresolved'
                                 for f in packet['evidence']))

    def test_contract_variable_named_block_does_not_turn_its_method_into_native_hash(self):
        body = ('contract B{function blockhash(uint n)public view returns(bytes32){return bytes32(n);}}'
                'contract C{function f(address a,B block)public{a.call(block.blockhash(1));}}')
        for legacy in (False, True):
            for fragment in (False, True):
                packet = compiler_packet(body, legacy=legacy, call_fragment=fragment)
                hashed = reported_call(packet)['expression']['arguments'][0]
                self.assertEqual(hashed['callee']['kind'], 'member')

    def test_incomplete_or_conflicting_builtin_types_are_not_promoted(self):
        callee = dict(name='MemberAccess', attributes=dict(member_name='blockhash',
            referencedDeclaration=None, type='function (uint256) view returns (bytes32)'),
            children=[dict(name='Identifier', attributes=dict(value='block', type='block',
                                                              referencedDeclaration=2500))])
        self.assertEqual(hash_builtin_role(callee), 'blockhash')
        for field in ('base_type', 'signature', 'member_reference'):
            changed = copy.deepcopy(callee)
            if field == 'base_type':
                changed['children'][0]['attributes'].pop('type')
            elif field == 'signature':
                changed['attributes'].pop('type')
            else:
                changed['attributes']['referencedDeclaration'] = 15
            self.assertIsNone(hash_builtin_role(changed))
        self.assertIsNone(hash_builtin_role(callee, {'name': 'FunctionDefinition'}))


if __name__ == '__main__':
    unittest.main()
