import unittest

from tests.collection.test_no_effect_declaration_review import compiled
from contract_evidence.collection.redundant_guard_recall import collect, probe


def sample(outer='require(x >= y, "balance");', inner='require(b <= a, message);',
           follow='return x.minus(y, "balance");', prefix='', wrapper=''):
    src = ('pragma solidity 0.8.12;\nlibrary Ops {\n' + wrapper +
           ' function minus(uint a, uint b, string memory message) internal pure returns(uint) {\n'
           '  ' + prefix + inner + '\n return a - b;\n }\n}\n'
           'contract Ledger {\n using Ops for uint;\n'
           ' function charge(uint x,uint y) public pure returns(uint) {\n  ' + outer + '\n  ' + follow + '\n }\n}\n')
    return compiled(src)


class RepeatedGuardTests(unittest.TestCase):
    def test_internal_library_guard_with_same_operands_and_revert_bytes(self):
        raw = sample()
        w, = collect(raw, ['SWC-135'])
        self.assertIn('require(x >= y', w['quote'])
        self.assertEqual(w['first_failure'], w['repeated_failure'])
        self.assertEqual(w['first_failure']['string_hex'], 'balance'.encode().hex())
        self.assertIn('require(b <= a', w['repeated_guard']['quote'])
        self.assertEqual(w['compilation_id'], raw['compiler_ast']['integrity_sha256'])

    def test_different_revert_bytes_or_assert_semantics_are_only_observations(self):
        for raw in (sample(outer='require(x >= y, "other");'), sample(outer='require(x >= y);'),
                    sample(outer='assert(x >= y);')):
            self.assertEqual(collect(raw, ['SWC-135']), [])
            observation, = probe(raw, ['SWC-135'])
            self.assertNotEqual(observation['first_failure'], observation['repeated_failure'])

    def test_distinct_predicate_argument_effects_prefix_and_conditional_do_not_match(self):
        for raw in (sample(inner='require(b < a, message);'),
                    sample(follow='return y.minus(x, "balance");'),
                    sample(follow='return x.minus(y++, "balance");'),
                    sample(prefix='a++; '),
                    sample(follow='return x == 0 ? 0 : x.minus(y, "balance");')):
            self.assertEqual(probe(raw, ['SWC-135']), [])

    def test_direct_guard_pair_and_scope_or_stale_snapshot(self):
        raw = sample(follow='require(y <= x, "balance"); return x;')
        self.assertEqual(len(collect(raw, ['SWC-135'])), 1)
        self.assertEqual(collect(raw, []), [])
        raw['source'] += '\n'
        self.assertEqual(probe(raw, ['SWC-135']), [])

    def test_unchanged_values_and_literal_are_bound_through_a_forwarder(self):
        wrapper = ('function checked(uint a, uint b) internal pure returns(uint) '
                   '{ return minus(a, b, "balance"); }\n')
        raw = sample(wrapper=wrapper, follow='return x.checked(y);')
        w, = collect(raw, ['SWC-135'])
        self.assertEqual(len(w['helper_ast_ids']), 2)
        swapped = sample(wrapper=wrapper.replace('minus(a, b', 'minus(b, a'), follow='return x.checked(y);')
        self.assertEqual(probe(swapped, ['SWC-135']), [])
