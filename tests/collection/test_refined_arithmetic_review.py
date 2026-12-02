"""Source-only precision review on synthetic, compiler-bound contracts."""
import unittest

from contract_evidence.source.alignment_scopes import verified_ast_context
from tests.support.solidity_review import compile_review_context


def collect(body, version='0.8.28'):
    from contract_evidence.collection.refined_arithmetic_review import refined_arithmetic_sites
    index, _ = compile_review_context(body)
    if version:
        index['compiler_ast']['provenance']['compiler'] = {'version': version}
    ctx = verified_ast_context(index)
    rows = refined_arithmetic_sites(index, ctx, 'example.sol')
    for row in rows:
        assert row['family'] == row['category'] == 'arithmetic' and row['static_vote'] is False
        for p in [row, *row['related_evidence']]:
            n = ctx['nodes'][p['ast_id']]
            assert p['quote'] == index['source'][n['start']:n['end']]
    return rows


class RefinedArithmeticTests(unittest.TestCase):
    def test_checked_nested_quotient_reaches_written_value_through_local_and_cast(self):
        source = """contract Meter {uint total; function put(uint64 n) external {
          uint value=uint256(n)/100; total=3+value*2; }}"""
        row, = collect(source)
        self.assertEqual(row['quote'], 'uint256(n)/100')
        self.assertIn('total=3+value*2', [p['quote'] for p in row['related_evidence']])
        self.assertTrue(row['concrete'])

    def test_bounds_exactness_and_opaque_paths(self):
        shell = 'contract Meter { uint total; function put(uint n, uint d) external {BODY} }'
        for body in ['require(n>=100); total=n/100;', 'require(n%100==0); total=n/100;',
                     'total=(n*100)/100;', 'total=n/n;', 'total=n/1;', 'total=uint(0)/d;',
                     'require(d<=1); total=n/d;', 'uint q=n/100; require(q>0); total=q;',
                     'if(n>=100){total=n/100;}', 'uint q=n/100; total=n;', 'total=(n/100)*0;']:
            with self.subTest(body=body):
                self.assertFalse(collect(shell.replace('BODY', body)))
        self.assertEqual(len(collect(shell.replace('BODY','require(n>=3); total=n/100;'))),1)
        self.assertEqual(len(collect(shell.replace('BODY', 'total=n/d;'))),1)

    def test_small_positive_scaled_value_and_preresolved_internal_helper(self):
        source = """contract Meter {uint total; function q(uint n) private pure returns(uint){
          return n*2/100; } function put(uint a) external {total=q(a);} }"""
        row, = collect(source)
        self.assertEqual(row['quote'], 'n*2/100')
        self.assertIn('q(a)', [p['quote'] for p in row['related']])
        self.assertFalse(collect(source.replace('total=q(a);','require(a>=50); total=q(a);')))
        self.assertFalse(collect(source.replace('n*2/100','n*200/100')))

    def test_zero_in_required_divisor_and_unsupported_state_read_abstain(self):
        shell = 'contract Meter {uint total; uint divisor; function put(uint n, uint d) external {BODY}}'
        for body in ['uint q=n/100; total=10/q;', 'total/=n/100;', 'total=n/divisor;',
                     'uint q=n/100; total=d/q;', 'require(n>=d); total=n/d;']:
            with self.subTest(body=body):
                self.assertFalse(collect(shell.replace('BODY',body)))

    def test_compiler_proven_library_quotient_nested_in_product(self):
        src = """library Units {
          function first(uint a,uint b) internal pure returns(uint){return a/b;}
          function combine(uint a,uint b) internal pure returns(uint){return a*b;} }
          contract Meter {using Units for uint; uint total;
          function put(uint n) external {total=n.first(100).combine(3);} }"""
        row, = collect(src)
        self.assertEqual(row['quote'],'n.first(100)')
        self.assertIn('a/b', [p['quote'] for p in row['related']])
        self.assertFalse(collect(src.replace('return a*b;', 'return b;')))
        self.assertFalse(collect(src.replace('combine(3)', 'combine(0)')))

    def test_only_bound_asset_amount_and_eligible_compiler(self):
        src = """interface Token {function transfer(address to,uint256 sum) external returns(bool);}
          contract Meter { Token token; function put(uint n,address dst) external {
            token.transfer({sum:n/100, to:dst});} }"""
        row, = collect(src)
        self.assertEqual(row['quote'],'n/100')
        self.assertFalse(collect(src.replace('sum:n/100, to:dst','sum:1, to:address(uint160(n/100))')))
        for version in ('0.7.6', None):
            self.assertFalse(collect(src,version))
