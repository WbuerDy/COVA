from hashlib import sha256
import unittest

from contract_evidence.collection.function_review_slices import build_review_slices, SliceReviewBinder
from tests.support.solidity_review import compile_review_context


class FunctionReviewSlicesTests(unittest.TestCase):
    def test_complete_bound_scope_and_masked_source(self):
        index, ctx = compile_review_context("""
        contract Vault {
            uint total;
            uint unrelated;
            address operator;
            modifier gated() { require(msg.sender == operator, "private text"); _; }
            function change(uint amount) external gated {
                write(amount); // injected comment
            }
            function write(uint amount) internal {
                total = amount;
                secondHop();
            }
            function secondHop() private { unrelated = 1; }
            function read() external view returns (uint) { return unrelated; }
            function another() external { unrelated = 3; }
        }""")
        slices = build_review_slices(index, ctx, 'example.sol')
        self.assertEqual({r['entry'] for r in slices}, {'change', 'another'})
        target = next(r for r in slices if r['entry'] == 'change')
        text = '\n'.join(row['code'] for row in target['lines'])
        for value in ('modifier gated()', 'function write(', 'uint total', 'address operator'):
            self.assertIn(value, text)
        for value in ('uint unrelated', 'function secondHop', 'function another', 'private text', 'injected comment'):
            self.assertNotIn(value, text)
        self.assertEqual(len(target['allowed_owners']), 3)

    def test_same_line_neighbour_is_scoped_using_ast_identity(self):
        index, ctx = compile_review_context("""
        contract C {
            uint total;
            function set() external { total = 3; } function set(uint n) external { total = n; }
        }""")
        slices = build_review_slices(index, ctx, 'example.sol')
        first, second = slices
        self.assertNotEqual(first['slice_id'], second['slice_id'])
        self.assertNotIn('total = n', first['lines'][-1]['code'])
        file = dict(source=index['source'], index=index, snapshot_id=ctx['snapshot_id'])
        binder = SliceReviewBinder('example.sol', file)
        line = second['allowed_primary_lines'][0]
        response = dict(decision='yes', confidence=4, severity=3,
                        primary_line=line, linked_lines=[], reason='A state write is reachable without a caller check.',
                        snapshot_id=ctx['snapshot_id'], compilation_id=ctx['compilation_id'],
                        slice_id=second['slice_id'], raw_sha256=sha256(b'x').hexdigest())
        site, rejected = binder.bind(second, response, 'access_control')
        self.assertIsNone(rejected)
        self.assertEqual(site['quote'], 'total = n')
        self.assertIsNone(binder.bind(first, response, 'access_control')[0])
        self.assertIsNone(binder.bind(second, dict(response, primary_line=line + 1), 'access_control')[0])


if __name__ == '__main__':
    unittest.main()
