"""Compiler-bound review hypotheses on benign numeric examples."""
import unittest

from tests.support.solidity_review import compile_review_context


def collect(source):
    from contract_evidence.collection.modern_arithmetic_review import arithmetic_review_chains
    index, ctx = compile_review_context(source)
    rows = arithmetic_review_chains(index, ctx, 'example.sol')
    for row in rows:
        for point in [row, *row['related_evidence']]:
            node = ctx['nodes'][point['ast_id']]
            assert point['quote'] == index['source'][node['start']:node['end']]
            assert point['lines'] == node['lines'] and point['line'] == node['lines'][0]
            assert point['snapshot_id'] == ctx['snapshot_id']
            assert point['compilation_id'] == ctx['compilation_id']
        assert row['static_vote'] is False and row['category'] == 'arithmetic'
    return rows


class ModernArithmeticReviewTest(unittest.TestCase):
    def test_lexical_unchecked_operations_exclude_checks_and_other_function_bodies(self):
        rows = collect('''contract Measurements {
          function checked(uint x) internal pure returns(uint) { return x + 4; }
          function combine(uint a, uint b) external pure returns(uint) {
            unchecked { a += b; --a; a = checked(a); return a * b; }
          }
          function quotient(uint a, uint b) external pure returns(uint) {
            unchecked { return a / b; }
          }
        }''')
        self.assertEqual({p['quote'] for p in rows}, {'a += b', '--a', 'a * b'})
        for row in rows:
            self.assertEqual(row['rule'], 'unchecked_integer_arithmetic')
            self.assertIsInstance(row['unchecked_block_ast_id'], int)
            self.assertTrue(row['concrete'])

    def test_truncating_division_flows_to_multiply_directly_or_through_local(self):
        rows = collect('''contract Measures {
          function ratio(uint a, uint b, uint scale) external pure returns(uint) {
            uint q = a / b;
            uint copy = q;
            return copy * scale + (scale / b) * a;
          }
          function reversed(uint a, uint b) external pure returns(uint) { return (a * b) / 2; }
          function exact(uint a, uint b) external pure returns(uint) { return (a / 1) * b; }
        }''')
        self.assertEqual({p['quote'] for p in rows}, {'copy * scale', '(scale / b) * a'})
        divisions = {p['quote']: [q['quote'] for q in p['related_evidence'] if q['role']=='integer_division']
                     for p in rows}
        self.assertEqual(divisions, {'copy * scale':['a / b'], '(scale / b) * a':['scale / b']})

    def test_reassigned_local_shadow_and_assembly_lose_division_binding(self):
        source = '''contract Measures {
          function f(uint a, uint b, bool flag) external pure returns(uint) {
            uint q = a / b;
            %s
            return q * b;
          }
        }'''
        for overwrite in ('q = b;', 'if (flag) q = a;', 'assembly { q := b }', '(q,a)=(a,b);'):
            with self.subTest(overwrite=overwrite):
                self.assertFalse(collect(source % overwrite))
        rows=collect('''contract Measures {function f(uint a,uint b) external pure returns(uint) {
          uint q=a/b;
          {uint q=b; return q*a;}
        }}''')
        self.assertFalse(rows)

    def test_single_reaching_scalar_assignment_and_compound_multiplication(self):
        base = '''contract Ratios { function applyScale(uint a, uint b, bool f)
          external pure returns(uint) {uint q; %s return q;} }'''
        rows = collect(base % 'q=a/b; q*=a;')
        self.assertEqual([(r['quote'],r['related_evidence'][0]['quote']) for r in rows],
                         [('q*=a','a/b')])
        self.assertFalse(collect(base % 'if (f) { q=a/b; } q*=a;'))
        self.assertFalse(collect(base % 'q=a/b; q*= (q=b);'))
        rows = collect(base % 'q=a/b; {uint scaled=q*b; return scaled;}')
        self.assertEqual([r['quote'] for r in rows], ['q*b'])

    def test_cast_widths_and_strict_coordinates_use_actual_consumer(self):
        rows = collect('''contract Measures {uint32 value;
          function store(uint128 a) external { value = uint32(a); }
          function smaller(int128 b) external pure returns(int16) { return int16(b); }
          function wider(uint16 n) external pure returns(uint128) { return uint128(n); }
          function literal() external pure returns(uint8) { return uint8(3); }
          function foreign(bytes2 b) external pure returns(uint16) { return uint16(b); }
        }''')
        self.assertEqual({r['rule'] for r in rows}, {'narrowing_integer_cast'})
        rows = {r['quote']:r for r in rows}
        self.assertEqual(set(rows), {'value = uint32(a)', 'int16(b)'})
        write = rows['value = uint32(a)']
        self.assertTrue(write['concrete'])
        self.assertEqual([p['quote'] for p in write['related_evidence']], ['uint32(a)'])
        self.assertFalse(write['related_evidence'][0]['concrete'])
        cast = rows['int16(b)']
        self.assertFalse(cast['concrete'])
        self.assertEqual((cast['source_width'],cast['target_width']),(128,16))
        self.assertTrue(cast['signed'])

    def test_null_compiler_type_cannot_establish_an_integer_or_constant(self):
        from contract_evidence.collection.modern_arithmetic_review import _constant, _integer
        unknown = {'nodeType':'ElementaryTypeName', 'typeDescriptions':{'typeIdentifier':None, 'typeString':None}}
        for probe in (_integer, _constant):
            with self.subTest(parser=probe.__name__):
                self.assertIsNone(probe(unknown))

    def test_mismatched_snapshot_fails_closed(self):
        from contract_evidence.collection.modern_arithmetic_review import arithmetic_review_chains
        idx,ctx=compile_review_context('contract A {}')
        with self.assertRaises(ValueError):
            arithmetic_review_chains(dict(idx,source=idx['source']+' '),ctx,'example.sol')

    def test_lossless_widen_then_narrow_and_constant_conversions(self):
        rows = collect('''contract Units {
          function a(uint32 n) external pure returns(uint64){return uint64(uint128(n));}
          function b() external pure returns(int8){return int8(int128(-2));}
          function c() external pure returns(uint8){return uint8(uint128(256));}
        }''')
        self.assertEqual([r['quote'] for r in rows], ['uint8(uint128(256))'])

    def test_special_signed_division_overflow_only_for_possible_minus_one(self):
        rows = collect('''contract Measurements {
          function f(int a, int b) external pure returns(int) {
            unchecked {int c = a / b; int d = a / 2; return c+d;}
          }
        }''')
        self.assertEqual({p['quote'] for p in rows}, {'a / b','c+d'})
