"""Compiler-backed evidence for reviewing the source of an already-admitted family."""
import unittest

from tests.support.solidity_review import compile_review_context
from contract_evidence.collection.static_authority_locations import authority_location_evidence


def evidence(body):
    idx, ctx = compile_review_context(body)
    return authority_location_evidence(idx, ctx, 'example.sol')


class AuthorityLocationTest(unittest.TestCase):
    def test_identity_in_a_rejection_is_a_location_and_preserves_guard_evidence(self):
        rows = evidence('''contract Registry {
          address curator; bool public emergency; uint public version;
          function record(address account) external {
             require(msg.sender == account || emergency);
             version++;
          }
          function count(uint n) external { require(n > 0); version++; }
        }''')
        self.assertEqual(len(rows), 1)
        site = rows[0]
        self.assertIn('require(msg.sender == account || emergency)', site['quote'])
        links = {s['role']:s for s in site['related_evidence']}
        self.assertEqual(links['caller_identity_predicate']['quote'], 'msg.sender == account')
        self.assertEqual(links['consequent_operation']['quote'], 'version++')
        self.assertTrue(site['concrete'])
        self.assertFalse(site['static_vote'])
        self.assertFalse(site['admission_eligible'])
        self.assertIn('caller_identity_test_observed', site['counterevidence'])

    def test_uniquely_resolved_view_helper_and_compiler_resolved_boolean_membership(self):
        code = '''contract Catalog { mapping(address=>bool) allow; uint public revision;
          function display() external view returns(uint) { inspect(); return revision; }
          function inspect() internal view { require(allow[msg.sender]); }
          function detached() internal view { require(allow[msg.sender]); } }'''
        rows = evidence(code)
        self.assertEqual(len(rows), 1)
        self.assertIn('require(allow[msg.sender])', rows[0]['quote'])
        self.assertIn('inspect()', [p['quote'] for p in rows[0]['related_evidence']])
        self.assertNotEqual(rows[0]['function_ast_id'], rows[0]['entry_ast_id'])

    def test_typed_bool_query_of_actor_and_genuine_require_only(self):
        rows = evidence('''interface I {function read(address x) external view returns(bool);}
        contract Registry { I verifier; address admin; uint value;
          function change() external { require(verifier.read(msg.sender)); value++; }
          function other(address who) external { require(verifier.read(who)); value++; }
          function unrelated() external view returns(bool) { return msg.sender == admin; }
        }''')
        self.assertEqual(len(rows),1)
        self.assertIn('require(verifier.read(msg.sender))',rows[0]['quote'])

    def test_opaque_guard_and_address_keyed_boolean_write_stay_uncertain(self):
        rows = evidence('''interface I {function ready() external view returns(bool);}
        contract Catalog { I gate; mapping(address=>bool) members; mapping(address=>uint) revisions;
          modifier configured(){require(gate.ready()); _;}
          function record(address a) external configured {members[a]=true; revisions[a]++;}
        }''')
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['quote'],'members[a]=true')
        self.assertEqual(rows[0]['guard_status'],'unresolved_guard_scope')
        self.assertFalse(rows[0]['admission_eligible'])
        self.assertLess(rows[0]['strength'],.55)

    def test_shared_helper_is_not_attributed_to_a_particular_entry(self):
        rows = evidence('''contract Catalog {address owner;
          function left() external view { inspect(); }
          function right() external view { inspect(); }
          function inspect() internal view {require(msg.sender==owner);} }''')
        self.assertEqual(rows, [])

    def test_origin_is_not_the_immediate_caller(self):
        self.assertEqual(evidence('''contract Catalog {address owner;
            function query() external view {require(tx.origin==owner);} }'''), [])

    def test_no_arbitrary_branch_clock_identity_log_or_forged_source(self):
        code='''contract Catalog {mapping(address=>uint) balance; event Status(bool ok); uint count;
          function read(address a) external {require(balance[msg.sender]>0);
              emit Status(a==msg.sender);if (block.timestamp > 0) count++;} }'''
        idx,ctx=compile_review_context(code)
        self.assertEqual(authority_location_evidence(idx,ctx,'example.sol'),[])
        with self.assertRaises(ValueError):
            authority_location_evidence(dict(idx,source=idx['source']+' '),ctx,'example.sol')

if __name__=='__main__':unittest.main()
