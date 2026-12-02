"""Benign source-only controls for authority review evidence and its citation boundaries."""
import unittest

from contract_evidence.collection.static_authority_review import authority_context_points, authority_review_chains
from tests.support.solidity_review import compile_review_context


class StaticAuthorityTest(unittest.TestCase):
    def test_guards_are_checked_on_the_actual_entry_path(self):
        source = """contract Registry { address owner; address endpoint;
          modifier byOwner() {require(msg.sender==owner);_;}
          function configure(address a) external { assign(a); }
          function protectedConfigure(address a) external byOwner { assign(a); }
          function assign(address a) internal {endpoint=a;}
          function normalRead() external view returns(address){return endpoint;}
          constructor(){owner=msg.sender;} }"""
        index,ctx=compile_review_context(source)
        rows=list(authority_review_chains(index,ctx,'example.sol'))
        changes=[r for r in rows if r['quote']=='endpoint=a']
        by_entry={ctx['raw'][r['entry_ast_id']]['name']:r for r in changes}
        self.assertIn('configure',by_entry)
        self.assertNotIn('protectedConfigure',{name for name,r in by_entry.items() if r['guard_status']=='no_caller_guard_observed_in_scanned_scope'})
        self.assertIn('assign(a)',{q['quote'] for q in by_entry['configure']['related_evidence']})
        self.assertTrue(all(r['concrete'] and r['stage_source']=='structure' and not r['static_vote'] for r in rows))
        self.assertFalse(any(r['quote']=='owner=msg.sender' for r in rows))

    def test_sender_membership_origin_distinction_and_own_slot_discount(self):
        source = """contract Registry {
          mapping(address=>bool) permitted; mapping(address=>uint) balance; address owner; address endpoint;
          function own(uint n) external { balance[msg.sender]=n; }
          function set(address a) external {endpoint=a;}
          function restricted(address a) external {require(permitted[msg.sender]); endpoint=a;}
          function originBased(address a) external {require(tx.origin==owner); endpoint=a;}
        }"""
        idx,ctx=compile_review_context(source)
        rows=list(authority_review_chains(idx,ctx,'example.sol'))
        by_fn={ctx['raw'][r['entry_ast_id']]['name']:r for r in rows}
        self.assertIn('set',by_fn)
        if 'own' in by_fn:
            self.assertLess(by_fn['own']['strength'],by_fn['set']['strength'])
        self.assertNotEqual(by_fn.get('restricted',{}).get('guard_status'),'no_caller_guard_observed_in_scanned_scope')
        self.assertEqual(by_fn['originBased']['guard_status'],'transaction_origin_guard_observed')

    def test_internal_and_library_call_coordinates_and_declaration_display(self):
        code="""library L {function save(uint n) internal pure returns(uint){return n+1;}}
        contract Registry { using L for uint; uint n;
          function empty() external {}
          function change(uint a) external {
            local(a);
            n=a.save();
          }
          function local(uint a) internal {n=a;} }"""
        idx,ctx=compile_review_context(code)
        points=list(authority_context_points(idx,ctx,'example.sol'))
        self.assertTrue(any(p['quote']=='local(a)' and p['concrete'] for p in points))
        self.assertTrue(any(p['quote']=='a.save()' and p['concrete'] for p in points))
        decl=[p for p in points if p.get('context_only')]
        self.assertTrue(any('empty' in p['quote'] for p in decl))
        self.assertTrue(all(not p['concrete'] and p['citation_lines']==[p['line']] for p in decl))
        for p in points:
            self.assertEqual(p['quote'],idx['source'][p['start']:p['end']])
            self.assertEqual(p['start'],ctx['nodes'][p['ast_id']]['start'])
        with self.assertRaises(ValueError):
            list(authority_review_chains(dict(idx,source=idx['source']+' '),ctx,'example.sol'))

    def test_unresolved_modifier_and_conditional_identity_are_never_missing_guard_claims(self):
        code="""contract Registry {address owner; address target; bool enabled;
          modifier flexible(){require(msg.sender==owner || enabled);_;}
          function conditional(address a) external flexible {target=a;}
          function branches(address a) external {
            if (msg.sender==owner) {target=a;} else {target=address(0);}
          }}"""
        idx,ctx=compile_review_context(code)
        rows=list(authority_review_chains(idx,ctx,'example.sol'))
        self.assertTrue(any(r['quote']=='target=a' and r['guard_status']=='unresolved_guard_scope' for r in rows))
        self.assertTrue(any(r['quote']=='target=a' and r['guard_status']=='caller_guard_observed' for r in rows))
        self.assertFalse(any(r['quote']=='target=address(0)' and r['guard_status']=='caller_guard_observed' for r in rows))

    def test_missing_cache_provenance_rejected_and_no_asset_inferred_from_method_name(self):
        idx,ctx=compile_review_context('''contract Example { function transfer(address a,uint b) public pure returns(uint){return b;} 
        function callUnrelated(address a,uint b) external pure returns(uint){return transfer(a,b);} }''')
        self.assertFalse(authority_review_chains(idx,ctx,'example.sol'))
        with self.assertRaises((ValueError,KeyError)):
            authority_review_chains(idx,ctx,'example.sol',operations=[{'ast_id':ctx['root']['id']}])

    def test_numeric_configuration_has_an_independent_consequential_consumer(self):
        code="""contract Market {uint fee; uint other;uint total;address owner;
          mapping(address=>uint) balances;
          function change(uint x) external {fee=x;}
          function settle(uint n) external {total+=fee*n;}
          function quote() external view returns(uint){return fee+1;}
          function own(uint n) external {balances[msg.sender]=n;}
        }"""
        def result(source):
            idx,ctx=compile_review_context(source)
            return [r for r in authority_review_chains(idx,ctx,'example.sol') if r['rule']=='numeric_configuration_consumer']
        rows=result(code)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['quote'],'fee=x')
        self.assertIn('fee*n',{p['quote'] for p in rows[0]['related']})
        self.assertIn('total+=fee*n',{p['quote'] for p in rows[0]['related']})
        self.assertLessEqual(rows[0]['strength'],.80)
        self.assertFalse(result(code.replace('total+=fee*n','total+=other*n')))
        self.assertFalse(result(code.replace('fee=x;', 'x=5;fee=x;')))
        self.assertFalse(result(code.replace('total+=fee*n;', 'uint unused=fee*n; total+=n;')))
        guarded=result(code.replace('fee=x;', 'require(msg.sender==owner); fee=x;'))[0]
        self.assertLess(guarded['strength'],.55)
        origin=result(code.replace('fee=x;', 'require(tx.origin==owner); fee=x;'))[0]
        self.assertLessEqual(origin['strength'],.80)
        unknown=result(code.replace('fee=x;', 'require(msg.sender==owner || x==1); fee=x;'))[0]
        self.assertLess(unknown['strength'],.55)
        rows=result(code.replace('total+=fee*n;', 'require(n<=fee); total+=n;'))
        self.assertTrue(rows)
        self.assertIn('n<=fee',{p['quote'] for p in rows[0]['related']})
