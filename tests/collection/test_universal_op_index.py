import unittest

from contract_evidence.collection.universal_op_index import build_universal_op_index
from tests.support.solidity_review import compile_review_context


def build(source):
    index, context = compile_review_context(source)
    rows = build_universal_op_index(index, context, 'example.sol')
    return index, context, rows


class UniversalOperationIndexTests(unittest.TestCase):
    def test_storage_operand_roles_and_shadowed_locals(self):
        code = """contract X {struct A{uint value;} mapping(address=>A) book; uint[] a;
        function applyAmount(address who,uint n) external {
            A storage v=book[who]; v.value+=n; a.push(n);a.pop();delete book[who];
            uint local=n;local+=1;
        }}"""
        idx, ctx, rows = build(code)
        by_quote = {row['quote']:row for row in rows}
        for q in ('v.value+=n','a.push(n)','a.pop()','delete book[who]'):
            self.assertIn('state_write',by_quote[q]['role_flags'])
        self.assertNotIn('state_write',by_quote.get('local+=1',{}).get('role_flags',[]))
        self.assertEqual(set(by_quote['v.value+=n']['role_flags']),{'state_write','asset_arith'})
        self.assertEqual(len(rows),len({r['ast_id'] for r in rows}))
        for point in rows:
            self.assertEqual(point['quote'],idx['source'][point['start']:point['end']])
            self.assertEqual(point['lines'],ctx['nodes'][point['ast_id']]['lines'])

    def test_guards_calls_and_loop_condition_ownership(self):
        code="""contract C {uint n; Peer p; modifier checked() {require(n>0);_;}
        function work(uint v) external checked {
            for(uint i=0;i<v;++i){step(i);}
            if(v>2){p.record(v);}
        }
        function step(uint x) private {n=x+1;}
        }"""
        _, ctx, rows=build(code)
        by_quote={r['quote']:r for r in rows}
        self.assertIn('loop_guard',by_quote['i<v']['role_flags'])
        self.assertIn('external_call',by_quote['p.record(v)']['role_flags'])
        op=by_quote['n=x+1']
        self.assertEqual(op['function_name'],'step')
        self.assertTrue(op['entry_ast_ids'])
        self.assertIn(op['entry_ast_ids'][0],op['one_hop_callers'])
        ev=by_quote['p.record(v)']
        self.assertIn(op['function_ast_id'],ev['one_hop_callees'])
        self.assertIn(by_quote['require(n>0)']['ast_id'],ev['enclosing_guard_ast_ids'])
        for r in rows:
            self.assertNotEqual(ctx['nodes'][r['ast_id']]['kind'],'ForStatement')

    def test_native_environment_receipts_and_source_identity(self):
        code="""contract E {uint m; receive() external payable {m=block.timestamp;}
         fallback() external {require(tx.origin!=address(0));}
         function read(uint n) external view returns(bytes32){return blockhash(n);} }"""
        idx,ctx,rows=build(code)
        sites={p['quote']:p for p in rows}
        for quote,name in [('block.timestamp','receive'),('tx.origin','fallback'),('blockhash(n)','read')]:
            self.assertEqual(sites[quote]['function_name'],name)
            self.assertIn('loop_guard',sites[quote]['role_flags'])
        with self.assertRaises(ValueError):
            build_universal_op_index(dict(idx,source=idx['source']+' '),ctx,'example.sol')

    def test_surface_schema_separates_reads_and_writes_and_scopes_caller_authorization(self):
        code="""contract G {address owner; uint source; mapping(address=>uint) accounts;
        modifier gate() {require(msg.sender==owner);_;}
        function change(address a) external gate {accounts[a]=source; update(a);}
        function update(address a) internal {accounts[a]+=source;}
        function unguarded(address a) external {accounts[a]=9;} }"""
        _, _, rows=build(code)
        get=lambda q:next(p for p in rows if p['quote']==q)
        write=get('accounts[a]=source')
        self.assertEqual(write['ast_node_id'],write['ast_id'])
        self.assertEqual((write['function'],write['visibility']),('change','external'))
        self.assertEqual(write['writes_state_vars'],['accounts'])
        self.assertEqual(write['reads_state_vars'],['source'])
        self.assertTrue(write['has_caller_auth_guard'])
        self.assertTrue(write['enclosing_guard_lines'])
        self.assertTrue(any(c['kind']=='internal' and c['line'] and c['callee_function']=='update' for c in write['call_sites']))
        self.assertEqual(get('accounts[a]+=source')['reads_state_vars'],['accounts','source'])
        self.assertFalse(get('accounts[a]=9')['has_caller_auth_guard'])
