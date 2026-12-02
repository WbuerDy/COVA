from unittest import TestCase
from tests.support.solidity_review import compile_review_context
from contract_evidence.collection.review_links import ReviewCallLinks


class CallEvidenceTest(TestCase):
    def test_single_resolved_caller_and_its_modifier_prefix(self):
        idx,ctx=compile_review_context("""contract Counter {uint total; bool running;
            modifier active() {require(running); _;}
            function increment(uint n) external active {record(n);}
            function record(uint n) private {total+=n;} }""")
        graph=ReviewCallLinks(idx,ctx,'example.sol')
        core=next(n for n in ctx['raw'].values() if n.get('operator')=='+=')
        point=graph.point(core)
        out=graph.extend(dict(point,related=[]), {core['id']})
        byrole={r['role']:r for r in out['related']}
        self.assertIn('one_hop_entry_call',byrole)
        self.assertEqual(byrole['one_hop_modifier_guard']['quote'],'require(running)')
        call=byrole['one_hop_entry_call']
        self.assertEqual(graph.extend(dict(call,related=[]), {core['id']})['related'][0]['ast_id'],core['id'])
        self.assertNotIn('one_hop_family_core',{p['role'] for p in graph.extend(dict(call,related=[]), set())['related']})

    def test_ambiguous_callers_and_wrong_snapshot(self):
        idx,ctx=compile_review_context("""contract C {uint n;
            function update(uint k) external {save(k);}
            function replace(uint k) external {save(k);}
            function save(uint k) private {n=k;} }""")
        graph=ReviewCallLinks(idx,ctx,'example.sol')
        raw=next(n for n in ctx['raw'].values() if n.get('nodeType')=='Assignment')
        p=graph.point(raw)
        self.assertEqual(graph.extend(dict(p,related=[]),set())['related'],[])
        with self.assertRaises(ValueError):
            graph.extend(dict(p,related=[],snapshot_id='other'),set())
