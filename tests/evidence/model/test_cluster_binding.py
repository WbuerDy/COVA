import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.collection.category_candidates import build_category_candidates
from contract_evidence.evidence.model.cluster_binding import build_cluster_ledger
from tests.collection.test_candidate_discovery_randomness import compiler_record


SOURCE = '''pragma solidity ^0.4.24;
contract Example {
 function outside(uint value) public pure returns (uint) {
   return value;
 }
 function sendTo(address dest, uint amount) public {
   if (amount > 0) {
     dest.transfer(amount);
   }
 }
}'''


class ClusterBindingTests(unittest.TestCase):
    def test_compiler_sink_with_its_own_report_and_guard(self):
        for legacy in (False, True):
            aligned = align_candidates(compiler_record(
                SOURCE, legacy=legacy, reports=[('SWC-105', 'dest.transfer(amount)')]))
            candidates = build_category_candidates(aligned, shortlist=True)
            ledger = build_cluster_ledger(aligned, candidates)
            groups = ledger['families']['access_control']['groups']
            group, = [g for g in groups if any(a['tool'] for a in g['anchors'])]
            anchor, = [a for a in group['anchors'] if a['eligible'] and a['tool']]
            self.assertEqual(anchor['line'], 8)
            self.assertEqual(anchor['code'], 'dest.transfer(amount)')
            self.assertEqual(anchor['path'], [])
            self.assertIn(7, group['scope_lines'])
            self.assertNotIn(4, group['scope_lines'])
            self.assertIn((7, 8), [(e['from'], e['to']) for e in group['edges']
                                   if e['kind'] == 'control' and e['to_node'] == anchor['id']])

    def test_unrelated_family_cannot_borrow_an_exact_tool_anchor(self):
        aligned = align_candidates(compiler_record(
            SOURCE, reports=[('SWC-105', 'dest.transfer(amount)')]))
        candidates = build_category_candidates(aligned, shortlist=True)
        access = next(c for c in candidates if c['family'] == 'access_control')
        fake = dict(access, family='foreign', categories=['CUSTOM'])
        ledger = build_cluster_ledger(aligned, [fake])
        self.assertEqual(ledger['families']['foreign']['groups'], [])
        self.assertTrue(ledger['families']['foreign']['unbound'])

    def test_expanded_function_is_reviewable_without_becoming_a_tool_replacement(self):
        quote = SOURCE[SOURCE.index('function sendTo'):SOURCE.rindex('\n}')]
        aligned = align_candidates(compiler_record(SOURCE, reports=[('SWC-105', quote)]))
        ledger = build_cluster_ledger(aligned, build_category_candidates(aligned, shortlist=True))
        group, = ledger['families']['access_control']['groups']
        anchor, = group['anchors']
        self.assertTrue(anchor['eligible'])
        self.assertFalse(anchor['tool'])
        self.assertEqual(anchor['binding'], 'category_agnostic_expansion')

    def test_independent_proposal_can_reach_native_sink_only_on_its_own_path(self):
        aligned = align_candidates(compiler_record(SOURCE, reports=[('SWC-105', 'dest.transfer(amount)')]))
        path, file = next(iter(aligned['files'].items()))
        graph = aligned['semantic_alignment']['graphs'][path]
        sink, = graph['sinks']
        condition = next(graph['nodes'][e['source']] for e in graph['edges']
                         if e['target'] == sink and e['kind'] == 'control')
        site = dict(condition, category='CUSTOM', rule='fixture')
        result = build_cluster_ledger(aligned, [dict(family='custom', categories=['CUSTOM'], source_sites=[site])])
        group, = result['families']['custom']['groups']
        anchor, = [a for a in group['anchors'] if a['eligible']]
        self.assertEqual(anchor['id'], sink)
        self.assertTrue(anchor['path'])
        self.assertFalse(anchor['tool'])
        self.assertEqual(anchor['binding'], 'directed_dependency_path')
        stale = dict(site, snapshot_id='different-source')
        skipped = build_cluster_ledger(aligned, [dict(family='custom', categories=['CUSTOM'], source_sites=[stale])])
        self.assertEqual(skipped['families']['custom']['groups'], [])
        self.assertEqual(skipped['families']['custom']['unbound'][0]['reason'], 'unverified_compiler_site')

    def test_missing_ast_keeps_the_family_and_uses_global_dependency_lines(self):
        aligned = align_candidates(dict(filename='a.sol', source='contract A {}',
                                        dependencies={'b.sol': 'contract B {\n uint n;\n}'}))
        dep = aligned['files']['b.sol']
        start = dep['source'].index('uint')
        site = dict(file='b.sol', category='CUSTOM', snapshot_id=dep['snapshot_id'],
                    start=start, end=start+4)
        fam = build_cluster_ledger(aligned, [dict(family='f', categories=['CUSTOM'],
                source_sites=[site])])['families']['f']
        self.assertEqual(fam['groups'], [])
        self.assertEqual([(u['file'], u['line']) for u in fam['unbound']], [('F2', 3)])

    def test_resolved_direct_storage_relation_includes_only_related_lines(self):
        src = """pragma solidity ^0.4.24;
contract Store {
 uint private limit;
 uint private other;
 function configure(uint input) public {
   other = input;
   limit = input;
 }
 function pay(address who) public {
   require(limit > 0);
   who.transfer(1);
 }
}"""
        a = align_candidates(compiler_record(src, reports=[('SWC-105', 'who.transfer(1)')]))
        ledger = build_cluster_ledger(a, build_category_candidates(a, shortlist=True))
        group, = ledger['families']['access_control']['groups']
        self.assertIn(7, group['scope_lines'])
        self.assertNotIn(6, group['scope_lines'])
        self.assertTrue(any(e['from'] == 7 and e['to'] == 10 and e['kind'] == 'storage_reference'
                            for e in group['edges']))
