"""Source-bound availability review questions on synthetic, compiler-parsed Solidity."""
from copy import deepcopy
import unittest

from tests.support.solidity_review import compile_review_context as compiled


LOOP = '''
contract Batch {
    Peer[] private peers;
    Peer[] private other;
    function work() external {
        for (uint index=0; index<peers.length; ++index) {
            peers[index].record(index);
        }
    }
}
'''
LATCH = '''
contract Queue {
    bool private pending;
    Peer private peer;
    function begin() external {
        require(!pending);
        pending = true;
    }
    function finish() external {
        require(pending);
        peer.record(8);
        pending = false;
    }
}
'''


def questions(body):
    from contract_evidence.collection.availability_review import availability_sites
    index, ctx = compiled(body)
    return index, list(availability_sites(index, ctx))


class AvailabilityReviewTests(unittest.TestCase):
    def test_whole_stored_array_loop_requests_review_of_typed_call_and_advance(self):
        index, sites = questions(LOOP)
        self.assertEqual(len(sites), 1)
        site = sites[0]
        self.assertEqual(site['family'], 'denial_of_service')
        self.assertEqual(site['rule'], 'storage_array_loop_external_dependency')
        code = lambda a: index['source'][a['start']:a['end']]
        self.assertEqual(code(site['anchor']), 'peers[index].record(index)')
        self.assertEqual([code(a) for _, a in site['related']], ['++index'])
        self.assertTrue(site['rationale'])
        self.assertIs(type(site['rank']), int)
        for anchor in [site['anchor'], *(a for _, a in site['related'])]:
            self.assertTrue(any(anchor is a for a in index['anchors']))
            self.assertEqual(anchor['indexing_mode'], 'ast')

    def test_excludes_bounded_unrelated_caught_and_locally_bounded_loops(self):
        for old, new in [
            ('index<peers.length', 'index<3'),
            ('Peer[] private peers;', 'Peer[3] private peers;'),
            ('peers[index].record(index);', 'other[index].record(index);'),
            ('peers[index].record(index);', 'try peers[index].record(index) {} catch {}'),
            ('peers[index].record(index);', 'peers[index].record(index); if (index == 2) break;'),
            ('peers[index].record(index);', 'if (index == 2) peers[index].record(index);'),
        ]:
            with self.subTest(new=new):
                self.assertEqual(questions(LOOP.replace(old, new))[1], [])

    def test_no_neighboring_loop_or_reader_only(self):
        source = LOOP.replace('peers[index].record(index);', 'uint a = index + 1;')
        source = source.replace('\n    }', '\n        peers[0].record(1);\n    }', 1)
        self.assertFalse(questions(source)[1])

    def test_cross_entry_phase_and_uncaught_dependency(self):
        index, sites = questions(LATCH)
        self.assertEqual(len(sites), 1)
        site = sites[0]
        self.assertEqual(site['rule'], 'shared_phase_release_external_dependency')
        code = lambda a: index['source'][a['start']:a['end']]
        self.assertEqual(code(site['anchor']), 'peer.record(8)')
        self.assertEqual({role: code(a) for role, a in site['related']},
                         {'blocking_entry_guard': 'require(!pending)', 'phase_entered': 'pending = true',
                          'completion_guard': 'require(pending)', 'phase_released': 'pending = false'})
        for _, anchor in site['related']:
            self.assertTrue(any(anchor is a for a in index['anchors']))

    def test_latch_excludes_alternate_release_different_slot_and_unrelated_calls(self):
        for old, new in [
            ('Peer private peer;', 'Peer private peer; function cancel() external { delete pending; }'),
            ('Peer private peer;', 'Peer private peer; function overrideFlag(bool b) external { pending=b; }'),
            ('require(!pending);', 'bool pending = false; require(!pending);'),
            ('peer.record(8);', 'try peer.record(8) {} catch {}'),
            ('peer.record(8);', ''),
            ('require(pending);', 'require(!pending);'),
            ('peer.record(8);', 'if (pending) return; peer.record(8);'),
            ('require(!pending);', 'if (pending) return;'),
        ]:
            with self.subTest(new=new):
                self.assertFalse(questions(LATCH.replace(old, new))[1])

    def test_mutable_external_predicate_gates_a_consumed_phase_transition(self):
        source = """
interface Checker { function accepts(uint x) external view returns(bool); }
contract Steps {
    Checker private dependency; bool private ready; uint done;
    function set(Checker replacement) external { dependency = replacement; }
    function prepare(uint x) external { require(dependency.accepts(x)); ready = true; }
    function consume() external { require(ready); done = 1; }
}
"""
        index, rows = questions(source)
        self.assertEqual([r['rule'] for r in rows], ['mutable_service_gates_shared_phase'])
        labels = {role for role, _ in rows[0]['related']}
        self.assertEqual(labels, {'dependency_setter', 'successful_result_required', 'phase_written', 'consumer_guard'})
        self.assertEqual(index['source'][rows[0]['anchor']['start']:rows[0]['anchor']['end']], 'dependency.accepts(x)')
        for old, new in [('require(dependency.accepts(x));', 'dependency.accepts(x);'),
                         ('dependency = replacement;', 'replacement;'),
                         ('require(ready);', 'require(!ready);'),
                         ('require(dependency.accepts(x));', 'require(dependency.accepts(x) || x == 0);'),
                         ('done = 1;', 'uint observation = 1;'),
                         ('done = 1;', 'dependency.accepts(0);'),
                         ('dependency = replacement;', 'dependency = Checker(address(dependency));')]:
            with self.subTest(new=new):
                self.assertFalse(questions(source.replace(old, new))[1])

    def test_same_spelling_in_other_contract_does_not_join(self):
        split = LATCH.replace('    function finish()', '} contract Other { bool private pending; Peer private peer; function finish()')
        self.assertEqual(questions(split)[1], [])

    def test_rejects_foreign_context_and_mismatched_anchor(self):
        from contract_evidence.collection.availability_review import availability_sites
        index, ctx = compiled(LOOP)
        _, foreign = compiled(LOOP.replace('Batch', 'Other'))
        self.assertEqual(list(availability_sites(index, foreign)), [])
        self.assertEqual(list(availability_sites({**index, 'source': index['source'] + ' '}, ctx)), [])
        original = deepcopy(index)
        for anchor in index['anchors']:
            if anchor['kind'] == 'external_call':
                anchor['start'] += 1
        self.assertEqual(list(availability_sites(index, ctx)), [])
        self.assertNotEqual(index, original)
