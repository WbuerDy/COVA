"""Synthetic compiler-bound progress-operation retrieval; no runtime execution."""
import unittest

from tests.support.solidity_review import compile_review_context
from contract_evidence.collection.review_evidence import bound_site


ARRAYS = '''
contract Ledger {
    uint[] private values;
    uint[] private mirror;
    mapping(uint => uint) private records;
    function add(uint v) external { values.push(v); }
    function copy() external { mirror = values; }
    function clear() external { delete values; }
    function step() external {
        for(uint i=0;i<values.length;++i) { delete records[values[i]]; }
    }
}
'''
FEED = '''
interface Reader { function ready(bytes32 subject) external view returns (bool); }
contract Entries {
    Reader private reader;
    mapping(bytes32 => uint) private records;
    function check(bytes32 subject) private view returns(bool) { return reader.ready(subject); }
    function consume(bytes32 subject, bytes32 other) external {
        bool allowed = check(subject);
        if (!allowed) revert();
        delete records[subject];
    }
}
'''
BACKWARD = '''
interface Writer { function commit(bytes32 key, uint value) external; }
contract Epochs {
    enum Phase { New, Closed }
    mapping(bytes32 => Phase) private phase;
    mapping(bytes32 => uint) private deadline;
    mapping(bytes32 => uint) private values;
    bytes32[] private jobs;
    Writer private sink;
    function close(bytes32 key) external {
        require(phase[key] == Phase.New);
        uint observed=values[key];
        phase[key] = Phase.Closed;
    }
    function commit(bytes32 key) external {
        if (block.timestamp < deadline[key]) revert();
        uint observed=values[key];
        sink.commit(key, observed);
    }
    function append(bytes32 key) external {
        require(jobs.length < 10);
        jobs.push(key);
    }
    function erase(bytes32 key, uint i) external {
        require(i < jobs.length);
        delete values[jobs[i]];
    }
}
'''


def run(body):
    from contract_evidence.collection.progress_operations import progress_sites
    index, ctx = compile_review_context(body)
    rows = list(progress_sites(index, ctx))
    for row in rows:
        assert row['family'] == 'denial_of_service' and row['related'] and type(row['rank']) is int
        for a in [row['anchor'], *(anchor for _, anchor in row['related'])]:
            n = ctx['nodes'][a['ast_id']]
            assert (n['start'], n['end']) == (a['start'], a['end'])
            assert bound_site(a, ctx, 'example.sol', index['source'])['quote'] == a['text']
    return [(r['rule'], index['source'][r['anchor']['start']:r['anchor']['end']],
             {role: index['source'][n['start']:n['end']] for role, n in r['related']}) for r in rows]


class ProgressOperationsTests(unittest.TestCase):
    def test_growable_storage_copy_clear_and_loop_work(self):
        rows = run(ARRAYS)
        self.assertEqual({(r, op) for r, op, _ in rows}, {
            ('input_grown_storage_copy', 'mirror = values'),
            ('input_grown_storage_clear', 'delete values'),
            ('input_grown_storage_loop_work', 'delete records[values[i]]')})
        for rule, _, links in rows:
            self.assertEqual(links['growth'], 'values.push(v)')
            if rule.endswith('loop_work'):
                self.assertEqual(links['loop_bound'], 'i<values.length')

    def test_unrelated_arrays_fixed_bounds_and_storage_aliases(self):
        self.assertFalse(run(ARRAYS.replace('values.push(v);', 'v;')))
        self.assertNotIn('input_grown_storage_copy', [r for r, _, _ in run(
            ARRAYS.replace('mirror = values;', 'uint[] storage ref = values; ref;'))])
        for body in [ARRAYS.replace('i<values.length', 'i<5'),
                     ARRAYS.replace('delete records[values[i]]', 'delete records[mirror[i]]'),
                     ARRAYS.replace('delete records[values[i]];', 'if (i == 2) break; delete records[values[i]];')]:
            self.assertNotIn('input_grown_storage_loop_work', [r for r, _, _ in run(body)])

    def test_local_memory_copy_must_feed_real_bulk_operation(self):
        meaningful = ARRAYS.replace('mirror = values;', 'uint[] memory snapshot=values; mirror=snapshot;')
        self.assertIn(('input_grown_storage_copy', 'uint[] memory snapshot=values'),
                      [(r, op) for r, op, _ in run(meaningful)])
        unused = meaningful.replace('mirror=snapshot;', 'snapshot;')
        self.assertNotIn('input_grown_storage_copy', [r for r, _, _ in run(unused)])

    def test_growth_bound_and_constructor_only_growth(self):
        for old, new in [('values.push(v);', 'require(values.length < 5); values.push(v);'),
                         ('values.push(v);', 'values.push(v); require(values.length < 5);'),
                         ('values.push(v);', 'values.push(v); values.pop();'),
                         ('function add(uint v) external', 'constructor(uint v)')]:
            self.assertFalse([r for r in run(ARRAYS.replace(old, new)) if r[0].startswith('input_grown_')])

    def test_inherited_storage_does_not_join_unrelated_sibling_entry_points(self):
        self.assertFalse(run('''
        contract Base { uint[] internal values; }
        contract A is Base { function append(uint item) external { values.push(item); } }
        contract B is Base { function clear() external { delete values; } }
        '''))

    def test_whole_input_assignment_and_snapshot_checks(self):
        body = ARRAYS.replace('add(uint v)', 'add(uint[] calldata v)').replace('values.push(v)', 'values=v')
        rows = run(body)
        self.assertEqual(len(rows), 3)
        for _, _, related in rows:
            self.assertEqual(related['growth'], 'values=v')
        index, ctx = compile_review_context(body)
        from contract_evidence.collection.progress_operations import progress_sites
        self.assertEqual(list(progress_sites(index, None)), [])
        self.assertEqual(list(progress_sites(dict(index, source=' ' + index['source']), ctx)), [])

    def test_dependency_through_local_and_private_wrapper(self):
        code = FEED.replace('bool allowed = check(subject);', 'bool allowed = reader.ready(subject);')
        for body, wrapper in [(code, False), (FEED, True)]:
            row, = run(body)
            self.assertEqual(row[0], 'dependency_result_gates_keyed_progress')
            self.assertEqual(row[1], '!allowed')
            self.assertEqual(row[2]['dependency_call'], 'reader.ready(subject)')
            self.assertEqual(row[2]['guarded_progress'], 'delete records[subject]')
            self.assertEqual('helper_call' in row[2], wrapper)

    def test_no_branch_substitution_or_uncorrelated_effect(self):
        for old, new in [
            ('if (!allowed)', 'allowed = true; if (!allowed)'),
            ('if (!allowed)', 'if (!allowed && other != 0)'),
            ('delete records[subject]', 'delete records[other]'),
            ('if (!allowed) revert();', 'if (!allowed) return;'),
            ('return reader.ready(subject);', 'reader.ready(subject); return true;'),
            ('private view returns(bool)', 'internal view virtual returns(bool)'),
            ('delete records[subject];', 'uint x=records[subject]; x;'),
            ('delete records[subject];', 'if (other != 0) { delete records[subject]; }'),
        ]:
            with self.subTest(new=new):
                self.assertFalse(run(FEED.replace(old, new)))

    def test_effect_first_links_phase_time_and_capacity_to_actual_action(self):
        rows = [r for r in run(BACKWARD) if r[0] == 'protocol_guarded_progress_operation']
        self.assertEqual({(op, links['blocking_condition']) for _, op, links in rows}, {
            ('phase[key] = Phase.Closed', 'phase[key] == Phase.New'),
            ('sink.commit(key, observed)', 'block.timestamp < deadline[key]'),
            ('delete values[jobs[i]]', 'i < jobs.length'),
            ('jobs.push(key)', 'jobs.length < 10')})
        timed = next(links for _, op, links in rows if op.startswith('sink'))
        self.assertEqual(timed['local_read'], 'uint observed=values[key]')

    def test_backward_guard_excludes_branch_unrelated_read_and_nontransition(self):
        changes = [
            ('phase[key] = Phase.Closed;', 'phase[key] = Phase.New;', 'phase[key] = Phase.New'),
            ('if (block.timestamp < deadline[key]) revert();', 'require(values[key] > 4);', 'sink.commit(key, observed)'),
            ('sink.commit(key, observed);', 'sink.commit(bytes32(0), 42);', 'sink.commit(bytes32(0), 42)'),
            ('sink.commit(key, observed);', 'values[key];', 'values[key]'),
            ('uint observed=values[key];\n        sink', 'uint observed=values[key];\n        values[key]++;\n        sink', 'sink.commit(key, observed)'),
            ('sink.commit(key, observed);', 'if (values[key] > 0) { sink.commit(key, observed); }', 'sink.commit(key, observed)'),
            ('require(i < jobs.length);', 'if (i > 0) {require(i < jobs.length);}', 'delete values[jobs[i]]'),
            ('require(i < jobs.length);', 'require(jobs.length >= 0);', 'delete values[jobs[i]]'),
            ('require(i < jobs.length);', 'require(jobs.length == jobs.length);', 'delete values[jobs[i]]'),
        ]
        for old, new, forbidden in changes:
            with self.subTest(new=new):
                rows = [op for rule, op, _ in run(BACKWARD.replace(old, new)) if rule == 'protocol_guarded_progress_operation']
                self.assertNotIn(forbidden, rows)

    def test_direct_stored_service_condition_and_separate_key(self):
        direct = FEED.replace('bool allowed = check(subject);\n        if (!allowed) revert();',
                              'require(reader.ready(subject));')
        rows = [r for r in run(direct) if r[0] == 'protocol_guarded_progress_operation']
        self.assertEqual([(op, links['blocking_condition']) for _, op, links in rows],
                         [('delete records[subject]', 'reader.ready(subject)')])
        self.assertFalse(run(direct.replace('delete records[subject]', 'delete records[other]')))
