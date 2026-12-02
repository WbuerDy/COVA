"""Neutral resource and allowance questions require concrete storage operations."""
import copy
import json
import unittest

from contract_evidence.collection.candidate_discovery import discover_candidates
from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from tests.evidence.model.test_evidence_packet import record


LABELS = {'SWC-101': 'Arithmetic', 'SWC-113': 'Failed-call denial', 'SWC-114': 'Ordering',
          'SWC-128': 'Resource exhaustion', 'no_target': 'None'}


class StorageDiscoveryTests(unittest.TestCase):
    def questions(self, source, category):
        augmented, audit = discover_candidates(record(source), LABELS)
        packet = prepare_evidence(augmented, LABELS)['packet']
        validate_packet(packet)
        self.assertEqual(packet['source_policy'], 'strict_no_source')
        self.assertNotIn('PRIVATE_', json.dumps(packet))
        self.assertTrue(all(r['polarity'] == 'neutral' and 'verdict' not in r
                            for r in audit['generated_reports']))
        for report in audit['generated_reports']:
            loc = report['location_range']
            self.assertEqual(source[loc['start']:loc['end']], loc['quote'])
        for fact in packet['evidence']:
            if fact['kind'] == 'report':
                self.assertTrue(fact['operation_ids'])
        return [r['quotes'][0] for r in audit['generated_reports'] if r['category'] == category]

    def test_growth_loop_and_whole_array_cleanup_get_distinct_questions_under_cap(self):
        source = '''contract Store {uint used; uint[] entries;
        function fill(uint n,uint value) public {
            for(uint k=0;k<n;k++) {
                if(used == entries.length) { entries.length += 1; }
                entries[used++] = value;
            }
        }
        function reset() public { entries = new uint[](0); used = 0; }}'''
        self.assertEqual(self.questions(source, 'SWC-128'),
                         ['entries.length += 1', 'entries = new uint[](0)'])

    def test_bounded_and_unbounded_push_loops_remain_neutral_questions(self):
        for guard, loop in [('', 'for(uint i=0;i<count;i++)'),
                            ('require(count <= 16 && people.length <= 64);',
                             'for(uint i=0;i<count;i++)'),
                            ('', 'for(uint i=0;i<8;i++)'),
                            ('', 'while(count-- > 0)')]:
            with self.subTest(guard=guard, loop=loop):
                source = ('contract Registry {address[] people;'
                          'function append(uint count) public {' + guard + loop +
                          ' { people.push(msg.sender); }}'
                          'function reset() public { people = new address[](0); }}')
                self.assertEqual(self.questions(source, 'SWC-128'),
                                 ['people.push(msg.sender)', 'people = new address[](0)'])

    def test_unbraced_for_is_anchored_but_unindexed_while_call_is_not_invented(self):
        for loop, expected in [('for(uint i=0;i<count;i++)', ['people.push(msg.sender)']),
                               ('while(count-- > 0)', [])]:
            with self.subTest(loop=loop):
                source = ('contract Registry {address[] people; function append(uint count) public {' +
                          loop + ' people.push(msg.sender);}}')
                self.assertEqual(self.questions(source, 'SWC-128'), expected)

    def test_array_length_reset_is_a_separate_storage_cleanup_question(self):
        source = '''contract Queue {uint[] jobs;
        function erase() public {jobs.length = 0;}}'''
        self.assertEqual(self.questions(source, 'SWC-128'), ['jobs.length = 0'])

    def test_storage_writes_after_loop_and_local_arrays_do_not_imply_growth(self):
        cases = [
            'contract C {uint[] a; function f(uint n) public {for(uint i=0;i<n;i++) {} a[0]=n;}}',
            'contract C {function f(uint n) public {uint[] memory a = new uint[](n); for(uint i=0;i<n;i++) {a[i]=n;}}}',
            'contract C {uint[] a; function f(uint[] memory a,uint n) public {for(uint i=0;i<n;i++) {a[i]=n;}}}',
            'contract A {uint[] a;} contract B {function f(uint n) public {uint[] memory a = new uint[](n); for(uint i=0;i<n;i++) {a[i]=n;}}}',
            'contract C {uint[8] a; function f() public {a = new uint[](0);}}',
            'contract C {uint[] a; uint[] a; function f() public {a = new uint[](0);}}',
        ]
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(self.questions(source, 'SWC-128'), [])

    @staticmethod
    def allowance_source(guard='', debit='limits[holder][msg.sender] -= units',
                         replacement='limits[msg.sender][agent] = units'):
        return '''contract Ledger {
        mapping(address => mapping(address => uint)) limits;
        function replace(address agent,uint units) public {''' + guard + replacement + ''';}
        function consume(address holder,uint units) public {''' + debit + ''';}}
        '''

    def test_renamed_allowance_replacement_requires_matching_spending_path(self):
        for debit in ('limits[holder][msg.sender] -= units',
                      'limits[holder][msg.sender] = limits[holder][msg.sender] - units',
                      'limits[holder][msg.sender] = limits[holder][msg.sender].sub(units)'):
            with self.subTest(debit=debit):
                source = self.allowance_source(debit=debit)
                self.assertEqual(self.questions(source, 'SWC-114'),
                                 ['limits[msg.sender][agent] = units'])

    def test_reset_before_replacement_is_a_question_with_its_guard_retained(self):
        source = self.allowance_source('require(units == 0 || limits[msg.sender][agent] == 0);')
        self.assertEqual(self.questions(source, 'SWC-114'), ['limits[msg.sender][agent] = units'])
        augmented, _ = discover_candidates(record(source), LABELS)
        packet = prepare_evidence(augmented, LABELS)['packet']
        candidate = next(c for c in packet['candidates'] if c['category'] == 'SWC-114')
        self.assertTrue(any(f['kind'] == 'guard' and f['id'] in candidate['evidence_ids']
                            for f in packet['evidence']))

    def test_approve_name_or_unrelated_mapping_does_not_establish_allowance(self):
        cases = [
            self.allowance_source(debit='limits[holder][msg.sender] += units'),
            self.allowance_source(debit='limits[msg.sender][holder] -= units'),
            self.allowance_source(replacement='limits[msg.sender][agent] += units'),
            self.allowance_source(replacement='limits[msg.sender][agent] = 0'),
            self.allowance_source().replace('function consume', 'function hidden').replace(
                'function hidden(address holder,uint units) public',
                'function hidden(address holder,uint units) internal'),
            'contract C {mapping(address=>uint) limits; function approve(address agent,uint units) public {limits[agent]=units;}}',
            'contract C {mapping(address=>mapping(address=>uint)) limits; function approve(address agent,uint units) public {limits[msg.sender][agent]=units;}}',
            self.allowance_source().replace('function consume',
                '} contract Other {mapping(address=>mapping(address=>uint)) limits; function consume'),
        ]
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(self.questions(source, 'SWC-114'), [])

    def test_new_patterns_ignore_truth_predictions_and_filename_labels(self):
        source = self.allowance_source()
        item = record(source)
        original, audit = discover_candidates(item, LABELS)
        changed = copy.deepcopy(item)
        changed.update(id='anything', truth='SWC-128', truth_labels=['no_target'],
                       prediction={'label': 'SWC-101'})
        self.assertEqual(discover_candidates(changed, LABELS)[1], audit)
        renamed = record(source, filename='totally-unrelated.sol')
        _, renamed_audit = discover_candidates(renamed, LABELS)
        self.assertEqual([(r['category'], r['quotes']) for r in audit['generated_reports']],
                         [(r['category'], r['quotes']) for r in renamed_audit['generated_reports']])
        self.assertEqual(original['evidence'][:len(item['evidence'])], item['evidence'])

    def test_checked_refund_before_shared_recipient_replacement_is_neutral(self):
        for send, guard in [('require(champion.send(stake))', ''),
                            ('champion.transfer(stake)', ''),
                            ('require(champion.send(stake))', 'require(msg.sender == owner);')]:
            with self.subTest(send=send, guard=guard):
                source = ('contract Contest {address champion; address owner; uint stake;'
                          'function challenge() public payable {' + guard +
                          'require(msg.value > stake);' + send + ';'
                          'champion = msg.sender; stake = msg.value;}}')
                self.assertEqual(self.questions(source, 'SWC-113'),
                                 ['champion.transfer(stake)' if 'transfer' in send else 'champion.send(stake)'])

    def test_unchecked_refunds_and_missing_shared_recipient_dependency_do_not_expand(self):
        for body, params in [
            ('champion.send(stake); champion = msg.sender;', ''),
            ('require(champion.send(stake));', ''),
            ('champion = msg.sender; require(champion.send(stake));', ''),
            ('require(champion.send(stake)); champion = msg.sender;', 'address champion'),
            ('require(recipient.send(stake)); champion = msg.sender;', 'address recipient'),
        ]:
            with self.subTest(body=body, params=params):
                source = ('contract Contest {address champion; uint stake;'
                          'function challenge(' + params + ') public payable {' + body + '}}')
                self.assertEqual(self.questions(source, 'SWC-113'), [])

    def test_storage_reads_in_return_statements_do_not_shadow_storage(self):
        source = '''contract C {uint[] a; function f(uint n) public returns(uint) {
        for(uint i=0;i<n;i++) {a.push(i);} return a.length;}}'''
        allowance = self.allowance_source().replace(
            'limits[msg.sender][agent] = units;',
            'limits[msg.sender][agent] = units; return limits[msg.sender][agent] > 0;')
        allowance = allowance.replace('function replace(address agent,uint units) public',
                                      'function replace(address agent,uint units) public returns(bool)')
        refund = '''contract C {address recipient; uint stake;
        function join() public payable returns(address) {
        require(recipient.send(stake)); recipient = msg.sender; return recipient;}}'''
        for program, category, expected in [
            (source, 'SWC-128', ['a.push(i)']),
            (allowance, 'SWC-114', ['limits[msg.sender][agent] = units']),
            (refund, 'SWC-113', ['recipient.send(stake)']),
        ]:
            with self.subTest(category=category):
                self.assertEqual(self.questions(program, category), expected)

    def test_repeated_unchecked_send_cannot_borrow_earlier_guard_or_consume_cap(self):
        source = '''contract Contest {address champion; address leader; uint stake;
        function first() public payable {
        require(champion.send(stake)); champion.send(stake); champion = msg.sender;}
        function second() public payable {leader.transfer(stake); leader = msg.sender;}}'''
        self.assertEqual(self.questions(source, 'SWC-113'),
                         ['champion.send(stake)', 'leader.transfer(stake)'])
        _, audit = discover_candidates(record(source), LABELS)
        checked = next(r for r in audit['generated_reports'] if r['category'] == 'SWC-113')
        self.assertEqual(checked['location_range']['start'], source.index('champion.send(stake)'))


if __name__ == '__main__':
    unittest.main()
