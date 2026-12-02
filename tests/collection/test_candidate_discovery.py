"""Source patterns propose bounded hypotheses, never benchmark-driven verdicts."""
import copy
import json
import unittest

from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from tests.evidence.model.test_evidence_packet import record


LABELS = {key: key for key in ('SWC-101', 'SWC-104', 'SWC-105', 'SWC-106',
          'SWC-112', 'SWC-113', 'SWC-114', 'SWC-115', 'SWC-116', 'SWC-120', 'SWC-128', 'no_target')}


class CandidateDiscoveryTests(unittest.TestCase):
    def discover(self, item, labels=LABELS):
        from contract_evidence.collection.candidate_discovery import discover_candidates
        return discover_candidates(item, labels)

    def test_empty_and_partial_tool_coverage_both_propose_native_hypotheses(self):
        source = 'contract C {function f(address a,uint x) public {a.call("");selfdestruct(a);x=x+1;}}'
        for reports in ([], [('SWC-104', 'a.call("")')]):
            with self.subTest(reports=reports):
                item = record(source, reports); before = copy.deepcopy(item)
                augmented, audit = self.discover(item)
                self.assertEqual(item, before)
                packet = prepare_evidence(augmented, LABELS)['packet']
                categories = [c['category'] for c in packet['candidates']]
                self.assertIn('SWC-106', categories)
                self.assertIn('SWC-101', categories)
                self.assertEqual(categories.count('SWC-104'), 1)
                self.assertTrue(audit['generated_reports'])
                self.assertTrue(all('verdict' not in r for r in audit['generated_reports']))
                reports = [f for f in packet['evidence'] if f['kind'] == 'report']
                self.assertTrue(all(r['operation_ids'] for r in reports))
                self.assertIn('source_patterns', {r['tool'] for r in packet['tool_runs']})
                self.assertNotIn('PRIVATE_', json.dumps(packet))

    def test_safe_checked_call_stays_a_question_and_comments_are_ignored(self):
        source = '''contract C {function f(address a) public {
        // selfdestruct(a); x = x + 1; block.timestamp;
        string memory s = "tx.origin selfdestruct(a)";
        bool ok=a.call("");require(ok);}}'''
        augmented, audit = self.discover(record(source))
        self.assertEqual({r['category'] for r in audit['generated_reports']}, {'SWC-104'})
        packet = prepare_evidence(augmented, LABELS)['packet']
        self.assertTrue(any(f['kind'] == 'guard' for f in packet['evidence']))
        self.assertFalse(any('verdict' in f for f in packet['evidence']))

    def test_discovery_never_reads_truth_ids_or_prior_predictions(self):
        item = record('contract C {function f(address a) public {selfdestruct(a);}}')
        first, audit = self.discover(item)
        altered = dict(item, id='c132', truth='SWC-128', truth_labels=['SWC-101'],
                       prediction={'label': 'SWC-114'})
        second, again = self.discover(altered)
        self.assertEqual(audit, again)
        self.assertEqual(first['evidence'], second['evidence'])

    def test_cap_is_explicit_and_deterministic_without_dropping_input_reports(self):
        source = 'contract C {' + ''.join(
            'function f%d(address a,uint x) public {a.call("");selfdestruct(a);x=x+1;}' % i
            for i in range(8)) + '}'
        item = record(source, [('unknown', 'selfdestruct(a)')])
        augmented, audit = self.discover(item)
        self.assertEqual(augmented['evidence'][0], item['evidence'][0])
        self.assertLessEqual(len(audit['generated_reports']), 12)
        counts = [sum(r['category'] == key for r in audit['generated_reports']) for key in LABELS]
        self.assertLessEqual(max(counts), 2)
        self.assertGreater(audit['omitted_by_limit'], 0)
        self.assertEqual(self.discover(item), (augmented, audit))

    def test_dependency_files_keep_snapshot_and_file_identity(self):
        item = record('contract Main {}', dependencies={'Dep.sol':
            'contract Dep {function stop(address a) public {selfdestruct(a);}}'})
        augmented, audit = self.discover(item)
        found = next(r for r in audit['generated_reports'] if r['category'] == 'SWC-106')
        self.assertEqual(found['file'], 'Dep.sol')
        self.assertEqual([c['category'] for c in prepare_evidence(augmented, LABELS)['packet']['candidates']], ['SWC-106'])

    def test_chain_entropy_is_specific_but_approve_name_does_not_reenable_rejected_rule(self):
        source = '''contract Token {mapping(address=>uint) credits;
        function approve(address spender,uint value) public {credits[spender]=value;}
        function draw() public returns(uint) {return uint(keccak256(block.timestamp)) % 10;}}'''
        _, audit = self.discover(record(source))
        categories = {r['category'] for r in audit['generated_reports']}
        self.assertNotIn('SWC-114', categories)
        self.assertIn('SWC-120', categories)

    def test_unlocated_report_does_not_suppress_grounded_discovery(self):
        source = 'contract C {function stop(address a) public {selfdestruct(a);}}'
        item = record(source, [('SWC-106', 'nonexistent()')])
        _, audit = self.discover(item)
        self.assertEqual([r['category'] for r in audit['generated_reports']], ['SWC-106'])

    def test_report_in_one_function_does_not_hide_other_function_hypothesis(self):
        source = '''contract C {function safe(address a) public {bool ok=a.call("");require(ok);}
        function unsafe(address b) public {b.call("");}}'''
        item = record(source, [('SWC-104', 'a.call("")')])
        augmented, audit = self.discover(item, {'SWC-104': 'Unchecked', 'no_target': 'None'})
        self.assertEqual(len(audit['generated_reports']), 1)
        self.assertEqual(audit['generated_reports'][0]['quotes'], ['b.call("")'])
        self.assertEqual(len(prepare_evidence(augmented, LABELS)['packet']['candidates']), 2)

    def test_report_for_checked_call_does_not_hide_other_call_in_same_function(self):
        source = 'contract C {function f(address a,address b) public {bool ok=a.call("");require(ok);b.call("");}}'
        item = record(source, [('SWC-104', 'a.call("")')])
        augmented, audit = self.discover(item, {'SWC-104': 'Unchecked', 'no_target': 'None'})
        self.assertEqual([r['quotes'] for r in audit['generated_reports']], [['b.call("")']])
        packet = prepare_evidence(augmented, LABELS)['packet']
        reports = [r for r in packet['evidence'] if r['kind'] == 'report']
        self.assertEqual(len(reports), 2)
        self.assertTrue(set(reports[0]['operation_ids']).isdisjoint(reports[1]['operation_ids']))

    def test_cached_native_report_prevents_duplicate_source_question_without_rewriting_input(self):
        source = 'contract C {function f(address a) public {selfdestruct(a);}}'
        item = record(source, [('unknown', 'selfdestruct(a)')])
        item['evidence'][0]['native_category'] = 'SWC-106'
        before = copy.deepcopy(item)
        augmented, audit = self.discover(item)
        self.assertEqual(audit['generated_reports'], [])
        self.assertEqual(augmented['evidence'], before['evidence'])

    def test_repeated_text_on_one_line_keeps_exact_operation_identity(self):
        for source in (
            'contract C {function f(address a) public {bool ok=a.call("");require(ok);a.call("");}}',
            'contract C {function f(address a) public {a.call("");} function g(address a) public {a.call("");}}'):
            with self.subTest(source=source):
                augmented, _ = self.discover(record(source), {'SWC-104': 'Unchecked', 'no_target': 'None'})
                packet = prepare_evidence(augmented, LABELS)['packet']
                reports = [r for r in packet['evidence'] if r['kind'] == 'report']
                self.assertEqual(len(reports), 2)
                self.assertTrue(all(len(r['operation_ids']) == 1 for r in reports))
                self.assertTrue(set(reports[0]['operation_ids']).isdisjoint(reports[1]['operation_ids']))

    def test_configured_categories_bound_discovery_and_policy_is_strict(self):
        from contract_evidence.collection.candidate_discovery import discover_candidates
        item = record('contract C {function f(address a) public {selfdestruct(a);a.call("");}}')
        _, audit = self.discover(item, {'SWC-104': 'Unchecked', 'no_target': 'None'})
        self.assertEqual([r['category'] for r in audit['generated_reports']], ['SWC-104'])
        with self.assertRaises(ValueError):
            discover_candidates(item, LABELS, policy='unregistered')
