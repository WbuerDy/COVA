"""Specific entropy sites survive discovery limits without becoming verdicts."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
import subprocess
import unittest

from contract_evidence.collection.candidate_discovery import discover_candidates
from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from tests.collection.test_candidate_discovery import LABELS
from tests.evidence.model.test_evidence_packet import record


ROOT = PROJECT_ROOT
COUNTDOWN = '''function remaining() public view returns(uint) {
    uint elapsed = block.number % 20;
    return 20 - (block.number % 20) + elapsed;
}'''
HASHES = '''function first(uint height) public view returns(bytes32) {
    return block.blockhash(height);
}
function second(uint height) public view returns(bytes32) {
    return block /* source comment */ . blockhash(height);
}'''


def compiler_record(source, *, legacy=False, reports=()):
    filename = 'PRIVATE_FILE_CANARY.sol'
    format_name = 'legacyAST' if legacy else 'ast'
    standard = dict(language='Solidity', sources={filename: {'content': source}},
                    settings={'outputSelection': {'*': {'': [format_name]}}})
    run = subprocess.run([str(ROOT / '.local-runtime/solcx/solc-v0.4.26'), '--standard-json'],
                         input=json.dumps(standard), text=True, capture_output=True,
                         check=True, timeout=10)
    output = json.loads(run.stdout)
    errors = [e for e in output.get('errors', []) if e.get('severity') == 'error']
    if errors:
        raise AssertionError(errors)
    item = record(source, reports, compiler_ast={'ast': output['sources'][filename][format_name]})
    item['compiler_ast']['provenance']['compiler'] = {'version': '0.4.26'}
    return item


def randomness(audit):
    return [r for r in audit['generated_reports'] if r['category'] == 'SWC-120']


class RandomnessDiscoveryTests(unittest.TestCase):
    def test_broad_member_hash_report_does_not_hide_exact_entropy_site(self):
        body = ('function draw(uint n)public view returns(uint){uint h=block.number-1;'
                'uint value=uint(block.blockhash(h));return value%n;}')
        item = compiler_record('pragma solidity ^0.4.24;contract C{' + body + '}',
                               reports=[('SWC-120', body)])
        _, audit = discover_candidates(item, LABELS)
        self.assertTrue(any('block.blockhash' in r['quotes'][0] for r in randomness(audit)))

    def test_free_blockhash_calls_survive_countdown_quota_as_neutral_questions(self):
        source = ('pragma solidity ^0.4.24; contract C {' + COUNTDOWN +
                  'function first(uint height) public view returns(bytes32) {return blockhash(height);}'
                  'function second(uint height) public view returns(bytes32) {return blockhash(height+1);}}')
        for legacy in (False, True):
            item = compiler_record(source, legacy=legacy)
            before = copy.deepcopy(item)
            augmented, audit = discover_candidates(item, LABELS)
            reports = randomness(audit)
            self.assertEqual([r['quotes'] for r in reports],
                             [['blockhash(height)'], ['blockhash(height+1)']])
            self.assertTrue(all(r['polarity'] == 'neutral' and 'verdict' not in r for r in reports))
            self.assertEqual(item, before)
            self.assertEqual(augmented['evidence'][:len(item['evidence'])], item['evidence'])

    def test_user_defined_free_blockhash_name_does_not_create_randomness_question(self):
        source = '''pragma solidity ^0.4.24; contract C {
          function blockhash(uint value) internal pure returns(bytes32) {return bytes32(value);}
          function inspect(uint value) public pure returns(bytes32) {return blockhash(value);}
        }'''
        for legacy in (False, True):
            _, audit = discover_candidates(compiler_record(source, legacy=legacy), LABELS)
            self.assertEqual(randomness(audit), [])

    def test_free_hash_report_binds_hash_call_instead_of_earlier_height_guard(self):
        source = '''pragma solidity ^0.4.24; contract C {
          function inspect(uint height) public view returns(bytes32) {
            require(block.number > height);
            bytes32 answer=blockhash(height);
            return answer;
          }
        }'''
        for legacy in (False, True):
            item = compiler_record(source, legacy=legacy, reports=[('SWC-120', 'blockhash(height)')])
            packet = prepare_evidence(item, LABELS)['packet']
            facts = {f['id']: f for f in packet['evidence']}
            reports = [f for f in facts.values() if f['kind'] == 'report']
            operations = [facts[key] for report in reports for key in report['operation_ids']]
            self.assertTrue(any(op.get('expression', {}).get('kind') == 'call'
                and op['expression'].get('callee') == dict(kind='builtin', role='blockhash') for op in operations))
            self.assertFalse(any(op.get('expression') == dict(kind='builtin', role='block_number') for op in operations))

    def test_mixed_height_and_hash_report_does_not_cover_an_exact_hash_question(self):
        source = '''pragma solidity ^0.4.24; contract C {
          function inspect(uint height) public view returns(bytes32) {
            require(block.number > height); return blockhash(height);
          }
        }'''
        item = compiler_record(source, reports=[('SWC-120', 'blockhash(height)')])
        item['evidence'][0]['quotes'] = ['block.number', 'blockhash(height)']
        original = copy.deepcopy(item['evidence'])
        augmented, audit = discover_candidates(item, LABELS)
        self.assertIn(['blockhash(height)'], [r['quotes'] for r in randomness(audit)])
        self.assertEqual(augmented['evidence'][:len(original)], original)

    def test_exact_hash_report_with_its_argument_keeps_native_coverage(self):
        source = '''pragma solidity ^0.4.24; contract C {
          function inspect() public view returns(bytes32) {return blockhash(block.number-1);}
        }'''
        item = compiler_record(source, reports=[('SWC-120', 'blockhash(block.number-1)')])
        _, audit = discover_candidates(item, LABELS)
        self.assertNotIn(['blockhash(block.number-1)'], [r['quotes'] for r in randomness(audit)])

    def test_countdown_does_not_displace_two_concrete_hash_sites(self):
        source = 'pragma solidity ^0.4.24; contract C {' + COUNTDOWN + HASHES + '}'
        items = [record(source)] + [compiler_record(source, legacy=legacy) for legacy in (False, True)]
        for item in items:
            with self.subTest(ast=bool(item.get('compiler_ast'))):
                before = copy.deepcopy(item)
                augmented, audit = discover_candidates(item, LABELS)
                reports = randomness(audit)
                self.assertEqual([r['quotes'] for r in reports],
                                 [['block.blockhash'], ['block /* source comment */ . blockhash']])
                self.assertEqual(item, before)
                self.assertEqual(augmented['evidence'][:len(item['evidence'])], item['evidence'])
                self.assertLessEqual(len(audit['generated_reports']), 12)
                self.assertEqual(len(reports), 2)

    def test_unchanged_selected_set_retains_source_order(self):
        source = '''contract C {
        function first() public returns(uint) {return block.number % 20;}
        function second(uint height) public returns(bytes32) {return block.blockhash(height);}
        }'''
        _, audit = discover_candidates(record(source), LABELS)
        self.assertEqual([r['quotes'] for r in randomness(audit)], [['block.number'], ['block.blockhash']])

    def test_original_native_site_is_preserved_without_consuming_new_site_quota(self):
        source = ('pragma solidity ^0.4.24; contract C {' + COUNTDOWN + HASHES +
                  'function third(uint height) public view returns(bytes32) {return block.blockhash(height+1);}}')
        item = compiler_record(source, reports=[('SWC-120', 'block.blockhash(height)')])
        before = copy.deepcopy(item)
        augmented, audit = discover_candidates(item, LABELS)
        self.assertEqual(augmented['evidence'][:len(item['evidence'])], before['evidence'])
        reports = randomness(audit)
        self.assertEqual([r['quotes'] for r in reports],
                         [['block /* source comment */ . blockhash'], ['block.blockhash']])
        self.assertTrue(all(r['location_range']['start'] > source.index('function second') for r in reports))

    def test_selection_is_independent_of_truth_identity_history_and_label_prose(self):
        source = 'contract C {' + COUNTDOWN + HASHES + '}'
        item = record(source)
        _, expected = discover_candidates(item, LABELS)
        changed = dict(item, id='UNRELATED_SAMPLE', truth='SWC-105', truth_labels=['SWC-114'],
                       prediction={'label': 'SWC-101'}, prior_predictions=['SWC-116'],
                       history={'supported': ['SWC-128']})
        _, actual = discover_candidates(changed, {key: 'UNRELATED_LABEL_PROSE' for key in LABELS})
        self.assertEqual(actual, expected)

    def test_protected_and_unused_hashes_remain_neutral_questions(self):
        bodies = (
            '''function inspect(uint height) public view returns(bytes32) {
                require(block.number > height);
                require(block.number <= height + 200);
                return block.blockhash(height);
            }''',
            '''function inspect(uint height) public view returns(uint) {
                bytes32 unused = block.blockhash(height);
                return 7;
            }''',
        )
        for body in bodies:
            with self.subTest(body=body):
                item = compiler_record('pragma solidity ^0.4.24; contract C {' + COUNTDOWN + body + '}')
                augmented, audit = discover_candidates(item, LABELS)
                reports = randomness(audit)
                self.assertIn(['block.blockhash'], [r['quotes'] for r in reports])
                self.assertTrue(all(r['polarity'] == 'neutral' and 'verdict' not in r for r in reports))
                packet = prepare_evidence(augmented, LABELS)['packet']
                self.assertTrue(all('verdict' not in f for f in packet['evidence']))

    def test_unrelated_hash_elsewhere_does_not_promote_plain_block_number(self):
        source = '''contract C {
        function height() public returns(uint) {return block.number;}
        function hashed(uint x) public returns(bytes32) {return keccak256(x);}
        }'''
        _, audit = discover_candidates(record(source), LABELS)
        self.assertEqual(randomness(audit), [])


if __name__ == '__main__':
    unittest.main()
