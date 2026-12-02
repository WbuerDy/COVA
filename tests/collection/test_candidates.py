import copy
import hashlib
import importlib.util
import json
import unittest


SOURCE = '''contract Vault {
 uint balance;
 function withdraw(address to, address fee) public {
  (bool ok,) = to.call("");
  balance = 0;
  fee.call("");
 }
}
'''
SNAPSHOT = hashlib.sha256(SOURCE.encode()).hexdigest()


def finding(identifier='warning', **changes):
    result = dict(id=identifier, source='slither', snapshot_id=SNAPSHOT,
                  category='SWC-107', function='withdraw', lines=[4],
                  description='External call before balance update',
                  trigger='call before balance write', state_variables=['balance'])
    result.update(changes)
    return result


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.collection.candidates'),
                             'Candidate alignment must be implemented')
        from contract_evidence.collection.candidates import align_candidates
        self.align = align_candidates

    def test_timeout_warning_survives_without_turning_run_into_success(self):
        record = dict(source=SOURCE, tool_runs=[dict(
            id='s1', tool='slither', status='timeout', supports=['SWC-107'],
            scope={'files': ['contract.sol']})], evidence=[finding(
                status='timeout', tool_run_id='s1')])
        before = copy.deepcopy(record)
        result = self.align(record)
        self.assertEqual(record, before)
        self.assertEqual(result['candidates'][0]['alignment'], 'aligned')
        self.assertEqual(result['risk_evidence'][0]['location_status'], 'aligned')
        self.assertEqual(result['tool_runs'][0]['status'], 'timeout')
        observation = result['tool_matrix'][result['candidates'][0]['id']][0]
        self.assertEqual(observation['observation'], 'reported')
        self.assertEqual(observation['status'], 'timeout')
        self.assertEqual(observation['record_ids'], ['warning'])

    def test_silence_unsupported_failure_and_unknown_are_never_refutations(self):
        runs = [dict(id='supported', tool='one', status='ok', supports=['SWC-107'],
                     scope={'files': ['contract.sol']}),
                dict(id='unsupported', tool='two', status='ok', supports=[],
                     scope={'files': ['contract.sol']}),
                dict(id='failed', tool='three', status='failed', supports=['SWC-107'],
                     scope={'files': ['contract.sol']}),
                dict(id='unknown', tool='four', status='ok')]
        result = self.align(dict(source=SOURCE, evidence=[finding()], tool_runs=runs))
        observations = {o['run_id']: o for o in result['tool_matrix'][result['candidates'][0]['id']]}
        for run_id, expected in [('supported', 'silent'), ('unsupported', 'unsupported'),
                                 ('failed', 'unavailable'), ('unknown', 'unknown')]:
            with self.subTest(run=run_id):
                self.assertEqual(observations[run_id]['observation'], expected)
                self.assertEqual(observations[run_id]['polarity'], 'neutral')

    def test_unverified_trigger_and_state_names_do_not_establish_identity(self):
        evidence = [finding('a'), finding('b', source='mythril'),
                    finding('category', category='SWC-104'),
                    finding('trigger', trigger='call after balance write'),
                    finding('state', state_variables=['credit']),
                    finding('nearby', lines=[6])]
        result = self.align(dict(source=SOURCE, evidence=evidence))
        self.assertEqual(len(result['candidates']), 6)
        groups = [set(c['record_ids']) for c in result['candidates']]
        self.assertIn({'a'}, groups)
        self.assertIn({'b'}, groups)
        self.assertIn({'category'}, groups)
        self.assertIn({'trigger'}, groups)
        self.assertIn({'state'}, groups)
        self.assertIn({'nearby'}, groups)

    def test_ambiguous_unlocated_rejected_and_unknown_hypotheses_stay_independent(self):
        evidence = []
        for prefix, changes in [('ambiguous', {'lines': []}),
                                ('unlocated', {'function': '', 'lines': []}),
                                ('rejected', {'snapshot_id': 'stale'}),
                                ('unknown', {'category': 'unknown'}),
                                ('missing_trigger', {'trigger': ''})]:
            evidence.extend(finding(prefix + str(n), **changes) for n in range(2))
        result = self.align(dict(source=SOURCE, evidence=evidence))
        self.assertEqual(len(result['candidates']), 10)
        for candidate in result['candidates']:
            self.assertEqual(len(candidate['record_ids']), 1)
        by_id = {row['id']: row for row in result['risk_evidence']}
        self.assertEqual(by_id['ambiguous0']['location_status'], 'ambiguous')
        self.assertEqual(by_id['unlocated0']['location_status'], 'unlocated')
        self.assertEqual(by_id['rejected0']['location_status'], 'rejected')

    def test_file_identity_and_snapshots_are_checked_separately(self):
        result = self.align(dict(source=SOURCE, filename='Main.sol',
                                 dependencies={'lib/Copy.sol': SOURCE}, evidence=[
                                     finding('main'), finding('copy', file='lib/Copy.sol'),
                                     finding('missing', file='absent.sol')]))
        self.assertEqual(set(result['files']), {'Main.sol', 'lib/Copy.sol'})
        self.assertEqual(len(result['candidates']), 3)
        self.assertCountEqual([c['file'] for c in result['candidates']],
                              ['Main.sol', 'lib/Copy.sol', 'absent.sol'])
        self.assertEqual(result['risk_evidence'][-1]['location_status'], 'rejected')
        for item in result['files'].values():
            self.assertEqual(item['snapshot_id'], SNAPSHOT)
            self.assertIn('declarations', item['index'])
            self.assertIn('records', item['integrated'])

    def test_risk_evidence_keeps_claims_and_only_verified_source_pointers(self):
        quote = 'to.call("")'
        start = SOURCE.index(quote)
        evidence = finding(quotes=[quote], truth='SECRET_EVIDENCE_TRUTH',
                           arbitrary={'truth': 'SECRET_NESTED_TRUTH'}, facts=[
                               dict(start=start, end=start + len(quote), quote=quote,
                                    truth='SECRET_FACT_TRUTH'),
                               dict(start=0, end=5, quote='fake!')])
        result = self.align(dict(source=SOURCE, truth='SECRET_INPUT_TRUTH', evidence=[evidence]))
        serialized = json.dumps(result)
        self.assertNotIn('SECRET_', serialized)
        risk = result['risk_evidence'][0]
        self.assertEqual(risk['claim'], 'External call before balance update')
        self.assertTrue(risk['source_pointers'])
        for pointer in risk['source_pointers']:
            self.assertEqual(pointer['quote'], SOURCE[pointer['start']:pointer['end']])
            self.assertEqual(pointer['snapshot_id'], SNAPSHOT)
            self.assertEqual(pointer['file'], 'contract.sol')
        self.assertTrue(any('Unverified fact' in d for d in risk['diagnostics']))

    def test_inferred_tool_status_retains_failure_without_guessing_capability(self):
        result = self.align(dict(source=SOURCE, evidence=[finding(status='failed')]))
        run = result['tool_runs'][0]
        self.assertEqual(run['status'], 'failed')
        self.assertIsNone(run['supports'])
        self.assertIsNone(run['scope'])
        self.assertEqual(result['risk_evidence'][0]['location_status'], 'aligned')

    def test_later_legacy_timeout_does_not_leave_an_inferred_run_successful(self):
        result = self.align(dict(source=SOURCE, evidence=[
            finding('early', status='ok'), finding('later', status='timeout')]))
        self.assertEqual(len(result['tool_runs']), 1)
        self.assertEqual(result['tool_runs'][0]['status'], 'timeout')

    def test_malformed_nested_metadata_cannot_escape_through_raw_records(self):
        value = dict(source=SOURCE, evidence=[finding(facts=[
            dict(start=0, end=5, quote={'truth': 'SECRET_NESTED_FACT'})])])
        result = self.align(value)
        self.assertNotIn('SECRET_NESTED_FACT', json.dumps(result))
        self.assertTrue(result['risk_evidence'][0]['diagnostics'])

    def test_duplicate_record_ids_across_files_and_provenance_cycles_fail(self):
        value = dict(source=SOURCE, dependencies={'Other.sol': SOURCE}, evidence=[
            finding('same'), finding('same', file='Other.sol')])
        with self.assertRaises(ValueError):
            self.align(value)
        value['evidence'] = [finding('a', parents=['b']),
                             finding('b', file='Other.sol', parents=['a'])]
        with self.assertRaises(ValueError):
            self.align(value)


if __name__ == '__main__':
    unittest.main()
