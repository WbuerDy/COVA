"""Candidate equivalence is a verification question, never a tool vote."""
from tests.support.paths import PROJECT_ROOT
import copy
import itertools
import json
from pathlib import Path
import unittest
import tempfile

from contract_evidence.collection.analyzers import _adapt
from contract_evidence.collection.candidates import align_candidates
from contract_evidence.common.schema import source_digest


SOURCE = '''contract C {
 uint balance;
 function f(address a, address b) public {
  a.call("");
  balance = 0;
  b.call("");
 }
}
'''
RULES = {'slither': 'unchecked-lowlevel',
         'smartcheck': 'SOLIDITY_UNCHECKED_CALL',
         'mythril': 'Unchecked return value from external call.'}


def warning(identifier, tool='slither', **changes):
    value = dict(id=identifier, source=tool, detector=RULES[tool],
                 category='SWC-104', snapshot_id=source_digest(SOURCE),
                 lines=[4], description='A native report')
    value.update(changes)
    return value


def align(evidence, **changes):
    return align_candidates(dict(source=SOURCE, evidence=evidence, **changes))


class CandidateIdentityTests(unittest.TestCase):
    def compile_record(self, source, reports):
        from scripts.analysis.prepare_compiler_ast import prepare_record
        compiler = PROJECT_ROOT / '.local-runtime/solcx/solc-v0.4.26'
        self.assertTrue(compiler.is_file(), 'Acceptance requires the installed local compiler')
        with tempfile.TemporaryDirectory() as temporary:
            result = prepare_record(dict(source=source, evidence=reports), compiler.parent,
                                    Path(temporary) / 'compile', compiler=compiler)
        self.assertEqual(result['compiler_ast']['status'], 'ok')
        return result

    def test_same_line_other_statement_requires_precise_quote(self):
        source = SOURCE.replace('  a.call("");', '  uint x = 1; a.call("");')
        reports = [warning(str(i), snapshot_id=source_digest(source)) for i in range(2)]
        result = align_candidates(dict(source=source, evidence=reports))
        self.assertEqual(len(result['candidates']), 2)
        self.assertTrue(all(a['reason'] == 'operation_not_directly_grounded'
                            for a in result['alignment_audit']))
        for report in reports:
            report['quotes'] = ['a.call("")']
        self.assertEqual(len(align_candidates(dict(source=source, evidence=reports))['candidates']), 1)

    def test_broad_quote_is_not_a_precise_operation_witness(self):
        source = SOURCE.replace('  b.call("");\n', '')
        for quote in (source[source.index('function'):source.rindex('}')],
                      'a.call("");\n  balance = 0;'):
            reports = [warning(str(i), quotes=[quote], snapshot_id=source_digest(source)) for i in range(2)]
            result = align_candidates(dict(source=source, evidence=reports))
            self.assertEqual(len(result['candidates']), 2)

    def test_same_line_other_block_requires_precise_quote(self):
        source = SOURCE.replace('  a.call("");', '  if (true) {} a.call("");')
        reports = [warning(str(i), snapshot_id=source_digest(source)) for i in range(2)]
        self.assertEqual(len(align_candidates(dict(source=source, evidence=reports))['candidates']), 2)
        for report in reports:
            report['quotes'] = ['a.call("")']
        self.assertEqual(len(align_candidates(dict(source=source, evidence=reports))['candidates']), 1)

    def test_custom_call_method_does_not_manufacture_boolean_return_identity(self):
        source = '''pragma solidity ^0.4.19;
contract D { function call() public returns (uint) { return 5; } }
contract C {
 function f(D a) public {
  a.call();
 }
}
'''
        reports = [warning(str(i), 'smartcheck', lines=[5], quotes=['a.call()'],
                           snapshot_id=source_digest(source)) for i in range(2)]
        for value in (dict(source=source, evidence=reports), self.compile_record(source, reports)):
            result = align_candidates(value)
            self.assertEqual(len(result['candidates']), 2)
            self.assertTrue(all(a['reason'] == 'receiver_type_not_proven_address'
                                for a in result['alignment_audit']))

    def test_lexical_address_parameter_shadowing_is_unknown(self):
        source = SOURCE.replace('  a.call("");', '  D a;\n  a.call("");')
        reports = [warning(str(i), lines=[5], snapshot_id=source_digest(source)) for i in range(2)]
        self.assertEqual(len(align_candidates(dict(source=source, evidence=reports))['candidates']), 2)

    def test_ast_wrapper_keeps_actual_send_operation_and_identity(self):
        source = '''pragma solidity ^0.4.19;
contract C {
 function f(address a) public {
  require(a.send(1));
 }
}
'''
        reports = [warning('s', detector='unchecked-send', snapshot_id=source_digest(source)),
                   warning('m', 'mythril', snapshot_id=source_digest(source))]
        plain = align_candidates(dict(source=source, evidence=reports))
        compiled = align_candidates(self.compile_record(source, reports))
        for result in (plain, compiled):
            self.assertEqual(len(result['candidates']), 1)
            operation = result['candidates'][0]['hypothesis']['operation']
            self.assertEqual(source[operation['start']:operation['end']], 'a.send(1)')
        self.assertEqual(plain['candidates'][0]['id'], compiled['candidates'][0]['id'])

    def test_ast_external_wrapper_does_not_swallow_inner_low_level_operation(self):
        source = '''pragma solidity ^0.4.19;
contract D { function take(bool b) public {} }
contract C {
 function f(D d, address a) public {
  d.take(a.send(1));
 }
}
'''
        result = align_candidates(self.compile_record(source, []))
        anchors = result['files']['contract.sol']['index']['anchors']
        self.assertIn('a.send(1)', [source[a['start']:a['end']] for a in anchors if a['kind'] == 'external_call'])

    def test_native_three_tool_question_merges_without_invented_metadata(self):
        reports = [warning(tool, tool) for tool in RULES]
        before = copy.deepcopy(reports)
        result = align(reports)
        self.assertEqual(reports, before)
        self.assertEqual(len(result['candidates']), 1)
        candidate = result['candidates'][0]
        self.assertEqual(set(candidate['record_ids']), set(RULES))
        identity = candidate['hypothesis']
        self.assertEqual(identity['snapshot_id'], source_digest(SOURCE))
        self.assertEqual(identity['semantics'], 'unchecked_low_level_return')
        self.assertEqual(identity['state']['kind'], 'operation_return_status')
        self.assertEqual(identity['trigger']['kind'], 'call_returns_false')
        self.assertEqual(identity['trigger']['reachability'], 'not_proven')
        self.assertEqual(candidate['trigger'], '')
        self.assertEqual(candidate['state_variables'], [])
        for audit in result['alignment_audit']:
            self.assertEqual(audit['status'], 'proven')
            self.assertEqual(audit['candidate_id'], candidate['id'])
            self.assertEqual(set(audit['basis']),
                             {'snapshot', 'file', 'operation', 'semantics', 'state', 'trigger'})

    def test_rule_title_is_preserved_from_native_mythril_not_free_description(self):
        raw = {'swc-id': '104', 'title': RULES['mythril'], 'lineno': 4,
               'code': 'a.call("")', 'description': 'Changed natural language wording'}
        config = {'format': 'mythril'}
        item = _adapt(raw, config, 'contract.sol', Path('/tmp'), {})[0]
        self.assertEqual(item.get('detector'), RULES['mythril'])
        item.update(id='m', source='mythril', snapshot_id=source_digest(SOURCE))
        result = align([warning('s'), item])
        self.assertEqual(len(result['candidates']), 1)
        del raw['title']
        raw['description'] = RULES['mythril']
        item = _adapt(raw, config, 'contract.sol', Path('/tmp'), {})[0]
        self.assertNotIn('detector', item)

    def test_different_operation_category_and_semantics_do_not_merge(self):
        reports = [warning('a'), warning('b', 'mythril'), warning('nearby', lines=[6]),
                   warning('category', category='SWC-107'),
                   warning('other-rule', detector='unreviewed-rule'),
                   warning('other-tool', source='unreviewed-tool')]
        result = align(reports)
        self.assertEqual(len(result['candidates']), 5)
        self.assertIn({'a', 'b'}, [set(c['record_ids']) for c in result['candidates']])

    def test_explicit_state_or_trigger_constraints_are_not_dropped(self):
        for changes in ({'state_variables': ['balance']}, {'state_variables': ['credit']},
                        {'trigger': 'only when owner calls'}, {'trigger': 'only when guest calls'}):
            with self.subTest(changes=changes):
                result = align([warning('a', **changes), warning('b', **changes)])
                self.assertEqual(len(result['candidates']), 2)
                self.assertTrue(all(a['reason'] == 'unverified_explicit_constraints'
                                    for a in result['alignment_audit']))

    def test_same_free_text_is_not_hypothesis_proof(self):
        result = align([warning(str(i), category='SWC-107', detector='',
                                trigger='call before balance write',
                                state_variables=['balance']) for i in range(2)])
        self.assertEqual(len(result['candidates']), 2)

    def test_ambiguous_unlocated_stale_and_function_fallback_stay_independent(self):
        for changes in ({'lines': [4, 6]}, {'lines': []}, {'snapshot_id': 'stale'},
                        {'lines': [5], 'function': 'f'},
                        {'lines': [], 'function': 'f'}):
            with self.subTest(changes=changes):
                result = align([warning('a', **changes), warning('b', **changes)])
                self.assertEqual(len(result['candidates']), 2)

    def test_single_call_fallback_is_still_not_direct_operation_grounding(self):
        source = SOURCE.replace('  b.call("");\n', '')
        reports = [warning(str(i), lines=[5], snapshot_id=source_digest(source)) for i in range(2)]
        result = align_candidates(dict(source=source, evidence=reports))
        self.assertTrue(all(r['location_status'] == 'aligned' for r in result['risk_evidence']))
        self.assertEqual(len(result['candidates']), 2)
        self.assertEqual({a['reason'] for a in result['alignment_audit']},
                         {'operation_not_directly_grounded'})

    def test_same_source_in_two_files_keeps_file_identity(self):
        result = align([warning('a'), warning('b', file='Other.sol')],
                       dependencies={'Other.sol': SOURCE})
        self.assertEqual(len(result['candidates']), 2)
        self.assertNotEqual(result['candidates'][0]['id'], result['candidates'][1]['id'])

    def test_updated_source_changes_candidate_identity(self):
        first = align([warning('a')])['candidates'][0]['id']
        source = SOURCE + '// changed snapshot\n'
        second = align_candidates(dict(source=source, evidence=[
            warning('a', snapshot_id=source_digest(source))]))['candidates'][0]['id']
        self.assertNotEqual(first, second)

    def test_unproved_record_identity_is_also_bound_to_snapshot_and_file(self):
        first = align([warning('a', detector='unknown')])['candidates'][0]['id']
        source = SOURCE + '// another snapshot\n'
        second = align_candidates(dict(source=source, evidence=[warning(
            'a', detector='unknown', snapshot_id=source_digest(source))]))['candidates'][0]['id']
        third = align([warning('a', detector='unknown')], filename='Other.sol')['candidates'][0]['id']
        self.assertEqual(len({first, second, third}), 3)

    def test_report_and_run_permutations_are_stable(self):
        reports = [warning(tool, tool) for tool in RULES]
        runs = [dict(id=tool, tool=tool, status='ok') for tool in RULES]
        expected = align(reports, tool_runs=runs)
        for permutation in itertools.permutations(reports):
            actual = align(list(permutation), tool_runs=list(reversed(runs)))
            for key in ('candidates', 'risk_evidence', 'alignment_audit'):
                self.assertEqual(actual[key], expected[key], key)
            for cid in expected['tool_matrix']:
                # The public run list retains caller order; observations are
                # compared by run identity, not by their display position.
                self.assertEqual(sorted(actual['tool_matrix'][cid], key=lambda o: o['run_id']),
                                 sorted(expected['tool_matrix'][cid], key=lambda o: o['run_id']))

    def test_duplicate_with_new_id_preserves_sources_without_new_candidate(self):
        original = align([warning('a')])
        duplicate = align([warning('a'), warning('b'), warning('m', 'mythril')])
        self.assertEqual(len(duplicate['candidates']), 1)
        self.assertEqual(duplicate['candidates'][0]['id'], original['candidates'][0]['id'])
        self.assertEqual(duplicate['candidates'][0]['record_ids'], ['a', 'b', 'm'])

    def test_silence_failure_and_conflicting_polarity_are_not_votes(self):
        reports = [warning('s'), warning('m', 'mythril', polarity='refute')]
        original = align(reports)
        runs = [dict(id='silent', tool='other', status='ok', supports=['SWC-104'],
                     scope={'files': ['contract.sol']}),
                dict(id='failed', tool='failed', status='failed')]
        result = align(reports, tool_runs=runs)
        self.assertEqual(result['candidates'], original['candidates'])
        self.assertEqual({r['polarity'] for r in result['risk_evidence']}, {'support', 'refute'})
        for row in result['tool_matrix'][result['candidates'][0]['id']]:
            if row['run_id'] in {'silent', 'failed'}:
                self.assertEqual(row['polarity'], 'neutral')

    def test_reentrancy_same_call_different_native_claims_stay_separate(self):
        result = align([warning('s', category='SWC-107', detector='reentrancy-eth'),
                        warning('m', 'mythril', category='SWC-107',
                                detector='External Call To User-Supplied Address'),
                        warning('w', 'mythril', category='SWC-107', lines=[5],
                                detector='State access after external call')])
        self.assertEqual(len(result['candidates']), 3)

    def test_gold_and_free_prose_cannot_create_identity(self):
        reports = [warning('a'), warning('b', 'mythril')]
        expected = align(reports)['candidates']
        reports[0].update(description='SECRET_TEXT', gold='SWC-107', metadata={'truth': True})
        self.assertEqual(align(reports, gold='SWC-107')['candidates'], expected)
        reports[1]['detector'] = ''
        reports[1]['description'] = RULES['mythril']
        self.assertEqual(len(align(reports)['candidates']), 2)

    def test_transfer_and_rule_operation_mismatch_do_not_merge(self):
        for source, detector in ((SOURCE.replace('.call', '.transfer'), 'unchecked-lowlevel'),
                                 (SOURCE, 'unchecked-send')):
            result = align_candidates(dict(source=source, evidence=[
                warning(str(i), detector=detector, snapshot_id=source_digest(source)) for i in range(2)]))
            self.assertEqual(len(result['candidates']), 2)

    def test_source_free_packet_keeps_all_reports_after_merge(self):
        from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
        from contract_evidence.common.schema import DEFAULT_LABELS
        value = dict(source=SOURCE, evidence=[warning(tool, tool) for tool in RULES])
        result = prepare_evidence(value, DEFAULT_LABELS)
        packet = result['packet']
        validate_packet(packet)
        self.assertEqual(len(packet['candidates']), 1)
        # Local proof cannot introduce source text / field names into the strict packet.
        rendered = json.dumps(packet)
        for secret in ('contract C', 'a.call', 'snapshot_id', 'alignment_audit', 'unchecked-lowlevel'):
            self.assertNotIn(secret, rendered)
        self.assertEqual(len(result['audit']['aligned']['risk_evidence']), 3)
        self.assertEqual(sum(f['kind'] == 'report' for f in packet['evidence']), 3)
        self.assertEqual(sum(o['observation'] == 'reported'
                             for o in packet['candidates'][0]['tool_observations']), 3)

    def test_native_label_projection_keeps_merge_and_audit_references(self):
        from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
        labels = {'solidifi_unchecked_send': 'Unchecked send',
                  'solidifi_unhandled_exceptions': 'Unhandled exception', 'no_target': 'None'}
        result = prepare_evidence(dict(source=SOURCE, evidence=[warning(t, t) for t in RULES]), labels)
        validate_packet(result['packet'])
        self.assertEqual(len(result['packet']['candidates']), 2)
        aligned = result['audit']['aligned']
        candidates = {c['id']: c for c in aligned['candidates']}
        self.assertEqual(len(aligned['alignment_audit']), 6)
        for audit in aligned['alignment_audit']:
            self.assertIn(audit['candidate_id'], candidates)
            self.assertIn(audit['record_id'], candidates[audit['candidate_id']]['record_ids'])
            self.assertIn('native_candidate_id', audit)
        self.assertTrue(all(len(c['record_ids']) == 3 for c in candidates.values()))


if __name__ == '__main__':
    unittest.main()
