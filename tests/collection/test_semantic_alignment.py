"""Canonical semantic groups preserve the narrower verifier questions."""
import copy
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests.support.paths import PROJECT_ROOT
from contract_evidence.collection.candidates import align_candidates
from contract_evidence.common.schema import source_digest


CALL_SOURCE = '''pragma solidity ^0.4.26;
contract PrivateContractCanary {
 function privateFunctionCanary(address recipientCanary) public {
  recipientCanary.call(
   ""
  );
 }
}
'''
CHAIN_SOURCE = '''pragma solidity ^0.4.26;
contract C {
 function f(address a, uint n) public {
  uint x = n;
  uint y = x;
  uint z = y;
  a.transfer(z);
 }
}
'''


def report(source, identifier, tool='slither', category='SWC-107', quote=None, **extra):
    value = dict(id=identifier, source=tool, category=category,
                 snapshot_id=source_digest(source), description='PrivateClaimCanary')
    if quote is not None:
        start = source.index(quote)
        value['location_range'] = dict(start=start, end=start + len(quote), quote=quote)
        value['quotes'] = [quote]
    value.update(extra)
    return value


def compiled(source, reports=(), version='0.4.26', include_bytecode=False, **extra):
    """Compile current source using the established offline compiler helper."""
    from scripts.analysis.prepare_compiler_ast import prepare_record
    compiler = PROJECT_ROOT / ('.local-runtime/solcx/solc-v' + version)
    if not compiler.is_file():
        raise AssertionError('Acceptance requires the installed local compiler')
    with tempfile.TemporaryDirectory() as temporary:
        result = prepare_record(dict(source=source, evidence=list(reports), **extra),
                                compiler.parent, Path(temporary) / 'compile', compiler=compiler,
                                include_bytecode=include_bytecode)
    if result['compiler_ast']['status'] != 'ok':
        raise AssertionError(result['compiler_ast'])
    return result


class SemanticAlignmentTests(unittest.TestCase):
    def groups(self, result):
        self.assertIn('semantic_alignment', result,
                      'The default alignment path must produce canonical semantic groups')
        return result['semantic_alignment']['groups']

    def test_distinct_lines_on_one_ast_call_form_consensus_without_rewriting_questions(self):
        reports = [report(CALL_SOURCE, 's', lines=[4]),
                   report(CALL_SOURCE, 'm', 'mythril', lines=[5])]
        result = align_candidates(compiled(CALL_SOURCE, reports))
        groups = self.groups(result)
        self.assertEqual(len(groups), 1)
        group = groups[0]
        self.assertEqual(group['classification'], 'consensus')
        self.assertEqual(group['alignment_status'], 'CONSENSUS')
        self.assertEqual(group['candidate_id'], group['id'])
        self.assertEqual(group['candidate_swc_hypotheses'], ['SWC-107'])
        self.assertTrue(group['anchor_nodes'])
        self.assertTrue(group['tool_provenance'])
        self.assertTrue(group['routing_policy'])
        self.assertEqual(group['record_ids'], ['m', 's'])
        self.assertEqual(group['independent_tools'], ['mythril', 'slither'])
        self.assertEqual({m['basis'] for m in group['matches']}, {'same_sink'})
        self.assertEqual(len(result['candidates']), 2, 'Site grouping does not prove native question equivalence')
        for candidate in result['candidates']:
            self.assertEqual(candidate['alignment_metadata']['group_ids'], [group['id']])
            self.assertEqual(candidate['category'], 'SWC-107')

    def test_identical_non_sink_reports_without_dependency_never_become_consensus(self):
        source = 'contract C { function f(uint n) public pure returns(uint){uint x=n;return x;} }'
        value = compiled(source, [report(source, 'a', quote='uint x=n'),
                                  report(source, 'b', 'mythril', quote='uint x=n')])
        for k in (0, 3):
            with self.subTest(k=k):
                groups = self.groups(align_candidates(value, alignment_k_hop=k))
                self.assertEqual(len(groups), 2)
                self.assertEqual(len({g['id'] for g in groups}), 2)
                self.assertTrue(all(len(g['record_ids']) == 1 and g['classification'] != 'consensus' for g in groups))
                self.assertTrue(all(not g['matches'] and not g['sink_ids'] for g in groups))

    def test_identical_source_reports_need_actual_nonzero_path_and_positive_k(self):
        source = 'contract C { function f(address a,uint n) public {uint x=n;a.transfer(x);} }'
        value = compiled(source, [report(source, 'a', quote='uint x=n'),
                                  report(source, 'b', 'mythril', quote='uint x=n')])
        groups = self.groups(align_candidates(value, alignment_k_hop=0))
        self.assertEqual(len(groups), 2)
        self.assertEqual(len({g['id'] for g in groups}), 2)
        self.assertTrue(all(g['classification'] != 'consensus' for g in groups))
        groups = self.groups(align_candidates(value, alignment_k_hop=3))
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]['classification'], 'consensus')
        self.assertTrue(groups[0]['sink_ids'])
        self.assertEqual(groups[0]['matches'][0]['basis'], 'unique_sink_convergence')
        paths = groups[0]['matches'][0]['paths']
        self.assertEqual({p['report_id'] for p in paths}, {'a', 'b'})
        self.assertTrue(all(p['hops'] > 0 and p['edge_ids'] for p in paths))
        self.assertEqual(paths[0]['node_ids'], paths[1]['node_ids'])

    def test_cross_category_same_sink_is_conflict_with_both_original_views(self):
        quote = 'recipientCanary.call(\n   ""\n  )'
        reports = [report(CALL_SOURCE, 's', quote=quote),
                   report(CALL_SOURCE, 'm', 'mythril', 'SWC-105', quote)]
        result = align_candidates(compiled(CALL_SOURCE, reports))
        groups = self.groups(result)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]['classification'], 'conflict')
        self.assertEqual(groups[0]['alignment_status'], 'CONFLICT')
        self.assertEqual(groups[0]['categories'], ['SWC-105', 'SWC-107'])
        self.assertEqual({c['category'] for c in result['candidates']}, {'SWC-105', 'SWC-107'})
        self.assertEqual({r['category'] for r in result['risk_evidence']}, {'SWC-105', 'SWC-107'})

    def test_same_line_two_sinks_remain_ambiguous_but_exact_ranges_are_distinct(self):
        source = 'contract C { function f(address a, address b) public { a.call(""); b.call(""); } }'
        reports = [report(source, 's', lines=[1]), report(source, 'm', 'mythril', lines=[1])]
        record = compiled(source, reports)
        result = align_candidates(record)
        groups = self.groups(result)
        self.assertEqual(len(groups), 2)
        native = [g for g in groups if g['record_ids']]
        structural = [g for g in groups if g['structural_pending']]
        self.assertEqual(len(native), 2)
        self.assertEqual(len(structural), 2)
        self.assertTrue(all(g['classification'] == 'conflict' and g['consensus_vote_count'] == 0 for g in native))
        self.assertTrue(all(v['status'] == 'expanded' and v['is_ambiguous_expansion']
                            and v['association_precision'] == 'ambiguous_line_expansion'
                            for v in result['semantic_alignment']['report_locations'].values()))
        self.assertEqual({source[a['start']:a['end']] for v in result['semantic_alignment']['report_locations'].values()
                          for a in v['anchors']}, {'a.call("")', 'b.call("")'})
        record['evidence'] = [report(source, 's', quote='a.call("")'),
                              report(source, 'm', 'mythril', quote='b.call("")')]
        self.assertEqual(len(self.groups(align_candidates(record))), 2)

    def test_true_directed_path_inside_bound_and_outside_bound(self):
        reports = [report(CHAIN_SOURCE, 'start', quote='uint x = n'),
                   report(CHAIN_SOURCE, 'sink', 'mythril', quote='a.transfer(z)')]
        record = compiled(CHAIN_SOURCE, reports)
        default = align_candidates(record)
        self.groups(default)
        self.assertEqual(default['semantic_alignment']['k_hop'], 3)
        inside = align_candidates(record, alignment_k_hop=3)
        groups = self.groups(inside)
        self.assertEqual(len(groups), 1)
        matches = [m for m in groups[0]['matches'] if m['basis'] == 'dependency_path']
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]['hops'], 3)
        self.assertEqual(len(matches[0]['edge_ids']), 3)
        self.assertEqual(len(self.groups(align_candidates(record, alignment_k_hop=2))), 2)
        self.assertEqual(len(self.groups(align_candidates(record, alignment_k_hop=0))), 2)

    def test_pairwise_bridge_does_not_create_transitive_component(self):
        reports = [report(CHAIN_SOURCE, 'a', quote='uint x = n'),
                   report(CHAIN_SOURCE, 'b', 'mythril', quote='uint y = x'),
                   report(CHAIN_SOURCE, 'c', 'smartcheck', quote='a.transfer(z)')]
        record = compiled(CHAIN_SOURCE, reports)
        self.groups(align_candidates(record))
        groups = self.groups(align_candidates(record, alignment_k_hop=2))
        self.assertFalse(any(set(g['record_ids']) == {'a', 'b', 'c'} for g in groups))
        self.assertEqual(sorted(r for g in groups for r in g['record_ids']), ['a', 'b', 'c'])

    def test_duplicate_rerun_and_copied_descendant_do_not_add_independent_votes(self):
        quote = 'recipientCanary.call(\n   ""\n  )'
        reports = [report(CALL_SOURCE, 'root', quote=quote),
                   report(CALL_SOURCE, 'repeat', quote=quote, tool_run_id='rerun'),
                   report(CALL_SOURCE, 'copy', 'mythril', quote=quote, parents=['root']),
                   report(CALL_SOURCE, 'generated', 'source_patterns', quote=quote)]
        group = self.groups(align_candidates(compiled(CALL_SOURCE, reports)))[0]
        self.assertEqual(group['classification'], 'single_tool')
        self.assertEqual(group['independent_tools'], ['slither'])
        self.assertEqual(set(group['record_ids']), {'root', 'repeat', 'copy', 'generated'})

    def test_generated_only_has_no_votes_and_does_not_invent_structural_gap(self):
        reports = [report(CALL_SOURCE, 'generated', 'source_patterns',
                          quote='recipientCanary.call(\n   ""\n  )')]
        result = align_candidates(compiled(CALL_SOURCE, reports))
        group = self.groups(result)[0]
        self.assertEqual(group['classification'], 'opaque')
        self.assertEqual(group['independent_tools'], [])
        self.assertIn('generated_hypotheses_only', group['opaque_reasons'])
        self.assertEqual({f['kind'] for f in result['semantic_alignment']['opaque_regions']}, {'structure_bs1'})
        self.assertEqual(result['semantic_alignment']['unresolved_gap_count'], 1)
        structural = [g for g in self.groups(result) if g['structural_pending']]
        self.assertEqual(len(structural), 1)
        self.assertEqual(len(self.groups(result)), 1)
        self.assertEqual(structural[0]['candidate_swc_hypotheses'], ['SWC-104', 'SWC-107'])

    def test_generated_cross_category_proposals_remain_zero_vote_opaque(self):
        quote = 'recipientCanary.call(\n   ""\n  )'
        value = compiled(CALL_SOURCE, [report(CALL_SOURCE, 'a', 'source_patterns', quote=quote),
                                       report(CALL_SOURCE, 'b', 'small_model_candidates', 'SWC-105', quote)])
        result = align_candidates(value)
        self.assertEqual(len(self.groups(result)), 1)
        group = self.groups(result)[0]
        self.assertEqual(group['classification'], 'opaque')
        self.assertEqual(group['independent_tools'], [])
        self.assertEqual(group['categories'], ['SWC-104', 'SWC-105', 'SWC-107'])
        self.assertTrue(group['structural_pending'])
        self.assertEqual(group['consensus_vote_count'], 0)
        self.assertEqual({r['category'] for r in result['risk_evidence']}, {'SWC-105', 'SWC-107'})

    def test_copied_report_at_another_site_does_not_relocate_parent_tool_vote(self):
        source = 'contract C { function f(address a,address b) public { a.call(""); b.call(""); } }'
        value = compiled(source, [report(source, 'a', quote='a.call("")'),
                                  report(source, 'b', 'mythril', quote='b.call("")', parents=['a'])])
        group = next(g for g in self.groups(align_candidates(value)) if g['record_ids'] == ['b'])
        self.assertEqual(group['independent_tools'], [])
        self.assertEqual(group['classification'], 'opaque')

    def test_routing_is_guard_aware_plan_without_execution_or_probability_claim(self):
        quote = 'recipientCanary.call(\n   ""\n  )'
        value = compiled(CALL_SOURCE, [report(CALL_SOURCE, 'a', quote=quote),
                                       report(CALL_SOURCE, 'b', 'mythril', quote=quote)])
        plan = self.groups(align_candidates(value))[0]['routing_policy']
        self.assertEqual(plan['stages'], ['guard_counterexample_check'])
        self.assertEqual((plan['samples'], plan['conditional_max_samples']), (1, 1))
        self.assertTrue(plan['guard_review'])
        self.assertEqual(plan['status'], 'planned_only')
        value['evidence'][1]['category'] = 'SWC-105'
        plan = self.groups(align_candidates(value))[0]['routing_policy']
        self.assertEqual(plan['stages'], ['read_evidence', 'evaluate_trigger', 'review_protection'])
        self.assertEqual((plan['samples'], plan['conditional_max_samples']), (1, 3))
        self.assertEqual(plan['sampling_condition'], 'unresolved_after_guard_review')

    def test_unique_dataflow_convergence_retains_two_actual_source_paths(self):
        source = '''contract C {
 function f(address a,uint x,uint y) public {
  uint first = x;
  uint second = y;
  a.transfer(first + second);
 }
}
'''
        value = compiled(source, [report(source, 'a', quote='uint first = x'),
                                  report(source, 'b', 'mythril', quote='uint second = y')])
        group = self.groups(align_candidates(value))[0]
        self.assertEqual(group['record_ids'], ['a', 'b'])
        witness = group['matches'][0]
        self.assertEqual(witness['basis'], 'unique_sink_convergence')
        self.assertEqual(len(witness['paths']), 2)
        self.assertTrue(all(p['edge_ids'] and p['node_ids'][-1] == witness['sink_id'] for p in witness['paths']))

    def test_columns_select_distinct_same_line_calls_and_files_never_converge(self):
        source = 'contract C { function f(address a,address b) public { a.call(""); b.call(""); } }'
        reports = [report(source, 'a', source_point=dict(line=1, column=source.index('a.call'), column_base=0, column_unit='character')),
                   report(source, 'b', 'mythril', source_point=dict(line=1, column=source.index('b.call'), column_base=0, column_unit='character'))]
        result = align_candidates(compiled(source, reports))
        self.assertEqual(len(self.groups(result)), 2)
        self.assertTrue(all(l['status'] == 'mapped' for l in result['semantic_alignment']['report_locations'].values()))
        reports = [report(source, 'a', quote='a.call("")'),
                   report(source, 'b', 'mythril', quote='a.call("")', file='Other.sol')]
        result = align_candidates(compiled(source, reports, dependencies={'Other.sol': source}))
        self.assertEqual(len(self.groups(result)), 4)
        self.assertEqual(len([g for g in self.groups(result) if g['record_ids']]), 2)
        self.assertEqual(len([g for g in self.groups(result) if g['classification'] == 'blind_spot']), 2)
        self.assertEqual({g['anchor_nodes'][0]['file'] for g in self.groups(result)}, {'contract.sol', 'Other.sol'})

    def test_polarity_conflict_survives_failed_runs_and_duplicate_majority(self):
        quote = 'recipientCanary.call(\n   ""\n  )'
        reports = [report(CALL_SOURCE, 's', quote=quote),
                   report(CALL_SOURCE, 'm', 'mythril', quote=quote, polarity='refute')]
        record = compiled(CALL_SOURCE, reports,
                          tool_runs=[dict(id='slither', tool='slither', status='failed')])
        group = self.groups(align_candidates(record))[0]
        self.assertEqual(group['classification'], 'conflict')
        self.assertEqual(group['independent_tools'], ['mythril', 'slither'])

    def test_unattached_structural_regions_are_coverage_gaps_without_fake_high_risk_groups(self):
        source = '''pragma solidity ^0.8.0;
contract C { function f(uint x) public pure returns (uint) {
 assembly { x := add(x, 1) }
 unchecked { return x + 1; }
} }
'''
        result = align_candidates(compiled(source, version='0.8.28'))
        groups = self.groups(result)
        self.assertEqual({r['kind'] for r in result['semantic_alignment']['opaque_regions']},
                         {'inline_assembly', 'unchecked'})
        self.assertEqual(groups, [])
        self.assertEqual(result['candidates'], [])
        self.assertEqual(result['risk_evidence'], [])

    def test_successful_capable_covered_silence_is_conflict_but_timeout_is_not(self):
        quote = 'recipientCanary.call(\n   ""\n  )'
        value = compiled(CALL_SOURCE, [report(CALL_SOURCE, 's', quote=quote)])
        for status, supports, scope, expected in (
                ('ok', ['SWC-107'], {'files': ['contract.sol']}, 'conflict'),
                ('timeout', ['SWC-107'], {'files': ['contract.sol']}, 'single_tool'),
                ('failed', ['SWC-107'], {'files': ['contract.sol']}, 'single_tool'),
                ('ok', None, {'files': ['contract.sol']}, 'single_tool'),
                ('ok', ['SWC-107'], None, 'single_tool')):
            with self.subTest(status=status, supports=supports, scope=scope):
                value['tool_runs'] = [dict(id='m', tool='mythril', status=status,
                                          supports=supports, scope=scope)]
                group = self.groups(align_candidates(value))[0]
                self.assertEqual(group['classification'], expected)
                self.assertEqual(group['independent_tools'], ['slither'])

    def test_path_compatibility_registry_does_not_merge_unrelated_categories(self):
        value = compiled(CHAIN_SOURCE)
        for left, right, expected in (('SWC-107', 'SWC-124', 1),
                                      ('SWC-105', 'SWC-112', 1),
                                      ('SWC-107', 'SWC-105', 1),
                                      ('SWC-101', 'SWC-116', 2),
                                      ('unknown', 'SWC-107', 2)):
            with self.subTest(left=left, right=right):
                value['evidence'] = [report(CHAIN_SOURCE, 'a', category=left, quote='uint x = n'),
                                     report(CHAIN_SOURCE, 'b', 'mythril', right, 'a.transfer(z)')]
                groups = self.groups(align_candidates(value))
                self.assertEqual(len(groups), expected)
                if expected == 1:
                    self.assertEqual(groups[0]['classification'], 'conflict')

    def test_high_risk_sink_with_assembly_is_no_alert_blind_spot(self):
        source = 'contract C { function f(address a) public { a.call(""); assembly { let x := 1 } } }'
        result = align_candidates(compiled(source))
        groups = self.groups(result)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]['alignment_status'], 'BLIND_SPOT')
        self.assertEqual(groups[0]['record_ids'], [])
        self.assertTrue(groups[0]['opaque_features'])
        self.assertTrue(groups[0]['anchor_nodes'])
        self.assertIn('fallback_slice', groups[0])
        fallback = groups[0]['fallback_slice']
        self.assertEqual(fallback['character_limit'], 4096)
        self.assertTrue(fallback['ranges'])
        self.assertLessEqual(sum(r['end'] - r['start'] for r in fallback['ranges']), 4096)

    def test_function_header_expands_all_matching_sinks_without_arbitrary_first_choice(self):
        source = '''contract C {
 function f(address a, address b) public {
  a.call("");
  b.call("");
 }
}
'''
        reports = [report(source, 'broad', 'mythril', function='f', lines=[2]),
                   report(source, 'a', quote='a.call("")'),
                   report(source, 'b', quote='b.call("")')]
        result = align_candidates(compiled(source, reports))
        groups = self.groups(result)
        self.assertEqual(result['semantic_alignment']['report_locations']['broad']['status'], 'expanded')
        self.assertEqual({frozenset(g['record_ids']) for g in groups},
                         {frozenset({'broad', 'a'}), frozenset({'broad', 'b'})})
        broad_question = next(c for c in result['candidates'] if c['record_ids'] == ['broad'])
        self.assertEqual(set(broad_question['alignment_metadata']['group_ids']), {g['id'] for g in groups})

    def test_reported_sink_in_partial_assembly_function_keeps_exact_consensus(self):
        source = 'contract C { function f(address a) public { a.call(""); assembly { let x := 1 } } }'
        reports = [report(source, 's', quote='a.call("")'),
                   report(source, 'm', 'mythril', quote='a.call("")')]
        result = align_candidates(compiled(source, reports))
        groups = self.groups(result)
        reported = next(g for g in groups if set(g['record_ids']) == {'s', 'm'})
        self.assertEqual(reported['classification'], 'consensus')
        self.assertTrue(reported['opaque_reasons'])
        self.assertEqual(result['semantic_alignment']['graph_status'], 'partial')

    def test_storage_backed_call_then_same_access_decrement_has_effect_witness(self):
        source = '''contract C {
 mapping(address => uint) balances;
 function f(uint amount) public {
  msg.sender.call.value(balances[msg.sender])("");
  balances[msg.sender] -= amount;
 }
}
'''
        reports = [report(source, 's', quote='msg.sender.call.value(balances[msg.sender])("")'),
                   report(source, 'm', 'mythril', quote='balances[msg.sender] -= amount')]
        result = align_candidates(compiled(source, reports))
        group = self.groups(result)[0]
        self.assertEqual(group['record_ids'], ['m', 's'])
        self.assertTrue(any(m['basis'] == 'dependency_path' and m['hops'] == 1 for m in group['matches']))

    def test_verified_pairing_call_is_blind_spot_but_name_and_comment_are_not(self):
        source = '''pragma solidity ^0.8.0;
contract C {
 function f(bytes memory data) public view returns (bool) {
  (bool ok,) = address(8).staticcall(data);
  return ok;
 }
}
'''
        result = align_candidates(compiled(source, version='0.8.28'))
        groups = self.groups(result)
        self.assertTrue(any(g['alignment_status'] == 'BLIND_SPOT' and g['opaque_features'] for g in groups))
        lookalike = '''contract ZKP {
 function verifyProof(address a) public { // assembly unchecked pairing
  a.call("assembly unchecked");
 }
}
'''
        result = align_candidates(compiled(lookalike))
        self.assertEqual(len(self.groups(result)), 1)
        self.assertEqual(self.groups(result)[0]['candidate_swc_hypotheses'], ['SWC-104'])
        self.assertEqual({f['kind'] for f in result['semantic_alignment']['opaque_regions']}, {'structure_bs1'})
        self.assertFalse(any(f['kind'] in {'inline_assembly', 'unchecked', 'cryptographic_precompile'}
                             for f in result['semantic_alignment']['opaque_regions']))

    def test_missing_ast_preserves_legacy_question_equivalence_and_reports_limits(self):
        source = 'contract C { function f(address a) public { a.call(""); } }'
        reports = [report(source, 's', category='SWC-104', quote='a.call("")', detector='unchecked-lowlevel'),
                   report(source, 'm', 'mythril', 'SWC-104', 'a.call("")',
                          detector='Unchecked return value from external call.')]
        result = align_candidates(dict(source=source, evidence=reports))
        self.groups(result)
        self.assertEqual(len(result['candidates']), 1)
        self.assertEqual(result['semantic_alignment']['graph_status'], 'unavailable')
        self.assertTrue(result['semantic_alignment']['limitations'])

    def test_permutations_and_hash_seeds_do_not_change_canonical_groups(self):
        quote = 'recipientCanary.call(\n   ""\n  )'
        reports = [report(CALL_SOURCE, 's', quote=quote),
                   report(CALL_SOURCE, 'm', 'mythril', 'SWC-105', quote),
                   report(CALL_SOURCE, 't', 'smartcheck', quote=quote)]
        record = compiled(CALL_SOURCE, reports)
        expected = self.groups(align_candidates(record))
        for permutation in itertools.permutations(reports):
            self.assertEqual(self.groups(align_candidates(dict(record, evidence=list(permutation)))), expected)
        code = ('import json,sys; from contract_evidence.collection.candidates import align_candidates; '
                'print(json.dumps(align_candidates(json.load(sys.stdin))["semantic_alignment"]["groups"],sort_keys=True))')
        for seed in ('1', '79'):
            process = subprocess.run([sys.executable, '-B', '-c', code], input=json.dumps(record),
                                     text=True, capture_output=True, check=True, cwd=PROJECT_ROOT,
                                     env=dict(os.environ, PYTHONHASHSEED=seed, CUDA_VISIBLE_DEVICES='',
                                              HF_HUB_OFFLINE='1', TRANSFORMERS_OFFLINE='1',
                                              PYTHONDONTWRITEBYTECODE='1'))
            self.assertEqual(json.loads(process.stdout), expected)

    def test_k_rejects_boolean_fraction_string_and_negative(self):
        record = dict(source=CALL_SOURCE, evidence=[])
        self.groups(align_candidates(record))
        for value in (True, False, -1, 1.5, '2', None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                align_candidates(record, alignment_k_hop=value)

    def test_direct_alignment_recovers_only_verified_existing_native_categories(self):
        cases = [('slither', 'controlled-array-length', None, 'SWC-124'),
                 ('smartcheck', 'SOLIDITY_GAS_LIMIT_IN_LOOPS', None, 'SWC-128'),
                 ('slither', 'tx-origin', None, 'SWC-115'),
                 ('slither', 'controlled-delegatecall', None, 'SWC-112'),
                 ('slither', 'uninitialized-storage', None, 'SWC-109'),
                 ('mythril', '', 'SWC-106', 'SWC-106')]
        for tool, detector, native, expected in cases:
            with self.subTest(tool=tool, detector=detector):
                raw = report(CALL_SOURCE, 'r', tool, 'unknown', lines=[4], detector=detector, tool_run_id='qualified')
                if native:
                    raw['native_category'] = native
                value = dict(source=CALL_SOURCE, evidence=[raw], tool_runs=[dict(id='qualified', tool=tool, status='ok')])
                before = copy.deepcopy(value)
                result = align_candidates(value)
                self.assertEqual([c['category'] for c in result['candidates']], [expected])
                self.assertEqual(result['risk_evidence'][0]['category'], expected)
                self.assertEqual(self.groups(result)[0]['candidate_swc_hypotheses'], [expected])
                self.assertEqual(result['original_evidence'][0]['category'], 'unknown')
                self.assertEqual(result['coordinate_audit']['r']['original']['category'], 'unknown')
                if native:
                    self.assertEqual(result['original_evidence'][0]['native_category'], native)
                self.assertEqual(result['report_normalization']['changes'][0]['from'], 'unknown')
                self.assertEqual(result['report_normalization']['changes'][0]['to'], expected)
                self.assertIsNone(result['report_normalization']['changes'][0]['projection'])
                self.assertEqual(result['report_normalization']['out_of_scope_categories'], [])
                self.assertEqual(value, before)

    def test_direct_alignment_leaves_unqualified_native_and_fake_prose_unknown(self):
        raw = report(CALL_SOURCE, 'r', category='unknown', lines=[4], detector='controlled-array-length', tool_run_id='qualified')
        for reports, runs in (
                ([raw], []),
                ([dict(raw, tool_run_id='missing')], [dict(id='qualified', tool='slither')]),
                ([raw], [dict(id='qualified', tool='mythril')]),
                ([dict(raw, detector='unregistered', description='controlled-array-length SWC-124')],
                 [dict(id='qualified', tool='slither')])):
            with self.subTest(reports=reports, runs=runs):
                result = align_candidates(dict(source=CALL_SOURCE, evidence=reports, tool_runs=runs))
                self.assertEqual(result['candidates'][0]['category'], 'unknown')
                self.assertEqual(result.get('report_normalization', {}).get('changes', []), [])

    def test_direct_native_mapping_preserves_known_conflicts_and_ignores_source_truth_prose(self):
        raw = report(CALL_SOURCE, 'r', 'smartcheck', 'SWC-104', lines=[4],
                     detector='SOLIDITY_GAS_LIMIT_IN_LOOPS', tool_run_id='qualified')
        value = dict(source=CALL_SOURCE, evidence=[raw], tool_runs=[dict(id='qualified', tool='smartcheck')])
        result = align_candidates(value)
        self.assertEqual(result['candidates'][0]['category'], 'SWC-104')
        self.assertIn('report_normalization', result)
        self.assertEqual(result['report_normalization']['conflicts'],
                         [dict(report_id='r', stored='SWC-104', mapped='SWC-128')])
        changed = copy.deepcopy(value)
        changed.update(source=CALL_SOURCE + '// SWC-101\n', truth='SWC-101', labels={'SWC-101': 'gold'})
        changed['evidence'][0].update(description='Use SWC-105 instead', snapshot_id=source_digest(changed['source']))
        other = align_candidates(changed)
        self.assertEqual(other['candidates'][0]['category'], 'SWC-104')
        self.assertEqual(other['report_normalization'], result['report_normalization'])


if __name__ == '__main__':
    unittest.main()
