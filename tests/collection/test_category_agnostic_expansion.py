"""Unknown warning categories retain complete, bounded uncertain associations."""
import copy
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.collection.report_locations import bind_report_locations, normalize_report_coordinates
from tests.collection.test_semantic_alignment import compiled, report


def call_source(count):
    return ('pragma solidity 0.8.33;\ncontract C {\n'
            ' function f(address payable a) public {\n'
            + ''.join('  a.call("' + str(i) + '");\n' for i in range(count))
            + ' }\n function g(address a) public { a.call("g"); }\n}')


class CategoryAgnosticLocationTests(unittest.TestCase):
    def prepared(self, source):
        from tests.collection.test_report_locations import ReportLocationTests
        return ReportLocationTests().prepared(source)

    def bind(self, source, reports, *, damage=None, cap=3):
        record, primary, files = self.prepared(source)
        if damage:
            damage(files[primary]['index'])
        before = copy.deepcopy((reports, files))
        normalized, audit = normalize_report_coordinates(reports, files=files,
            compiler_artifact=record['compiler_ast'], primary_file=primary)
        locations = bind_report_locations(normalized, files, audit, max_ambiguity_sinks=cap)
        self.assertEqual((reports, files), before)
        return normalized, audit, locations

    def test_unknown_function_header_expands_complete_one_or_three_sink_inventory(self):
        # Removing the post-binding HIGH refinement must lose these endpoints.
        for count in (1, 3):
            source = call_source(count)
            raw = dict(id='r', source='slither', category='unknown', detector='new-security-rule', lines=[3])
            normalized, audit, locations = self.bind(source, [raw])
            location = locations['r']
            with self.subTest(count=count):
                self.assertEqual(location['status'], 'expanded', location)
                self.assertEqual(location['association_precision'], 'category_agnostic_expansion')
                self.assertEqual([source[a['start']:a['end']] for a in location['anchors']],
                                 ['a.call("' + str(i) + '")' for i in range(count)])
                for value in [location] + location['anchors']:
                    self.assertTrue(value['is_expanded'])
                    self.assertTrue(value['category_agnostic'])
                    self.assertTrue(value['is_ambiguous_expansion'])
                self.assertEqual(normalized[0]['category'], 'unknown')
                self.assertEqual(audit['r']['original'], raw)

    def test_ambiguous_line_uses_complete_function_inventory_not_line_subset(self):
        source = call_source(3).replace('a.call("0");\n  a.call("1");', 'a.call("0"); a.call("1");')
        location = self.bind(source, [dict(id='r', source='slither', category='unknown', lines=[4])])[2]['r']
        self.assertEqual(location['status'], 'expanded', location)
        self.assertEqual([source[a['start']:a['end']] for a in location['anchors']],
                         ['a.call("0")', 'a.call("1")', 'a.call("2")'])

    def test_four_function_sinks_emit_audited_gap_without_arbitrary_subset(self):
        source = call_source(4)
        location = self.bind(source, [dict(id='r', source='slither', category='unknown', lines=[3])])[2]['r']
        self.assertEqual(location['status'], 'unresolved')
        self.assertIn('expansion_sink_limit_exceeded', location['reasons'])
        self.assertEqual(location['candidate_sink_count'], 4)
        self.assertEqual(len(location['candidate_ast_ids']), 4)
        self.assertFalse(location.get('anchors'))

    def test_native_graph_node_limit_cannot_expand_a_truncated_three_of_four_inventory(self):
        # Trusting the saturated graph's three retained calls must lose this gap.
        from contract_evidence.source.alignment_scopes import verified_ast_context
        from contract_evidence.source.semantic_dependencies import build_discovery_semantic_graph, _call_kind
        source = ('pragma solidity 0.8.33;\ncontract C {\n'
                  ' function f(address a, uint n) public {\n'
                  '  a.call("0");\n  a.call("1");\n  a.call("2");\n'
                  '  uint x = n;\n' + '  x = x + 1;\n' * 2200
                  + '  a.call("3");\n }\n}')
        record, primary, files = self.prepared(source)
        context = verified_ast_context(files[primary]['index'])
        calls = [node for node in context['raw'].values() if _call_kind(node) == 'external_call']
        self.assertEqual(len(calls), 4)
        self.assertTrue(all(node['id'] in context['nodes'] for node in calls))
        graph = build_discovery_semantic_graph(files[primary]['index'], primary)
        self.assertEqual(len(graph['nodes']), 4096)
        self.assertIn('node_limit_4096', graph['limitations'])
        self.assertEqual(sorted(source[graph['nodes'][key]['start']:graph['nodes'][key]['end']]
                                for key in graph['sinks']),
                         ['a.call("0")', 'a.call("1")', 'a.call("2")'])
        reports = [dict(id='unknown', source='slither', category='unknown', lines=[3]),
                   dict(id='known', source='slither', category='SWC-107', lines=[3]),
                   dict(id='alternatives', source='slither', category='SWC-107', quotes=['a.call']),
                   dict(id='exact', source='slither', category='SWC-107', lines=[4])]
        before = copy.deepcopy((record['compiler_ast'], reports, files, graph))
        normalized, audit = normalize_report_coordinates(reports, files=files,
            compiler_artifact=record['compiler_ast'], primary_file=primary)
        locations = bind_report_locations(normalized, files, audit)
        for identifier in ('unknown', 'known', 'alternatives'):
            with self.subTest(identifier=identifier):
                location = locations[identifier]
                self.assertEqual(location['status'], 'unresolved', location)
                self.assertIn('incomplete_sink_inventory', location['reasons'])
                self.assertIn('node_limit_4096', location['graph_limitations'])
                self.assertFalse(location.get('anchors'))
                self.assertNotIn('alternative_count', location)
                self.assertNotIn('candidate_sink_count', location)
        self.assertEqual(locations['exact']['status'], 'mapped')
        self.assertEqual(locations['exact']['association_precision'], 'native_exact')
        self.assertEqual((record['compiler_ast'], reports, files, graph), before)
        record['evidence'] = reports[:2]
        result = align_candidates(record)
        for group in result['semantic_alignment']['groups']:
            if not group['record_ids']:
                continue
            self.assertEqual(group['alignment_status'], 'OPAQUE_HIGH')
            self.assertEqual(group['consensus_vote_count'], 0)
            self.assertFalse(group['counts_for_consensus'])
            self.assertEqual(group['native_precise_anchor']['ranges'], [])
            self.assertGreater(group['routing_policy']['samples'], 0)
        self.assertFalse(result['semantic_alignment']['suppressed_blind_hits'])

    def test_cap_override_uses_complete_inventory(self):
        source = call_source(4)
        location = self.bind(source, [dict(id='r', source='slither', category='unknown', lines=[3])], cap=4)[2]['r']
        self.assertEqual(location['status'], 'expanded', location)
        self.assertEqual(len(location['anchors']), 4)

    def test_native_graph_node_limit_cannot_promote_one_retained_call_to_native_exact(self):
        from contract_evidence.source.semantic_dependencies import build_discovery_semantic_graph
        source = ('pragma solidity 0.8.33;\ncontract C {\n'
                  ' function f(address a, uint n) public {\n'
                  '  a.call("0");\n  uint x = n;\n' + '  x = x + 1;\n' * 2200
                  + '  a.call("1");\n  a.call("2");\n  a.call("3");\n }\n}')
        record, primary, files = self.prepared(source)
        graph = build_discovery_semantic_graph(files[primary]['index'], primary)
        self.assertEqual(len(graph['nodes']), 4096)
        self.assertIn('node_limit_4096', graph['limitations'])
        self.assertEqual([source[graph['nodes'][key]['start']:graph['nodes'][key]['end']]
                          for key in graph['sinks']], ['a.call("0")'])
        reports = [dict(id='alternatives', source='slither', category='SWC-107', quotes=['a.call']),
                   dict(id='exact', source='slither', category='SWC-107', lines=[4])]
        normalized, audit = normalize_report_coordinates(reports, files=files,
            compiler_artifact=record['compiler_ast'], primary_file=primary)
        self.assertEqual(len(audit['alternatives']['coordinates']['quotes']['matches'][0]), 4)
        locations = bind_report_locations(normalized, files, audit)
        self.assertEqual(locations['alternatives']['status'], 'unresolved', locations['alternatives'])
        self.assertIn('incomplete_sink_inventory', locations['alternatives']['reasons'])
        self.assertFalse(locations['alternatives'].get('anchors'))
        self.assertNotIn('association_precision', locations['alternatives'])
        self.assertEqual(locations['exact']['status'], 'mapped')
        self.assertEqual(locations['exact']['association_precision'], 'native_exact')

    def test_known_category_uses_separate_uncertainty_path_without_claiming_a_match(self):
        source = call_source(1)
        raw = dict(id='r', source='slither', category='SWC-115', lines=[3])
        normalized, _, locations = self.bind(source, [raw])
        self.assertEqual(locations['r']['status'], 'expanded', locations['r'])
        self.assertEqual(locations['r']['association_precision'], 'category_agnostic_expansion')
        self.assertEqual(normalized[0]['category'], 'SWC-115')

    def test_inventory_includes_storage_and_destruction_not_just_calls(self):
        source = ('pragma solidity 0.8.33;\ncontract C { uint x;\n'
                  ' function f(address payable a) public {\n'
                  ' a.call("");\n x=1;\n selfdestruct(a);\n }\n}')
        location = self.bind(source, [dict(id='r', source='slither', category='unknown', lines=[3])])[2]['r']
        self.assertEqual(location['status'], 'expanded', location)
        self.assertEqual([source[a['start']:a['end']] for a in location['anchors']],
                         ['a.call("")', 'x=1', 'selfdestruct(a)'])
        self.assertEqual([a['kind'] for a in location['anchors']],
                         ['external_call', 'storage_write', 'destruction'])

    def test_missing_normalized_sink_cannot_reduce_four_sink_inventory_below_cap(self):
        source = call_source(4)
        def remove_sink(index):
            index['ast_nodes'] = [n for n in index['ast_nodes'] if not (
                n['kind'] == 'FunctionCall' and source[n['start']:n['end']] == 'a.call("3")')]
        location = self.bind(source, [dict(id='r', source='slither', category='unknown', lines=[3])],
                             damage=remove_sink)[2]['r']
        self.assertNotEqual(location['status'], 'expanded', location)
        self.assertFalse(location.get('anchors'))

    def test_verified_function_without_graph_sinks_stays_unresolved(self):
        source = 'pragma solidity 0.8.33;\ncontract C {\n function f(uint n) public {\n uint y=n;\n }\n}'
        location = self.bind(source, [dict(id='r', source='slither', category='unknown', lines=[3])])[2]['r']
        self.assertNotEqual(location['status'], 'expanded', location)
        self.assertFalse(location.get('anchors'))

    def test_noise_pc_coordinate_and_function_conflicts_cannot_expand(self):
        source = call_source(1)
        start = source.index('function f')
        reports = [dict(id='style', source='slither', category='unknown', detector='naming-convention', lines=[3]),
                   dict(id='pc', source='mythril', category='unknown', lines=[3], bytecode_location=dict(pc=0)),
                   dict(id='quote', source='slither', category='unknown', lines=[3], quotes=['absent operation']),
                   dict(id='source', source='slither', category='unknown', lines=[4],
                        location_range=dict(start=start, end=start+10)),
                   dict(id='hint', source='slither', category='unknown', lines=[3], function='g()'),
                   dict(id='contract', source='slither', category='unknown', lines=[2]),
                   dict(id='hint_only', source='slither', category='unknown', function='f()')]
        _, _, locations = self.bind(source, reports)
        for identifier in ('style', 'pc', 'quote', 'source', 'hint', 'contract', 'hint_only'):
            with self.subTest(identifier=identifier):
                self.assertNotEqual(locations[identifier]['status'], 'expanded', locations[identifier])
                self.assertFalse(locations[identifier].get('anchors'))

    def test_duplicate_or_mismatched_ast_inventory_never_expands_subset(self):
        source = call_source(3)
        for damage in (lambda index: index['ast_nodes'].append(copy.deepcopy(index['ast_nodes'][-1])),
                       lambda index: index['ast_nodes'].pop()):
            location = self.bind(source, [dict(id='r', source='slither', category='unknown', lines=[3])], damage=damage)[2]['r']
            self.assertNotEqual(location['status'], 'expanded', location)
            self.assertFalse(location.get('anchors'))

    def test_source_line_disjoint_from_real_quote_remains_closed(self):
        source = call_source(1)
        raw = dict(id='r', source='slither', category='unknown', lines=[3], quotes=['a.call("0")'])
        location = self.bind(source, [raw])[2]['r']
        self.assertNotEqual(location['status'], 'expanded', location)
        self.assertFalse(location.get('anchors'))


class CategoryAgnosticAlignmentTests(unittest.TestCase):
    def test_known_category_uncertainty_remains_high_and_routed(self):
        source = call_source(1)
        result = align_candidates(compiled(source, [report(source, 'r', category='SWC-115', lines=[3])], version='0.8.33'))
        group = next(g for g in result['semantic_alignment']['groups'] if g['record_ids'])
        self.assertEqual(group['alignment_status'], 'OPAQUE_HIGH')
        self.assertEqual(group['consensus_vote_count'], 0)
        self.assertEqual(group['native_precise_anchor']['ranges'], [])
        self.assertGreater(group['routing_policy']['samples'], 0)
        self.assertEqual(result['risk_evidence'][0]['category'], 'SWC-115')

    def test_duplicate_unknown_reports_remain_routed_high_without_native_credit(self):
        source = call_source(3)
        first = report(source, 'first', category='unknown', lines=[3], detector='new-security-rule')
        duplicate = report(source, 'copy', category='unknown', lines=[3], detector='new-security-rule', parents=['first'])
        second = report(source, 'second', 'mythril', category='unknown', lines=[3], detector='new-security-rule')
        result = align_candidates(compiled(source, [first, duplicate, second], version='0.8.33'))
        groups = [g for g in result['semantic_alignment']['groups'] if g['record_ids']]
        self.assertEqual(len(groups), 3)
        for group in groups:
            self.assertEqual(group['record_ids'], ['copy', 'first', 'second'])
            self.assertEqual(group['alignment_status'], 'OPAQUE_HIGH')
            self.assertEqual(group['consensus_vote_count'], 0)
            self.assertFalse(group['counts_for_consensus'])
            self.assertEqual(group['precise_anchor']['ranges'], [])
            self.assertEqual(group['native_precise_anchor']['ranges'], [])
            self.assertGreater(group['routing_policy']['samples'], 0)
            for site in group['initial_sites']:
                self.assertTrue(site['is_expanded'])
                self.assertTrue(site['category_agnostic'])
                self.assertTrue(site['is_ambiguous_expansion'])
            self.assertIn('unknown', group['categories'])
        self.assertEqual({r['category'] for r in result['risk_evidence']}, {'unknown'})
        self.assertFalse(result['semantic_alignment']['suppressed_blind_hits'])

