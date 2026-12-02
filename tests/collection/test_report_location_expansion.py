"""Bounded inferred bindings keep native coordinates and compiler identity intact."""
import copy
import importlib
import unittest

from tests.collection import test_report_locations as original_locations
from contract_evidence.collection.report_locations import normalize_report_coordinates, bind_report_locations


class BoundedLocationTests(unittest.TestCase):
    prepared = original_locations.ReportLocationTests.prepared

    def source(self, body, extra=''):
        return 'pragma solidity 0.8.33;\ncontract C {\n function f(address a) public {\n' + body + '\n }\n' + extra + '\n}'

    def bind(self, source, reports, cap=None, files=None):
        if files is None:
            record, primary, files = self.prepared(source)
        else:
            primary = next(iter(files))
            record = dict(compiler_ast=files[primary]['index']['compiler_ast'])
        normalized, audit = normalize_report_coordinates(reports, files=files,
            compiler_artifact=record['compiler_ast'], primary_file=primary)
        before = copy.deepcopy((reports, normalized, audit, files))
        kwargs = {} if cap is None else {'max_ambiguity_sinks': cap}
        bound = bind_report_locations(normalized, files, audit, **kwargs)
        self.assertEqual((reports, normalized, audit, files), before)
        return normalized, audit, bound, files

    def test_two_and_three_same_line_category_sinks_remain_alternatives(self):
        for count in (2, 3):
            with self.subTest(count=count):
                source = self.source(' ' + ' '.join(['a.call("");'] * count))
                _, _, bound, _ = self.bind(source, [dict(id='r', category='SWC-107', lines=[4])])
                result = bound['r']
                self.assertEqual(result['status'], 'expanded')
                self.assertEqual(result['association_precision'], 'ambiguous_line_expansion')
                self.assertTrue(result['is_ambiguous_expansion'])
                self.assertEqual(len(result['anchors']), count)
                self.assertEqual([source[a['start']:a['end']] for a in result['anchors']], ['a.call("")'] * count)
                self.assertEqual(len({a['ast_id'] for a in result['anchors']}), count)

    def test_repeated_partial_quotes_preserve_differently_sized_sink_alternatives(self):
        for count in (2, 3, 4):
            with self.subTest(count=count):
                calls = ['a.call("' + 'x' * i + '")' for i in range(count)]
                source = self.source(' ' + '; '.join(calls) + ';')
                _, _, bound, _ = self.bind(source, [dict(id='r', category='SWC-107', lines=[4], quotes=['a.call'])])
                result = bound['r']
                self.assertNotEqual(result.get('association_precision'), 'native_exact')
                if count == 4:
                    self.assertEqual(result['status'], 'unresolved')
                    self.assertIn('expansion_sink_limit_exceeded', result['reasons'])
                    self.assertEqual(result['candidate_sink_count'], 4)
                    self.assertEqual(len(result['candidate_ast_ids']), 4)
                    self.assertNotIn('anchors', result)
                else:
                    self.assertEqual(result['status'], 'expanded')
                    self.assertTrue(result['is_ambiguous_expansion'])
                    self.assertEqual([source[a['start']:a['end']] for a in result['anchors']], calls)

    def test_exact_point_filters_repeated_partial_quote_before_sink_cap(self):
        source = self.source(' a.call(""); a.call("x"); a.call("xx"); a.call("xxx");')
        _, _, bound, _ = self.bind(source, [dict(id='r', category='SWC-107', lines=[4], quotes=['a.call'],
            source_point=dict(line=4, column=13, column_base=0, column_unit='character'))])
        self.assertEqual(bound['r']['status'], 'mapped')
        self.assertEqual(bound['r']['start'], source.index('a.call("x")'))
        self.assertEqual(bound['r']['association_precision'], 'native_exact')
        self.assertFalse(bound['r']['is_ambiguous_expansion'])

    def test_full_sink_set_over_cap_never_truncates_line_or_function(self):
        for body, line in [(' ' + ' '.join(['a.call("");'] * 4), 4), ('\n'.join([' a.call("");'] * 4), 3)]:
            with self.subTest(line=line):
                _, _, bound, _ = self.bind(self.source(body), [dict(id='r', category='SWC-107', lines=[line])])
                self.assertEqual(bound['r']['status'], 'unresolved')
                self.assertIn('expansion_sink_limit_exceeded', bound['r']['reasons'])
                self.assertEqual(bound['r']['candidate_sink_count'], 4)
                self.assertEqual(len(bound['r']['candidate_ast_ids']), 4)
                self.assertNotIn('anchors', bound['r'])

    def test_explicit_positive_integer_cap_is_gate(self):
        source = self.source(' a.call(""); a.call("");')
        reports = [dict(id='r', category='SWC-107', lines=[4])]
        for cap in (0, -1, True, 1.5, '3'):
            with self.subTest(cap=cap), self.assertRaises(ValueError):
                self.bind(source, reports, cap=cap)
        self.assertEqual(self.bind(source, reports, cap=1)[2]['r']['status'], 'unresolved')
        self.assertEqual(len(self.bind(source, reports, cap=2)[2]['r']['anchors']), 2)

    def test_exact_point_does_not_expand_among_same_line_sinks(self):
        source = self.source(' a.call(""); a.call("");')
        _, _, bound, _ = self.bind(source, [dict(id='r', category='SWC-107', source_point=dict(
            line=4, column=13, column_base=0, column_unit='character'))])
        self.assertEqual(bound['r']['status'], 'mapped')
        self.assertEqual(bound['r']['start'], source.rindex('a.call'))
        self.assertEqual(bound['r']['association_precision'], 'native_exact')
        self.assertFalse(bound['r']['is_ambiguous_expansion'])

    def test_single_coarse_sink_is_explicitly_inferred(self):
        _, _, bound, _ = self.bind(self.source(' a.call("");'), [dict(id='r', category='SWC-107', lines=[3])])
        self.assertEqual(bound['r']['association_precision'], 'coarse_function_refinement')
        self.assertTrue(bound['r']['is_ambiguous_expansion'])
        self.assertEqual(bound['r']['alternative_count'], 1)
        self.assertFalse(bound['r']['is_plural_expansion'])

    def test_blank_comment_and_closing_brace_snap_one_line(self):
        for neutral in ('', ' // é😀', ' /* comment */', ' /* open\n comment interior\n close */', '}'):
            if neutral == '}':
                source, line = self.source(' a.call("");'), 5
            elif '\n' in neutral:
                source, line = self.source(neutral + '\n a.call("");'), 6
            else:
                source, line = self.source(neutral + '\n a.call("");'), 4
            with self.subTest(neutral=neutral):
                report = dict(id='r', category='SWC-107', lines=[line])
                normalized, audit, bound, _ = self.bind(source, [report])
                result = bound['r']
                self.assertEqual(result['status'], 'expanded')
                self.assertEqual(result['association_precision'], 'adjacent_line_snap')
                self.assertEqual(result['snapped_from_line'], line)
                self.assertTrue(result['is_ambiguous_expansion'])
                self.assertEqual(len(result['anchors']), 1)
                self.assertEqual(abs(result['anchors'][0]['snap_delta']), 1)
                self.assertNotIn('location_range', normalized[0])
                self.assertEqual(audit['r']['original'], report)

    def test_both_neighbors_are_retained_and_full_snap_set_is_capped(self):
        for count in (1, 2):
            source = self.source(' ' + ' '.join(['a.call("");'] * count) + '\n\n ' + ' '.join(['a.call("");'] * count))
            _, _, bound, _ = self.bind(source, [dict(id='r', category='SWC-104', lines=[5])])
            if count == 1:
                self.assertEqual(bound['r']['status'], 'expanded')
                self.assertEqual([a['snap_delta'] for a in bound['r']['anchors']], [-1, 1])
            else:
                self.assertEqual(bound['r']['status'], 'unresolved')
                self.assertEqual(bound['r']['candidate_sink_count'], 4)
                self.assertNotIn('anchors', bound['r'])

    def test_strings_and_executable_nonsinks_never_snap(self):
        for code in (' "";', ' string memory s = "";', ' uint n = 1;', ' return;', ' if (true) {}'):
            with self.subTest(code=code):
                _, _, bound, _ = self.bind(self.source(code + '\n a.call("");'), [dict(id='r', category='SWC-107', lines=[4])])
                self.assertNotEqual(bound['r'].get('association_precision'), 'adjacent_line_snap')

    def test_unknown_category_distance_two_and_function_gaps_do_not_snap(self):
        cases = [(self.source('\n a.call("");'), 4, 'unknown'),
                 (self.source('\n\n a.call("");'), 4, 'SWC-107'),
                 (self.source(' a.call("");', '\n function g() public {}'), 6, 'SWC-107'),
                 (self.source(' a.call("");'), 7, 'SWC-107')]
        for source, line, category in cases:
            with self.subTest(line=line, category=category):
                _, _, bound, _ = self.bind(source, [dict(id='r', category=category, lines=[line])])
                self.assertNotEqual(bound['r'].get('association_precision'), 'adjacent_line_snap')

    def test_conflicting_quotes_points_bytes_snapshot_pc_are_not_repaired(self):
        source = self.source('\n a.call("");')
        changes = [dict(quotes=['not in source']), dict(location_range=dict(start=0, end=6, quote='wrong')),
                   dict(source_point=dict(line=5, column=1, column_base=0, column_unit='character')),
                   dict(source_byte_range=dict(start=0, length=6)), dict(snapshot_id='0'*64),
                   dict(bytecode_location=dict(pc=0)), dict(lines=[999])]
        for change in changes:
            with self.subTest(change=change):
                report = dict(id='r', category='SWC-107', lines=[4])
                report.update(change)
                _, _, bound, _ = self.bind(source, [report])
                self.assertNotEqual(bound['r'].get('association_precision'), 'adjacent_line_snap')

    def test_duplicate_owner_ids_missing_ast_and_stale_snapshot_do_not_snap(self):
        source = self.source('\n a.call("");')
        _, _, files = self.prepared(source)
        for damage in ('duplicate', 'missing', 'snapshot'):
            broken = copy.deepcopy(files)
            index = next(iter(broken.values()))['index']
            if damage == 'duplicate':
                index['ast_nodes'].append(copy.deepcopy(next(n for n in index['ast_nodes'] if n['kind'] == 'FunctionDefinition')))
            elif damage == 'missing':
                index['compiler_ast'] = None
            else:
                index['snapshot_id'] = '0'*64
            with self.subTest(damage=damage):
                _, _, bound, _ = self.bind(source, [dict(id='r', category='SWC-107', lines=[4])], files=broken)
                self.assertNotEqual(bound['r'].get('association_precision'), 'adjacent_line_snap')

    def test_forged_anchor_owner_does_not_expand_across_functions(self):
        source = self.source(' a.call("");', ' function g(address a) public { a.call(""); }')
        _, primary, files = self.prepared(source)
        index = files[primary]['index']
        first, second = [d for d in index['declarations'] if d['indexing_mode'] == 'ast']
        for anchor in index['anchors']:
            if anchor['declaration_id'] == second['id']:
                anchor['declaration_id'] = first['id']
        # A forged declaration label cannot lend g's call to f's header report.
        _, _, bound, _ = self.bind(source, [dict(id='r', category='SWC-107', lines=[3])], files=files)
        self.assertEqual(bound['r']['status'], 'expanded')
        self.assertEqual(len(bound['r']['anchors']), 1)
        self.assertLess(bound['r']['anchors'][0]['end'], second['start'])

    def test_utf8_crlf_original_coordinates_remain_native(self):
        source = self.source(' /* é😀 */\n a.call("");').replace('\n', '\r\n')
        report = dict(id='r', category='SWC-107', lines=[4])
        normalized, audit, bound, _ = self.bind(source, [report])
        self.assertEqual(bound['r']['status'], 'expanded')
        self.assertEqual(source[bound['r']['anchors'][0]['start']:bound['r']['anchors'][0]['end']], 'a.call("")')
        self.assertEqual(normalized[0]['lines'], [4])
        self.assertEqual(audit['r']['original'], report)

    def test_block_open_point_can_snap_but_block_body_range_cannot(self):
        source = self.source(' {\n a.call("");\n }')
        report = dict(id='r', category='SWC-107', location_range=dict(start=source.index('\n {')+2, end=source.index('\n {')+3))
        _, _, bound, _ = self.bind(source, [report])
        self.assertEqual(bound['r']['association_precision'], 'adjacent_line_snap')
        broad = copy.deepcopy(report)
        broad['location_range']['end'] = source.index('\n }')+3
        self.assertNotEqual(self.bind(source, [broad])[2]['r'].get('association_precision'), 'adjacent_line_snap')


class VerifiedScopeTests(unittest.TestCase):
    prepared = original_locations.ReportLocationTests.prepared

    def scope(self, report, files, location=None):
        try:
            module = importlib.import_module('contract_evidence.source.alignment_scopes')
        except ModuleNotFoundError:
            self.fail('verified AST scope resolver is missing')
        return module.resolve_report_scope(report, files, location)

    def test_precise_ranges_and_points_resolve_compact_line_actual_owner(self):
        source = ('pragma solidity 0.8.33;\ncontract C { '
                  'function f(address a) public { a.call(""); } '
                  'function g(address a) public { a.call("x"); } }')
        record, primary, files = self.prepared(source)
        owners = [n for n in files[primary]['index']['ast_nodes'] if n['kind'] == 'FunctionDefinition']
        line_start = source.index('\n')+1
        for text, owner in zip(('a.call("")', 'a.call("x")'), owners):
            start = source.index(text)
            for kind in ('range', 'point'):
                for explicit_lines in (False, True):
                    report = dict(id='r', file=primary, category='SWC-107')
                    if kind == 'range':
                        report['location_range'] = dict(start=start, end=start+len(text))
                    else:
                        report['source_point'] = dict(line=2, column=start-line_start, column_base=0, column_unit='character')
                    if explicit_lines:
                        report['lines'] = [2]
                    normalized, audit = normalize_report_coordinates([report], files=files,
                        compiler_artifact=record['compiler_ast'], primary_file=primary)
                    binding = bind_report_locations(normalized, files, audit)['r']
                    for value in (report, normalized[0]):
                        for location in (None, binding):
                            with self.subTest(owner=owner['name'], kind=kind, explicit=explicit_lines,
                                              normalized=value is normalized[0], binding=location is not None):
                                scope = self.scope(value, files, location)
                                self.assertTrue(scope['verified'], scope)
                                self.assertEqual(scope['scope_kind'], 'function')
                                self.assertEqual(scope['function_ast_id'], owner['id'])

    def test_precise_scope_coordinates_cannot_override_contradictory_line(self):
        source = ('pragma solidity 0.8.33;\ncontract C {\n'
                  'function f(address a) public { a.call(""); }\n'
                  'function g(address a) public { a.call("x"); }\n}')
        record, primary, files = self.prepared(source)
        start = source.index('a.call')
        report = dict(id='r', file=primary, category='SWC-107', lines=[4],
                      location_range=dict(start=start, end=start+10))
        normalized, audit = normalize_report_coordinates([report], files=files,
            compiler_artifact=record['compiler_ast'], primary_file=primary)
        binding = bind_report_locations(normalized, files, audit)['r']
        for value in (report, normalized[0]):
            for location in (None, binding):
                with self.subTest(normalized=value is normalized[0], binding=location is not None):
                    self.assertFalse(self.scope(value, files, location)['verified'])

    def test_overloads_follow_source_identity_not_first_matching_name(self):
        source = 'pragma solidity 0.8.33;\ncontract C {\n function f() public {}\n function f(uint n) public { n; }\n}'
        _, primary, files = self.prepared(source)
        second = next(n for n in files[primary]['index']['ast_nodes'] if n['kind'] == 'FunctionDefinition' and n['start'] == source.index('function f(uint'))
        result = self.scope(dict(id='r', file=primary, lines=[4], function='f(uint256)'), files)
        self.assertTrue(result['verified'])
        self.assertEqual(result['scope_kind'], 'function')
        self.assertEqual(result['function_ast_id'], second['id'])
        self.assertFalse(result['display_range']['creditable'])

    def test_function_hint_alone_only_verifies_actual_unique_contract(self):
        source = 'pragma solidity 0.8.33; contract C {function f() public {} function f(uint n) public {}}'
        _, primary, files = self.prepared(source)
        result = self.scope(dict(id='r', file=primary, function='f'), files)
        contract = next(n for n in files[primary]['index']['ast_nodes'] if n['kind'] == 'ContractDefinition')
        self.assertEqual(result['scope_kind'], 'contract')
        self.assertEqual(result['contract_ast_id'], contract['id'])
        self.assertIsNone(result['function_ast_id'])
        self.assertTrue(result['verified'])

    def test_same_line_two_functions_is_contract_scope_not_first_function(self):
        source = 'pragma solidity 0.8.33; contract C {function f() public {} function g() public {}}'
        _, primary, files = self.prepared(source)
        result = self.scope(dict(id='r', file=primary, lines=[1]), files)
        self.assertEqual(result['scope_kind'], 'contract')
        self.assertIsNone(result['function_ast_id'])

    def test_missing_coordinates_multi_contract_unresolved_reports_do_not_share_scope(self):
        source = 'pragma solidity 0.8.33; contract C {} contract D {}'
        _, primary, files = self.prepared(source)
        first = self.scope(dict(id='a', file=primary), files)
        second = self.scope(dict(id='b', file=primary), files)
        self.assertFalse(first['verified'])
        self.assertEqual(first['scope_kind'], 'unresolved')
        self.assertNotEqual(first['scope_id'], second['scope_id'])

    def test_location_owner_must_match_ast_snapshot_and_native_coordinates(self):
        source = 'pragma solidity 0.8.33;\ncontract C {\nfunction f() public {}\nfunction g() public {}\n}'
        _, primary, files = self.prepared(source)
        owner = next(n for n in files[primary]['index']['ast_nodes'] if n['kind'] == 'FunctionDefinition')
        native = dict(id='r', file=primary, lines=[4])
        for location in (dict(status='mapped', file=primary, snapshot_id='bad', function_ast_id=owner['id']),
                         dict(status='mapped', file=primary, snapshot_id=files[primary]['snapshot_id'], function_ast_id=owner['id'])):
            with self.subTest(location=location):
                result = self.scope(native, files, location)
                self.assertFalse(result['verified'])

    def test_duplicate_ids_lexical_contract_and_mismatching_function_hint_never_verify(self):
        source = 'pragma solidity 0.8.33;\ncontract C {\nfunction f() public {}\n}'
        _, primary, files = self.prepared(source)
        for damage in ('duplicate', 'lexical', 'hint', 'snapshot'):
            broken = copy.deepcopy(files)
            report = dict(id='r', file=primary, lines=[3])
            index = broken[primary]['index']
            if damage == 'duplicate':
                index['ast_nodes'].append(copy.deepcopy(index['ast_nodes'][0]))
            elif damage == 'lexical':
                index['compiler_ast'] = None
            elif damage == 'hint':
                report['function'] = 'g()'
            else:
                report['snapshot_id'] = 'bad'
            with self.subTest(damage=damage):
                self.assertFalse(self.scope(report, broken)['verified'])


class LegacySourceContainerTests(unittest.TestCase):
    """Source-bound legacy containers have genuine children, not a made-up root."""

    def prepared_legacy(self, *, bare_container=True):
        from tests.source.test_semantic_dependencies import indexed
        from contract_evidence.source.source_index import build_program_index
        source = ('pragma solidity 0.4.26;\ncontract C {\n'
                  ' function f(address a) public {\n'
                  '  a.call("");\n  a.call("x");\n  a.call("xx");\n }\n'
                  ' function g(address a) public { a.call("g"); }\n}')
        index = indexed(source, legacy=True)
        wrapper = copy.deepcopy(index['compiler_ast'])
        if bare_container:
            wrapper['ast'].pop('src')
            wrapper['ast'].pop('id')
        path = 'legacy.sol'
        files = {path: dict(source=source, snapshot_id=index['snapshot_id'],
                           index=build_program_index(source, index['snapshot_id'], wrapper))}
        return source, path, files

    def bind(self, files, reports):
        path = next(iter(files))
        before = copy.deepcopy((files, reports))
        normalized, audit = normalize_report_coordinates(reports, files=files,
            compiler_artifact=files[path]['index']['compiler_ast'], primary_file=path)
        bound = bind_report_locations(normalized, files, audit)
        self.assertEqual((files, reports), before)
        return normalized, audit, bound

    def test_legacy_container_binds_direct_point_and_all_three_coarse_sinks(self):
        from contract_evidence.source.alignment_scopes import verified_ast_context, resolve_report_scope
        source, path, files = self.prepared_legacy()
        index = files[path]['index']
        reports = [dict(id='coarse', category='SWC-107', lines=[3]),
                   dict(id='point', category='SWC-107', source_point=dict(
                       line=5, column=2, column_base=0, column_unit='character'))]
        normalized, audit, bound = self.bind(files, reports)
        self.assertEqual(bound['coarse']['status'], 'expanded', bound['coarse'])
        self.assertEqual(bound['coarse']['association_precision'], 'coarse_function_refinement')
        self.assertEqual([source[a['start']:a['end']] for a in bound['coarse']['anchors']],
                         ['a.call("")', 'a.call("x")', 'a.call("xx")'])
        self.assertEqual(bound['point']['status'], 'mapped', bound['point'])
        self.assertEqual(bound['point']['association_precision'], 'native_exact')
        self.assertEqual(source[bound['point']['start']:bound['point']['end']], 'a.call("x")')
        owner = next(n for n in index['ast_nodes'] if n['kind'] == 'FunctionDefinition' and n['name'] == 'f')
        contract = next(n for n in index['ast_nodes'] if n['kind'] == 'ContractDefinition')
        for report in normalized:
            scope = resolve_report_scope(report, files, bound[report['id']])
            self.assertTrue(scope['verified'], scope)
            self.assertEqual(scope['function_ast_id'], owner['id'])
            self.assertEqual(scope['contract_ast_id'], contract['id'])
        context = verified_ast_context(index)
        self.assertNotIn('id', context['root'])
        self.assertNotIn('src', context['root'])
        self.assertNotIn(None, context['nodes'])
        self.assertFalse(any(n['kind'] == 'SourceUnit' for n in context['nodes'].values()))
        self.assertEqual(context['nodes'], {n['id']: n for n in index['ast_nodes']})

    def test_legacy_container_direct_point_binds_without_root_identity(self):
        source, _, files = self.prepared_legacy()
        reports = [dict(id='point', category='SWC-107', source_point=dict(
            line=5, column=2, column_base=0, column_unit='character'))]
        _, _, bound = self.bind(files, reports)
        self.assertEqual(bound['point']['status'], 'mapped', bound['point'])
        self.assertEqual(bound['point']['association_precision'], 'native_exact')
        self.assertEqual(source[bound['point']['start']:bound['point']['end']], 'a.call("x")')

    def test_legacy_container_raw_scope_resolves_actual_function_and_contract_children(self):
        from contract_evidence.source.alignment_scopes import resolve_report_scope
        _, path, files = self.prepared_legacy()
        index = files[path]['index']
        owner = next(n for n in index['ast_nodes'] if n['kind'] == 'FunctionDefinition' and n['name'] == 'f')
        contract = next(n for n in index['ast_nodes'] if n['kind'] == 'ContractDefinition')
        report = dict(id='scope', file=path, lines=[5])
        before = copy.deepcopy((report, files))
        scope = resolve_report_scope(report, files)
        self.assertTrue(scope['verified'], scope)
        self.assertEqual(scope['scope_kind'], 'function')
        self.assertEqual(scope['function_ast_id'], owner['id'])
        self.assertEqual(scope['contract_ast_id'], contract['id'])
        self.assertEqual((report, files), before)

    def test_source_bound_legacy_container_accepts_uniform_legacy_file_slot(self):
        from contract_evidence.source.source_index import build_program_index, _ast_walk
        source, path, files = self.prepared_legacy()
        wrapper = copy.deepcopy(files[path]['index']['compiler_ast'])
        # Some native legacy exports have concrete source byte spans but use
        # the same unspecified source-file slot throughout a single source AST.
        for node, _ in _ast_walk(wrapper['ast']):
            node['src'] = node['src'].rsplit(':', 1)[0] + ':-1'
        files[path]['index'] = build_program_index(source, files[path]['snapshot_id'], wrapper)
        _, _, bound = self.bind(files, [dict(id='r', category='SWC-107', lines=[3])])
        self.assertEqual(bound['r']['status'], 'expanded', bound['r'])
        self.assertEqual(len(bound['r']['anchors']), 3)
        self.assertTrue(all(a['src'].endswith(':-1') for a in bound['r']['anchors']))

    def test_legacy_unlocated_sentinel_is_never_a_normalized_source_node(self):
        from contract_evidence.source.source_index import build_program_index, _ast_walk
        from contract_evidence.source.alignment_scopes import verified_ast_context, ScopeIdentityError
        source, path, files = self.prepared_legacy()
        wrapper = copy.deepcopy(files[path]['index']['compiler_ast'])
        sentinel_id = max(n['id'] for n, _ in _ast_walk(wrapper['ast'])) + 1
        wrapper['ast']['children'].append(dict(name='CompilerGenerated', id=sentinel_id, src='-1:-1:-1'))
        index = build_program_index(source, files[path]['snapshot_id'], wrapper)
        files[path]['index'] = index
        _, _, bound = self.bind(files, [dict(id='r', category='SWC-107', lines=[3])])
        self.assertEqual(bound['r']['status'], 'expanded', bound['r'])
        self.assertEqual(len(bound['r']['anchors']), 3)
        context = verified_ast_context(index)
        self.assertNotIn(sentinel_id, context['nodes'])
        self.assertFalse(any(a['ast_id'] == sentinel_id for a in index['anchors']))
        # An unlocated compiler sentinel cannot acquire an invented source range.
        index['ast_nodes'].append(dict(id=sentinel_id, kind='CompilerGenerated',
            src='-1:-1:-1', parent_id=None, start=0, end=1))
        with self.assertRaises(ScopeIdentityError):
            verified_ast_context(index)

    def test_legacy_container_rejects_mixed_file_ids_snapshot_duplicates_and_forged_parents(self):
        from contract_evidence.source.alignment_scopes import resolve_report_scope, verified_ast_context, ScopeIdentityError
        from contract_evidence.source.source_index import build_program_index, _ast_walk
        source, path, files = self.prepared_legacy()
        reports = [dict(id='point', category='SWC-107', source_point=dict(
            line=5, column=2, column_base=0, column_unit='character'))]
        for damage in ('mixed_file', 'mixed_legacy_slot', 'stale_snapshot', 'duplicate_id', 'forged_parent'):
            broken = copy.deepcopy(files)
            index = broken[path]['index']
            wrapper = index['compiler_ast']
            if damage in {'mixed_file', 'mixed_legacy_slot'}:
                call = next(n for n, _ in _ast_walk(wrapper['ast']) if n.get('name') == 'FunctionCall')
                call['src'] = call['src'].rsplit(':', 1)[0] + (':1' if damage == 'mixed_file' else ':-1')
                broken[path]['index'] = build_program_index(source, index['snapshot_id'], wrapper)
            elif damage == 'stale_snapshot':
                wrapper['provenance']['snapshot_id'] = '0' * 64
            elif damage == 'duplicate_id':
                index['ast_nodes'].append(copy.deepcopy(index['ast_nodes'][0]))
            else:
                owner = next(n for n in index['ast_nodes'] if n['kind'] == 'FunctionDefinition' and n['name'] == 'g')
                call = next(n for n in index['ast_nodes'] if n['kind'] == 'FunctionCall')
                call['parent_id'] = owner['id']
            with self.subTest(damage=damage):
                with self.assertRaises(ScopeIdentityError):
                    verified_ast_context(broken[path]['index'])
                normalized, _, bound = self.bind(broken, reports)
                self.assertNotEqual(bound['point']['status'], 'mapped')
                self.assertFalse(resolve_report_scope(normalized[0], broken, bound['point'])['verified'])

    def test_fully_identified_roots_still_require_their_real_source_range_and_id(self):
        from contract_evidence.source.alignment_scopes import verified_ast_context, ScopeIdentityError
        from contract_evidence.source.source_index import build_program_index
        source, path, files = self.prepared_legacy(bare_container=False)
        original = files[path]['index']
        self.assertIn(original['compiler_ast']['ast']['id'], verified_ast_context(original)['nodes'])
        for field in ('id', 'src'):
            wrapper = copy.deepcopy(original['compiler_ast'])
            wrapper['ast'].pop(field)
            invalid = build_program_index(source, original['snapshot_id'], wrapper)
            with self.subTest(field=field), self.assertRaises(ScopeIdentityError):
                verified_ast_context(invalid)
