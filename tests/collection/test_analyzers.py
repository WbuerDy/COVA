import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest


SOURCE = 'contract C { function f(address a) public { a.call(""); } }\n'
SNAPSHOT = hashlib.sha256(SOURCE.encode()).hexdigest()


class AnalyzerTests(unittest.TestCase):
    def test_smartcheck_content_cannot_shift_report_origin_lines(self):
        from contract_evidence.collection.analyzers import _parse_output
        audit = []
        findings, diagnostics, invalid = _parse_output(
            'ruleId: SOLIDITY_UNCHECKED_CALL\ncontent: ruleId: this is code text\n'
            'ruleId: SOLIDITY_EXACT_TIME\nline: 1\n', 'smartcheck', audit)
        self.assertFalse(invalid)
        self.assertEqual(len(findings), 2)
        self.assertEqual([entry['output_line'] for entry in audit], [1, 3])

    def test_parser_audit_keeps_original_positions_of_excluded_and_retained_reports(self):
        config = self.configuration('print(\'{"findings":[{}, {"category":"SWC-104"}]}\')')
        collected = self.collect(dict(source=SOURCE), [config])
        audit = collected['tool_runs'][0]['finding_audit']
        self.assertEqual([r['disposition'] for r in audit], ['excluded_malformed', 'retained'])
        self.assertEqual([(r['document_index'], r['input_index']) for r in audit], [(0, 0), (0, 1)])
        self.assertEqual(audit[1]['report_id'], collected['evidence'][0]['id'])
        self.assertTrue(audit[0]['raw_finding_sha256'])

    def test_multiple_documents_and_invalid_json_line_remain_traceable(self):
        code = 'print(\'{"findings":[null, {"category":"SWC-104"}]}\')\n' + \
               'print("BROKEN JSON")\n' + \
               'print(\'{"findings":[{"category":"SWC-107"}, {}]}\')\n'
        collected = self.collect(dict(source=SOURCE), [self.configuration(code)])
        audit = collected['tool_runs'][0]['finding_audit']
        self.assertEqual([r['disposition'] for r in audit],
                         ['excluded_malformed', 'retained', 'excluded_unparseable_output',
                          'retained', 'excluded_malformed'])
        kept = [r for r in audit if r['disposition'] == 'retained']
        self.assertEqual([(r['document_index'], r['input_index'], r['output_line']) for r in kept],
                         [(0, 1, 1), (1, 0, 3)])
        self.assertEqual(audit[2]['output_line'], 2)

    def test_capability_profile_and_actual_invocation_survive_collection(self):
        from contract_evidence.collection.capabilities import build_profile
        from contract_evidence.collection.candidates import align_candidates
        config = self.configuration('print(\'{"findings":[]}\')')
        version = {'stdout': 'fixture-1'}
        config['version'] = version
        config['capability_profile'] = build_profile('fixture', version, config['argv'], [dict(
            category='SWC-107', status='supported', basis=[dict(
                kind='installed_rule', reference='fixture-rule', sha256='c' * 64)])])
        collected = self.collect(dict(source=SOURCE), [config])
        normalized = align_candidates(collected)['tool_runs'][0]
        self.assertEqual(normalized.get('capabilities'), {'SWC-107': 'supported'})
        self.assertEqual(normalized.get('capability_status'), 'matched')

    def test_report_normalization_records_original_category_and_excluded_findings(self):
        export = {'findings': [
            {'category': 'SWC-107', 'lines': [1]},
            {'check': 'unknown-native-rule', 'lines': [1]},
            {'category': 'SWC-104', 'lines': [1], 'state_variables': 'invalid'},
        ]}
        config = self.configuration('print(' + repr(json.dumps(export)) + ')')
        collected = self.collect(dict(source=SOURCE), [config])
        self.assertEqual(len(collected['evidence']), 2)
        first, second = collected['evidence']
        self.assertEqual(first.get('normalization', {}).get('native_category'), 'SWC-107')
        self.assertEqual(second.get('normalization', {}).get('mapping_source'), 'unmapped')
        self.assertEqual(second['detector'], 'unknown-native-rule')
        audit = collected['tool_runs'][0].get('finding_audit', [])
        self.assertEqual([r['disposition'] for r in audit], ['retained', 'retained', 'excluded_invalid'])
        self.assertEqual(audit[2]['input_index'], 2)
        self.assertTrue(audit[2]['reason'])

    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.collection.analyzers'),
                             'Explicit analyzer collection must be implemented')
        from contract_evidence.collection.analyzers import collect
        self.collect = collect
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

    def script(self, code):
        path = Path(self.directory.name) / 'analyzer.py'
        path.write_text(code)
        return str(path)

    def configuration(self, code, **changes):
        config = dict(id='static-1', tool='fixture', supports=['SWC-107'],
                      argv=[sys.executable, self.script(code), '{source}'],
                      timeout=2, format='normalized')
        config.update(changes)
        return config

    def test_partial_timeout_preserves_a_flushed_warning(self):
        output = dict(findings=[dict(id='w', category='SWC-107', lines=[1],
                                    description='External call', function='f')])
        config = self.configuration('import json, time\nprint(' + repr(json.dumps(output)) +
                                    ', flush=True)\ntime.sleep(10)\n', timeout=.1)
        result = self.collect(dict(source=SOURCE), [config])
        self.assertEqual(result['tool_runs'][0]['status'], 'timeout')
        self.assertEqual(len(result['evidence']), 1)
        self.assertEqual(result['evidence'][0]['snapshot_id'], SNAPSHOT)
        from contract_evidence.collection.candidates import align_candidates
        aligned = align_candidates(result)
        self.assertEqual(aligned['risk_evidence'][0]['location_status'], 'aligned')
        self.assertEqual(aligned['tool_runs'][0]['status'], 'timeout')

    def test_nonzero_exit_and_malformed_tail_keep_prior_jsonl_findings(self):
        warning = dict(category='SWC-107', lines=[1], claim='Call before state write')
        config = self.configuration('import sys\nprint(' + repr(json.dumps(warning)) +
                                    ')\nprint("{broken")\nsys.exit(3)\n')
        result = self.collect(dict(source=SOURCE), [config])
        self.assertEqual(result['tool_runs'][0]['status'], 'failed')
        self.assertEqual(result['tool_runs'][0]['returncode'], 3)
        self.assertEqual(result['evidence'][0]['claim'], 'Call before state write')

    def test_argv_is_literal_and_source_dependencies_are_staged(self):
        marker = str(Path(self.directory.name) / 'must-not-exist')
        literal = '$(touch ' + marker + ')'
        code = ('import json, pathlib, sys\n'
                'assert pathlib.Path(sys.argv[1]).read_text() == ' + repr(SOURCE) + '\n'
                'assert pathlib.Path("lib/Dependency.sol").read_text() == "library Dependency {}"\n'
                'print(json.dumps({"findings": [{"lines": [1], "claim": sys.argv[2]}]}))\n')
        config = self.configuration(code)
        config['argv'].append(literal)
        record = dict(source=SOURCE, filename='src/Main.sol',
                      dependencies={'lib/Dependency.sol': 'library Dependency {}'})
        before = copy.deepcopy(record)
        result = self.collect(record, [config])
        self.assertEqual(record, before)
        self.assertFalse(Path(marker).exists())
        self.assertEqual(result['tool_runs'][0]['status'], 'ok')
        self.assertEqual(result['evidence'][0]['claim'], literal)
        self.assertEqual(result['evidence'][0]['file'], 'src/Main.sol')

    def test_silent_failed_missing_and_invalid_output_remain_distinct(self):
        configs = [self.configuration('print("[]")\n', id='empty'),
                   dict(id='missing', tool='missing', argv=['/definitely/missing/analyzer'],
                        supports=[], timeout=1, format='normalized')]
        result = self.collect(dict(source=SOURCE), configs)
        self.assertEqual([r['status'] for r in result['tool_runs']], ['ok', 'failed'])
        self.assertEqual(result['evidence'], [])
        invalid = self.collect(dict(source=SOURCE), [self.configuration('print("not-json")\n')])
        self.assertEqual(invalid['tool_runs'][0]['status'], 'failed')
        self.assertTrue(invalid['tool_runs'][0]['diagnostics'])

    def test_slither_export_keeps_unknown_detector_without_guessing_category(self):
        output = dict(success=True, results=dict(detectors=[dict(
            check='custom-detector', description='External call in f', elements=[
                dict(type='node', source_mapping=dict(filename_relative='contract.sol', lines=[1]))])]))
        result = self.collect(dict(source=SOURCE), [self.configuration(
            'print(' + repr(json.dumps(output)) + ')\n', tool='slither', format='slither')])
        self.assertEqual(result['evidence'][0]['category'], 'unknown')
        self.assertEqual(result['evidence'][0]['detector'], 'custom-detector')
        self.assertEqual(result['evidence'][0]['lines'], [1])

    def test_mythril_export_uses_explicit_swc_id(self):
        output = dict(success=True, issues=[{
            'swc-id': '107', 'title': 'External call', 'description': {'head': 'Risk', 'tail': 'Detail'},
            'function': 'f(address)', 'lineno': 1, 'filename': 'contract.sol', 'code': 'a.call("")'}])
        result = self.collect(dict(source=SOURCE), [self.configuration(
            'print(' + repr(json.dumps(output)) + ')\n', tool='mythril', format='mythril')])
        self.assertEqual(result['evidence'][0]['category'], 'SWC-107')
        self.assertIn('Risk', result['evidence'][0]['description'])
        self.assertEqual(result['evidence'][0]['quotes'], ['a.call("")'])

    def test_smartcheck_text_export_preserves_rule_and_location(self):
        output = 'ruleId: SOLIDITY_CUSTOM\npatternId: abc\nseverity: 2\nline: 1\ncolumn: 42\ncontent: a.call("")\n'
        result = self.collect(dict(source=SOURCE), [self.configuration(
            'print(' + repr(output) + ')\n', tool='smartcheck', format='smartcheck')])
        warning = result['evidence'][0]
        self.assertEqual(warning['detector'], 'SOLIDITY_CUSTOM')
        self.assertEqual(warning['category'], 'unknown')
        self.assertEqual(warning['lines'], [1])
        self.assertIn('a.call', warning['description'])

    def test_smartcheck_native_jar_preamble_does_not_drop_first_rule(self):
        output = ('/tmp/contract.sol\njar:file:/tools/smartcheck.jar!/solidity-rules.xml'
                  'ruleId: SOLIDITY_ADDRESS_HARDCODED\npatternId: adc165\n'
                  'severity: 1\nline: 1\ncolumn: 20\ncontent: address(123)\n')
        result = self.collect(dict(source=SOURCE), [self.configuration(
            'print(' + repr(output) + ')\n', tool='smartcheck', format='smartcheck')])
        self.assertEqual(len(result['evidence']), 1)
        self.assertEqual(result['evidence'][0]['detector'], 'SOLIDITY_ADDRESS_HARDCODED')
        self.assertEqual(result['tool_runs'][0]['status'], 'ok')

    def test_native_silent_exit_does_not_establish_completed_analysis(self):
        for format_name in ('slither', 'mythril', 'smartcheck'):
            with self.subTest(format_name=format_name):
                result = self.collect(dict(source=SOURCE), [self.configuration(
                    'pass\n', tool=format_name, format=format_name)])
                self.assertEqual(result['tool_runs'][0]['status'], 'failed')
                self.assertTrue(result['tool_runs'][0]['diagnostics'])
                self.assertEqual(result['evidence'], [])

    def test_native_zero_finding_exports_are_successful_including_smartcheck_preamble(self):
        exports = {
            'slither': json.dumps({'success': True, 'results': {'detectors': []}}),
            'mythril': json.dumps({'success': True, 'error': None, 'issues': []}),
            'smartcheck': '/tmp/contract.sol\njar:file:/tools/smartcheck.jar!/solidity-rules.xml',
        }
        for format_name, stdout in exports.items():
            with self.subTest(format_name=format_name):
                result = self.collect(dict(source=SOURCE), [self.configuration(
                    'print(' + repr(stdout) + ')\n', tool=format_name, format=format_name)])
                self.assertEqual(result['tool_runs'][0]['status'], 'ok')
                self.assertEqual(result['tool_runs'][0]['diagnostics'], [])
                self.assertEqual(result['evidence'], [])

    def test_native_json_without_successful_tool_envelope_is_not_completed(self):
        for format_name in ('slither', 'mythril', 'smartcheck'):
            for stdout in ('[]', '{"findings": []}'):
                with self.subTest(format_name=format_name, stdout=stdout):
                    result = self.collect(dict(source=SOURCE), [self.configuration(
                        'print(' + repr(stdout) + ')\n', tool=format_name, format=format_name)])
                    self.assertEqual(result['tool_runs'][0]['status'], 'failed')

    def test_slither_native_zero_findings_can_omit_detector_key(self):
        output = '{"success": true, "error": null, "results": {}}'
        result = self.collect(dict(source=SOURCE), [self.configuration(
            'print(' + repr(output) + ')\n', tool='slither', format='slither')])
        self.assertEqual(result['tool_runs'][0]['status'], 'ok')
        self.assertEqual(result['tool_runs'][0]['diagnostics'], [])
        self.assertEqual(result['evidence'], [])

    def test_existing_evidence_and_static_cost_provenance_are_preserved(self):
        config = self.configuration('print("[]")\n')
        fresh = self.collect(dict(source=SOURCE), [config])
        self.assertEqual(fresh['upstream_cost'], dict(
            calls=0, usage=dict(input_tokens=0, output_tokens=0)))
        prior = dict(id='prior', source='review', snapshot_id=SNAPSHOT, claim='Prior review')
        collected = self.collect(dict(source=SOURCE, evidence=[prior]), [config])
        self.assertEqual(collected['evidence'][0], prior)
        self.assertIsNone(collected.get('upstream_cost'))
        known = dict(calls=1, usage=dict(input_tokens=12, output_tokens=4))
        collected = self.collect(dict(source=SOURCE, evidence=[prior], upstream_cost=known), [config])
        self.assertEqual(collected['upstream_cost'], known)

    def test_legacy_model_usage_does_not_become_zero_upstream_cost(self):
        config = self.configuration('print("[]")\n')
        result = self.collect(dict(source=SOURCE, calls=1,
                                   usage={'input_tokens': 9, 'output_tokens': 4}), [config])
        self.assertIsNone(result.get('upstream_cost'))

    def test_duplicate_run_ids_and_conflicting_staged_paths_prevent_all_execution(self):
        marker = Path(self.directory.name) / 'executed'
        config = self.configuration('from pathlib import Path\nPath(' + repr(str(marker)) + ').touch()\n')
        with self.assertRaises(ValueError):
            self.collect(dict(source=SOURCE), [config, copy.deepcopy(config)])
        self.assertFalse(marker.exists())
        with self.assertRaises(ValueError):
            self.collect(dict(source=SOURCE, filename='src',
                              dependencies={'src/Dependency.sol': 'library L {}'}), [config])
        self.assertFalse(marker.exists())

    def test_duplicate_finding_ids_are_namespaced_and_snapshots_not_overwritten(self):
        output = dict(findings=[dict(id='same', category='SWC-107', lines=[1],
                                    snapshot_id='stale', claim='First'),
                                dict(id='same', category='SWC-107', lines=[1], claim='Second')])
        config = self.configuration('print(' + repr(json.dumps(output)) + ')\n')
        result = self.collect(dict(source=SOURCE), [config])
        self.assertEqual(len({e['id'] for e in result['evidence']}), 2)
        self.assertTrue(all(e['tool_run_id'] == 'static-1' for e in result['evidence']))
        from contract_evidence.collection.candidates import align_candidates
        aligned = align_candidates(result)
        self.assertEqual([e['location_status'] for e in aligned['risk_evidence']], ['rejected', 'aligned'])

    def test_explicit_detector_mapping_does_not_infer_tool_capability(self):
        output = dict(success=True, results=dict(detectors=[dict(
            check='custom-check', description='Call', elements=[dict(
                type='node', source_mapping={'lines': [1]})])]))
        config = self.configuration('print(' + repr(json.dumps(output)) + ')\n',
                                    format='slither', supports=[], category_map={'custom-check': 'SWC-107'})
        result = self.collect(dict(source=SOURCE), [config])
        self.assertEqual(result['evidence'][0]['category'], 'SWC-107')
        self.assertEqual(result['tool_runs'][0]['supports'], [])

    def test_malformed_findings_do_not_create_empty_candidates_or_erase_valid_warnings(self):
        output = dict(findings=[{}, {'claim': {'truth': 'SECRET_INVALID'}},
                                {'claim': 'Real warning', 'lines': [1]}])
        result = self.collect(dict(source=SOURCE), [self.configuration(
            'print(' + repr(json.dumps(output)) + ')\n')])
        self.assertEqual(result['tool_runs'][0]['status'], 'failed')
        self.assertEqual(len(result['evidence']), 1)
        self.assertEqual(result['evidence'][0]['claim'], 'Real warning')
        self.assertNotIn('SECRET_INVALID', json.dumps(result))

    def test_invalid_existing_record_ids_fail_before_any_analyzer_runs(self):
        marker = Path(self.directory.name) / 'executed'
        config = self.configuration('from pathlib import Path\nPath(' + repr(str(marker)) + ').touch()\n')
        prior = {'id': 'same', 'source': 'prior'}
        with self.assertRaises(ValueError):
            self.collect(dict(source=SOURCE, evidence=[prior, prior]), [config])
        self.assertFalse(marker.exists())

    def test_invalid_configuration_and_path_escape_fail_before_execution(self):
        config = self.configuration('raise AssertionError("must not execute")\n')
        for changes in ({'argv': 'sh command'}, {'timeout': 0}, {'supports': 'SWC-107'},
                        {'format': 'unknown-format'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.collect(dict(source=SOURCE), [dict(config, **changes)])
        with self.assertRaises(ValueError):
            self.collect(dict(source=SOURCE, filename='../escape.sol'), [config])


if __name__ == '__main__':
    unittest.main()
