import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest


SOURCE = 'pragma solidity ^0.4.19;\ncontract C {}\n'


class Collection143Tests(unittest.TestCase):
    def test_collector_passes_version_bound_profile_to_real_normalization_path(self):
        from contract_evidence.collection.capabilities import build_profile
        from contract_evidence.collection.candidates import align_candidates
        specs = self.specs()
        spec = specs[0]
        spec['capability_profile'] = build_profile(spec['tool'], spec['version'], spec['argv'], [dict(
            category='SWC-104', status='supported', basis=[dict(
                kind='installed_rule', reference='native-rule', sha256='d' * 64)])])
        result = self.module.collect_sample(dict(id='c001', source=SOURCE),
                                            self.directory / 'sample', specs, 2)
        run = align_candidates(result)['tool_runs'][0]
        self.assertEqual(run.get('capabilities'), {'SWC-104': 'supported'})
        normalized = result['evidence'][0].get('normalization', {})
        self.assertEqual(normalized.get('mapping_source'), 'configured_rule')
        self.assertEqual(normalized.get('target_disposition'), 'retained_target')
        unknown = next(e for e in result['evidence'] if e['category'] == 'unknown')
        self.assertIn(unknown.get('normalization', {}).get('target_disposition'),
                      ['unmapped', 'outside_target'])

    def test_unexecuted_run_retains_ability_without_claiming_coverage(self):
        from contract_evidence.collection.capabilities import build_profile
        from contract_evidence.collection.candidates import align_candidates
        specs = self.specs()
        specs[0]['requires_compiler'] = True
        specs[0]['capability_profile'] = build_profile('slither', specs[0]['version'], specs[0]['argv'], [dict(
            category='SWC-104', status='supported', basis=[dict(
                kind='installed_rule', reference='native-rule', sha256='d' * 64)])])
        result = self.module.collect_sample(dict(id='c001', source=SOURCE),
                                            self.directory / 'sample', specs, 2, compiler=None)
        run = align_candidates(result)['tool_runs'][0]
        self.assertEqual(run.get('capabilities'), {'SWC-104': 'supported'})
        self.assertEqual(run['status'], 'failed')
        self.assertIsNone(run['scope'])

    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('scripts.data.collect_elsa143'),
                             'A reproducible three-analyzer collector is required')
        from scripts.data import collect_elsa143
        self.module = collect_elsa143
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

    def compilers(self):
        directory = self.directory / 'compilers'
        directory.mkdir()
        for version in ('0.4.9', '0.4.24', '0.4.26', '0.5.17', '0.8.28'):
            (directory / ('solc-v' + version)).touch()
        return directory

    def specs(self):
        exports = {
            'slither': {'success': True, 'results': {'detectors': [
                {'check': 'unchecked-lowlevel', 'description': 'Unchecked call',
                 'elements': [{'type': 'node', 'source_mapping': {'lines': [2]}}]},
                {'check': 'unrecognized', 'description': 'Retained unknown warning'}]}},
            'mythril': {'success': False, 'issues': [], 'error': 'fixture failure'},
        }
        specs = []
        for tool in ('slither', 'mythril', 'smartcheck'):
            script = self.directory / (tool + '.py')
            output = (json.dumps(exports[tool]) if tool in exports else
                      'ruleId: SOLIDITY_TX_ORIGIN\nline: 2\ncontent: tx.origin\n')
            script.write_text('import pathlib, sys\n'
                              'assert pathlib.Path(sys.argv[1]).read_text() == ' + repr(SOURCE) + '\n'
                              'print(' + repr(output) + ')\n'
                              'print("raw stderr", file=sys.stderr)\n'
                              + ('sys.exit(3)\n' if tool == 'mythril' else ''))
            specs.append(dict(tool=tool, argv=[sys.executable, str(script), '{source}'],
                              format=tool, version={'fixture': '1'}, requires_compiler=False,
                              category_map={'unchecked-lowlevel': 'SWC-104'} if tool == 'slither' else {}))
        return specs

    def test_compiler_selection_respects_caret_and_exact_without_global_changes(self):
        directory = self.compilers()
        self.assertEqual(self.module.select_compiler(SOURCE, directory).name, 'solc-v0.4.26')
        self.assertEqual(self.module.select_compiler('pragma solidity 0.4.9;', directory).name,
                         'solc-v0.4.9')
        self.assertIsNone(self.module.select_compiler('pragma solidity 0.4.19;', directory))

    def test_compiler_selection_ignores_comments_and_intersects_real_pragmas(self):
        source = '// pragma solidity 0.8.28;\npragma solidity >=0.4.9 <0.5.0;\npragma solidity <0.4.25;'
        self.assertEqual(self.module.select_compiler(source, self.compilers()).name, 'solc-v0.4.24')

    def test_compiler_symlink_keeps_solcx_install_name_for_mythril(self):
        directory = self.directory / 'solcx'
        directory.mkdir()
        binary = self.directory / 'unrelated-artifact-name'
        binary.touch()
        (directory / 'solc-v0.4.26').symlink_to(binary)
        selected = self.module.select_compiler(SOURCE, directory)
        self.assertEqual(selected.name, 'solc-v0.4.26')
        self.assertEqual(selected.parent, directory)

    def test_raw_execution_archives_failure_and_timeout_without_clean_result(self):
        archive = self.directory / 'timeout'
        status = self.module.execute_archived(
            [sys.executable, '-c', 'import time,sys;print("partial", flush=True);'
             'print("diagnostic",file=sys.stderr,flush=True);time.sleep(10)'], archive, .1)
        self.assertEqual(status['status'], 'timeout')
        self.assertTrue(status['executed'])
        self.assertEqual((archive / 'stdout.txt').read_text(), 'partial\n')
        self.assertEqual((archive / 'stderr.txt').read_text(), 'diagnostic\n')
        self.assertIsNotNone(status['returncode'])
        self.assertEqual(json.loads((archive / 'execution.json').read_text())['status'], 'timeout')

    def test_new_collection_separates_historical_reports_and_preserves_truth_source(self):
        original = dict(id='c001', source=SOURCE, truth='SWC-107', filename='c001.sol',
                        evidence=[dict(id='old', source='slither', claim='Historic')],
                        tool_runs=[dict(id='historic', tool='slither', status='ok', supports=None)],
                        source_status={'slither': 'ok'}, upstream_cost={'calls': 2})
        before = copy.deepcopy(original)
        result = self.module.collect_sample(original, self.directory / 'sample', self.specs(), 2)
        self.assertEqual(original, before)
        self.assertEqual(result['id'], 'c001')
        self.assertEqual(result['source'], SOURCE)
        self.assertEqual(result['truth'], 'SWC-107')
        self.assertEqual(result['upstream_cost'], {'calls': 0, 'usage': {'input_tokens': 0, 'output_tokens': 0}})
        self.assertNotIn('old', [item['id'] for item in result['evidence']])
        historical = json.loads((self.directory / 'sample' / 'historical.json').read_text())
        self.assertEqual(historical['evidence'][0]['claim'], 'Historic')
        self.assertEqual(historical['upstream_cost'], {'calls': 2})
        self.assertEqual([r['status'] for r in result['tool_runs']], ['ok', 'failed', 'ok'])
        self.assertTrue(all(run['supports'] is None for run in result['tool_runs']))
        self.assertTrue(all(run['executed'] for run in result['tool_runs']))
        self.assertEqual(result['tool_runs'][0]['scope'], {'files': ['c001.sol']})
        self.assertIsNone(result['tool_runs'][1]['scope'])
        self.assertEqual([x['category'] for x in result['evidence']], ['SWC-104', 'unknown', 'unknown'])
        self.assertEqual(json.loads((self.directory / 'sample' / 'record.json').read_text()), result)
        self.assertTrue((self.directory / 'sample' / 'slither' / 'execution.json').is_file())

    def test_missing_compiler_records_failure_but_still_runs_smartcheck(self):
        specs = self.specs()
        for spec in specs[:2]:
            spec['requires_compiler'] = True
        result = self.module.collect_sample(dict(id='c001', source=SOURCE, truth='SWC-107'),
                                            self.directory / 'sample', specs, 2, compiler=None)
        self.assertEqual([run['status'] for run in result['tool_runs']], ['failed', 'failed', 'ok'])
        self.assertIn('compiler', result['tool_runs'][0]['diagnostics'][0].lower())
        self.assertIsNone(result['tool_runs'][0]['scope'])
        self.assertEqual([run['executed'] for run in result['tool_runs']], [False, False, True])

    def test_smartcheck_parse_errors_do_not_claim_completed_scope(self):
        specs = self.specs()
        with (self.directory / 'smartcheck.py').open('a') as script:
            script.write('print("line 2:5 mismatched input", file=sys.stderr)\n')
        result = self.module.collect_sample(dict(id='c001', source=SOURCE, truth='SWC-107'),
                                            self.directory / 'sample', specs, 2)
        self.assertEqual(result['tool_runs'][-1]['status'], 'failed')
        self.assertIsNone(result['tool_runs'][-1]['scope'])
        self.assertEqual(result['evidence'][-1]['detector'], 'SOLIDITY_TX_ORIGIN')

    def test_mythril_findings_exit_one_is_success_when_native_export_is_successful(self):
        specs = self.specs()
        specs[1]['success_exit_codes'] = [0, 1]
        (self.directory / 'mythril.py').write_text(
            'import json,sys\nprint(json.dumps({"success": True, "error": None, "issues": '
            '[{"swc-id": "107", "title": "Reentrancy", "lineno": 2}]}))\nsys.exit(1)\n')
        result = self.module.collect_sample(dict(id='c001', source=SOURCE, truth='SWC-107'),
                                            self.directory / 'sample', specs, 2)
        run = result['tool_runs'][1]
        self.assertEqual(run['status'], 'ok')
        self.assertEqual(run['returncode'], 1)
        self.assertEqual(run['scope'], {'files': ['contract.sol']})
        self.assertEqual([x['category'] for x in result['evidence'] if x['source'] == 'mythril'], ['SWC-107'])

    def test_native_silent_subprocesses_never_claim_completed_sample_scope(self):
        specs = self.specs()
        for spec in specs:
            spec['argv'] = [sys.executable, '-c', 'pass']
        result = self.module.collect_sample(dict(id='c001', source=SOURCE, truth='SWC-107'),
                                            self.directory / 'sample', specs, 2)
        self.assertEqual([run['status'] for run in result['tool_runs']], ['failed'] * 3)
        self.assertEqual([run['scope'] for run in result['tool_runs']], [None] * 3)
        self.assertTrue(all(run['executed'] for run in result['tool_runs']))

    def test_archive_audit_corrects_legacy_silent_success_without_mutating_records_or_raw_files(self):
        specs = self.specs()
        for spec in specs:
            spec['argv'] = [sys.executable, '-c', 'pass']
        result = self.module.collect_sample(dict(id='c001', source=SOURCE, truth='SWC-107'),
                                            self.directory / 'sample', specs, 2)
        for run in result['tool_runs']:
            run.update(status='ok', scope={'files': ['contract.sol']}, diagnostics=[])
        before = copy.deepcopy(result)
        raw_before = {p: p.read_bytes() for p in (self.directory / 'sample').rglob('*') if p.is_file()}
        self.assertTrue(hasattr(self.module, 'audit_native_records'), 'Archive audit helper must be implemented')
        audited, report = self.module.audit_native_records([result])
        self.assertEqual(result, before)
        self.assertEqual(audited[0]['source'], SOURCE)
        self.assertEqual(audited[0]['truth'], 'SWC-107')
        self.assertEqual([run['status'] for run in audited[0]['tool_runs']], ['failed'] * 3)
        self.assertEqual([run['scope'] for run in audited[0]['tool_runs']], [None] * 3)
        self.assertEqual(report['record_count'], 1)
        self.assertEqual(report['executed_tool_runs'], 3)
        self.assertEqual(report['changed_tool_runs'], 3)
        self.assertEqual(self.module.audit_native_records([result]), (audited, report))
        self.assertEqual({p: p.read_bytes() for p in raw_before}, raw_before)

    def test_archive_audit_accepts_real_zero_findings_and_keeps_timeout_partial_findings(self):
        specs = self.specs()
        (self.directory / 'smartcheck.py').write_text(
            'print("/tmp/contract.sol\\njar:file:/tools/smartcheck.jar!/solidity-rules.xml")\n')
        result = self.module.collect_sample(dict(id='c001', source=SOURCE, truth='SWC-107'),
                                            self.directory / 'sample', specs, 2)
        result['tool_runs'][0].update(status='timeout', scope=None)
        result['tool_runs'][-1].update(status='failed', scope=None,
                                      diagnostics=['Unparseable output excluded; complete JSON lines retained'])
        self.assertTrue(hasattr(self.module, 'audit_native_records'), 'Archive audit helper must be implemented')
        audited, report = self.module.audit_native_records([result])
        self.assertEqual([run['status'] for run in audited[0]['tool_runs']], ['timeout', 'failed', 'ok'])
        self.assertEqual(audited[0]['tool_runs'][-1]['scope'], {'files': ['contract.sol']})
        self.assertTrue(all(e['status'] == 'timeout' for e in audited[0]['evidence'] if e['source'] == 'slither'))
        self.assertEqual(report['executed_tool_runs'], 3)

    def test_archive_audit_rejects_missing_or_changed_raw_artifacts(self):
        result = self.module.collect_sample(dict(id='c001', source=SOURCE, truth='SWC-107'),
                                            self.directory / 'sample', self.specs(), 2)
        (self.directory / 'sample/slither/stdout.txt').write_text(
            json.dumps({'success': True, 'results': {'detectors': []}}))
        (self.directory / 'sample/smartcheck/stdout.txt').unlink()
        self.assertTrue(hasattr(self.module, 'audit_native_records'), 'Archive audit helper must be implemented')
        audited, report = self.module.audit_native_records([result])
        self.assertEqual([run['status'] for run in audited[0]['tool_runs']], ['failed'] * 3)
        self.assertTrue(all(e['status'] == 'failed' for e in audited[0]['evidence']))
        self.assertTrue(any('hash' in d.lower() for d in audited[0]['tool_runs'][0]['diagnostics']))
        self.assertEqual(report['changed_tool_runs'], 2)

    def test_dataset_completion_requires_all_three_terminal_runs_and_keeps_input_order(self):
        records = [dict(id='c002', source=SOURCE, truth='SWC-107'),
                   dict(id='c001', source=SOURCE, truth='SWC-104')]
        input_path = self.directory / 'input.json'
        input_path.write_text(json.dumps(records))
        labels = self.directory / 'labels.json'
        labels.write_text(json.dumps({'SWC-104': 'Unchecked call', 'SWC-107': 'Reentrancy'}))
        output = self.directory / 'output'
        self.module.run_collection(input_path, output, labels, self.specs(),
                                   self.compilers(), timeout=2, workers=2, expected_count=2)
        exported = json.loads((output / 'records.json').read_text())
        self.assertEqual([record['id'] for record in exported], ['c002', 'c001'])
        completion = json.loads((output / 'completion.json').read_text())
        self.assertEqual(completion['record_count'], 2)
        self.assertEqual(completion['terminal_tool_runs'], 6)
        self.assertEqual(completion['executed_tool_runs'], 6)
        self.assertEqual(completion['model_calls'], 0)
        self.assertTrue((output / 'manifest.json').is_file())
        with self.assertRaises(FileExistsError):
            self.module.run_collection(input_path, output, labels, self.specs(),
                                       self.directory, expected_count=2)

    def test_explicit_opt_in_collects_unknown_and_multilabel_truth_without_coercion(self):
        records = [dict(id='unlabeled', source=SOURCE, truth=None, truth_labels=[], label_status='unlabeled'),
                   dict(id='multi', source=SOURCE, truth=None, truth_labels=['SWC-107', 'SWC-115'])]
        input_path = self.directory / 'input.json'
        input_path.write_text(json.dumps(records))
        labels = self.directory / 'labels.json'
        labels.write_text(json.dumps({'SWC-107': 'Reentrancy', 'SWC-115': 'tx.origin authentication'}))
        specs, compilers = self.specs(), self.compilers()
        with self.assertRaisesRegex(ValueError, 'truth'):
            self.module.run_collection(input_path, self.directory / 'strict', labels, specs,
                                       compilers, timeout=2, workers=2, expected_count=2)
        output = self.directory / 'permissive'
        self.module.run_collection(input_path, output, labels, specs, compilers,
                                   timeout=2, workers=2, expected_count=2, allow_unlabeled=True)
        exported = json.loads((output / 'records.json').read_text())
        self.assertEqual([r['truth'] for r in exported], [None, None])
        self.assertEqual([r['truth_labels'] for r in exported], [[], ['SWC-107', 'SWC-115']])

    def test_declared_dataset_taxonomy_keeps_native_swc_without_guessing_detector(self):
        specs = self.specs()
        (self.directory / 'mythril.py').write_text(
            'import json\nprint(json.dumps({"success": True, "issues": '
            '[{"swc-id": "115", "title": "tx.origin", "lineno": 2}]}))\n')
        result = self.module.collect_sample(dict(id='c001', source=SOURCE, truth='SWC-115'),
                                            self.directory / 'sample', specs, 2,
                                            target_categories={'SWC-115'})
        self.assertEqual([e['category'] for e in result['evidence'] if e['source'] == 'mythril'], ['SWC-115'])
        self.assertEqual([e['category'] for e in result['evidence'] if e['source'] == 'smartcheck'], ['unknown'])

    def test_mythril_mutable_caches_are_private_to_each_sample(self):
        specs = self.specs()
        (self.directory / 'mythril.py').write_text(
            'import json,os,pathlib\n'
            'for key in ["MYTHRIL_DIR", "MPLCONFIGDIR"]:\n'
            '    pathlib.Path(os.environ[key], "cache-probe").write_text("initialized")\n'
            'print(json.dumps({"success":True,"issues":[]}))\n')
        result = self.module.collect_sample(dict(id='c001', source=SOURCE, truth='SWC-107'),
                                            self.directory / 'sample', specs, 2)
        self.assertEqual(result['tool_runs'][1]['status'], 'ok')
        execution = json.loads((self.directory / 'sample/mythril/execution.json').read_text())
        for key in ('MYTHRIL_DIR', 'MPLCONFIGDIR'):
            cache = Path(execution['environment_overrides'][key])
            self.assertTrue(cache.is_relative_to(self.directory / 'sample'))
            self.assertEqual((cache / 'cache-probe').read_text(), 'initialized')


if __name__ == '__main__':
    unittest.main()
