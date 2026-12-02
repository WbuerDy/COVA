"""Frozen author parity and accounting, replacing only remote transport."""
from tests.support.paths import PROJECT_ROOT
import ast
import contextlib
import copy
import hashlib
import importlib.util
import io
import itertools
import json
import logging
from pathlib import Path
import re
import tempfile
import unittest
from collections import Counter
from tests.support.smartbugs_fixtures import author_ast_records


ROOT = PROJECT_ROOT
AUDIT = ROOT / 'work/three-way-20261103/elsa-audit'
ASSETS = dict(code_root=str(AUDIT / 'author-509c987'),
              manifest=str(AUDIT / 'source-manifest.json'),
              mythril_template=str(ROOT / '.venv-mythril/lib/python3.10/site-packages/mythril/analysis/templates/report_as_text.jinja2'))
TOOLS = ('mythril', 'slither', 'smartcheck')


def author_functions(relative, names):
    path = Path(ASSETS['code_root']) / relative
    nodes = [n for n in ast.parse(path.read_text()).body
             if isinstance(n, ast.FunctionDef) and n.name in names]
    namespace = dict(re=re, json=json, Counter=Counter, logging=logging,
                     V_NULL='v_null', MAX_TOKENS=4096)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), 'exec'), namespace)
    return namespace


def record():
    return dict(id='secret_truth_id', filename='secret_truth_filename.sol',
                source='// secret source comment\ncontract Vault { function f() public {} }',
                truth='secret_truth_label', evidence=['secret_candidate'],
                compiler_ast=dict(ast=dict(nodeType='SourceUnit', absolutePath='/truth/reentrancy.sol',
                                           nodes=[dict(name='Vault', nodeType='ContractDefinition')]),
                                  provenance={'secret': 'secret_provenance'}))


def reports():
    return {name: dict(tool=name, status='ok', available=True, text=name + ' native report',
                       provenance={'artifact_sha256': 'frozen-test-native'}) for name in TOOLS}


class FixedTokenizer:
    fingerprint = 'test-exact-fixed-count'

    def count(self, messages):
        return 20


class Responses:
    def __init__(self, text='SWC-107: Vulnerability line number: 2', mutate=None, before=None):
        self.text, self.mutate, self.before = text, mutate, before
        self.requests = []

    def __call__(self, url, payload, timeout):
        if self.before:
            self.before(payload)
        self.requests.append(copy.deepcopy(payload))
        content = 'Contract Vault, function f public.' if len(payload['messages']) == 2 else self.text
        response = dict(model=payload['model'], usage=dict(prompt_tokens=20, completion_tokens=7),
                        choices=[dict(finish_reason='stop', message=dict(content=content))])
        if self.mutate:
            self.mutate(response, len(self.requests))
        return response


@unittest.skipUnless((AUDIT / 'source-manifest.json').exists(), 'Frozen author snapshot required')
class ElsaBaselineTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.baselines.elsa_baseline'),
                             'ELSA adapter has not been implemented')
        from contract_evidence.baselines.elsa_baseline import analyze_elsa_report
        from contract_evidence.baselines.elsa_prompts import AuthorAssets
        self.analyze, self.assets = analyze_elsa_report, AuthorAssets(ASSETS)

    def run_elsa(self, sample=None, remote=None, **kwargs):
        return self.analyze(sample or record(), FixedTokenizer(), 'fixed-14B', 'http://unused/v1',
                            tool_reports=kwargs.pop('tool_reports', reports()), author_assets=ASSETS,
                            transport=remote or Responses(), **kwargs)

    def test_author_weighted_function_preserves_binary_float_winner(self):
        original = author_functions('ZKP_contract/LLM-assisted/one_shot/GPT-3_5_turbo/Weighted_Integration.py',
                                    ['select_final_vulnerability'])['select_final_vulnerability']
        for values in itertools.product(([], ['SWC-101'], ['SWC-107']), repeat=3):
            self.assertEqual(self.assets.select_final_vulnerability(*values), original(*values))
        self.assertEqual(self.assets.select_final_vulnerability(['SWC-101'], ['SWC-107'], ['SWC-107']), 'SWC-107')

    def test_author_consensus_parity_including_multilabel_five_rounds(self):
        names = ['tally_votes', 'arg_max', 'analyze_with_gpt_in_three_rounds',
                 'analyze_with_gpt_until_consensus', 'simulate_symbolic_execution_with_gpt']
        for trial, expected_calls, winner in [(set(), 3, None), ({'SWC-107'}, 3, 'SWC-107'),
                                              ({'SWC-107', 'SWC-101'}, 15, 'SWC-101')]:
            original = author_functions('smartbugs_curated/LLM-assisted/one_shot/GPT-3_5_turbo/mythril.py', names)
            calls = []
            original['analyze_common_vulnerabilities_with_gpt'] = lambda *args: calls.append(args) or trial
            with contextlib.redirect_stdout(io.StringIO()):
                selected = original['analyze_with_gpt_until_consensus']('', '', '', '')
            text = '\n'.join(f'{v}: Vulnerability line number: 2' for v in sorted(trial))
            result = self.run_elsa(remote=Responses(text=text))
            self.assertEqual(result['author_winner'], winner)
            self.assertEqual(result['tools']['mythril']['winner'], sorted(selected))
            self.assertEqual(len(result['tools']['mythril']['trials']), expected_calls)
            self.assertEqual(len(calls), expected_calls)
            self.assertEqual(result['calls'], 1 + 3 * expected_calls)

    def test_all_three_prompts_match_author_for_short_source(self):
        for tool in TOOLS:
            ns = author_functions(f'smartbugs_curated/LLM-assisted/one_shot/GPT-3_5_turbo/{tool}.py',
                                  ['analyze_common_vulnerabilities_with_gpt'])
            captured = []
            ns.update(read_key_feature_file=lambda _: '', send_to_gpt=lambda p: captured.append(p) or '')
            with contextlib.redirect_stdout(io.StringIO()):
                ns['analyze_common_vulnerabilities_with_gpt']('native', 'contract X{}', 'source_1.sol', 'AST')
            self.assertEqual(self.assets.trial_messages(tool, 'native', 'contract X{}', 'AST'),
                             [{'role': 'user', 'content': captured[0]}])

    def test_ast_summary_is_paid_normal_pipeline_and_every_request_is_pending_first(self):
        snapshots = []
        def before(payload):
            self.assertEqual(snapshots[-1]['ledger'][-1]['status'], 'pending')
            self.assertEqual(snapshots[-1]['ledger'][-1]['messages'], payload['messages'])
        remote = Responses(before=before)
        result = self.run_elsa(remote=remote, on_progress=snapshots.append)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['usage'], {'input_tokens': 200, 'output_tokens': 70})
        self.assertEqual(result['ledger'][0]['phase'], 'elsa_structure_summary')
        self.assertEqual(remote.requests[0]['max_tokens'], 1024)
        self.assertEqual(result['findings'][0]['category'], 'SWC-107')
        for payload in remote.requests:
            self.assertEqual(payload['temperature'], 0)
            self.assertNotIn('response_format', payload)
        self.assertEqual(result['method_meta']['max_repairs'], 0)

    def test_complete_long_source_and_neutral_ast_do_not_leak_metadata(self):
        sample = record()
        sample['source'] = 'contract Vault {' + '\nuint public balance;' * 900 + '\n}'
        remote = Responses()
        result = self.run_elsa(sample, remote)
        self.assertEqual(result['status'], 'ok')
        for payload in remote.requests[1:]:
            self.assertIn(sample['source'], payload['messages'][0]['content'])
        wire = json.dumps(remote.requests)
        self.assertNotIn('secret_', wire)
        self.assertNotIn('/truth/', wire)
        self.assertNotIn('reentrancy.sol', wire)
        self.assertIn('code.sol', wire)

    def test_common_complete_source_material_hash_and_explicit_dependency_rejection(self):
        from contract_evidence.baselines.direct_baseline import source_material_sha256
        sample = record()
        result = self.run_elsa(sample)
        self.assertEqual(result['source_material_sha256'], source_material_sha256(sample))
        self.assertEqual(result['source_sha256'], hashlib.sha256(sample['source'].encode()).hexdigest())
        sample['dependencies'] = {'guard.sol': 'contract Guard {}'}
        with self.assertRaisesRegex(ValueError, 'dependenc'):
            self.run_elsa(sample)

    def test_neutral_filename_preserves_author_frozen_ast_chunk_counts(self):
        audit = json.loads((AUDIT / 'audit.json').read_text())
        rows = author_ast_records()
        expected = {sample['id']: sample['author_structure_chunk_count'] for sample in audit['samples']}
        actual = {row['id']: len(self.assets.structure_chunks(row['compiler_ast']['ast'])) for row in rows}
        self.assertEqual(actual, expected)

    def test_author_negative_line_parser_does_not_count_example_absence(self):
        result = self.run_elsa(remote=Responses('SWC-107: Not found\nSWC-104: No vulnerabilities found\nSWC-101: Vulnerability line number: 3'))
        self.assertEqual(result['author_winner'], 'SWC-101')

    def test_other_zero_and_unconfigured_swc_are_not_silently_filtered(self):
        for swc, expected in [('SWC-999', ['benchmark_other']), ('SWC-000', []), ('SWC-115', ['SWC-115'])]:
            result = self.run_elsa(remote=Responses(f'{swc}: Vulnerability line number: 3'))
            self.assertEqual(result['author_winner'], swc)
            self.assertEqual([f['category'] for f in result['findings']], expected)

    def test_nonstandard_author_code_is_counted_failure_not_batch_scoring_error(self):
        from contract_evidence.baselines.elsa_baseline import project_elsa_report
        from contract_evidence.evaluations.report_evaluation import evaluate_reports
        for code in ('SWC-1070', 'SWC-1', 'SWC-0000'):
            row = self.run_elsa(remote=Responses(f'{code}: Vulnerability line number: 3'))
            self.assertEqual(row['status'], 'failed')
            self.assertEqual(row['raw_author_winner'], code)
            self.assertIsNone(row['author_winner'])
            self.assertEqual(row['findings'], [])
            self.assertEqual(row['calls'], 10)
            report = evaluate_reports([dict(id=row['id'], truth='SWC-107')],
                [project_elsa_report(row)], {'SWC-107': 'reentry', 'no_target': 'none'})
            self.assertEqual(report['contract_metrics']['counts']['FN'], 1)
            self.assertEqual(report['all_calls_total_tokens'], 270)

    def test_truncated_response_is_charged_and_no_intermediate_winner_is_final(self):
        def mutate(response, n):
            if n == 6:
                response['choices'][0]['finish_reason'] = 'length'
        result = self.run_elsa(remote=Responses(mutate=mutate))
        self.assertEqual(result['status'], 'failed')
        self.assertEqual(result['calls'], 6)
        self.assertEqual(result['usage'], {'input_tokens': 120, 'output_tokens': 42})
        self.assertEqual(result['tools']['mythril']['winner'], ['SWC-107'])
        self.assertEqual(result['findings'], [])
        self.assertIsNone(result['author_winner'])

    def test_unknown_usage_stops_without_retry_and_retains_known_cost(self):
        def mutate(response, n):
            if n == 3:
                response.pop('usage')
        result = self.run_elsa(remote=Responses(mutate=mutate))
        self.assertEqual(result['calls'], 3)
        self.assertIsNone(result['usage'])
        self.assertEqual(result['known_usage'], {'input_tokens': 40, 'output_tokens': 14})
        self.assertEqual(result['findings'], [])

    def test_transport_failure_keeps_unknown_call(self):
        def remote(*args):
            raise OSError('interrupted transport')
        result = self.run_elsa(remote=remote)
        self.assertEqual(result['calls'], 1)
        self.assertIsNone(result['usage'])
        self.assertEqual(result['ledger'][0]['status'], 'failed')

    def test_server_model_token_count_and_output_bounds_are_enforced(self):
        for field in ('model', 'prompt_tokens', 'completion_tokens'):
            def mutate(response, n):
                if field == 'model':
                    response['model'] = 'wrong-model'
                else:
                    response['usage'][field] = 5000
            result = self.run_elsa(remote=Responses(mutate=mutate))
            self.assertEqual(result['status'], 'failed')
            self.assertEqual(result['calls'], 1)
            self.assertIsNotNone(result['usage'])

    def test_budget_exhaustion_does_not_publish_partial_tool_vote(self):
        result = self.run_elsa(total_budget=4180)
        self.assertEqual(result['calls'], 3)
        self.assertEqual(result['status'], 'incomplete')
        self.assertEqual(result['tools']['mythril']['winner'], None)
        self.assertEqual(result['findings'], [])

    def test_context_rejection_and_dry_run_make_no_requests(self):
        def remote(*args):
            self.fail('Capacity rejection or dry run called transport')
        result = self.run_elsa(remote=remote, context_window=30)
        self.assertEqual(result['calls'], 0)
        self.assertEqual(result['status'], 'incomplete')
        prepared = self.run_elsa(remote=remote, dry_run=True)
        self.assertEqual(prepared['status'], 'prepared')
        self.assertEqual(prepared['calls'], 0)

    def test_dry_run_reports_insufficient_budget_before_any_summary(self):
        result = self.run_elsa(total_budget=100, dry_run=True)
        self.assertEqual(result['status'], 'incomplete')
        self.assertEqual(result['calls'], 0)

    def test_author_summary_join_preserves_internal_chunk_whitespace(self):
        sample = record()
        sample['compiler_ast']['ast'] = {'nodes': [{'name': 'x' * 5000}, {'name': 'y' * 5000}]}
        summaries = iter(['  first summary \n ', ' second summary  '])
        def mutate(response, n):
            if n <= 2:
                response['choices'][0]['message']['content'] = next(summaries)
        result = self.run_elsa(sample, Responses(mutate=mutate))
        self.assertEqual(result['structure']['text'], 'first summary \n \n\n second summary')
        from contract_evidence.baselines.elsa_baseline import project_elsa_report
        self.assertEqual(project_elsa_report(result)['status'], 'ok')

    def test_progress_persistence_failure_prevents_transport(self):
        def callback(result):
            if result['ledger']:
                raise OSError('failed to durably save pending ledger')
        def remote(*args):
            self.fail('transport started without durable pending publication')
        with self.assertRaisesRegex(OSError, 'pending ledger'):
            self.run_elsa(remote=remote, on_progress=callback)

    def test_failed_tool_with_valid_native_text_is_kept_unavailable_tool_abstains(self):
        tools = reports()
        tools['mythril']['status'] = 'timeout'
        tools['slither'].update(status='failed', available=False, text='')
        result = self.run_elsa(tool_reports=tools)
        self.assertEqual(result['calls'], 7)
        self.assertEqual(result['tools']['mythril']['native_status'], 'timeout')
        self.assertEqual(result['tools']['mythril']['winner'], ['SWC-107'])
        self.assertEqual(result['tools']['slither']['winner'], None)

    def test_all_unavailable_is_incomplete_not_confirmed_safe(self):
        tools = reports()
        for item in tools.values():
            item.update(status='failed', available=False, text='')
        result = self.run_elsa(tool_reports=tools)
        self.assertEqual(result['status'], 'incomplete')
        self.assertEqual(result['calls'], 0)

    def test_source_hash_manifest_mismatch_is_rejected_before_transport(self):
        with tempfile.TemporaryDirectory() as temp:
            manifest = json.loads(Path(ASSETS['manifest']).read_text())
            for item in manifest:
                if item['path'].endswith('solc-process.py'):
                    item['sha256'] = '0' * 64
            path = Path(temp) / 'manifest.json'
            path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, 'hash'):
                from contract_evidence.baselines.elsa_prompts import AuthorAssets
                AuthorAssets({**ASSETS, 'manifest': str(path)})

    def test_projection_replays_author_winners_and_rejects_union_or_cost_tampering(self):
        import contract_evidence.baselines.elsa_baseline as baseline
        self.assertTrue(hasattr(baseline, 'project_elsa_report'), 'Final report projection missing')
        result = self.run_elsa(remote=Responses('SWC-107: line 2\nSWC-101: line 3'))
        projected = baseline.project_elsa_report(result)
        self.assertEqual([f['category'] for f in projected['findings']], ['SWC-101'])
        self.assertEqual(projected['usage'], result['usage'])
        for mutation in ('union', 'cost', 'tool_winner', 'trial_response'):
            changed = copy.deepcopy(result)
            if mutation == 'union':
                changed['findings'].append(dict(id='bad', category='SWC-107'))
            elif mutation == 'cost':
                changed['usage']['input_tokens'] = 1
            elif mutation == 'tool_winner':
                changed['tools']['mythril']['winner'] = ['SWC-104']
            else:
                changed['ledger'][1]['response']['choices'][0]['message']['content'] = 'SWC-115'
            with self.assertRaises(ValueError):
                baseline.project_elsa_report(changed)

    def test_projection_keeps_failure_cost_and_rejects_partial_findings(self):
        import contract_evidence.baselines.elsa_baseline as baseline
        self.assertTrue(hasattr(baseline, 'project_elsa_report'), 'Final report projection missing')
        result = self.run_elsa(total_budget=4180)
        projected = baseline.project_elsa_report(result)
        self.assertEqual(projected['usage'], result['usage'])
        self.assertEqual(projected['findings'], [])
        result['findings'] = [dict(id='bad', category='SWC-107')]
        with self.assertRaises(ValueError):
            baseline.project_elsa_report(result)


@unittest.skipUnless((AUDIT / 'source-manifest.json').exists(), 'Frozen author snapshot required')
class ElsaInputTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.baselines.elsa_inputs'),
                             'Native input adapter has not been implemented')
        from contract_evidence.baselines.elsa_inputs import prepare_elsa_inputs
        self.prepare = prepare_elsa_inputs

    def native(self, directory, tool, stdout, status='ok', stderr=''):
        path = Path(directory) / tool
        path.mkdir()
        artifacts = []
        for name, content in [('stdout.txt', stdout), ('stderr.txt', stderr),
                              ('execution.json', json.dumps({'status': status, 'returncode': 0}))]:
            (path / name).write_text(content)
            artifacts.append(dict(file=name, exists=True, sha256=hashlib.sha256(content.encode()).hexdigest()))
        return dict(tool=tool, status=status, archive=str(path), artifacts=artifacts)

    def test_native_renderers_preserve_partial_findings_and_strip_label_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            native = [self.native(temp, 'mythril', json.dumps({'success': True, 'issues': [
                {'title': 'Arithmetic issue', 'swc-id': '101', 'severity': 'High', 'address': 3,
                 'description': 'Integer wrap', 'filename': '/truth/arithmetic.sol', 'lineno': 4}]}), 'timeout'),
                self.native(temp, 'slither', json.dumps({'results': {'detectors': [
                    {'check': 'reentrancy-eth', 'description': 'unsafe call /truth/reentrancy.sol#10\n'}]}})),
                self.native(temp, 'smartcheck', 'first line\nruleId: SOLIDITY_CALL\ncontent: secret\nline: 3\n')]
            prepared = self.prepare(record(), native, ASSETS)
            tools = prepared['tool_reports']
            self.assertEqual(tools['mythril']['status'], 'timeout')
            self.assertTrue(tools['mythril']['available'])
            self.assertIn('SWC ID: 101', tools['mythril']['text'])
            self.assertIn('Detector: reentrancy-eth', tools['slither']['text'])
            self.assertIn('unsafe call line 10', tools['slither']['text'])
            self.assertEqual(tools['smartcheck']['text'], 'ruleId: SOLIDITY_CALL\nline: 3')
            self.assertNotIn('/truth/', ''.join(item['text'] for item in tools.values()))

    def test_native_slither_and_smartcheck_apply_author_reader_comment_cleanup(self):
        with tempfile.TemporaryDirectory() as temp:
            native = [self.native(temp, 'mythril', ''),
                self.native(temp, 'slither', json.dumps({'results': {'detectors': [
                    {'check': 'unsafe-call', 'description': 'call found /* COMMENT_SENTINEL */ at line 4'}]}})),
                self.native(temp, 'smartcheck', 'header\nruleId: SOLIDITY_CALL /* COMMENT_SENTINEL */\nline: 3')]
            prepared = self.prepare(record(), native, ASSETS)
            for tool in ('slither', 'smartcheck'):
                self.assertNotIn('COMMENT_SENTINEL', prepared['tool_reports'][tool]['text'])

    def test_missing_export_never_manufactures_successful_no_issues(self):
        with tempfile.TemporaryDirectory() as temp:
            native = [self.native(temp, tool, '', 'failed', 'diagnostic failure') for tool in TOOLS]
            prepared = self.prepare(record(), native, ASSETS)
            for item in prepared['tool_reports'].values():
                self.assertFalse(item['available'])
                self.assertEqual(item['text'], '')
                self.assertIn('diagnostic failure', item['diagnostics'])

    def test_raw_artifact_digest_mismatch_rejects_unfrozen_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            native = [self.native(temp, tool, '') for tool in TOOLS]
            (Path(native[0]['archive']) / 'stdout.txt').write_text('tampered')
            with self.assertRaisesRegex(ValueError, 'hash'):
                self.prepare(record(), native, ASSETS)

    def test_raw_tools_must_be_exactly_the_registered_three(self):
        with tempfile.TemporaryDirectory() as temp:
            native = [self.native(temp, 'mythril', '')]
            with self.assertRaisesRegex(ValueError, 'three|tools'):
                self.prepare(record(), native, ASSETS)


if __name__ == '__main__':
    unittest.main()
