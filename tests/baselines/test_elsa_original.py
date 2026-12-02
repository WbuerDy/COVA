"""Original-author execution boundaries, without inference or source mutations."""
from tests.support.paths import PROJECT_ROOT
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = PROJECT_ROOT
TOOLS = ('mythril', 'slither', 'smartcheck', 'manticore', 'osiris', 'oyente', 'honeybadger')


class Tokenizer:
    fingerprint = 'fixture-tokenizer'

    def count(self, messages):
        return 23


class OriginalElsaTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.baselines.elsa_original'),
                             'Original seven-tool runtime is not implemented')
        from contract_evidence.baselines.elsa_original import AuthorRuntime, analyze_original_report
        self.runtime_type, self.analyze = AuthorRuntime, analyze_original_report
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for part in ['smartbugs_curated/LLM-assisted/one_shot/GPT-3_5_turbo',
                     'smartbugs_curated/sol_process']:
            shutil.copytree(ROOT/'ELSA-main'/part, self.root/part)
        self.native = {}
        for name in TOOLS:
            path = self.root/(name+'.txt'); path.write_text('Native analysis output\n')
            self.native[name] = dict(path=str(path), available=True, status='ok',
                                    filtered_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        self.record = dict(id='c001', source='// SECRET_TRUTH\ncontract Vault { function f() public {} }',
            truth='SECRET_LABEL', evidence=['SECRET_EVIDENCE'],
            compiler_ast=dict(ast=dict(nodeType='SourceUnit', nodes=[dict(name='Vault')])) )
        self.requests = []

    def remote(self, url, payload, timeout):
        self.requests.append(copy.deepcopy(payload))
        content = ('Contract Vault, public function f.' if len(payload['messages'])==2
                   else 'SWC-107: Vulnerability line number: 2')
        return dict(model=payload['model'], usage=dict(prompt_tokens=23, completion_tokens=10),
                    choices=[dict(finish_reason='stop', message=dict(content=content))])

    def run_original(self, **kwargs):
        args = dict(author_root=self.root, native_reports=self.native, tokenizer=Tokenizer(),
            model='fixture-model', api_base='http://unused', temperature=1,
            max_output_tokens=8192, thinking_token_budget=2048, transport=self.remote)
        args.update(kwargs)
        return self.analyze(self.record, **args)

    def test_executes_all_seven_consensus_and_accounts_summary(self):
        row = self.run_original()
        self.assertEqual(row['status'], 'ok')
        self.assertEqual(row['author_winner'], 'SWC-107')
        self.assertEqual(row['calls'], 22)
        self.assertEqual(row['usage'], dict(input_tokens=506, output_tokens=220))
        self.assertEqual([x['category'] for x in row['findings']], ['SWC-107'])
        self.assertEqual([len(row['tools'][t]['responses']) for t in TOOLS], [3]*7)
        payload = json.dumps(self.requests)
        for secret in ['SECRET_TRUTH', 'SECRET_LABEL', 'SECRET_EVIDENCE']:
            self.assertNotIn(secret, payload)

    def test_thinking_preserves_summary_answer_allowance(self):
        self.run_original()
        self.assertEqual(self.requests[0]['max_tokens'], 3072)
        self.assertEqual(self.requests[1]['max_tokens'], 8192)
        self.assertTrue(all(p['thinking_token_budget']==2048 and p['temperature']==1 for p in self.requests))

    def test_author_wi_seven_weights_and_insertion_tie_break(self):
        runtime = self.runtime_type(self.root)
        self.assertEqual(runtime.winner(dict(mythril=['SWC-101'], slither=['SWC-107'])), 'SWC-101')
        self.assertEqual(runtime.winner(dict(mythril=['SWC-101'], slither=['SWC-101'],
            smartcheck=['SWC-101'], manticore=['SWC-107'])), 'SWC-107')

    def test_no_negative_vote_from_failed_transport(self):
        def fail(url, payload, timeout):
            if self.requests:
                raise OSError('connection lost')
            return self.remote(url, payload, timeout)
        row = self.run_original(transport=fail)
        self.assertEqual(row['status'], 'failed')
        self.assertEqual(row['calls'], 2)
        self.assertIsNone(row['usage'])
        self.assertEqual(row['findings'], [])
        self.assertIsNone(row['author_winner'])

    def test_pending_request_is_durable_before_transport(self):
        snapshots = []
        def remote(url, payload, timeout):
            self.assertEqual(snapshots[-1]['ledger'][-1]['status'], 'pending')
            return self.remote(url, payload, timeout)
        self.run_original(transport=remote, on_progress=lambda r:snapshots.append(copy.deepcopy(r)))

    def test_empty_native_is_distinct_from_completed_negative_consensus(self):
        for info in self.native.values():
            info['available'] = False
        row = self.run_original()
        self.assertEqual(row['status'], 'incomplete')
        self.assertEqual(row['calls'], 0)
        self.native['mythril']['available'] = True
        def negative(url, payload, timeout):
            response = self.remote(url, payload, timeout)
            if len(payload['messages'])==1:
                response['choices'][0]['message']['content']='SWC-000: No vulnerabilities found.'
            return response
        row = self.run_original(transport=negative)
        self.assertEqual(row['status'], 'ok')
        self.assertEqual(row['calls'], 4)
        self.assertEqual(row['tools']['mythril']['winner'], [])
        self.assertEqual(row['findings'], [])

    def test_multilabel_tie_executes_five_rounds_then_author_lexical_choice(self):
        for t in TOOLS:
            self.native[t]['available'] = t=='mythril'
        def tied(url, payload, timeout):
            response = self.remote(url, payload, timeout)
            if len(payload['messages'])==1:
                response['choices'][0]['message']['content']='SWC-107: line 1\nSWC-101: line 2'
            return response
        row = self.run_original(transport=tied)
        self.assertEqual(row['calls'],16)
        self.assertEqual(row['author_winner'],'SWC-101')

    def test_original_long_source_path_uses_explicit_neutral_alias(self):
        self.record['source']='contract Vault {'+' uint x; '*1600+'}'
        directory=self.root/'datasets/smartbugs_curated_compress'; directory.mkdir(parents=True)
        (directory/'c001.sol.sol').write_text('contract CompressedVault { uint value; }')
        row=self.run_original()
        self.assertEqual(row['status'],'ok')
        text=json.dumps(self.requests[1]['messages'])
        self.assertIn('contract CompressedVault',text)
        self.assertNotIn('Specified Solidity file does not exist',text)

    def test_modified_native_report_rejected_before_any_transport(self):
        Path(self.native['honeybadger']['path']).write_text('Changed report')
        row=self.run_original()
        self.assertEqual(row['status'],'failed')
        self.assertEqual(row['calls'],0)
        self.assertEqual(self.requests,[])
        self.assertIn('native_report_integrity',row['reason'])

    def test_all_empty_filtered_files_are_incomplete_without_paid_calls(self):
        for info in self.native.values():
            Path(info['path']).write_text('')
            info['filtered_sha256']=hashlib.sha256(b'').hexdigest()
        row=self.run_original()
        self.assertEqual(row['status'],'incomplete')
        self.assertEqual(row['calls'],0)
        self.assertTrue(all(t['status']=='empty_filtered_report' for t in row['tools'].values()))
