"""Control preflight uses the deployed tokenizer, before any inference."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.analysis import validate_evidence_controls as controls


class NestedVocabularyTests(unittest.TestCase):
    def test_control_cli_defaults_to_27b_and_can_select_legacy_14b(self):
        from contract_evidence.runtime.budget import LocalTokenizer
        from scripts.experiments import run_smartbugs_evidence as runner
        for selected, model, path, api, output_limit, timeout in [
                ([], 'Qwen3.6-27B-FP8', '/data/d2026dy/Workspaces/model/Qwen3.6-27B-FP8',
                 'http://127.0.0.1:8127/v1', 8192, 1200),
                (['--model-profile', 'qwen2.5-14b'], 'Qwen2.5-14B-Instruct',
                 '/data/d2026dy/Workspaces/ELSA/.models/Qwen2.5-14B-Instruct', 'http://127.0.0.1:8114/v1', 4096, 600)]:
            with self.subTest(model=model), tempfile.TemporaryDirectory() as directory:
                if not Path(path).exists(): self.skipTest('Local model tokenizers required')
                tokenizer = LocalTokenizer(path)
                output = Path(directory)/'controls'
                with patch('sys.argv', ['validate_evidence_controls', '--output', str(output), *selected]), \
                     patch.object(controls, 'make_grammar_compiler', return_value=(object(), {})), \
                     patch.object(controls, 'validate_control_grammars', return_value=[]):
                    controls.main()
                config = runner.read(output/'config.json')
                self.assertEqual(config['model'], model)
                self.assertEqual(config['model_path'], path)
                self.assertEqual(config['api_base'], api)
                self.assertEqual(config['tokenizer_sha256'], tokenizer.fingerprint)
                self.assertEqual(config['max_output_tokens'], output_limit)
                self.assertEqual(config['timeout'], timeout)
                self.assertEqual(runner.read(output/'preflight/ignored_call.json')['output_limit'], output_limit)
                self.assertEqual(runner.read(output/'preflight/ignored_call.json')['model'], model)

    def test_qwen35_nested_text_vocabulary_compiles_real_grammar(self):
        from contract_evidence.runtime.budget import LocalTokenizer
        import xgrammar as xgr
        path = Path('/data/d2026dy/Workspaces/model/Qwen3.6-27B-FP8')
        if not path.exists(): self.skipTest('Local 27B tokenizer required')
        compiler, metadata = controls.make_grammar_compiler(LocalTokenizer(path))
        self.assertEqual(metadata['vocab_size'], 248320)
        grammar = compiler.compile_grammar('root ::= "ok"')
        self.assertTrue(xgr.GrammarMatcher(grammar).accept_string('ok'))


class RealControlGrammarTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from contract_evidence.runtime.budget import LocalTokenizer
        cls.path=PROJECT_ROOT/'.models/Qwen2.5-14B-Instruct'
        if not cls.path.exists():raise unittest.SkipTest('Local Qwen tokenizer required')
        cls.tokenizer=LocalTokenizer(cls.path)
        cls.config=dict(model='Qwen2.5-14B-Instruct',api_base='http://unused/v1',
            max_output_tokens=4096,context_window=98304,total_budget=1048576,timeout=600)

    def test_real_vocabulary_accepts_correct_negative_and_blocks_incompatible_grammar(self):
        self.assertTrue(callable(getattr(controls,'make_grammar_compiler',None)),
                        'Controls must precompile output grammars with the real tokenizer')
        import xgrammar as xgr
        from contract_evidence.evidence.runtime import evidence_inference as inference
        compiler,metadata=controls.make_grammar_compiler(self.tokenizer)
        self.assertEqual(metadata['tokenizer_sha256'],self.tokenizer.fingerprint)
        self.assertEqual(metadata['vocab_size'],152064)
        record=controls.controls()[0][0]
        row=controls.call_evidence(record,controls.LABELS,self.tokenizer,self.config,dry_run=True)
        proof=controls.validate_control_grammars(row,controls.LABELS,compiler)
        self.assertEqual(len(proof),1)
        wire=inference.output_constraint(row['response_format'],'compact_grammar')
        compiled=compiler.compile_grammar(wire['structured_outputs']['grammar'])
        check=dict(verdict='refuted',evidence=['O2','G1','O3'],
                   reason='Same return flag required; failure reverts',missing=[])
        value=dict(checks={'C1':check},prediction=dict(label='no_target',evidence=['O2','G1','O3'],location=[]))
        encoded=json.dumps(value,separators=(',',':'))
        self.assertTrue(xgr.GrammarMatcher(compiled).accept_string(encoded))
        inference.parse_joint(encoded,row['evidence_packet'],controls.LABELS,request_gaps=True)
        for mutation in ('long_reason','tabs','empty_refs'):
            bad=copy.deepcopy(value)
            if mutation=='long_reason':bad['checks']['C1']['reason']='x'*49
            elif mutation=='empty_refs':bad['checks']['C1']['evidence']=[]
            text=json.dumps(bad,separators=(',',':'))
            if mutation=='tabs':text=text.replace(',"evidence"',',\t\t"evidence"')
            self.assertFalse(xgr.GrammarMatcher(compiled).accept_string(text),mutation)
        # The real-vocabulary compiler fails on the original 240-char probe in
        # this installed backend. Empty-vocabulary compilation did not catch it.
        with patch.object(inference,'REASON_PATTERN',inference.REASON_PATTERN.replace('{1,48}','{1,240}')):
            with self.assertRaisesRegex(ValueError,'control_output_grammar_incompatible'):
                controls.validate_control_grammars(row,controls.LABELS,compiler)
        self.assertEqual(row['calls'],0)

    def test_control_cli_checks_every_grammar_before_any_inference(self):
        self.assertTrue(callable(getattr(controls,'validate_control_grammars',None)),
                        'All controls need backend preflight before execution')
        with tempfile.TemporaryDirectory() as directory, \
             patch('sys.argv',['validate_evidence_controls','--output',directory+'/run','--run']), \
             patch('contract_evidence.runtime.budget.LocalTokenizer',return_value=self.tokenizer), \
             patch.object(controls,'make_grammar_compiler',return_value=(object(),{})), \
             patch.object(controls,'validate_control_grammars',side_effect=[[],ValueError('control_output_grammar_incompatible')]) as validate, \
             patch.object(controls,'execute_evidence') as execute:
            with self.assertRaisesRegex(ValueError,'control_output_grammar_incompatible'):controls.main()
            self.assertEqual(validate.call_count,2)
            execute.assert_not_called()
            proof=json.loads((Path(directory)/'run/backend-preflight.json').read_text())
            self.assertEqual(proof['status'],'failed')
            self.assertEqual(proof['failed_id'],'ignored_call')
