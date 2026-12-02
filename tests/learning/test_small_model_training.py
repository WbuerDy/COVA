"""Loss masks, source-bound prediction and heldout metrics without GPU imports."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


class TinyTokenizer:
    eos_token_id = 999
    pad_token_id = 0
    chat_template = 'tiny-real-boundary-fixture'

    def apply_chat_template(self, messages, tokenize=True, add_generation_prompt=False, **kw):
        text = ''.join(m['role'] + ':' + m['content'] + '\x01' for m in messages)
        if add_generation_prompt:
            text += 'assistant:'
        if not tokenize:
            return text
        return [999 if c == '\x01' else ord(c) for c in text]


class TrainingTests(unittest.TestCase):
    def mod(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.learning.small_model_training'), 'training helpers missing')
        from contract_evidence.learning import small_model_training
        return small_model_training

    def row(self):
        from contract_evidence.learning.small_model_schema import candidate_messages
        target = dict(category='SWC-107', file='contract.sol', start_line=7, end_line=7, question='Could this call permit reentrancy?')
        source = 'x.call("");'
        return dict(id='row', source=source, filename='contract.sol', start_line=7, targets=[target],
                    messages=candidate_messages(source, start_line=7) + [dict(role='assistant', content=json.dumps({'candidates':[target]}))])

    def test_only_assistant_and_eos_supervised_padding_masked(self):
        m = self.mod()
        encoded = m.encode_training_row(self.row(), TinyTokenizer(), 10000)
        boundary = len(TinyTokenizer().apply_chat_template(self.row()['messages'][:-1], add_generation_prompt=True))
        self.assertEqual(encoded['labels'][:boundary], [-100]*boundary)
        self.assertEqual(encoded['labels'][boundary:], encoded['input_ids'][boundary:])
        self.assertEqual(encoded['labels'][-1], 999)
        padded = m.pad_features([encoded, {'input_ids':[5], 'labels':[5], 'attention_mask':[1]}], 0)
        self.assertEqual(padded['labels'][1][1:], [-100]*(len(encoded['input_ids'])-1))
        self.assertEqual(padded['attention_mask'][1][1:], [0]*(len(encoded['input_ids'])-1))

    def test_overlength_and_gold_prompt_tampering_rejected(self):
        m = self.mod()
        with self.assertRaisesRegex(ValueError, 'overlength'):
            m.encode_training_row(self.row(), TinyTokenizer(), 10)
        row = self.row()
        row['messages'][1]['content'] += 'AUDIT says vulnerable'
        with self.assertRaisesRegex(ValueError, 'prompt'):
            m.encode_training_row(row, TinyTokenizer(), 10000)
        row = self.row()
        row['targets'][0]['start_line'] = 6
        with self.assertRaises(ValueError):
            m.encode_training_row(row, TinyTokenizer(), 10000)

    def test_full_windows_bind_dependencies_aliases_and_preserve_offsets(self):
        m = self.mod()
        record = dict(id='r', filename='private.sol', source='// audit\na\nb\nc', dependencies={'dep.sol':'d\ne'})
        bound, windows = m.prediction_windows(record, mode='full_record', window_lines=2, window_overlap=1, max_windows=9)
        self.assertEqual(bound['aliases'], {'contract.sol':'private.sol', 'dependency_1.sol':'dep.sol'})
        self.assertEqual([w['start_line'] for w in windows if w['filename']=='private.sol'], [1,2,3])
        self.assertNotIn('audit', str(windows[0]['messages']))
        self.assertEqual(windows[1]['source'], 'a\nb')
        self.assertEqual(set(bound['files']), {'private.sol','dep.sol'})
        row = self.row()
        _, windows = m.prediction_windows(row, mode='dataset_windows')
        self.assertEqual(windows[0]['start_line'], 7)
        self.assertEqual(windows[0]['messages'], row['messages'][:-1])

    def test_malformed_json_unknown_category_and_out_of_window_rejected(self):
        m=self.mod()
        _, windows=m.prediction_windows(self.row(), mode='dataset_windows')
        w=windows[0]
        result=m.parse_candidates('```json {} ```', w, 3)
        self.assertFalse(result['json_valid'])
        raw=json.dumps({'candidates':self.row()['targets']+[dict(category='FAKE',file='contract.sol',start_line=7,end_line=7,question='?'),dict(category='SWC-107',file='contract.sol',start_line=6,end_line=7,question='?')]})
        result=m.parse_candidates(raw,w,3)
        self.assertTrue(result['json_valid'])
        self.assertEqual(len(result['candidates']),1)
        self.assertEqual(len(result['rejected_candidates']),2)

    def test_metrics_use_one_to_one_category_overlap_and_failure_denominator(self):
        m=self.mod()
        target=self.row()['targets'][0]
        records=[dict(record_id='row', calls=[dict(status='completed',json_valid=True,candidates=[target,target])]),dict(record_id='bad', calls=[dict(status='failed',json_valid=False,candidates=[])])]
        metrics=m.evaluate_predictions(records,[self.row(),dict(id='bad',targets=[target])])
        self.assertEqual(metrics['category_overlap_recall'], .5)
        self.assertEqual(metrics['annotated_candidate_precision'], .5)
        self.assertEqual(metrics['valid_json_call_rate'], .5)

    def test_manifest_hash_failure_and_test_not_loaded(self):
        m=self.mod()
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            for split in ['train','validation']:
                (p/(split+'.jsonl')).write_text(json.dumps(self.row())+'\n')
            manifest={'training_ready':True,'outputs':{s:{'sha256':m.file_sha256(p/(s+'.jsonl'))} for s in ['train','validation']},'tokenizer':{'kind':'actual'}}
            (p/'manifest.json').write_text(json.dumps(manifest))
            loaded=m.load_training_corpus(p)
            self.assertEqual(len(loaded['train']),1)
            (p/'train.jsonl').write_text('{}\n')
            with self.assertRaisesRegex(ValueError,'hash'):
                m.load_training_corpus(p)


class PredictionRuntimeTests(unittest.TestCase):
    mod = TrainingTests.mod
    row = TrainingTests.row
    def test_failed_call_unknown_usage_and_skipped_not_counted(self):
        m=self.mod()
        self.assertTrue(callable(getattr(m,"run_predictions",None)), "prediction runtime missing")
        identity={'base_model':'fixture','revision':'immutable','base_files':{},'adapter_files':{}}
        def fail(ids):
            raise RuntimeError('generation failed')
        artifact=m.run_predictions([self.row()],TinyTokenizer(),fail,identity,mode='dataset_windows',max_input_tokens=10000)
        self.assertEqual(artifact['usage']['calls_attempted'],1)
        self.assertEqual(artifact['usage']['unknown_usage_calls'],1)
        self.assertIsNone(artifact['usage']['completion_tokens'])
        self.assertIsNone(artifact['usage']['total_tokens'])
        skipped=m.run_predictions([self.row()],TinyTokenizer(),fail,identity,mode='dataset_windows',max_input_tokens=1)
        self.assertEqual(skipped['usage']['calls_attempted'],0)
        self.assertEqual(skipped['usage']['total_tokens'],0)
        self.assertEqual(skipped['records'][0]['calls'],[])
        self.assertGreater(skipped['records'][0]['skipped_windows'][0]['planned_prompt_tokens'],1)

    def test_actual_generation_ids_and_alias_mapped_candidates_retained(self):
        m=self.mod()
        self.assertTrue(callable(getattr(m,"run_predictions",None)), "prediction runtime missing")
        raw=json.dumps({'candidates':[dict(category='SWC-107',file='contract.sol',start_line=1,end_line=1,question='Could the call reenter?')]})
        output=[ord(c) for c in raw]+[999]
        artifact=m.run_predictions([dict(id='r',filename='original.sol',source='a.call();')],TinyTokenizer(),lambda ids:dict(output_token_ids=output,raw_output=raw),{'revision':'immutable'},max_input_tokens=10000)
        call=artifact['records'][0]['calls'][0]
        self.assertEqual(call['candidates'][0]['file'],'original.sol')
        self.assertEqual(call['output_token_ids'],output)
        self.assertEqual(call['completion_tokens'],len(output))
        self.assertEqual(call['total_tokens'],call['prompt_tokens']+len(output))
        self.assertEqual(call['messages'][1]['role'],'user')

class BoundaryAndCliTests(unittest.TestCase):
    def test_comments_crossing_window_boundary_stay_hidden(self):
        from contract_evidence.learning.small_model_training import prediction_windows
        _,windows=prediction_windows(dict(id='r',source='/* audit\nsecret audit\n*/\nf();'),window_lines=2,window_overlap=0)
        self.assertNotIn('secret audit',str(windows[0]['messages']))
        self.assertNotIn('*/',str(windows[1]['messages']))
        self.assertIn('4: f();',str(windows[1]['messages']))

    def test_training_cli_failure_is_atomic_and_does_not_load_model(self):
        import subprocess
        import sys
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'output'
            run=subprocess.run([sys.executable,'scripts/training/train_small_candidate.py','--data',str(Path(tmp)/'missing'),
                                '--output',str(out),'--preprocess-only'],capture_output=True,text=True)
            self.assertNotEqual(run.returncode,0)
            status=json.loads((out/'status.json').read_text())
            self.assertEqual(status['status'],'failed')
            self.assertIn('FileNotFoundError',status['error'])
            self.assertFalse(list(out.glob('*.tmp')))

    def test_model_identity_rejects_local_weight_mutation(self):
        from scripts.training.train_small_candidate import model_identity
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            (p/'model.safetensors').write_bytes(b'weights')
            provenance=dict(repo_id='model',revision='a'*40,files={'model.safetensors':{'sha256':hashlib.sha256(b'weights').hexdigest()}})
            (p/'provenance.json').write_text(json.dumps(provenance))
            self.assertEqual(model_identity(p,p/'provenance.json')['revision'],'a'*40)
            (p/'model.safetensors').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'hash mismatch'):
                model_identity(p,p/'provenance.json')


class ResumeContractTests(unittest.TestCase):
    def test_failed_output_cannot_be_silently_overwritten(self):
        import subprocess,sys
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            (p/'status.json').write_text('{"status":"failed","error":"original failure"}')
            result=subprocess.run([sys.executable,'scripts/training/train_small_candidate.py','--output',str(p),'--data',str(p/'missing'),'--preprocess-only'],capture_output=True,text=True)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('explicit resume',result.stderr)
            self.assertEqual(json.loads((p/'status.json').read_text())['error'],'original failure')
            self.assertFalse((p/'config.json').exists())

    def test_resume_option_mismatch_preserves_all_original_metadata(self):
        import subprocess,sys
        from scripts.training.train_small_candidate import parser
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            checkpoint=p/'checkpoint-50'
            checkpoint.mkdir()
            original=vars(parser().parse_args(['--output',str(p),'--data',str(p/'missing')]))
            (p/'config.json').write_text(json.dumps(original))
            (p/'run.json').write_text(json.dumps(dict(config=original)))
            (p/'status.json').write_text('{"status":"failed","global_step":50}')
            before={f.name:f.read_bytes() for f in p.iterdir() if f.is_file()}
            result=subprocess.run([sys.executable,'scripts/training/train_small_candidate.py','--output',str(p),
                                   '--resume-from-checkpoint',str(checkpoint),'--data',str(p/'missing'),'--learning-rate','0.002'],capture_output=True,text=True)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('resume configuration mismatch',result.stderr)
            self.assertEqual({f.name:f.read_bytes() for f in p.iterdir() if f.is_file()},before)

    def test_resume_data_or_model_fingerprint_mismatch_is_read_only(self):
        import subprocess,sys
        from scripts.training.train_small_candidate import parser,model_identity
        from contract_evidence.learning.small_model_training import file_sha256
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            out=p/'output'
            out.mkdir()
            checkpoint=out/'checkpoint-50'
            checkpoint.mkdir()
            data=p/'data'
            data.mkdir()
            for split in ['train','validation']:
                (data/(split+'.jsonl')).write_text('{"id":"row"}\n')
            manifest=dict(training_ready=True,tokenizer={'kind':'actual'},outputs={s:{'sha256':file_sha256(data/(s+'.jsonl'))} for s in ['train','validation']})
            (data/'manifest.json').write_text(json.dumps(manifest))
            model=p/'model'
            model.mkdir()
            (model/'model.safetensors').write_bytes(b'weights')
            provenance=dict(repo_id='model',revision='a'*40,files={'model.safetensors':{'sha256':file_sha256(model/'model.safetensors')}})
            (p/'provenance.json').write_text(json.dumps(provenance))
            flags=['--output',str(out),'--data',str(data),'--model',str(model),'--model-provenance',str(p/'provenance.json')]
            config=vars(parser().parse_args(flags))
            good=dict(config=config,manifest_sha256=file_sha256(data/'manifest.json'),data_outputs=manifest['outputs'],model=model_identity(model,p/'provenance.json'))
            (out/'config.json').write_text(json.dumps(config))
            (out/'status.json').write_text('{"status":"failed"}')
            for kind in ['data','model']:
                with self.subTest(kind=kind):
                    original=json.loads(json.dumps(good))
                    if kind=='data': original['manifest_sha256']='0'*64
                    else: original['model']['revision']='b'*40
                    (out/'run.json').write_text(json.dumps(original))
                    before={f.name:f.read_bytes() for f in out.iterdir() if f.is_file()}
                    result=subprocess.run([sys.executable,'scripts/training/train_small_candidate.py']+flags+['--resume-from-checkpoint',str(checkpoint)],capture_output=True,text=True)
                    self.assertNotEqual(result.returncode,0)
                    self.assertIn(f'resume {kind} fingerprint mismatch',result.stderr)
                    self.assertEqual({f.name:f.read_bytes() for f in out.iterdir() if f.is_file()},before)
                    self.assertFalse((out/'attempts').exists())


class InstalledTrainingArgumentsTests(unittest.TestCase):
    def test_every_production_training_argument_constructs_on_installed_api(self):
        from scripts.training import train_small_candidate as cli
        self.assertTrue(callable(getattr(cli,'build_training_arguments',None)), 'full TrainingArguments preflight missing')
        with tempfile.TemporaryDirectory() as tmp:
            args=cli.parser().parse_args(['--output',tmp])
            training=cli.build_training_arguments(args,use_cpu=True)
            self.assertTrue(training.use_cpu)
            self.assertTrue(training.bf16)
            self.assertEqual(training.per_device_train_batch_size,4)
            self.assertEqual(training.gradient_accumulation_steps,2)
            self.assertEqual(training.get_warmup_steps(189),6)
            self.assertEqual(training.get_warmup_steps(1000),30)

class DurablePredictionAccountingTests(unittest.TestCase):
    def test_first_generation_process_abort_retains_pending_call_and_unknown_usage(self):
        import subprocess,sys
        with tempfile.TemporaryDirectory() as tmp:
            artifact=Path(tmp)/'artifact.json'
            script='''
import os,sys
from tests.learning.test_small_model_training import TinyTokenizer
from contract_evidence.learning.small_model_training import run_predictions,atomic_json
def abort(ids):
    os._exit(23)
run_predictions([dict(id='first',source='f();')],TinyTokenizer(),abort,{'revision':'immutable'},max_input_tokens=10000,on_progress=lambda value:atomic_json(sys.argv[1],value))
'''
            result=subprocess.run([sys.executable,'-c',script,str(artifact)],capture_output=True,text=True)
            self.assertEqual(result.returncode,23)
            self.assertTrue(artifact.exists(),'first attempted call was lost on process abort')
            persisted=json.loads(artifact.read_text())
            self.assertEqual(persisted['usage']['calls_attempted'],1)
            self.assertEqual(persisted['usage']['unknown_usage_calls'],1)
            self.assertIsNone(persisted['usage']['completion_tokens'])
            self.assertIsNone(persisted['usage']['total_tokens'])
            call=persisted['records'][0]['calls'][0]
            self.assertEqual(call['status'],'pending')
            self.assertGreater(call['prompt_tokens'],0)
            self.assertFalse(call['usage_known'])

    def test_comparison_status_aggregates_asymmetric_phases_and_preserves_failure(self):
        from scripts.training import predict_small_candidate as cli
        self.assertTrue(callable(getattr(cli,'publish_prediction_status',None)),'command-wide usage publication missing')
        base=dict(calls_attempted=2,prompt_tokens=13,completion_tokens=5,total_tokens=18,elapsed_seconds=1.5,unknown_usage_calls=0)
        tuned=dict(calls_attempted=3,prompt_tokens=17,completion_tokens=7,total_tokens=24,elapsed_seconds=2.5,unknown_usage_calls=0)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'status.json'
            status={}
            phases={'base':base,'tuned':tuned}
            cli.publish_prediction_status(path,status,phases,status='completed')
            saved=json.loads(path.read_text())
            self.assertEqual(saved['usage'],dict(calls_attempted=5,prompt_tokens=30,completion_tokens=12,total_tokens=42,elapsed_seconds=4.0,unknown_usage_calls=0))
            self.assertEqual(saved['phase_usage'],phases)
            for failed_phase in ('base','tuned'):
                with self.subTest(failed_phase=failed_phase):
                    phases={'base':dict(base),'tuned':dict(tuned)}
                    phases[failed_phase].update(completion_tokens=None,total_tokens=None,unknown_usage_calls=1)
                    cli.publish_prediction_status(path,status,phases,status='failed',error='generation failed')
                    saved=json.loads(path.read_text())
                    self.assertEqual(saved['status'],'failed')
                    self.assertEqual(saved['usage']['calls_attempted'],5)
                    self.assertEqual(saved['usage']['unknown_usage_calls'],1)
                    self.assertIsNone(saved['usage']['completion_tokens'])
                    self.assertIsNone(saved['usage']['total_tokens'])
            cli.publish_prediction_status(path,status,{'base':base},status='failed',error='adapter load failed')
            saved=json.loads(path.read_text())
            self.assertEqual(saved['usage'],base)
            self.assertEqual(saved['phase_usage'],{'base':base})

class PredictionCliFailureLedgerTests(unittest.TestCase):
    def test_adapter_failure_after_base_preserves_command_usage_in_real_cli_status(self):
        import types,sys
        from unittest.mock import patch
        from scripts.training import predict_small_candidate as cli
        from contract_evidence.learning.small_model_training import run_predictions
        row=TrainingTests.row(self)
        baseline=run_predictions([row],TinyTokenizer(),lambda ids:dict(raw_output='{}',output_token_ids=[123,125,999]),
                                 {'revision':'a'*40},mode='dataset_windows',max_input_tokens=10000)
        class Model:
            def to(self,device): return self
            def eval(self): return self
        tokenizer=TinyTokenizer()
        transformers=types.SimpleNamespace(AutoModelForCausalLM=types.SimpleNamespace(from_pretrained=lambda *a,**kw:Model()),
            AutoTokenizer=types.SimpleNamespace(from_pretrained=lambda *a,**kw:tokenizer),set_seed=lambda seed:None)
        torch=types.SimpleNamespace(bfloat16='bf16')
        def prediction_boundary(*args,**kwargs):
            kwargs['on_progress'](baseline)
            return baseline
        identity=dict(base_model='fixture',revision='a'*40,base_files={key:'a'*64 for key in ['tokenizer.json','tokenizer_config.json','vocab.json','merges.txt']})
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'out.json'
            # Replace only unavailable GPU/model boundaries; exercise real CLI phases, publication and exception handling.
            with patch.dict(sys.modules,{'transformers':transformers,'torch':torch,'peft':types.SimpleNamespace(PeftModel=object)}), \
                 patch.object(cli,'load_inputs',return_value=([row],{'split':'validation'})), \
                 patch.object(cli,'model_identity',return_value=identity), \
                 patch.object(cli,'run_predictions',side_effect=prediction_boundary):
                with self.assertRaisesRegex(ValueError,'adapter-identity'):
                    cli.main(['--input','unused.jsonl','--mode','dataset_windows','--adapter',str(Path(tmp)/'missing-adapter'),
                              '--compare-base','--output',str(path)])
            status=json.loads(path.with_suffix('.json.status.json').read_text())
            self.assertEqual(status['status'],'failed')
            self.assertEqual(status['usage'],baseline['usage'])
            self.assertEqual(status['phase_usage'],{'base':baseline['usage']})
            self.assertEqual(status['phase_status'],{'base':'completed','tuned':'failed'})
            self.assertEqual(status['usage']['calls_attempted'],1)

if __name__=='__main__': unittest.main()
