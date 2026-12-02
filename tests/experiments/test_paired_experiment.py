import copy
import json
from pathlib import Path
import tempfile
import unittest
import hashlib
from unittest.mock import patch, MagicMock

from scripts.experiments import run_paired_experiment as paired
from scripts.runtime import owned_processes as owners


class PairedExperimentTests(unittest.TestCase):
    def test_preflight_proof_requires_complete_matching_inputs_code_and_protocol(self):
        with tempfile.TemporaryDirectory() as directory:
            out=Path(directory); code=out/'code';(code/'contract_evidence').mkdir(parents=True);(code/'scripts').mkdir()
            (code/'contract_evidence/full_method.py').write_text('frozen method')
            (code/'scripts/run_paired_experiment.py').write_text('frozen runner')
            records=[dict(id='a',source='contract A{}'),dict(id='b',source='contract B{}')]
            paired.save(out/'inputs/test/records.json',records)
            paired.save(out/'inputs/test/labels.json',dict(v='Vulnerability',no_target='None'))
            config=dict(full_preflight_proof=True,datasets=[dict(name='test',count=2)],model='14B',
                tokenizer_sha256='tok',context_window=98304,max_output_tokens=4096,total_budget=1048576,max_rounds=2,max_repairs=1)
            proof=out/'full-preflight-proof';proof.mkdir();(proof/'driver.py').write_text('frozen driver')
            with patch.object(paired,'CODE',code):
                source_hashes=paired.preflight_code_hashes()
                input_hashes=paired.preflight_input_hashes(out,config)
                manifest=dict(total=2,model_calls=0,tokenizer_sha256='tok',source_hashes=source_hashes,
                    input_hashes=input_hashes,protocol=paired.preflight_protocol(config),driver_sha256=hashlib.sha256(b'frozen driver').hexdigest())
                summary=dict(total=2,completed=2,model_calls=0,statuses={'prepared':2},failures=[],
                    source_hashes_end=source_hashes,input_hashes_end=input_hashes)
                rows=[dict(dataset='test',id=r['id'],status='prepared',calls=0,
                           source_material_sha256=paired.source_material_sha256(r)) for r in records]
                paired.save(proof/'manifest.json',manifest);paired.save(proof/'summary.json',summary)
                (proof/'rows.jsonl').write_text('\n'.join(json.dumps(r) for r in rows)+'\n')
                self.assertEqual(len(paired.load_full_preflight(out,config)),2)
                (proof/'rows.jsonl').write_text(json.dumps(rows[0])+'\n')
                with self.assertRaisesRegex(ValueError,'complete'):
                    paired.load_full_preflight(out,config)
                (proof/'rows.jsonl').write_text('\n'.join(json.dumps(r) for r in rows)+'\n')
                paired.save(proof/'manifest.json',dict(manifest,protocol=dict(manifest['protocol'],max_output_tokens=1024)))
                with self.assertRaisesRegex(ValueError,'protocol'):
                    paired.load_full_preflight(out,config)
                paired.save(proof/'manifest.json',manifest)
                (code/'contract_evidence/full_method.py').write_text('changed')
                with self.assertRaisesRegex(ValueError,'code'):
                    paired.load_full_preflight(out,config)

    def test_order_alternates_across_dataset_boundary(self):
        config = dict(datasets=[dict(name='a', count=1), dict(name='b', count=2)])
        self.assertEqual(list(paired.schedule(config)), [
            ('a', 0, 'direct'), ('a', 0, 'full'),
            ('b', 0, 'full'), ('b', 0, 'direct'),
            ('b', 1, 'direct'), ('b', 1, 'full')])

    def test_explicit_separate_phases_run_each_source_once_without_mixing_arms(self):
        config=dict(datasets=[dict(name='test',count=2)])
        self.assertEqual(list(paired.schedule(dict(config,phase='direct'))),[('test',0,'direct'),('test',1,'direct')])
        self.assertEqual(list(paired.schedule(dict(config,phase='full'))),[('test',0,'full'),('test',1,'full')])

    def test_direct_completion_retains_model_for_full_phase(self):
        with tempfile.TemporaryDirectory() as directory:
            out=Path(directory)
            paired.save(out/'worker-progress.json',dict(state='completed',finished=1,total=1))
            service=dict(pid=10,start_ticks='1',pgid=10,cmdline=['model'])
            process=MagicMock(pid=20,returncode=0);process.poll.return_value=0
            with patch.object(paired,'verify_frozen'),patch.object(paired.owners,'adopt',return_value=service),patch.object(
                    paired.owners,'capture_owned',return_value=[service]),patch.object(paired.owners,'identity',return_value=service),patch.object(
                    paired.subprocess,'Popen',return_value=process),patch.object(paired.signal,'signal'),patch.object(paired.owners,'stop_owned') as stop:
                paired.supervise(out,dict(phase='direct',service={},python='unused'))
            stop.assert_not_called()
            self.assertTrue(paired.read(out/'lifecycle.json')['service_retained_for_full_phase'])

    def test_inference_input_has_no_truth_or_previous_predictions(self):
        row = dict(id='r', source='contract X{}', filename='contract.sol', evidence=[],
                   truth='secret', truth_labels=['secret'], prediction={'label':'secret'},
                   label_policy='oracle hints', upstream_cost=dict(calls=0, usage=dict(input_tokens=0, output_tokens=0)))
        projected = paired.inference_input(row)
        self.assertNotIn('truth', projected)
        self.assertNotIn('truth_labels', projected)
        self.assertNotIn('prediction', projected)
        self.assertEqual(projected['label_policy'], paired.PRINCIPAL_LABEL_POLICY)
        self.assertEqual(row['label_policy'], 'oracle hints')
        row['upstream_cost']['calls'] = 1
        with self.assertRaisesRegex(ValueError, 'prior model'):
            paired.inference_input(row)

    def test_pending_is_durable_before_transport_and_never_reused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'direct/000000.json'
            seen = []
            def analyze(on_progress):
                row = dict(id='r', status='incomplete', calls=1, ledger=[dict(status='pending', usage=None)])
                on_progress(row)
                seen.append(json.loads(path.read_text()))
                return dict(row, status='ok', ledger=[dict(status='received', usage=dict(input_tokens=1,output_tokens=2))])
            paired.execute_once(path, 'r', analyze)
            self.assertEqual(seen[0]['execution_state'], 'running')
            self.assertIsNone(seen[0]['ledger'][0]['usage'])
            self.assertEqual(json.loads(path.read_text())['execution_state'], 'terminal')
            with self.assertRaises(FileExistsError):
                paired.execute_once(path, 'r', analyze)
            self.assertEqual(len(seen), 1)

    def test_unknown_usage_stops_queue_without_discarding_prior_cost(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'r.json'
            def analyze(on_progress):
                row = dict(id='r',status='incomplete',calls=2,ledger=[
                    dict(status='received',usage=dict(input_tokens=5,output_tokens=2)),
                    dict(status='pending',usage=None)])
                on_progress(row)
                raise TimeoutError('ambiguous transport')
            with self.assertRaisesRegex(RuntimeError, 'Unknown usage'):
                paired.execute_once(path, 'r', analyze)
            row = json.loads(path.read_text())
            self.assertEqual(row['execution_state'], 'terminal')
            self.assertEqual(paired.ledger_cost([row])['known_tokens'], 7)
            self.assertIsNone(paired.ledger_cost([row])['total_tokens'])

    def test_pairing_rejects_changed_source_policy_and_model(self):
        records = [dict(id='r',source='contract X{}',filename='x.sol',truth='v')]
        labels = {'v':'Vulnerability','no_target':'None'}
        config = dict(model='14B',context_window=98304,max_output_tokens=4096,total_budget=1048576,tokenizer_sha256='tok')
        row = dict(id='r',status='ok',prediction={'label':'v'},model='14B',
                   source_material_sha256=paired.source_material_sha256(records[0]),
                   labels_sha256=paired.digest(labels),label_policy_sha256=paired.digest(paired.PRINCIPAL_LABEL_POLICY),
                   tokenizer_sha256='tok',output_limit=4096,budget=dict(limit=1048576,context_window=98304))
        paired.validate_rows(records,[row],labels,config)
        for key in ('source_material_sha256','label_policy_sha256','model','tokenizer_sha256'):
            bad = dict(row, **{key:'changed'})
            with self.subTest(key=key), self.assertRaises(ValueError):
                paired.validate_rows(records,[bad],labels,config)

    def test_report_counts_failures_and_missing_in_paired_denominator(self):
        records = [dict(id='a',truth='v'),dict(id='b',truth='v'),dict(id='c',truth='v')]
        direct=[dict(id='a',status='ok',prediction={'label':'v'}),dict(id='b',status='failed',prediction={'label':'v'})]
        full=[dict(id='a',status='failed'),dict(id='b',status='ok',prediction={'label':'v'})]
        result=paired.pair_outcomes(records,direct,full,False)
        self.assertEqual(result,dict(samples=3,both_correct=0,direct_only=1,full_only=1,both_incorrect=1))
        multi=[dict(id='a',truth_labels=['x','v'])]
        self.assertEqual(paired.pair_outcomes(multi,direct,full,True)['direct_only'],1)

    def test_adopt_checks_configured_model_and_process_start(self):
        identity=dict(pid=42,pgid=42,start_ticks='100',cmdline=['serve','14B'])
        response=MagicMock(); response.__enter__.return_value=response; response.status=200
        response.read.return_value=json.dumps({'data':[{'id':'14B','max_model_len':98304}]}).encode()
        config=dict(pid=42,argv=['serve','14B'],base='http://localhost',context_window=98304,model='14B',start_ticks='100')
        with patch.object(owners,'identity',return_value=identity), patch.object(owners.urllib.request,'urlopen',return_value=response):
            self.assertEqual(owners.adopt(config),identity)
            with self.assertRaisesRegex(RuntimeError,'identity'):
                owners.adopt(dict(config,start_ticks='99'))
            with self.assertRaisesRegex(RuntimeError,'model/context'):
                owners.adopt(dict(config,model='7B'))

    def test_ambiguous_or_wrong_model_response_stops_further_experiments(self):
        row=dict(id='r',model='14B',calls=1,ledger=[dict(input_tokens=5,output_limit=10,
            usage=dict(input_tokens=5,output_tokens=2),response=dict(model='7B',
                usage=dict(prompt_tokens=5,completion_tokens=2),
                choices=[dict(finish_reason='stop',message=dict(content='{}'))]))])
        with self.assertRaisesRegex(RuntimeError,'No validated'):
            paired.require_validated_inference(row,'14B')
        row['ledger'][0]['response']['model']='14B'
        paired.require_validated_inference(row,'14B')
        later=copy.deepcopy(row['ledger'][0])
        later['response']['model']='7B'
        row['ledger'].append(later)
        with self.assertRaisesRegex(RuntimeError,'No validated'):
            paired.require_validated_inference(row,'14B')

    def test_changed_model_configuration_invalidates_freeze(self):
        with tempfile.TemporaryDirectory() as directory:
            out=Path(directory)
            model_config=out/'model.json'; model_config.write_text('original')
            paired.save(out/'freeze.json',dict(files={},external_files={str(model_config):hashlib.sha256(b'original').hexdigest()}))
            paired.save(out/'weights-verification.json',dict(all_verified=True))
            config=dict(code_root=str(paired.CODE))
            paired.verify_frozen(out,config)
            model_config.write_text('changed')
            with self.assertRaisesRegex(ValueError,'model artifact'):
                paired.verify_frozen(out,config)

    def test_all_preflights_complete_before_first_formal_request(self):
        with tempfile.TemporaryDirectory() as directory:
            out=Path(directory)
            records=[dict(id='a',source='contract X{}',truth='v'),dict(id='b',source='contract Y{}',truth='v')]
            labels={'v':'Vulnerability','no_target':'None'}
            config=dict(datasets=[dict(name='test',count=2,label_sets=False)],model_path='unused',
                model='14B',tokenizer_sha256='tok',smoke=False,max_output_tokens=4096,context_window=98304,total_budget=1048576)
            paired.save(out/'inputs/test/records.json',records)
            paired.save(out/'inputs/test/labels.json',labels)
            invocations=[]
            def call(record,labels,arm,tokenizer,config,dry_run=False,on_progress=None):
                invocations.append((dry_run,record['id'],arm))
                row=dict(id=record['id'],model='14B',status='prepared' if dry_run else 'ok',
                    prediction={'label':'v'},source_material_sha256=paired.source_material_sha256(record),
                    labels_sha256=paired.digest(labels),label_policy_sha256=paired.digest(paired.PRINCIPAL_LABEL_POLICY),
                    tokenizer_sha256='tok',output_limit=4096,budget=dict(limit=1048576,context_window=98304),
                    calls=0 if dry_run else 1,ledger=[])
                if not dry_run:
                    row['ledger']=[dict(usage=dict(input_tokens=1,output_tokens=1))]
                return row
            with patch.object(paired,'verify_frozen'), patch.object(paired,'call_arm',side_effect=call), patch.object(
                    paired,'require_validated_inference'),patch.object(paired,'report_dataset',return_value={}),patch(
                    'contract_evidence.runtime.budget.LocalTokenizer',return_value=MagicMock(fingerprint='tok')):
                paired.worker(out,config)
            self.assertEqual([value[0] for value in invocations],[True]*4+[False]*4)
            self.assertEqual(paired.read(out/'worker-progress.json')['finished'],4)
            self.assertEqual(invocations[4:],[(False,'a','direct'),(False,'a','full'),(False,'b','full'),(False,'b','direct')])

    def test_metadata_delivery_counts_validated_requests_not_planned_pages(self):
        row=dict(id='r',model='14B',calls=2,included_metadata_page_ids=['P1','P2'],
            full_method_audit=dict(metadata_pages=[dict(id='P1'),dict(id='P2'),dict(id='P3')]),
            ledger=[dict(input_tokens=1,output_limit=5,usage=dict(input_tokens=1,output_tokens=1),
                response=dict(model='14B',usage=dict(prompt_tokens=1,completion_tokens=1),
                    choices=[dict(finish_reason='stop',message=dict(content='{}'))]),
                messages=[dict(role='user',content=json.dumps(dict(metadata_coverage=dict(included_page_ids=['P1']))))]),
                dict(usage=None,messages=[dict(role='user',content=json.dumps(dict(metadata_coverage=dict(included_page_ids=['P2']))))])])
        self.assertEqual(paired.metadata_delivery(row,'14B'),dict(available_pages=3,pages_in_validated_requests=1,
                                                              pages_without_validated_request=2))


if __name__=='__main__':
    unittest.main()
