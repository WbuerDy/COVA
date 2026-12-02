import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import subprocess
import sys


class ElsaQueueTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('scripts.experiments.run_elsa_after'),
                             'Original ELSA sequential queue is not implemented')
        from scripts.experiments import run_elsa_after
        self.driver=run_elsa_after

    def test_running_or_incomplete_predecessor_never_releases_queue(self):
        gate=self.driver.completion_gate
        self.assertEqual(gate(dict(state='running',total=143,finished=142),143,False),'waiting')
        self.assertEqual(gate(dict(state='completed',total=143,finished=142),143,False),'invalid_completion')
        self.assertEqual(gate(dict(state='completed',total=143,finished=143),143,True),'waiting_for_worker_exit')
        self.assertEqual(gate(dict(state='completed',total=143,finished=143),143,False),'ready')

    def test_failed_or_user_stopped_predecessor_cannot_start_baseline(self):
        for state in ['failed','interrupted','stopped_by_user']:
            self.assertEqual(self.driver.completion_gate(dict(state=state,total=143,finished=143),143,False),
                             'predecessor_not_completed')

    def test_second_claim_cannot_schedule_duplicate_calls(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            self.driver.claim_queue(root)
            with self.assertRaises(FileExistsError): self.driver.claim_queue(root)

    def test_terminal_identity_rejects_missing_failed_running_or_changed_source(self):
        from contract_evidence.baselines.direct_baseline import source_material_sha256
        record=dict(id='c001',source='contract C {}')
        row=dict(id='c001',execution_state='terminal',status='failed',
                 source_material_sha256=source_material_sha256(record))
        self.driver.validate_completed_rows([record],[row])  # failed prediction still counts
        with self.assertRaises(ValueError):self.driver.validate_completed_rows([record],[])
        with self.assertRaises(ValueError):self.driver.validate_completed_rows([record],[dict(row,execution_state='running')])
        with self.assertRaises(ValueError):self.driver.validate_completed_rows([record],[dict(row,source_material_sha256='wrong')])

    def test_author_and_ours_reports_share_family_scoring_and_retain_failures(self):
        labels={'SWC-107':'Reentrancy','no_target':'None'}
        records=[dict(id='c001',truth='SWC-107'),dict(id='c002',truth='SWC-107')]
        common=dict(calls=0,usage=dict(input_tokens=0,output_tokens=0),
                    upstream_cost=dict(calls=0,usage=dict(input_tokens=0,output_tokens=0)))
        report=self.driver.score_original(records,[dict(common,id='c001',status='ok',
            findings=[dict(id='ELSA-F1',category='SWC-107')]),
            dict(common,id='c002',status='failed',findings=[])],labels,'smartbugs-elsa-legacy-union-v1')
        self.assertEqual(report['family_metrics']['contract_metrics']['counts'],dict(TP=1,FP=0,FN=1))
        self.assertEqual(report['samples'],2)

    def test_freeze_rejects_changed_file_before_waiting(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);p=root/'author.py';p.write_text('original')
            (root/'freeze.json').write_text(json.dumps({'files':{'author.py':self.driver.sha(p)}}))
            self.driver.verify_freeze(root)
            p.write_text('modified')
            with self.assertRaises(ValueError):self.driver.verify_freeze(root)

    def test_manticore_uses_author_z3_solver_and_first_contract(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);archive=root/'native';archive.mkdir()
            config=dict(project_root=str(root),compilers={'c001':str(root/'solc')},
                images={'manticore':{'id':'sha256:fixture'}},docker=['docker'])
            argv,env,cleanup=self.driver.native_command(root,config,
                dict(id='c001',source='contract First {} contract Second {}'),'manticore',archive)
            self.assertIn('--smt.solver z3',argv[-1])
            self.assertIn('--contract First ',argv[-1])

    def test_external_runtime_replacement_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'solc';path.write_text('original executable')
            manifest={str(path):self.driver.sha(path)}
            self.driver.verify_external_files(manifest)
            path.write_text('replaced executable')
            with self.assertRaises(ValueError):self.driver.verify_external_files(manifest)

    def test_native_manifest_covers_changed_filtered_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);path=root/'filtered.txt';path.write_text('native')
            (root/'native-freeze.json').write_text(json.dumps({'files':{'filtered.txt':self.driver.sha(path)}}))
            self.driver.verify_manifest(root,'native-freeze.json')
            path.write_text('replaced')
            with self.assertRaises(ValueError):self.driver.verify_manifest(root,'native-freeze.json')

    def test_native_launch_failure_becomes_durable_unavailable_record(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            with patch.object(self.driver,'native_command',return_value=(['/no/such/elsa-native'],{},None)):
                result=self.driver.collect_native(root,{'native_timeout':2},dict(id='c001',source='contract C {}'),'slither')
            self.assertEqual(result['status'],'failed')
            saved=json.loads((root/'native/c001/slither/execution.json').read_text())
            self.assertIn('FileNotFoundError',saved['error'])

    def test_native_cleanup_timeout_preserves_successful_analyzer_result(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            command=[sys.executable,'-c','import time; print("No issues found"); time.sleep(.1)']
            with patch.object(self.driver,'native_command',return_value=(command,{},['fixture-cleanup'])), \
                 patch.object(self.driver.subprocess,'run',side_effect=subprocess.TimeoutExpired('cleanup',30)):
                result=self.driver.collect_native(root,{'native_timeout':2},dict(id='c001',source='contract C {}'),'slither')
            self.assertEqual(result['status'],'ok')
            self.assertIn('TimeoutExpired',result['cleanup_error'])
            self.assertTrue((root/'author/result/slither_tool_analysis/c001.sol.txt').is_file())

    def test_pid_reuse_does_not_hold_queue_and_missing_identity_is_rejected(self):
        identities={key:dict(pid=i+100,start_ticks='1') for i,key in enumerate(('worker_pid','supervisor_pid'))}
        with patch.object(self.driver.owners,'identity',side_effect=lambda pid:dict(pid=pid,start_ticks='2')):
            self.assertFalse(self.driver.predecessor_alive(identities))
        with self.assertRaises(ValueError):self.driver.predecessor_alive({})

    def test_predecessor_comparison_reads_frozen_report_after_live_row_changes(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);pred=root/'live';pred.mkdir()
            records=[dict(id='c001',source='contract C {}')]
            from contract_evidence.baselines.direct_baseline import source_material_sha256
            row=dict(id='c001',execution_state='terminal',source_material_sha256=source_material_sha256(records[0]))
            path=pred/'runs/SmartBugs-curated/evidence_only/000000.json';path.parent.mkdir(parents=True);path.write_text(json.dumps(row))
            report=dict(samples=1,marker='original metric')
            with patch('scripts.audits.evaluate_supported_reports._evaluate_experiment',return_value=(report,{})):
                self.driver.freeze_predecessor_results(root,pred,records)
            path.write_text('changed live result')
            self.assertEqual(self.driver.read_predecessor_report(root),report)
            (root/'predecessor-results/report.json').write_text('{"marker":"changed snapshot"}')
            with self.assertRaises(ValueError):self.driver.read_predecessor_report(root)
