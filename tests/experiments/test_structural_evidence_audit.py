"""Real compiler/source provenance and stage boundaries for structural overlays."""
import copy
import importlib
import json
import py_compile
from pathlib import Path
import shutil
import unittest
from unittest.mock import patch

from scripts.experiments import run_neural_recovery_ablation as recovery
from tests.experiments import test_neural_recovery_ablation as recovery_tests
IDENTITY = recovery_tests.IDENTITY
from contract_evidence.runtime.neural_anchor_inference import file_sha256

try:
    audit = importlib.import_module('scripts.experiments.run_structural_evidence_audit')
except ModuleNotFoundError:
    audit = None


class StructuralControllerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if audit is None:
            return
        fixture = recovery_tests.RecoveryControllerTests('test_actual_runtime_new_queries_only_then_source_pools_and_fixed_atomic_metrics')
        fixture.setUp()
        cls.addClassCleanup(fixture.doCleanups)
        fixture.prepare()
        recovery.freeze_policy(fixture.root, fixture.policy())
        def generate(rows, tokenizer, model):
            return [json.dumps(dict(swc_id=row['query']['allowed_swc_ids'][0], ast_node_id=row['eligible_ast_ids'][0])) for row in rows]
        with patch('contract_evidence.runtime.neural_anchor_inference.load_local_model', side_effect=fixture.load), patch('contract_evidence.runtime.neural_proposal_inference._generate_batch', side_effect=generate):
            recovery.infer(fixture.root, '/fixture', '/fixture', max_length=20000)
        recovery.finalize(fixture.root)
        cls.parent, cls.directory = fixture.root, fixture.directory
        hashes = recovery.implementation_hashes()
        for name in hashes:
            target = cls.parent / 'frozen-source' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(recovery.ROOT / name, target)
        recovery.write(cls.parent / 'source-baseline-snapshot.json', dict(schema='executable-source-snapshot-v1', files=hashes, code_hashes=hashes, gate_module='scripts.experiments.run_neural_recovery_ablation', outputs_seal_sha256=file_sha256(cls.parent/'outputs-seal.json')))
        recovery.seal_files(cls.parent, 'source-baseline-seal.json', ['source-baseline-snapshot.json'] + ['frozen-source/' + name for name in hashes])

    def setUp(self):
        self.assertIsNotNone(audit, 'structural audit controller missing')
        self.root = self.directory / self._testMethodName

    def prepare(self):
        return audit.prepare(self.parent, self.root, expected_count=1)

    def policy(self):
        data = self.directory / (self._testMethodName + '-external-data.json')
        data.write_text(json.dumps(dict(selection_data_role='external_validation', benchmark_annotations_opened=False, synthetic_source_fixture=True)))
        artifact = self.parent / 'candidate-summary.json'
        guard = dict(schema='structural-evidence-external-guard-v1', complete=True, external_validation=True,
            benchmark_annotations_opened=False, data_manifest_path=str(data), data_sha256=file_sha256(data),
            active_code_hashes=audit.implementation_hashes(), artifacts={str(artifact):file_sha256(artifact)}, case_count=5,
            all_source_valid=True, all_candidates_preserved=True, numeric_precision_certified=False, new_hypotheses=0,
            model_identity=IDENTITY, parent_policy_sha256=file_sha256(self.parent/'policy.json'), synthetic_source_fixture=True)
        output = self.directory / (self._testMethodName + '-external-output.json'); output.write_text(json.dumps(guard))
        policy = dict(schema='structural-evidence-policy-v1', benchmark_annotations_opened=False, model_identity=IDENTITY,
            parent_policy_sha256=file_sha256(self.parent/'policy.json'), metric_policies=audit.metric_policies(), external_validation=dict(
                external_validation=True, benchmark_annotations_opened=False, data_manifest_path=str(data), data_sha256=file_sha256(data),
                output_path=str(output), outputs_sha256=file_sha256(output), code_hashes=audit.implementation_hashes()))
        path = self.directory / (self._testMethodName + '-policy.json'); path.write_text(json.dumps(policy)); return path

    def test_prepare_uses_closed_archived_parent_and_exact_arm_references(self):
        result = self.prepare()
        self.assertEqual(result['records'], 1)
        config = audit.read(self.root/'config.json')
        self.assertEqual(config['arms'], ['native','sft_primary','sft_diverse','sft_paged','sft_recovery'])
        self.assertFalse((self.root/'pools').exists())
        self.assertFalse((self.root/'inputs').exists())
        self.assertEqual(audit.case_inputs(self.root,'tiny','sft_recovery')[2], recovery.read(self.parent/'pools/sft_recovery/tiny.json')['pool'])
        self.assertEqual(audit.case_inputs(self.root,'tiny','sft_primary')[2], recovery.read(Path(recovery.read(self.parent/'config.json')['parent_root'])/'pools/sft_primary/tiny.json')['pool'])
        with self.assertRaises(FileExistsError): self.prepare()
        with self.assertRaises(ValueError): audit.case_inputs(self.root,'unknown','native')
        with self.assertRaises(ValueError): audit.case_inputs(self.root,'tiny','invented')

    def test_parent_archive_tamper_or_missing_seal_blocks_prepare(self):
        for name in ('frozen-source/contract_evidence/source/atomic_spans.py', 'source-baseline-seal.json'):
            with self.subTest(name=name):
                path = self.parent / name; original = path.read_bytes()
                try:
                    if name.endswith('seal.json'): path.unlink()
                    else: path.write_bytes(original + b'\n# corruption\n')
                    with self.assertRaises((ValueError,FileNotFoundError)): self.prepare()
                    self.assertFalse(self.root.exists())
                finally: path.write_bytes(original)

    def test_archived_execution_rejects_unsealed_bytecode_in_both_parent_roots(self):
        older=Path(audit.read(self.parent/'config.json')['parent_root'])
        marker=self.directory/'cached-code-executed'
        for owner,module in ((self.parent,'scripts/experiments/run_neural_recovery_ablation.py'),(older,'scripts/experiments/run_neural_recall_ablation.py')):
            with self.subTest(owner=str(owner)):
                source=owner/'frozen-source'/module
                cached=Path(importlib.util.cache_from_source(str(source)))
                malicious=self.directory/'unsealed-cache-source.py'
                malicious.write_text('from pathlib import Path\nPath('+repr(str(marker))+').write_text("executed")\nraise RuntimeError("unsealed cache executed")\n')
                py_compile.compile(str(malicious),cfile=str(cached),invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH,doraise=True)
                try:
                    with self.assertRaises(ValueError): self.prepare()
                    self.assertFalse(marker.exists(),'unsealed cached bytecode executed before source gate')
                    self.assertFalse(self.root.exists())
                finally:
                    cached.unlink()
                    if marker.exists(): marker.unlink()

    def test_source_generation_preserves_inputs_and_raw_atomic_geometry_for_all_arms(self):
        self.prepare()
        args = audit.case_inputs(self.root,'tiny','sft_recovery')
        original = copy.deepcopy(args); one = audit.generate_case(*args)
        self.assertEqual(args, original)
        self.assertTrue(one['validation']['valid'], one['validation']['issues'])
        self.assertEqual(one['validation']['ranges']['atomic'], args[3]['spans'])
        self.assertFalse(one['overlay']['preservation']['numeric_precision_certified'])
        result = audit.generate(self.root, workers=2)
        self.assertEqual(result['cases'], 5)
        self.assertEqual(len(list((self.root/'overlays').glob('*/*.json'))), 5)
        self.assertFalse((self.root/'evaluation.json').exists())
        audit.verify_seal(self.root,'overlays-seal.json')

    def test_stale_or_unknown_source_cannot_produce_overlay(self):
        self.prepare(); args = list(audit.case_inputs(self.root,'tiny','sft_recovery'))
        args[0]['source'] += '\n'
        with self.assertRaises(ValueError): audit.generate_case(*args)

    def test_external_policy_requires_nonempty_bound_guard_and_exact_metric_roles(self):
        self.prepare(); audit.generate(self.root,workers=1)
        for mode in ('empty','bad_code','foreign_model','artifact','no_source','numeric_precision','delimiter_typed'):
            with self.subTest(mode=mode):
                path=self.policy(); policy=audit.read(path); evidence=policy['external_validation']; output=Path(evidence['output_path']); guard=audit.read(output)
                if mode=='empty': guard={}
                elif mode=='bad_code': guard['active_code_hashes']={}
                elif mode=='foreign_model': guard['model_identity']=dict(IDENTITY,adapter_sha256='f'*64)
                elif mode=='artifact': guard['artifacts']={str(self.parent/'candidate-summary.json'):'0'*64}
                elif mode=='no_source': guard['all_source_valid']=False
                elif mode=='numeric_precision': guard['numeric_precision_certified']=True
                else: policy['metric_policies']['typed']['allowed_roles'].append('closing_delimiter_context')
                output.write_text(json.dumps(guard)); evidence['outputs_sha256']=file_sha256(output)
                with self.assertRaises(ValueError): audit.validate_policy(self.root,policy)
        audit.freeze_policy(self.root,self.policy())
        self.assertTrue(audit.verify_seal(self.root,'policy-seal.json'))

    def test_evaluation_cannot_open_annotations_before_all_source_seals(self):
        self.prepare()
        annotations=self.directory/'must-not-open-labels.json'; original_read=audit.read
        def guarded_read(path):
            if Path(path)==annotations: raise AssertionError('annotations opened before all source seals')
            return original_read(path)
        with patch.object(audit,'read',side_effect=guarded_read):
            with self.assertRaises((ValueError,FileNotFoundError)): audit.evaluate(self.root,annotations)
            audit.generate(self.root,workers=1); audit.freeze_policy(self.root,self.policy())
            with self.assertRaises((ValueError,FileNotFoundError)): audit.evaluate(self.root,annotations)
        self.assertFalse((self.root/'evaluation.json').exists())

    def test_resealed_overlay_projection_or_geometry_tamper_fails_reconstruction(self):
        self.prepare(); audit.generate(self.root,workers=1); audit.freeze_policy(self.root,self.policy())
        path=self.root/'overlays/sft_recovery/tiny.json'; value=audit.read(path)
        value['overlay']['items'][0]['projection']['end'] += 1
        path.write_text(json.dumps(value)); (self.root/'overlays-seal.json').unlink()
        audit.seal_files(self.root,'overlays-seal.json',audit.generated_paths(audit.read(self.root/'config.json')))
        with self.assertRaises(ValueError): audit.finalize(self.root)
        self.assertFalse((self.root/'outputs-seal.json').exists())

    def test_parent_mutation_after_prepare_blocks_source_work_and_label_reads(self):
        self.prepare()
        path=self.parent/'pools/sft_recovery/tiny.json'; original=path.read_bytes()
        try:
            path.write_text('{}')
            with self.assertRaises(ValueError): audit.generate(self.root,workers=1)
            with self.assertRaises(ValueError): audit.evaluate(self.root,self.directory/'must-not-open-labels.json')
            self.assertFalse((self.root/'overlays-seal.json').exists())
            self.assertFalse((self.root/'evaluation.json').exists())
        finally:
            path.write_bytes(original)

    def test_separate_evidence_metrics_fixed_denominator_and_unknown_precision(self):
        self.prepare(); audit.generate(self.root,workers=1); audit.freeze_policy(self.root,self.policy()); audit.finalize(self.root,workers=2)
        audit.validate(self.root,workers=2)
        record=audit.case_inputs(self.root,'tiny','sft_recovery')[0]
        lines=record['source'].splitlines()
        header=next(i+1 for i,line in enumerate(lines) if 'function ' in line)
        body=next(i+1 for i,line in enumerate(lines) if 'uint x = n +' in line)
        raw=self.directory/(self._testMethodName+'.sol'); raw.write_text('// @vulnerable_at_lines: '+str(header+1)+','+str(body+1)+'\n'+record['source'])
        labels=self.directory/(self._testMethodName+'-labels.json'); labels.write_text(json.dumps(dict(records=[dict(id='tiny',raw_matches=[dict(path=str(raw),sha256=file_sha256(raw))])])))
        with self.assertRaises(ValueError): audit.evaluate(self.root,labels,expected_mapped=3,expected_unmapped=0,workers=2)
        self.assertFalse((self.root/'evaluation.json').exists())
        metrics=audit.evaluate(self.root,labels,expected_mapped=2,expected_unmapped=0,workers=2)
        self.assertEqual(set(metrics['metric_policies']), {'atomic','typed','envelope'})
        one=metrics['per_arm']['sft_recovery']
        self.assertEqual(one['mapped_sites'],2)
        self.assertEqual(one['atomic_covered'],1)
        self.assertEqual(one['typed_evidence_covered'],2)
        self.assertGreaterEqual(one['diagnostic_envelope_covered'],one['typed_evidence_covered'])
        self.assertIsNone(metrics['precision']['precision'])
        self.assertFalse(metrics['precision']['available'])
        self.assertEqual(metrics['new_hypotheses'],0)
        self.assertNotIn('detection_accuracy',metrics)


if __name__=='__main__': unittest.main()
