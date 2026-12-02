"""Source/compiler-backed recovery controller and immutable archived-parent gates."""
import copy
import importlib
import json
from pathlib import Path
import shutil
import unittest
from unittest.mock import patch

from scripts.experiments import run_neural_recall_ablation as parent_controller
from tests.experiments import test_neural_recall_ablation as parent_tests
IDENTITY = parent_tests.IDENTITY
from tests.runtime.test_neural_anchor_inference import CharacterTokenizer
from contract_evidence.runtime.neural_anchor_inference import file_sha256

try:
    recovery = importlib.import_module('scripts.experiments.run_neural_recovery_ablation')
except ModuleNotFoundError:
    recovery = None


class RecoveryControllerTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(recovery, 'recovery controller missing')
        fixture = parent_tests.RecallControllerTests('test_prepare_keeps_all_old_queries_native_inputs_and_wires_and_adds_source_pages')
        fixture.setUp(); self.addCleanup(fixture.doCleanups)
        self.directory, self.parent = fixture.parent, fixture.root
        fixture.prepare()
        path = fixture.policy(); policy = parent_controller.read(path)
        policy['max_new_proposals'] = 3
        for row in policy['budgets']: row['recall'] = 0.5
        path.write_text(json.dumps(policy))
        parent_controller.freeze_policy(self.parent, path); parent_controller.seal_primary(self.parent)
        with patch('contract_evidence.runtime.neural_anchor_inference.load_local_model', side_effect=self.load), patch('contract_evidence.runtime.neural_proposal_inference._generate_batch', side_effect=lambda rows, tokenizer, model: ['{"swc_id":null,"ast_node_id":null}' for row in rows]):
            for arm in parent_controller.INFERENCE_ARMS:
                parent_controller.infer(self.parent, arm, '/fixture', '/fixture', max_length=20000)
        parent_controller.finalize(self.parent)
        self.archive_parent()
        self.root = self.directory / 'recovery'

    @staticmethod
    def load(*args, **kwargs):
        return CharacterTokenizer(), None, dict(IDENTITY, run_id=kwargs['run_id']), {'fixture': True}

    def archive_parent(self):
        hashes = parent_controller.implementation_hashes()
        snapshot = self.parent / 'frozen-source'
        for name in hashes:
            target = snapshot / name; target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(parent_controller.ROOT / name, target)
        parent_controller.write(self.parent / 'first-ablation-source-snapshot.json', dict(files=hashes, code_hashes=hashes))
        parent_controller.seal_files(self.parent, 'first-ablation-source-seal.json',
            ['first-ablation-source-snapshot.json'] + ['frozen-source/' + name for name in hashes])

    def prepare(self):
        recovery.prepare(self.parent, self.root, expected_count=1)
        return recovery.prepare_queries(self.root)

    def policy(self):
        data, outputs = self.directory / 'external-recovery-data.json', self.directory / 'external-recovery-output.json'
        data.write_text(json.dumps(dict(selection_data_role='external_validation', benchmark_annotations_opened=False, synthetic_source_fixture=True)))
        guard = dict(schema='neural-recovery-external-validation-v1', complete=True, benchmark_annotations_opened=False,
            model_identity=IDENTITY, parent_inventory=dict(valid=True), recovery_inventory=dict(valid=True), new_queries=1,
            max_new_proposals=3, recovery_options=dict(max_targets_per_page=4,max_pages_per_function=32,max_pages_per_record=256),
            inputs_sha256=file_sha256(data), synthetic_source_fixture=True,
            artifacts={str(self.parent / name): file_sha256(self.parent / name) for name in ('merged/sft_paged.json', 'predictions/sft_pages/artifact.json')})
        outputs.write_text(json.dumps(guard))
        policy = dict(schema='neural-recovery-policy-v1', max_new_proposals=3, model_identity=IDENTITY,
            parent_policy_sha256=file_sha256(self.parent / 'policy.json'), recovery_external_validation=dict(
                external_validation=True, benchmark_annotations_opened=False, data_manifest_path=str(data), data_sha256=file_sha256(data),
                output_path=str(outputs), outputs_sha256=file_sha256(outputs), code_hashes={name:file_sha256(recovery.ROOT/name) for name in ('contract_evidence/collection/neural_recovery_queries.py','contract_evidence/collection/neural_candidates.py','contract_evidence/runtime/neural_proposal_inference.py')}))
        path = self.directory / 'recovery-policy.json'; path.write_text(json.dumps(policy)); return path

    def test_prepare_keeps_parent_by_reference_and_only_adds_new_source_queries(self):
        result = self.prepare()
        queries = recovery.read(self.root / 'queries.json')
        parent_queries = recovery.read(self.parent / 'queries.json')
        self.assertEqual(queries[:len(parent_queries)], parent_queries)
        self.assertGreater(result['new_queries'], 0)
        self.assertEqual(recovery.read(self.root / 'new-queries.json'), queries[len(parent_queries):])
        self.assertFalse((self.root / 'inputs').exists())
        recovery.verify_seal(self.root, 'native-seal.json'); recovery.verify_seal(self.root, 'queries-seal.json')
        with self.assertRaises(FileExistsError): recovery.prepare(self.parent, self.root, expected_count=1)

    def test_prepare_refuses_changed_archived_code_before_creating_output(self):
        code = self.parent / 'frozen-source/contract_evidence/learning/neural_anchor_schema.py'
        code.write_text(code.read_text() + '\n# changed\n')
        with self.assertRaises(ValueError): recovery.prepare(self.parent, self.root, expected_count=1)
        self.assertFalse(self.root.exists())

    def test_freeze_requires_external_recovery_evidence_and_preserves_parent_budget(self):
        self.prepare(); path = self.policy(); policy = recovery.read(path)
        policy['max_new_proposals'] = 2; path.write_text(json.dumps(policy))
        with self.assertRaises(ValueError): recovery.freeze_policy(self.root, path)
        path = self.policy(); policy = recovery.read(path)
        Path(policy['recovery_external_validation']['output_path']).write_text('{"changed":true}')
        with self.assertRaises(ValueError): recovery.freeze_policy(self.root, path)
        recovery.freeze_policy(self.root, self.policy())
        self.assertEqual(recovery.read(self.root / 'policy.json')['max_new_proposals'], 3)

    def test_policy_rejects_empty_guard_or_foreign_validation_adapter(self):
        self.prepare()
        for corruption in ('empty_guard', 'foreign_adapter', 'incomplete_inventory', 'no_new_queries', 'wrong_options', 'unbound_artifact', 'missing_code'):
            with self.subTest(corruption=corruption):
                path = self.policy(); policy = recovery.read(path)
                evidence = policy['recovery_external_validation']; guard_path = Path(evidence['output_path'])
                guard = recovery.read(guard_path)
                if corruption == 'empty_guard': guard = {}
                elif corruption == 'foreign_adapter': guard['model_identity'] = dict(IDENTITY, adapter_sha256='f' * 64)
                elif corruption == 'incomplete_inventory': guard['recovery_inventory']['valid'] = False
                elif corruption == 'no_new_queries': guard['new_queries'] = 0
                elif corruption == 'wrong_options': guard['recovery_options']['max_targets_per_page'] = 8
                elif corruption == 'unbound_artifact': guard['artifacts'][str(self.parent / 'merged/sft_paged.json')] = '0' * 64
                else: evidence['code_hashes'] = {}
                guard_path.write_text(json.dumps(guard)); evidence['outputs_sha256'] = file_sha256(guard_path)
                path.write_text(json.dumps(policy))
                with self.assertRaises(ValueError): recovery.validate_policy(self.root, policy)
                self.assertFalse((self.root / 'policy.json').exists())

    def test_actual_runtime_new_queries_only_then_source_pools_and_fixed_atomic_metrics(self):
        self.prepare(); recovery.freeze_policy(self.root, self.policy())
        def generate(rows, tokenizer, model):
            return [json.dumps(dict(swc_id=row['query']['allowed_swc_ids'][0], ast_node_id=row['eligible_ast_ids'][0])) for row in rows]
        with patch('contract_evidence.runtime.neural_anchor_inference.load_local_model', side_effect=self.load), patch('contract_evidence.runtime.neural_proposal_inference._generate_batch', side_effect=generate):
            recovery.infer(self.root, '/fixture', '/fixture', max_length=20000)
        prediction = recovery.read(self.root / 'predictions/recovery/artifact.json')
        expected_ids = {q['id'] for q in recovery.read(self.root / 'new-queries.json')}
        self.assertEqual({o['query_id'] for o in prediction['outcomes']}, expected_ids)
        result = recovery.finalize(self.root)
        self.assertEqual(result['records'], 1)
        recovery.verify_seal(self.root, 'outputs-seal.json'); recovery.verify_seal(self.root, 'atomic-seal.json')
        parent_pool = recovery.read(self.parent / 'pools/sft_paged/tiny.json')
        actual = recovery.read(self.root / 'pools/sft_recovery/tiny.json')
        for field in ('native_group_ids', 'native_candidate_ids', 'native_static_vote_snapshot'):
            self.assertEqual(actual['pool']['audit'][field], parent_pool['pool']['audit'][field])
        self.assertEqual(actual['validation']['issues'], [])
        self.assertEqual(actual['pool']['audit']['neural_static_vote_count'], 0)
        self.assertTrue(set(s['id'] for s in parent_pool['pool']['signals'] if s.get('id')) <= set(s['id'] for s in actual['pool']['signals'] if s.get('id')))
        record = recovery.read(self.parent / 'inputs/tiny.json')
        raw = self.directory / 'raw.sol'; raw.write_text('// @vulnerable_at_lines: 5\n' + record['source'])
        labels = self.directory / 'synthetic-labels.json'; labels.write_text(json.dumps(dict(records=[dict(id='tiny',raw_matches=[dict(path=str(raw),sha256=file_sha256(raw))])])))
        metrics = recovery.evaluate(self.root, labels, expected_mapped=1, expected_unmapped=0)
        self.assertEqual(metrics['per_arm']['sft_recovery']['complete_atomic_covered'], 1)
        self.assertNotIn('function_scope_covered', metrics['per_arm']['sft_recovery'])

    def test_resealed_prediction_corruption_cannot_bypass_independent_runtime_or_model_checks(self):
        self.prepare(); recovery.freeze_policy(self.root, self.policy())
        with patch('contract_evidence.runtime.neural_anchor_inference.load_local_model', side_effect=self.load), patch('contract_evidence.runtime.neural_proposal_inference._generate_batch', side_effect=lambda rows, tokenizer, model: ['{"swc_id":null,"ast_node_id":null}' for row in rows]):
            recovery.infer(self.root, '/fixture', '/fixture', max_length=20000)
        out = self.root / 'predictions/recovery'
        original = recovery.read(out / 'artifact.json'); manifest = recovery.read(out / 'manifest.json')
        for corruption in ('query_hash', 'orphan_prediction', 'different_adapter'):
            with self.subTest(corruption=corruption):
                artifact = copy.deepcopy(original)
                if corruption == 'query_hash': artifact['predictions'][0]['query_sha256'] = '0' * 64
                elif corruption == 'orphan_prediction': artifact['predictions'].append(copy.deepcopy(artifact['predictions'][0]))
                else:
                    for prediction in artifact['predictions']: prediction['model_identity']['adapter_sha256'] = 'f' * 64
                (out / 'artifact.json').write_text(json.dumps(artifact))
                changed_manifest = dict(manifest, outputs_sha256=file_sha256(out / 'artifact.json'))
                (out / 'manifest.json').write_text(json.dumps(changed_manifest)); (out / 'seal.json').unlink()
                recovery.seal_files(self.root, 'predictions/recovery/seal.json', ['predictions/recovery/' + n for n in ('started.json', 'artifact.json', 'manifest.json')])
                with self.assertRaises(ValueError): recovery.finalize(self.root)
                self.assertFalse((self.root / 'outputs-seal.json').exists())

    def test_parent_mutation_blocks_inference_and_annotations_before_loading_model(self):
        self.prepare(); recovery.freeze_policy(self.root, self.policy())
        path = self.parent / 'merged/sft_paged.json'; path.write_text('{}')
        with patch('contract_evidence.runtime.neural_anchor_inference.load_local_model', side_effect=AssertionError('no model read')):
            with self.assertRaises(ValueError): recovery.infer(self.root, '/fixture', '/fixture')
        with self.assertRaises(ValueError): recovery.evaluate(self.root, self.directory / 'must-not-open-labels.json')

    def test_evaluation_requires_prediction_pool_and_geometry_seals(self):
        self.prepare(); recovery.freeze_policy(self.root, self.policy())
        with self.assertRaises((ValueError, FileNotFoundError)):
            recovery.evaluate(self.root, self.directory / 'must-not-open-labels.json')
        self.assertFalse((self.root / 'evaluation.json').exists())


if __name__ == '__main__': unittest.main()
