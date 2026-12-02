"""Staged recall experiment invariants using source/compiler-backed tiny inputs."""
import copy
import importlib
import json
import shutil
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from contract_evidence.runtime.neural_anchor_inference import BASE_REVISION, sha256, file_sha256
from scripts.experiments import run_neural_candidate_ablation as legacy
from tests.collection.test_semantic_alignment import compiled, report
from tests.collection.test_neural_recall_pages import SOURCE

try:
    controller = importlib.import_module('scripts.experiments.run_neural_recall_ablation')
except ModuleNotFoundError:
    controller = None

IDENTITY = dict(base_revision=BASE_REVISION, adapter_sha256='a' * 64, run_id='sealed-old')


class RecallControllerTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(controller, 'recall controller is not implemented')
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.parent = Path(self.temp.name)
        self.old = self.parent / 'old'
        self.root = self.parent / 'recall'
        record = compiled(SOURCE, [report(SOURCE, 'unknown', category='unknown', quote='uint x = n + (n * 2)')])
        record['id'] = 'tiny'
        records = self.parent / 'records.json'
        records.write_text(json.dumps([record]))
        legacy.prepare_native(records, self.old, expected_count=1)
        # A one-node old builder leaves real source groups for new pages.
        config = legacy.read(self.old / 'config.json')
        config['query_options']['max_nodes'] = 1
        (self.old / 'config.json').write_text(json.dumps(config))
        (self.old / 'native-seal.json').unlink()
        legacy.seal_files(self.old, 'native-seal.json', ['config.json', 'native-generation-manifest.json', 'inputs/tiny.json', 'native/tiny.json'])
        legacy.prepare_queries(self.old)
        queries = legacy.read(self.old / 'queries.json')
        predictions = [dict(query_id=q['id'], query_sha256=q['query_sha256'], model_identity=IDENTITY,
            raw_response=json.dumps(dict(swc_id='SWC-107', ast_node_id=q['allowed_nodes'][0]['ast_node_id']))) for q in queries]
        from contract_evidence.learning.neural_anchor_schema import anchor_messages
        from tests.runtime.test_neural_anchor_inference import CharacterTokenizer
        prompt_tokens = {q['id']: CharacterTokenizer().apply_chat_template(anchor_messages(q)) for q in queries}
        artifact = dict(predictions=predictions, rejected=[], events=[], prompts=[dict(query_id=q['id'],
            prompt_sha256=sha256(prompt_tokens[q['id']]), prompt_tokens=len(prompt_tokens[q['id']])) for q in queries])
        out = self.old / 'predictions/sft3b'
        legacy.write(out / 'artifact.json', artifact)
        legacy.write(out / 'started.json', {'run_id': IDENTITY['run_id']})
        legacy.write(out / 'manifest.json', dict(identity=IDENTITY, binding={}, outputs_sha256=file_sha256(out / 'artifact.json'),
            queries_sha256=file_sha256(self.old / 'queries.json'), source_input_hashes=legacy.read(self.old / 'native-seal.json')['files']))
        legacy.seal_files(self.old, 'predictions/sft3b/seal.json', ['predictions/sft3b/' + n for n in ('artifact.json', 'started.json', 'manifest.json')])

    def prepare(self):
        controller.prepare(self.old, self.root, expected_count=1)
        return controller.prepare_queries(self.root)

    def policy(self):
        policy = self.parent / 'external-policy.json'
        data = self.parent / 'external-data-manifest.json'; data.write_text('{}')
        outputs = self.parent / 'external-outputs.json'; outputs.write_text('{}')
        policy.write_text(json.dumps(dict(schema='neural-recall-external-policy-v1', external_validation=True,
            selection_data_role='external_validation', benchmark_annotations_opened=False, max_new_proposals=1,
            data_sha256=file_sha256(data), data_manifest_path=str(data), model_binding={},
            outputs_sha256=file_sha256(outputs), output_path=str(outputs), model_identity=IDENTITY,
            budgets=[dict(max_new_proposals=k, recall=0.5 if k == 1 else 0.1) for k in range(4)])))
        return policy

    def test_prepare_keeps_all_old_queries_native_inputs_and_wires_and_adds_source_pages(self):
        result = self.prepare()
        old_queries = legacy.read(self.old / 'queries.json')
        queries = controller.read(self.root / 'queries.json')
        self.assertEqual(queries[:len(old_queries)], old_queries)
        self.assertGreater(result['new_queries'], 0)
        self.assertEqual((self.root / 'native/tiny.json').read_bytes(), (self.old / 'native/tiny.json').read_bytes())
        self.assertEqual((self.root / 'inputs/tiny.json').read_bytes(), (self.old / 'inputs/tiny.json').read_bytes())
        self.assertEqual(controller.read(self.root / 'primary/artifact.json'), legacy.read(self.old / 'predictions/sft3b/artifact.json'))
        self.assertEqual(set(controller.read(self.root / 'target-groups.json')['queries']), {q['id'] for q in queries})
        controller.verify_seal(self.root, 'native-seal.json')
        controller.verify_seal(self.root, 'queries-seal.json')
        with self.assertRaises(FileExistsError):
            controller.prepare(self.old, self.root, expected_count=1)

    def test_prepare_refuses_missing_primary_and_changed_source_seals(self):
        artifact = self.old / 'predictions/sft3b/artifact.json'
        artifact.write_text('{}')
        with self.assertRaises(ValueError):
            controller.prepare(self.old, self.root, expected_count=1)
        self.assertFalse(self.root.exists())

    def test_prepare_rejects_an_independently_resealed_incomplete_original_prompt_inventory(self):
        out = self.old / 'predictions/sft3b'
        artifact = controller.read(out / 'artifact.json'); artifact['prompts'] = []
        (out / 'artifact.json').write_text(json.dumps(artifact))
        manifest = controller.read(out / 'manifest.json'); manifest['outputs_sha256'] = file_sha256(out / 'artifact.json')
        (out / 'manifest.json').write_text(json.dumps(manifest)); (out / 'seal.json').unlink()
        legacy.seal_files(self.old, 'predictions/sft3b/seal.json', ['predictions/sft3b/' + n for n in ('artifact.json', 'started.json', 'manifest.json')])
        with self.assertRaises(ValueError):
            controller.prepare(self.old, self.root, expected_count=1)
        self.assertFalse(self.root.exists())

    def test_prediction_reader_rejects_resealed_foreign_adapter_even_with_original_manifest_identity(self):
        from tests.runtime.test_neural_anchor_inference import CharacterTokenizer
        self.prepare(); controller.freeze_policy(self.root, self.policy())
        def load(*args, **kwargs):
            return CharacterTokenizer(), None, dict(IDENTITY, run_id=kwargs['run_id']), {}
        with patch('contract_evidence.runtime.neural_anchor_inference.load_local_model', side_effect=load), patch('contract_evidence.runtime.neural_proposal_inference._generate_batch', side_effect=lambda rows, tokenizer, model: ['{"swc_id":null,"ast_node_id":null}' for row in rows]):
            controller.infer(self.root, 'sft_pages', '/fixture-model', '/fixture-provenance', max_length=20000)
        out = self.root / 'predictions/sft_pages'
        artifact = controller.read(out / 'artifact.json')
        for prediction in artifact['predictions']:
            prediction['model_identity']['adapter_sha256'] = 'f' * 64
        (out / 'artifact.json').write_text(json.dumps(artifact))
        manifest = controller.read(out / 'manifest.json'); manifest['outputs_sha256'] = file_sha256(out / 'artifact.json')
        (out / 'manifest.json').write_text(json.dumps(manifest)); (out / 'seal.json').unlink()
        controller.seal_files(self.root, 'predictions/sft_pages/seal.json', ['predictions/sft_pages/' + n for n in ('artifact.json', 'started.json', 'manifest.json')])
        with self.assertRaises(ValueError):
            controller._read_prediction(self.root, 'sft_pages')

    def test_policy_requires_external_evidence_and_is_immutable(self):
        self.prepare()
        policy = self.policy()
        result = controller.freeze_policy(self.root, policy)
        self.assertEqual(result['max_new_proposals'], 1)
        with self.assertRaises(FileExistsError):
            controller.freeze_policy(self.root, policy)
        other = self.parent / 'bad'
        bad = json.loads(policy.read_text()); bad['selection_data_role'] = 'smartbugs'
        other.write_text(json.dumps(bad))
        with self.assertRaises(ValueError):
            controller.validate_policy(bad)

    def test_policy_checks_actual_external_evidence_hashes_and_predeclared_budget_tie(self):
        self.prepare()
        path = self.policy(); policy = controller.read(path)
        policy['outputs_sha256'] = '0' * 64
        path.write_text(json.dumps(policy))
        with self.assertRaises(ValueError):
            controller.freeze_policy(self.root, path)
        self.assertFalse((self.root / 'policy.json').exists())
        policy = controller.read(self.policy())
        policy['budgets'] = [dict(max_new_proposals=k, recall=0.5) for k in range(4)]
        with self.assertRaises(ValueError):
            controller.validate_policy(policy)

    def test_full_synthetic_inference_finalize_retains_native_and_primary_in_all_four_arms(self):
        from tests.runtime.test_neural_anchor_inference import CharacterTokenizer
        self.prepare(); controller.freeze_policy(self.root, self.policy()); controller.seal_primary(self.root)
        def load(*args, **kwargs):
            return CharacterTokenizer(), None, dict(IDENTITY, run_id=kwargs['run_id']), {'synthetic_compiled_fixture': True}
        def generate(rows, tokenizer, model):
            # Real runtime constrains/validates paired abstentions and all rounds.
            return ['{"swc_id":null,"ast_node_id":null}' for row in rows]
        with patch('contract_evidence.runtime.neural_anchor_inference.load_local_model', side_effect=load), patch('contract_evidence.runtime.neural_proposal_inference._generate_batch', side_effect=generate):
            for arm in ('sft_diverse', 'sft_pages'):
                result = controller.infer(self.root, arm, '/fixture-model', '/fixture-provenance', max_length=20000)
                self.assertTrue(result['valid'], result)
        actual = controller.finalize(self.root)
        self.assertEqual(actual['arms'], list(controller.ARMS))
        controller.verify_seal(self.root, 'outputs-seal.json'); controller.verify_seal(self.root, 'atomic-seal.json')
        pools = {a: controller.read(self.root / f'pools/{a}/tiny.json') for a in controller.ARMS}
        native = pools['native']['pool']
        for arm, artifact in pools.items():
            self.assertEqual(artifact['validation']['issues'], [])
            self.assertEqual(artifact['pool']['audit']['native_group_ids'], native['audit']['native_group_ids'])
            self.assertEqual(artifact['pool']['audit']['native_candidate_ids'], native['audit']['native_candidate_ids'])
        for arm in ('sft_primary', 'sft_diverse', 'sft_paged'):
            self.assertEqual(pools[arm]['pool']['signals'][0]['raw_response'],
                controller.read(self.root / 'primary/artifact.json')['predictions'][0]['raw_response'])
        # Labels are synthetic fixture comments opened only by the explicit stage.
        raw = self.parent / 'raw.sol'; raw.write_text('// @vulnerable_at_lines: 5\n' + SOURCE)
        labels = self.parent / 'labels.json'; labels.write_text(json.dumps({'records': [dict(id='tiny', raw_matches=[dict(path=str(raw), sha256=file_sha256(raw))])]}))
        evaluated = controller.evaluate(self.root, labels, expected_mapped=1, expected_unmapped=0)
        self.assertEqual(evaluated['per_arm']['sft_primary']['complete_atomic_covered'], 1)
        self.assertNotIn('function_scope_covered', evaluated['per_arm']['sft_primary'])
        with self.assertRaises(FileExistsError):
            controller.finalize(self.root)

    def test_primary_wrapping_uses_complete_runtime_inventory_without_model_or_generation(self):
        self.prepare(); controller.freeze_policy(self.root, self.policy())
        with patch('contract_evidence.runtime.neural_anchor_inference.load_local_model', side_effect=AssertionError('weights forbidden')):
            controller.seal_primary(self.root)
        actual = controller.read(self.root / 'predictions/sft_primary/artifact.json')
        self.assertEqual(actual['predictions'], legacy.read(self.old / 'predictions/sft3b/artifact.json')['predictions'])
        self.assertEqual(actual['prompts'], legacy.read(self.old / 'predictions/sft3b/artifact.json')['prompts'])
        self.assertTrue(all(o['rounds'][0]['reused'] for o in actual['outcomes']))
        controller.verify_seal(self.root, 'predictions/sft_primary/seal.json')

    def test_merge_offsets_every_reference_and_preserves_primary_and_prompts(self):
        from tests.runtime.test_neural_proposal_inference import multi_query, sidecar, wire
        from contract_evidence.runtime.neural_proposal_inference import infer_candidate_proposals, validate_proposal_inventory
        from tests.runtime.test_neural_anchor_inference import CharacterTokenizer
        q1, q2 = multi_query('old'), multi_query('page')
        groups = sidecar([q1, q2]); primary = dict(predictions=[wire(q1)], rejected=[])
        a = infer_candidate_proposals([q1], None, None, wire(q1)['model_identity'], target_groups=groups,
            primary_artifact=primary, primary_query_ids=[q1['id']], max_new_proposals=0)
        b = infer_candidate_proposals([q2], CharacterTokenizer(), None, wire(q1)['model_identity'], target_groups=groups,
            max_new_proposals=0, max_length=20000, generate_batch=lambda rows: [wire(q2, 20)['raw_response']])
        merged = controller.merge_artifacts(a, b)
        self.assertEqual(merged['outcomes'][1]['rounds'][0]['prediction_index'], 1)
        self.assertEqual(merged['predictions'][0], primary['predictions'][0])
        audit = validate_proposal_inventory([q1, q2], merged, target_groups=groups, max_new_proposals=0,
            primary_artifact=primary, primary_query_ids=[q1['id']])
        self.assertTrue(audit['valid'], audit['issues'])
        a_reject = copy.deepcopy(a); a_reject['predictions'] = []; a_reject['rejected'] = [dict(query_id=q1['id'], query_sha256=q1['query_sha256'], reason='generation_error:fixture')]
        a_reject['outcomes'][0].update(rounds=[dict(index=0, status='rejected', reused=False, rejection_index=0)], terminal_reason='generation_error')
        b_reject = copy.deepcopy(a_reject); b_reject['outcomes'][0]['query_id'] = q2['id']
        rejected_merge = controller.merge_artifacts(a_reject, b_reject)
        self.assertEqual(rejected_merge['outcomes'][1]['rounds'][0]['rejection_index'], 1)
        with self.assertRaises(ValueError):
            controller.merge_artifacts(a, a)

    def test_changed_transitive_dependency_blocks_inference_and_evaluation(self):
        self.prepare(); controller.freeze_policy(self.root, self.policy())
        dependencies = (
            'scripts/experiments/run_neural_candidate_ablation.py',
            'contract_evidence/learning/small_model_schema.py',
            'scripts/training/train_small_candidate.py',
            'contract_evidence/learning/small_model_training.py',
        )
        actual_hash = controller.file_sha256
        for index, dependency in enumerate(dependencies):
            changed = (controller.ROOT / dependency).resolve()
            def changed_hash(path):
                return '0' * 64 if Path(path).resolve() == changed else actual_hash(path)
            case_root = self.parent / ('changed-dependency-' + str(index))
            shutil.copytree(self.root, case_root)
            # Change one real dependency hash, leaving sealed inputs intact.
            with patch.object(controller, 'file_sha256', side_effect=changed_hash), patch('contract_evidence.runtime.neural_anchor_inference.load_local_model', side_effect=AssertionError('model must remain unopened')):
                with self.subTest(dependency=dependency, stage='infer'):
                    with self.assertRaisesRegex(ValueError, 'candidate implementation changed'):
                        controller.infer(case_root, 'sft_diverse', '/weights', '/provenance')
                with self.subTest(dependency=dependency, stage='evaluate'):
                    with self.assertRaisesRegex(ValueError, 'candidate implementation changed'):
                        controller.evaluate(case_root, self.parent / 'annotations-must-remain-unopened.json')

    def test_inference_cannot_load_model_after_sealed_code_changes(self):
        self.prepare(); controller.freeze_policy(self.root, self.policy())
        with patch.object(controller, 'implementation_hashes', return_value={}), patch('contract_evidence.runtime.neural_anchor_inference.load_local_model') as loader:
            with self.assertRaises(ValueError):
                controller.infer(self.root, 'sft_diverse', '/weights', '/provenance')
            loader.assert_not_called()

    def test_evaluate_cannot_open_annotations_before_all_expected_prediction_and_geometry_seals(self):
        self.prepare(); controller.freeze_policy(self.root, self.policy())
        forbidden = self.parent / 'forbidden-labels.json'
        with self.assertRaises((ValueError, FileNotFoundError)):
            controller.evaluate(self.root, forbidden)
        self.assertFalse((self.root / 'evaluation.json').exists())


if __name__ == '__main__':
    unittest.main()
