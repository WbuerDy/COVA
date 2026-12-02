"""CPU checks for the real action-only policy-gradient implementation."""
from tests.support.paths import PROJECT_ROOT
import importlib.util
import math
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace


class EvidenceRLTrainingTests(unittest.TestCase):
    def script(self):
        script = PROJECT_ROOT / 'scripts/training' / 'train_evidence_rl.py'
        spec = importlib.util.spec_from_file_location('train_evidence_rl_test', script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def module(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.learning.evidence_rl_training'),
                             'evidence RL training helpers are missing')
        from contract_evidence.learning import evidence_rl_training
        return evidence_rl_training

    def test_prompt_labels_never_enter_action_loss(self):
        packed = self.module().pack_trajectory([11, 12, 13], [21, 22], max_length=5)
        self.assertEqual(packed['input_ids'], [11, 12, 13, 21, 22])
        self.assertEqual(packed['labels'], [-100, -100, -100, 21, 22])
        self.assertEqual(packed['shifted_action_mask'], [0, 0, 1, 1])
        with self.assertRaisesRegex(ValueError, 'overlength'):
            self.module().pack_trajectory([11, 12, 13], [21, 22], max_length=4)
        with self.assertRaises(ValueError):
            self.module().pack_trajectory([], [21], max_length=4)

    def test_group_advantage_has_explicit_zero_variance_handling(self):
        normalized, info = self.module().group_relative_advantages([1.0, 3.0])
        self.assertEqual(normalized, [-1.0, 1.0])
        self.assertFalse(info['zero_variance'])
        normalized, info = self.module().group_relative_advantages([-1.0, -1.0, -1.0])
        self.assertEqual(normalized, [0.0, 0.0, 0.0])
        self.assertTrue(info['zero_variance'])

    def test_nonfinite_or_nonnumeric_rewards_are_rejected(self):
        for invalid in [float('nan'), float('inf'), '1.0', True, None]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.module().validated_reward({'reward': invalid})
        with self.assertRaises(ValueError):
            self.module().group_relative_advantages([1.0])
        self.assertEqual(self.module().validated_reward({'reward': -0.75}), -0.75)

    @unittest.skipUnless(importlib.util.find_spec('torch'), 'optional training dependencies are unavailable')
    def test_causal_logprob_gradient_excludes_every_prompt_target(self):
        import torch
        logits = torch.zeros(1, 5, 3, requires_grad=True)
        actual = self.module().action_logprobs(logits, [1, 2], temperature=1.0)
        self.assertEqual(tuple(actual.shape), (2,))
        self.assertTrue(torch.allclose(actual, torch.full((2,), -math.log(3))))
        actual.sum().backward()
        self.assertEqual(logits.grad[0, :2].abs().sum().item(), 0.0)
        self.assertEqual(logits.grad[0, 4].abs().sum().item(), 0.0)
        self.assertGreater(logits.grad[0, 2:4].abs().sum().item(), 0.0)

    @unittest.skipUnless(importlib.util.find_spec('torch'), 'optional training dependencies are unavailable')
    def test_positive_advantage_increases_action_probability_and_reference_is_detached(self):
        import torch
        current = torch.tensor([-0.8, -0.9], requires_grad=True)
        old = current.detach().clone().requires_grad_()
        reference = current.detach().clone().requires_grad_()
        loss, metrics = self.module().grpo_loss(current, old, reference, advantage=1.0,
                                               clip_epsilon=0.2, kl_beta=0.03)
        loss.backward()
        self.assertTrue((current.grad < 0).all())
        self.assertIsNone(old.grad)
        self.assertIsNone(reference.grad)
        self.assertAlmostEqual(metrics['kl'], 0.0)

    @unittest.skipUnless(importlib.util.find_spec('torch'), 'optional training dependencies are unavailable')
    def test_clipped_objective_stops_increasing_already_overweighted_positive_action(self):
        import torch
        current = torch.tensor([-0.1], requires_grad=True)
        loss, metrics = self.module().grpo_loss(current, torch.tensor([-1.1]),
                                               current.detach(), advantage=1.0,
                                               clip_epsilon=0.2, kl_beta=0.0)
        loss.backward()
        self.assertEqual(current.grad.item(), 0.0)
        self.assertEqual(metrics['clip_fraction'], 1.0)

    def test_episode_reader_rejects_cross_split_identity_reuse(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'train.jsonl').write_text(json.dumps({'episode_id': 'same', 'split_group': 'a'}) + '\n')
            (root / 'validation.jsonl').write_text(json.dumps({'episode_id': 'same', 'split_group': 'b'}) + '\n')
            with self.assertRaisesRegex(ValueError, 'unique'):
                self.module().read_episodes(root)

    def test_episode_reader_rejects_same_source_group_with_different_episode_ids(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for split in ('train', 'validation'):
                (root / (split + '.jsonl')).write_text(json.dumps({'episode_id': split, 'split_group': 'project'}) + '\n')
            with self.assertRaisesRegex(ValueError, 'split_group'):
                self.module().read_episodes(root)

    def test_episode_reader_requires_group_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for split in ('train', 'validation'):
                (root / (split + '.jsonl')).write_text(json.dumps({'episode_id': split}) + '\n')
            with self.assertRaisesRegex(ValueError, 'split_group'):
                self.module().read_episodes(root)

    def test_episode_reader_rejects_relabelled_projects_and_duplicate_source_hashes(self):
        for key in ('project_id', 'source_sha256'):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for split in ('train', 'validation'):
                    row = {'episode_id': split, 'split_group': split, 'provenance': {key: 'same'}}
                    (root / (split + '.jsonl')).write_text(json.dumps(row) + '\n')
                with self.assertRaisesRegex(ValueError, key):
                    self.module().read_episodes(root)

    def test_balanced_schedule_rotates_cells_and_projects_without_changing_dataset(self):
        items = []
        for family, projects in [('common', ['a', 'b', 'c']), ('rare', ['d'])]:
            for project in projects:
                for assessment in ('supported', 'refuted', 'insufficient'):
                    episode = {'episode_id': family + project + assessment,
                               'case_id': project, 'family': family,
                               'provenance': {'project_id': project},
                               'target_action': {'assessment': assessment}}
                    items.append({'episode': episode})
        schedule = self.module().training_schedule(items, steps=18, seed=7, balanced=True)
        counts = self.module().exposure_counts(schedule)
        self.assertEqual(counts['family'], {'common': 9, 'rare': 9})
        self.assertEqual(counts['assessment'], {'supported': 6, 'refuted': 6, 'insufficient': 6})
        self.assertEqual(counts['project'], {'a': 3, 'b': 3, 'c': 3, 'd': 9})
        self.assertEqual(counts['unique_episodes'], 12)
        self.assertEqual(len(items), 12)
        repeated = self.module().training_schedule(items, steps=18, seed=7, balanced=True)
        self.assertEqual([item['episode']['episode_id'] for item in schedule],
                         [item['episode']['episode_id'] for item in repeated])

    def test_all_invalid_group_cannot_create_a_spurious_reward_update(self):
        advantages, info = self.module().rollout_group_advantages([
            {'reward': -1.0, 'schema_valid': False}, {'reward': -0.5, 'schema_valid': False}])
        self.assertEqual(advantages, [0.0, 0.0])
        self.assertEqual(info['skip_reason'], 'all_invalid')
        self.assertEqual(info['valid_actions'], 0)
        advantages, info = self.module().rollout_group_advantages([
            {'reward': -1.0, 'schema_valid': False}, {'reward': 0.5, 'schema_valid': True}])
        self.assertEqual(advantages, [-1.0, 1.0])
        self.assertIsNone(info['skip_reason'])

    @unittest.skipUnless(importlib.util.find_spec('peft'), 'optional training dependencies are unavailable')
    def test_actual_sample_probabilities_and_frozen_reference_with_tiny_cpu_qwen(self):
        import torch
        from transformers import Qwen2Config, Qwen2ForCausalLM
        from peft import LoraConfig, get_peft_model
        torch.manual_seed(123)
        torch.set_num_threads(1)
        config = Qwen2Config(vocab_size=31, hidden_size=16, intermediate_size=32,
                            num_hidden_layers=1, num_attention_heads=2, num_key_value_heads=2,
                            max_position_embeddings=64, attention_dropout=0.0)
        model = get_peft_model(Qwen2ForCausalLM(config),
                              LoraConfig(r=2, lora_alpha=4, lora_dropout=0,
                                         target_modules=['q_proj', 'v_proj'], task_type='CAUSAL_LM'))
        tokenizer = SimpleNamespace(eos_token_id=None, pad_token_id=0,
                                    decode=lambda ids, **kwargs: str(ids),
                                    save_pretrained=lambda directory: None)
        args = SimpleNamespace(max_new_tokens=3, max_length=32, temperature=0.7)
        script = self.script()
        prompt = [4, 5, 6]
        action, _, sampled_logprobs = script.sample_action(model, tokenizer, prompt, args,
                                                          sample=True, capture_logprobs=True)
        recomputed = script.policy_logprobs(model, prompt, action, args.temperature)
        self.assertTrue(torch.allclose(sampled_logprobs, recomputed.detach().cpu(), atol=1e-6))
        with tempfile.TemporaryDirectory() as directory:
            script.save_adapter(model, tokenizer, Path(directory) / 'reference')
            model.load_adapter(str(Path(directory) / 'reference'), adapter_name='reference', is_trainable=False)
            model.set_adapter('reference', inference_mode=True)
            before = script.policy_logprobs(model, prompt, action, args.temperature).detach().clone()
            model.set_adapter('default')
            optimizer = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=0.1)
            current = script.policy_logprobs(model, prompt, action, args.temperature)
            loss, _ = self.module().grpo_loss(current, sampled_logprobs, before,
                                             advantage=1.0, kl_beta=0.01)
            loss.backward()
            optimizer.step()
            after_policy = script.policy_logprobs(model, prompt, action, args.temperature).detach()
            model.set_adapter('reference', inference_mode=True)
            after_reference = script.policy_logprobs(model, prompt, action, args.temperature).detach()
            self.assertTrue(torch.equal(before, after_reference))
            self.assertFalse(torch.equal(before, after_policy))
            self.assertTrue(all(not parameter.requires_grad for name, parameter in model.named_parameters()
                                if '.reference.' in name))

    def test_encode_preserves_context_and_never_places_target_in_prompt(self):
        class Tokenizer:
            eos_token_id = 3

            def apply_chat_template(self, messages, tokenize=True, add_generation_prompt=False, return_dict=True):
                text = ''.join(item['content'] for item in messages) + '<assistant>'
                ids = [ord(char) for char in text]
                return ({'input_ids': ids} if return_dict else ids) if tokenize else text

            def encode(self, text, add_special_tokens=False):
                return [ord(char) for char in text]

        reward_module = SimpleNamespace(build_messages=lambda episode: [{'role': 'user', 'content': 'facts'}])
        row = {'target_action': {'secret_gold_id': 7}}
        encoded = self.module().encode_episode(row, Tokenizer(), reward_module, max_length=100, max_new_tokens=20)
        self.assertEqual(encoded['prompt_text'], 'facts<assistant>')
        self.assertEqual(encoded['prompt_ids'], [ord(char) for char in 'facts<assistant>'])
        self.assertEqual(encoded['target_ids'][-1], 3)
        with self.assertRaisesRegex(ValueError, 'overlength'):
            self.module().encode_episode(row, Tokenizer(), reward_module, max_length=30, max_new_tokens=20)

    def test_eval_metrics_include_invalid_actions_in_denominator(self):
        metrics = self.module().aggregate_action_metrics([
            {'schema_valid': True, 'assessment_correct': True, 'evidence_f1': 1.0,
             'unsupported_references': 0, 'required_omissions': 0, 'exact': True},
            {'schema_valid': False, 'assessment_correct': False, 'evidence_f1': 0.0,
             'unsupported_references': 2, 'required_omissions': 3, 'exact': False},
        ])
        self.assertEqual(metrics['schema_valid_rate'], 0.5)
        self.assertEqual(metrics['assessment_accuracy'], 0.5)
        self.assertEqual(metrics['evidence_f1'], 0.5)
        self.assertEqual(metrics['unsupported_references_total'], 2)
        self.assertEqual(metrics['required_omissions_total'], 3)
        self.assertEqual(metrics['exact_rate'], 0.5)

    def test_cli_rejects_sampling_that_cannot_produce_valid_groups(self):
        module = self.script()
        args = module.parser().parse_args(['--data', 'unused', '--output', 'unused', '--group-size', '1'])
        with self.assertRaisesRegex(ValueError, 'group'):
            module.validate_args(args)


if __name__ == '__main__':
    unittest.main()
