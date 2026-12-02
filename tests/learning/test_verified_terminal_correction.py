"""Conditional SFT must never turn a GRPO skip into an alleged RL update."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from contract_evidence.learning import evidence_completion_training as helper
from scripts.training import train_evidence_completion as trainer


def fixture():
    state = dict(done=False, visible_ids=['quote', 'minimum'], attempted_ids=['quote'],
                 tool_results=[dict(id='quote', status='retrieved', content='actual source')],
                 last_action=None, invalid_reason=None, decisions=1)
    target = dict(evidence=['quote', 'minimum'], relations=[
        dict(**{'from': 'quote', 'relation': 'computes_from', 'to': 'minimum'})],
        requests=[], status='ready', missing=[])
    failure = dict(target, relations=[], status='unavailable', missing=['minimum'])
    prefix = dict(state=dict(state, decisions=0), prompt_ids=[2], target_ids=[3, 4, 5],
                  target_text=json.dumps(dict(target, status='continue', requests=['quote'])))
    terminal = dict(state=state, prompt_ids=[3, 4], target_ids=[7, 8],
                    target_text=json.dumps(target), messages=[dict(role='user', content='observed source')],
                    prompt_text='observed source')
    score = dict(schema_valid=True, reward_verified=True, requires_adjudication=False,
                 exact=False, reward=-0.75, unsafe_terminal=True)
    next_state = dict(deepcopy(state), done=True, last_action=failure, decisions=2)
    decision = dict(index=0, state=deepcopy(state), prompt_ids=[3, 4], action_ids=[9, 10],
                    action_text=json.dumps(failure), next_state=deepcopy(next_state), policy_advantage=0.0)
    rollout = dict(decisions=[decision], final_state=next_state, diagnostics=score, reward=-0.75,
                   decision_count=1, queries=1, initial_queries=1, policy_queries=0, action_tokens=2)
    episode = dict(episode_id='base', view_id='view', split='train', variant='organize',
                   family='arithmetic', catalog=[], case_id='case', split_group='project',
                   initial_visible_ids=['quote', 'minimum'],
                   provenance=dict(project_id='project'))
    item = dict(episode=episode, base_episode_id='base', view_seed=43, initial_state=state,
                demonstrations=[prefix, terminal], preflight=dict(demonstration_score=dict(score, exact=True, reward=1.0),
                    teacher_retrieval_policy='required', max_prompt_tokens=2, max_target_tokens=3))
    trajectories = [deepcopy(rollout) for _ in range(4)]
    _, info = helper.completion_advantages([row['diagnostics'] for row in trajectories], safety_gate=True)
    return item, trajectories, info


class SelectorTests(unittest.TestCase):
    def selector(self):
        self.assertTrue(callable(getattr(helper, 'select_verified_terminal_correction', None)),
                        'Verified matched terminal selection is missing')
        return helper.select_verified_terminal_correction

    def test_four_matches_select_one_terminal_without_mutating_or_exposing_private_episode(self):
        select = self.selector()
        item, trajectories, info = fixture()
        before = deepcopy((item, trajectories, info))
        selection = select(item, trajectories, info=info)
        self.assertIsNotNone(selection)
        self.assertEqual(set(selection), {'decision', 'teacher_decision_index', 'matched_trajectory_indices',
                                         'base_episode_id', 'view_id', 'view_seed'})
        self.assertEqual(selection['teacher_decision_index'], 1)
        self.assertEqual(selection['matched_trajectory_indices'], [0, 1, 2, 3])
        self.assertEqual(selection['decision']['target_ids'], [7, 8])
        self.assertEqual(selection['decision']['state'], trajectories[0]['decisions'][-1]['state'])
        self.assertEqual(selection['decision']['prompt_ids'], [3, 4])
        self.assertEqual((item, trajectories, info), before)

    def test_ineligible_groups_never_select_even_with_an_available_teacher(self):
        select = self.selector()
        cases = ['validation', 'test', 'pending', 'all_correct', 'mixed_success', 'invalid_schema',
                 'unverified', 'missing_verified', 'nonnegative', 'nan', 'infinite', 'reward_mismatch',
                 'no_skip', 'not_zero_variance', 'empty', 'not_terminal', 'no_decisions',
                 'unequal_state', 'unequal_prompt', 'teacher_pending', 'teacher_unverified',
                 'teacher_inexact', 'teacher_invalid', 'teacher_query', 'teacher_empty_tokens',
                 'teacher_empty_prompt', 'teacher_missing', 'teacher_bad_json', 'teacher_done_state']
        for case in cases:
            with self.subTest(case=case):
                item, rows, info = fixture()
                score = rows[0]['diagnostics']
                if case in ('validation', 'test'): item['episode']['split'] = case
                elif case == 'pending': score.update(requires_adjudication=True, reward_verified=False)
                elif case == 'all_correct':
                    for row in rows: row['diagnostics'].update(exact=True, reward=1.0)
                elif case == 'mixed_success': score.update(exact=True, reward=1.0)
                elif case == 'invalid_schema': score['schema_valid'] = False
                elif case == 'unverified': score['reward_verified'] = False
                elif case == 'missing_verified': del score['reward_verified']
                elif case == 'nonnegative': score['reward'] = 0.0
                elif case == 'nan': score['reward'] = float('nan')
                elif case == 'infinite': score['reward'] = float('-inf')
                elif case == 'reward_mismatch': rows[0]['reward'] = 1.0
                elif case == 'no_skip': info['skip_reason'] = None
                elif case == 'not_zero_variance': info['zero_variance'] = False
                elif case == 'empty': rows.clear()
                elif case == 'not_terminal': rows[0]['decisions'][-1]['next_state']['done'] = False
                elif case == 'no_decisions': rows[0]['decisions'].clear()
                elif case == 'unequal_state':
                    for row in rows: row['decisions'][-1]['state']['attempted_ids'] = ['other']
                elif case == 'unequal_prompt':
                    for row in rows: row['decisions'][-1]['prompt_ids'] = [3, 5]
                elif case.startswith('teacher_'):
                    teacher_score = item['preflight']['demonstration_score']
                    decision = item['demonstrations'][-1]
                    if case == 'teacher_pending': teacher_score.update(requires_adjudication=True, reward_verified=False)
                    elif case == 'teacher_unverified': teacher_score['reward_verified'] = False
                    elif case == 'teacher_inexact': teacher_score['exact'] = False
                    elif case == 'teacher_invalid': teacher_score['schema_valid'] = False
                    elif case == 'teacher_query': decision['target_text'] = json.dumps(dict(status='continue', requests=['x']))
                    elif case == 'teacher_empty_tokens': decision['target_ids'] = []
                    elif case == 'teacher_empty_prompt': decision['prompt_ids'] = []
                    elif case == 'teacher_missing': item['demonstrations'].clear()
                    elif case == 'teacher_bad_json': decision['target_text'] = 'not JSON'
                    elif case == 'teacher_done_state': decision['state']['done'] = True
                self.assertIsNone(select(item, rows, info=info))

    def test_malformed_teacher_terminal_is_rejected_even_if_validation_receipt_is_present(self):
        item, rows, info = fixture()
        item['demonstrations'][-1]['target_text'] = json.dumps(dict(status='ready', requests=[]))
        self.assertIsNone(self.selector()(item, rows, info=info))

    def test_cli_opt_in_defaults_off(self):
        args = trainer.parser().parse_args(['--data', 'unused', '--output', 'unused'])
        self.assertFalse(args.verified_terminal_correction)
        enabled = trainer.parser().parse_args(['--data', 'unused', '--output', 'unused',
                                               '--verified-terminal-correction'])
        self.assertTrue(enabled.verified_terminal_correction)

    def test_matching_subset_is_recorded_in_sample_order(self):
        select = self.selector()
        item, rows, info = fixture()
        rows[0]['decisions'][-1]['prompt_ids'] = [99]
        rows[2]['decisions'][-1]['state']['visible_ids'] = ['different']
        selection = select(item, rows, info=info)
        self.assertEqual(selection['matched_trajectory_indices'], [1, 3])


@unittest.skipUnless(importlib.util.find_spec('peft'), 'Optional CPU training dependencies unavailable')
class RealUpdateTests(unittest.TestCase):
    def setUp(self):
        import torch
        torch.set_num_threads(1)
        torch.manual_seed(123)

    def tiny_model(self):
        from transformers import Qwen2Config, Qwen2ForCausalLM
        from peft import LoraConfig, get_peft_model
        return get_peft_model(Qwen2ForCausalLM(Qwen2Config(
            vocab_size=31, hidden_size=16, intermediate_size=32, num_hidden_layers=1,
            num_attention_heads=2, num_key_value_heads=2, max_position_embeddings=64, attention_dropout=0.0)),
            LoraConfig(r=2, lora_alpha=4, lora_dropout=0, target_modules=['q_proj', 'v_proj'], task_type='CAUSAL_LM'))

    def dispatcher(self):
        self.assertTrue(callable(getattr(trainer, 'apply_verified_terminal_correction', None)),
                        'Conditional terminal supervised dispatcher is missing')
        return trainer.apply_verified_terminal_correction

    def test_four_failures_make_one_real_action_only_update_and_keep_reference_and_grpo_frozen(self):
        import torch
        apply = self.dispatcher()
        model = self.tiny_model()
        item, rows, info = fixture()
        before_info = deepcopy(info)
        with tempfile.TemporaryDirectory() as directory:
            tokenizer = SimpleNamespace(save_pretrained=lambda path: None)
            trainer.save_adapter(model, tokenizer, Path(directory) / 'reference')
            model.load_adapter(str(Path(directory) / 'reference'), adapter_name='reference', is_trainable=False)
            model.set_adapter('reference', inference_mode=True)
            reference = {n: p.detach().clone() for n, p in model.named_parameters() if '.reference.' in n}
            model.set_adapter('default')
            parameters = [p for p in model.parameters() if p.requires_grad]
            weights = [p.detach().clone() for p in parameters]
            model.eval()
            expected_nll = -trainer.policy_logprobs(model, [3, 4], [7, 8], 1.0).mean().item()
            optimizer = torch.optim.AdamW(parameters, lr=0.1, weight_decay=0.0)
            grpo = trainer.optimize_trajectory_group(model, rows, optimizer, parameters,
                                                     SimpleNamespace(), info=info)
            self.assertFalse(grpo['optimizer_updated'])
            result = apply(model, item, rows, optimizer,
                           SimpleNamespace(verified_terminal_correction=True, max_grad_norm=1.0), info=info)
            self.assertTrue(result['optimizer_updated'])
            self.assertEqual(result['metrics']['decisions'], 1)
            self.assertEqual(result['metrics']['action_tokens'], 2)
            self.assertAlmostEqual(result['metrics']['weighted_loss'], expected_nll, places=6)
            self.assertGreater(result['metrics']['gradient_norm'], 0)
            self.assertTrue(any(not torch.equal(a, b) for a, b in zip(weights, parameters)))
            self.assertEqual({int(s['step']) for s in optimizer.state.values()}, {1})
            for name, parameter in model.named_parameters():
                if name in reference:
                    self.assertTrue(torch.equal(parameter, reference[name]))
                    self.assertFalse(parameter.requires_grad)
            self.assertEqual(info, before_info)
            self.assertEqual(info['used_advantages'], [0.0] * 4)
            self.assertEqual(info['skip_reason'], 'zero_variance')
            self.assertEqual(grpo['losses'], [])

    def test_disabled_and_ineligible_dispatcher_preserve_actual_weights_and_optimizer(self):
        import torch
        apply = self.dispatcher()
        model = self.tiny_model()
        optimizer = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=0.1)
        before = {n: p.detach().clone() for n, p in model.named_parameters()}
        for enabled, case in [(False, 'eligible'), (None, 'eligible'), (True, 'pending'),
                              (True, 'validation'), (True, 'all_correct'), (True, 'mixed_success'),
                              (True, 'invalid_schema'), (True, 'unmatched_state'),
                              (True, 'unmatched_prompt'), (True, 'invalid_teacher')]:
            with self.subTest(enabled=enabled, case=case):
                item, rows, info = fixture()
                if case == 'pending': rows[0]['diagnostics'].update(requires_adjudication=True, reward_verified=False)
                elif case == 'validation': item['episode']['split'] = 'validation'
                elif case == 'all_correct':
                    for row in rows: row['diagnostics'].update(exact=True, reward=1.0)
                elif case == 'mixed_success': rows[0]['diagnostics'].update(exact=True, reward=1.0)
                elif case == 'invalid_schema': rows[0]['diagnostics']['schema_valid'] = False
                elif case == 'unmatched_state': item['demonstrations'][-1]['state']['attempted_ids'] = ['x']
                elif case == 'unmatched_prompt': item['demonstrations'][-1]['prompt_ids'] = [2]
                elif case == 'invalid_teacher': item['preflight']['demonstration_score']['exact'] = False
                args = SimpleNamespace(max_grad_norm=1.0)
                if enabled is not None: args.verified_terminal_correction = enabled
                self.assertEqual(apply(model, item, rows, optimizer, args, info=info),
                                 dict(optimizer_updated=False, selection=None, metrics=None))
                self.assertEqual(len(optimizer.state), 0)
                self.assertTrue(all(torch.equal(p, before[n]) for n, p in model.named_parameters()))

    def test_main_receipts_count_correction_separately_from_rl_and_restored_control(self):
        """Replace GPU/model-loading and rollout boundaries; retain real CPU SFT and files."""
        import torch
        from transformers import Qwen2Config, Qwen2ForCausalLM
        item, rows, _ = fixture()
        base = Qwen2ForCausalLM(Qwen2Config(vocab_size=31, hidden_size=16, intermediate_size=32,
            num_hidden_layers=1, num_attention_heads=2, num_key_value_heads=2, max_position_embeddings=64))
        base.to = lambda *args, **kwargs: base
        tokenizer = SimpleNamespace(pad_token_id=0, eos_token_id=1, save_pretrained=lambda path: None)
        with tempfile.TemporaryDirectory() as directory:
            root, output = Path(directory), Path(directory) / 'run'
            for split in ('train', 'validation'):
                (root / f'{split}.jsonl').write_text(json.dumps(dict(item['episode'], split=split,
                    episode_id=split, split_group=split, provenance=dict(project_id=split))) + '\n')
            def prepare(episode, *args, **kwargs):
                result = deepcopy(item)
                result['episode'] = episode
                return result
            with patch('transformers.AutoTokenizer.from_pretrained', return_value=tokenizer), \
                 patch('transformers.AutoModelForCausalLM.from_pretrained', return_value=base), \
                 patch.object(trainer, 'preflight_episode', side_effect=prepare), \
                 patch.object(trainer, 'collect_trajectory', side_effect=lambda *a, **k: deepcopy(rows[0])), \
                 patch.object(trainer, 'evaluate', return_value={}), \
                 patch.object(trainer, 'model_identity', return_value=dict(path='tiny-cpu')), \
                 patch.object(torch.cuda, 'is_available', return_value=True), \
                 patch.object(torch.accelerator, 'is_available', return_value=False), \
                 patch('peft.utils.save_and_load.infer_device', return_value='cpu'), \
                 patch('peft.peft_model.infer_device', return_value='cpu'), \
                 patch.object(torch.cuda, 'get_device_name', return_value='test-cpu'), \
                 patch.object(torch.cuda, 'get_rng_state_all', return_value=[]), \
                 patch.object(torch.cuda, 'set_rng_state_all'), \
                 patch.object(torch.cuda, 'max_memory_allocated', return_value=0):
                result = trainer.main(['--data', str(root), '--output', str(output), '--model', str(root),
                    '--root', str(root), '--sft-steps', '1', '--sft-control-steps', '1', '--rl-steps', '1',
                    '--group-size', '4', '--save-every', '1', '--skip-base-eval', '--rank', '2',
                    '--lora-alpha', '4', '--verified-terminal-correction'])
            self.assertEqual(result, 0)
            status = json.loads((output / 'status.json').read_text())
            self.assertEqual(status['optimizer_steps'], 3)
            self.assertEqual(status['policy_lineage_optimizer_steps'], 2)
            self.assertEqual(status['rl_optimizer_steps'], 0)
            self.assertEqual(status['teacher_correction_optimizer_steps'], 1)
            self.assertEqual(status['teacher_correction_decisions'], 1)
            self.assertEqual(status['teacher_correction_action_tokens'], 2)
            progress = json.loads((output / 'rl-progress.jsonl').read_text())
            self.assertIsNone(progress['weighted_group_loss'])
            self.assertEqual(progress['used_advantages'], [0.0] * 4)
            self.assertTrue(progress['teacher_correction_optimizer_updated'])
            trajectories = [json.loads(line) for line in (output / 'trajectories.jsonl').read_text().splitlines()]
            self.assertTrue(all(not row['optimizer_updated'] for row in trajectories))
            self.assertTrue(all(row['teacher_correction_optimizer_updated'] for row in trajectories))
            corrections = [json.loads(line) for line in (output / 'teacher-corrections.jsonl').read_text().splitlines()]
            self.assertEqual(len(corrections), 1)
            self.assertEqual(corrections[0]['decision']['target_ids'], [7, 8])
            self.assertEqual(corrections[0]['matched_trajectory_indices'], [0, 1, 2, 3])
            self.assertTrue(corrections[0]['teacher_validation']['exact'])
            self.assertEqual(corrections[0]['metrics']['action_tokens'], 2)
            exposure = json.loads((output / 'exposure.json').read_text())
            self.assertEqual(exposure['actual_rl_optimizer_updates']['exposures'], 0)
            self.assertEqual(exposure['actual_teacher_corrections']['exposures'], 1)
            receipt = json.loads((output / 'checkpoint-rl-000001/checkpoint-receipt.json').read_text())
            self.assertEqual(receipt['teacher_correction_optimizer_steps'], 1)
            self.assertEqual(receipt['optimizer_steps'], 3)
            self.assertEqual(receipt['policy_lineage_optimizer_steps'], 2)
            run = json.loads((output / 'run.json').read_text())
            self.assertIn('conditional terminal SFT', run['algorithm'])
            self.assertTrue(run['algorithm_variants']['verified_terminal_correction'])
            self.assertFalse(run['teacher_correction']['default_enabled'])
            self.assertFalse(run['teacher_correction']['is_rl'])
            self.assertEqual(len(run['rl_entry_rng']['cpu_sha256']), 64)
            self.assertEqual(run['rl_entry_rng']['cuda_sha256'], [])
            self.assertTrue(run['sft_restored_exact_after_control'])
            self.assertEqual(run['sft_adapter_files']['adapter_model.safetensors'],
                             run['reference_adapter_files']['adapter_model.safetensors'])

    def test_rng_receipt_does_not_consume_cpu_randomness(self):
        import torch
        self.assertTrue(callable(getattr(trainer, 'rng_state_hashes', None)), 'RL-entry RNG receipt is missing')
        before = torch.random.get_rng_state().clone()
        with patch.object(torch.cuda, 'is_available', return_value=False):
            receipt = trainer.rng_state_hashes()
        self.assertTrue(torch.equal(before, torch.random.get_rng_state()))
        self.assertEqual(len(receipt['cpu_sha256']), 64)
        self.assertEqual(receipt['cuda_sha256'], [])


if __name__ == '__main__':
    unittest.main()
