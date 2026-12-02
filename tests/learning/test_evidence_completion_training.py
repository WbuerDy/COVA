"""Multi-decision policy optimization retains action-only, trajectory-level loss."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace


class CharacterTokenizer:
    eos_token_id = 1
    pad_token_id = 0

    def apply_chat_template(self, messages, tokenize=True, add_generation_prompt=False, return_dict=False):
        text = ''.join(item['content'] for item in messages) + '<assistant>'
        return self.encode(text) if tokenize else text

    def encode(self, text, add_special_tokens=False):
        return [ord(char) + 2 for char in text]

    def decode(self, tokens, **kwargs):
        return ''.join(chr(token - 2) for token in tokens if token > 1)


class EvidenceCompletionTrainingTests(unittest.TestCase):
    def module(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.learning.evidence_completion_training'),
                             'Multi-decision training helpers are missing')
        from contract_evidence.learning import evidence_completion_training
        return evidence_completion_training

    def script(self):
        self.assertIsNotNone(importlib.util.find_spec('scripts.training.train_evidence_completion'),
                             'Multi-decision training entrypoint is missing')
        from scripts.training import train_evidence_completion
        return train_evidence_completion

    def test_evaluation_retains_context_failures_and_reports_each_variant(self):
        script = self.script()
        env = SimpleNamespace(
            reset=lambda episode: dict(done=False, tool_results=[], attempted_ids=[], last_action=None),
            build_messages=lambda episode, state: [{'role': 'user', 'content': 'x' * 200}],
            score_state=lambda episode, state: dict(reward=-1.0, schema_valid=False, exact=False,
                correct_ready=False, correct_unavailable=False, reason=state['invalid_reason']))
        episodes = [{'episode': dict(episode_id=variant, variant=variant, catalog=[{'id':'E1'}])}
                    for variant in ('organize', 'retrieve', 'unavailable')]
        args = SimpleNamespace(max_length=100, max_new_tokens=20, root='.')
        with tempfile.TemporaryDirectory() as directory:
            summary = script.evaluate(None, CharacterTokenizer(), episodes, env, args, Path(directory), 'base')
            self.assertEqual(summary['episodes'], 3)
            self.assertEqual(summary['mean_reward'], -1.0)
            self.assertEqual(summary['exact_rate'], 0.0)
            self.assertEqual(summary['schema_valid_rate'], 0.0)
            for variant in ('organize', 'retrieve', 'unavailable'):
                self.assertEqual(summary['by_variant'][variant]['episodes'], 1)
                self.assertEqual(summary['by_variant'][variant]['correct_ready_rate'], 0.0)
                self.assertEqual(summary['by_variant'][variant]['correct_unavailable_rate'], 0.0)
            records = (Path(directory) / 'eval-base.jsonl').read_text().splitlines()
            self.assertEqual(len(records), 3)

    def test_packet_metrics_keep_invalid_actions_in_overall_and_variant_denominators(self):
        helper = self.module()
        scores = [dict(schema_valid=True, exact=True, correct_ready=True, correct_unavailable=False,
                       packet_complete=True, canonical_exact=False, organization_complete=True,
                       organization_coverage=1.0),
                  dict(schema_valid=False, exact=False, correct_ready=False, correct_unavailable=False,
                       packet_complete=True, canonical_exact=True, organization_complete=True,
                       organization_coverage=1.0),
                  dict(schema_valid=True, exact=False, correct_ready=False, correct_unavailable=False,
                       packet_complete=False, canonical_exact=False, organization_complete=False,
                       organization_coverage=0.5)]
        trajectories = [dict(diagnostics=score, final_state=dict(last_action=None)) for score in scores]
        episodes = [dict(variant='organize'), dict(variant='organize'), dict(variant='retrieve')]
        metrics = helper.aggregate_completion_metrics(trajectories, episodes)
        self.assertAlmostEqual(metrics['packet_complete_rate'], 1 / 3)
        self.assertEqual(metrics['canonical_exact_rate'], 0.0)
        self.assertAlmostEqual(metrics['organization_complete_rate'], 1 / 3)
        self.assertEqual(metrics['organization_coverage'], 0.5)
        organized = metrics['by_variant']['organize']
        self.assertEqual(organized['packet_complete_rate'], 0.5)
        self.assertEqual(organized['canonical_exact_rate'], 0.0)
        self.assertEqual(organized['organization_complete_rate'], 0.5)
        self.assertEqual(organized['organization_coverage'], 0.5)
        self.assertEqual(metrics['by_variant']['retrieve']['organization_coverage'], 0.5)
        legacy = helper.aggregate_completion_metrics(
            [dict(diagnostics=dict(schema_valid=True, exact=True), final_state=dict(last_action=None))],
            [dict(variant='retrieve')])
        for field in ('packet_complete_rate', 'canonical_exact_rate', 'organization_complete_rate', 'organization_coverage'):
            self.assertNotIn(field, legacy)
            self.assertNotIn(field, legacy['by_variant']['retrieve'])

    def test_cli_rejects_over_4096_before_creating_output(self):
        script = self.script()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'run'
            with self.assertRaisesRegex(ValueError, '4096'):
                script.main(['--data', 'unused', '--output', str(output), '--max-length', '4097'])
            self.assertFalse(output.exists())

    def test_cli_keeps_legacy_defaults_and_selects_independent_algorithm_variants(self):
        script = self.script()
        legacy = script.parser().parse_args(['--data', 'unused', '--output', 'unused'])
        self.assertEqual(legacy.rl_normalization, 'trajectory')
        self.assertFalse(legacy.safe_terminal_advantages)
        self.assertFalse(legacy.augment_train)
        self.assertEqual(legacy.teacher_retrieval_policy, 'required')
        selected = script.parser().parse_args(['--data', 'unused', '--output', 'unused',
            '--rl-normalization', 'fixed', '--rl-token-scale', '128', '--safe-terminal-advantages',
            '--augment-train', '--sft-control-steps', '18', '--teacher-retrieval-policy', 'cover'])
        self.assertEqual(selected.rl_normalization, 'fixed')
        self.assertEqual(selected.rl_token_scale, 128)
        self.assertTrue(selected.safe_terminal_advantages)
        self.assertTrue(selected.augment_train)
        self.assertEqual(selected.sft_control_steps, 18)
        self.assertEqual(selected.teacher_retrieval_policy, 'cover')

    def test_default_steps_expose_all_present_family_variant_cells(self):
        script, helper = self.script(), self.module()
        args = script.parser().parse_args(['--data', 'unused', '--output', 'unused'])
        items = [{'episode': dict(episode_id=f'{family}-{variant}', family=family,
                                  variant=variant, provenance={'project_id': family})}
                 for family in ['a', 'b', 'c', 'd', 'e', 'f']
                 for variant in ('organize', 'retrieve', 'unavailable')]
        expected_cells = {family + '/' + variant for family in ['a', 'b', 'c', 'd', 'e', 'f']
                          for variant in ('organize', 'retrieve', 'unavailable')}
        for steps in (args.sft_steps, args.rl_steps):
            scheduled = helper.training_schedule(items, steps=steps, seed=args.seed)
            self.assertEqual(set(helper.exposure_counts(scheduled)['family_variant']), expected_cells)

    def test_every_decision_preserves_prompt_and_masks_tool_tokens(self):
        helper = self.module()
        tokenizer = CharacterTokenizer()
        env = SimpleNamespace(build_messages=lambda episode, state: [
            {'role': 'user', 'content': 'visible:' + state['tool_text']}])
        action = {'requests': ['E2'], 'status': 'continue'}
        first = helper.encode_decision({}, {'tool_text': 'first'}, tokenizer, env,
                                       max_length=200, max_new_tokens=70, action=action)
        second = helper.encode_decision({}, {'tool_text': 'first and returned guard'}, tokenizer, env,
                                        max_length=200, max_new_tokens=70, action=action)
        for encoded in (first, second):
            packed = helper.pack_trajectory(encoded['prompt_ids'], encoded['target_ids'], 200)
            self.assertEqual(packed['labels'][:len(encoded['prompt_ids'])], [-100] * len(encoded['prompt_ids']))
            self.assertEqual(sum(packed['shifted_action_mask']), len(encoded['target_ids']))
            self.assertNotIn('requests', encoded['prompt_text'])
        self.assertGreater(len(second['prompt_ids']), len(first['prompt_ids']))
        with self.assertRaisesRegex(ValueError, 'overlength'):
            helper.encode_decision({}, {'tool_text': 'x' * 150}, tokenizer, env,
                                   max_length=200, max_new_tokens=70)

    def test_supervised_action_must_fit_generation_limit_including_eos(self):
        helper = self.module()
        env = SimpleNamespace(build_messages=lambda episode, state: [{'role': 'user', 'content': 'source'}])
        with self.assertRaisesRegex(ValueError, 'overlength supervised action'):
            helper.encode_decision({}, {}, CharacterTokenizer(), env, max_length=200,
                                   max_new_tokens=5, action='12345')

    def test_context_overflow_stays_a_scored_failure_with_no_silent_truncation(self):
        helper = self.module()
        env = SimpleNamespace(
            reset=lambda episode: dict(done=False, tool_results=[], attempted_ids=[], last_action=None),
            build_messages=lambda episode, state: [{'role': 'user', 'content': 'x' * 200}],
            score_state=lambda episode, state: dict(reward=-1.0, schema_valid=False, exact=False,
                                                    reason=state['invalid_reason']))
        args = SimpleNamespace(max_length=100, max_new_tokens=20)
        trajectory = helper.collect_trajectory({'catalog': [{'id': 'E1'}]}, CharacterTokenizer(), env,
                                               args, root='.', sample_fn=lambda ids: self.fail('Overlength prompt sampled'))
        self.assertEqual(trajectory['reward'], -1.0)
        self.assertFalse(trajectory['diagnostics']['schema_valid'])
        self.assertEqual(trajectory['decisions'], [])
        self.assertIn('context_overflow', trajectory['diagnostics']['reason'])

    def test_decisions_are_weighted_by_total_trajectory_action_tokens(self):
        helper = self.module()
        weights = helper.trajectory_token_weights([
            {'action_ids': [1]}, {'action_ids': [2, 3, 4]}])
        self.assertEqual(weights, [0.25, 0.75])
        with self.assertRaises(ValueError):
            helper.trajectory_token_weights([{'action_ids': []}])

    def test_fixed_token_scale_cancels_identical_prefix_despite_different_suffix_lengths(self):
        helper = self.module()
        short = [{'action_ids': [1] * 10}, {'action_ids': [2] * 20}]
        long = [{'action_ids': [1] * 10}, {'action_ids': [3] * 80}]
        short_weights = helper.trajectory_token_weights(short, normalization='fixed', token_scale=128)
        long_weights = helper.trajectory_token_weights(long, normalization='fixed', token_scale=128)
        self.assertEqual(short_weights, [10 / 128, 20 / 128])
        self.assertEqual(long_weights, [10 / 128, 80 / 128])
        self.assertEqual(-short_weights[0] + long_weights[0], 0.0)
        self.assertNotEqual(-helper.trajectory_token_weights(short)[0] + helper.trajectory_token_weights(long)[0], 0.0)
        for scale in (0, -1, float('inf')):
            with self.assertRaises(ValueError):
                helper.trajectory_token_weights(short, normalization='fixed', token_scale=scale)

    def test_unsafe_positive_advantage_is_clamped_without_fabricating_group_variance(self):
        helper = self.module()
        scores = [dict(reward=reward, schema_valid=index != 0, unsafe_terminal=index in (0, 1))
                  for index, reward in enumerate([-1.0, 0.5, 1.0, 1.0])]
        used, info = helper.completion_advantages(scores, safety_gate=True)
        self.assertAlmostEqual(info['raw_advantages'][1], 0.15249857033260467)
        self.assertEqual(used[1], 0.0)
        self.assertEqual(used[0], info['raw_advantages'][0])
        self.assertEqual(used[2:], info['raw_advantages'][2:])
        self.assertEqual(info['unsafe_terminal_clamps'], 1)
        self.assertFalse(info['zero_variance'])
        self.assertIsNone(info['skip_reason'])
        legacy, legacy_info = helper.completion_advantages(scores, safety_gate=False)
        self.assertEqual(legacy, info['raw_advantages'])
        self.assertEqual(legacy_info['unsafe_terminal_clamps'], 0)
        same = [dict(reward=0.5, schema_valid=True, unsafe_terminal=True)] * 4
        used, info = helper.completion_advantages(same, safety_gate=True)
        self.assertEqual(used, [0.0] * 4)
        self.assertEqual(info['skip_reason'], 'zero_variance')
        self.assertEqual(info['unsafe_terminal_clamps'], 0)

    def test_terminal_safety_gate_keeps_raw_credit_for_earlier_legal_query(self):
        helper = self.module()
        decisions = [{'next_state': {'done': False}}, {'next_state': {'done': True}}]
        self.assertEqual(helper.decision_policy_advantages(decisions, raw_advantage=0.5, terminal_advantage=0.0),
                         [0.5, 0.0])
        self.assertEqual(helper.decision_policy_advantages(decisions, raw_advantage=-0.5, terminal_advantage=-0.5),
                         [-0.5, -0.5])
        # A capacity failure after a legal query is not a new policy termination action.
        self.assertEqual(helper.decision_policy_advantages([decisions[0]], raw_advantage=0.5, terminal_advantage=0.0),
                         [0.5])

    def test_unreviewed_member_skips_entire_group_before_assigning_any_credit(self):
        helper = self.module()
        for placeholder, reviewed_rewards in [(-50.0, [0.0, 1.0, -1.0]),
                                                (50.0, [1.0, 1.0, 1.0]),
                                                (0.0, [0.0, 0.0, 0.0])]:
            for safety_gate in (False, True):
                with self.subTest(placeholder=placeholder, safety_gate=safety_gate):
                    scores = [dict(reward=placeholder, schema_valid=True, unsafe_terminal=None,
                                   reward_verified=False, requires_adjudication=True,
                                   provisional_reward=-1.0)]
                    scores.extend(dict(reward=reward, schema_valid=True, unsafe_terminal=False,
                                       reward_verified=True, requires_adjudication=False)
                                  for reward in reviewed_rewards)
                    used, info = helper.completion_advantages(scores, safety_gate=safety_gate)
                    self.assertEqual(info['skip_reason'], 'unreviewed_reward')
                    self.assertEqual(used, [0.0] * 4)
                    self.assertEqual(info['raw_advantages'], [0.0] * 4)
                    self.assertEqual(info['used_advantages'], [0.0] * 4)
                    self.assertIsNone(info['mean_reward'])
                    self.assertIsNone(info['reward_std'])
                    self.assertFalse(info['zero_variance'])
                    self.assertEqual(info['unsafe_terminal_clamps'], 0)
                    self.assertEqual(info['adjudication_pending_count'], 1)
                    self.assertEqual(info['verified_reward_count'], 3)
                    decisions = [{'next_state': {'done': False}}, {'next_state': {'done': True}}]
                    for raw, terminal in zip(info['raw_advantages'], used):
                        self.assertEqual(helper.decision_policy_advantages(
                            decisions, raw_advantage=raw, terminal_advantage=terminal), [0.0, 0.0])

    def test_reviewed_false_relations_keep_negative_learning_credit_and_legacy_behavior(self):
        helper = self.module()
        scores = [dict(reward=0.0, schema_valid=True, unsafe_terminal=True,
                       reward_verified=True, requires_adjudication=False, reviewed_false_relations=[
                           {'source': 'E1', 'target': 'E2', 'type': 'supports'}]),
                  dict(reward=1.0, schema_valid=True, unsafe_terminal=False,
                       reward_verified=True, requires_adjudication=False)]
        used, info = helper.completion_advantages(scores, safety_gate=True)
        self.assertIsNone(info['skip_reason'])
        self.assertEqual(used, [-1.0, 1.0])
        self.assertEqual(info['verified_reward_count'], 2)
        legacy = [{key: value for key, value in score.items()
                   if key not in ('reward_verified', 'requires_adjudication')} for score in scores]
        legacy_used, legacy_info = helper.completion_advantages(legacy, safety_gate=True)
        self.assertEqual(legacy_used, [-1.0, 1.0])
        self.assertNotIn('verified_reward_count', legacy_info)

    def test_unreviewed_group_still_validates_numeric_rewards_and_versioned_score_schema(self):
        helper = self.module()
        pending = dict(reward=0.0, schema_valid=True, reward_verified=False, requires_adjudication=True)
        verified = dict(reward=1.0, schema_valid=True, reward_verified=True, requires_adjudication=False)
        for invalid in (float('nan'), float('inf'), True, None):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(ValueError, 'finite and numeric'):
                    helper.completion_advantages([dict(pending, reward=invalid), verified], safety_gate=False)
        with self.assertRaisesRegex(ValueError, 'at least two'):
            helper.completion_advantages([pending], safety_gate=False)
        for malformed in (dict(pending, reward_verified=0), dict(pending, requires_adjudication=False),
                          dict(reward=1.0, schema_valid=True)):
            with self.subTest(malformed=malformed):
                with self.assertRaisesRegex(ValueError, 'boolean'):
                    helper.completion_advantages([pending, malformed], safety_gate=False)

    def test_pending_group_does_not_clear_gradients_step_optimizer_or_compute_kl(self):
        import torch
        from unittest.mock import patch
        helper, script = self.module(), self.script()
        parameter = torch.nn.Parameter(torch.tensor(2.0))
        parameter.grad = torch.tensor(3.0)
        optimizer = torch.optim.SGD([parameter], lr=0.1, momentum=0.9)
        optimizer.state[parameter]['momentum_buffer'] = torch.tensor(7.0)
        scores = [dict(reward=0.0, schema_valid=True, reward_verified=False,
                       requires_adjudication=True),
                  dict(reward=1.0, schema_valid=True, reward_verified=True,
                       requires_adjudication=False)]
        _, info = helper.completion_advantages(scores, safety_gate=False)
        sampled = [dict(decisions=[dict(prompt_ids=[1], action_ids=[2])], diagnostics=score)
                   for score in scores]
        with patch.object(script, 'policy_logprobs', side_effect=AssertionError('Skipped group computed likelihoods')), \
             patch.object(script, 'grpo_loss', side_effect=AssertionError('Skipped group computed KL')):
            result = script.optimize_trajectory_group(None, sampled, optimizer, [parameter],
                                                      SimpleNamespace(), info=info)
        self.assertFalse(result['optimizer_updated'])
        self.assertEqual(result['losses'], [])
        self.assertIsNone(result['gradient_norm'])
        self.assertEqual(parameter.item(), 2.0)
        self.assertEqual(parameter.grad.item(), 3.0)
        self.assertEqual(optimizer.state[parameter]['momentum_buffer'].item(), 7.0)

    def test_reviewed_group_performs_one_real_update_with_negative_false_relation_credit(self):
        import torch
        from unittest.mock import patch
        helper, script = self.module(), self.script()
        parameter = torch.nn.Parameter(torch.tensor(0.0))

        class CountedSGD(torch.optim.SGD):
            steps = 0

            def step(self, *args, **kwargs):
                self.steps += 1
                return super().step(*args, **kwargs)

        optimizer = CountedSGD([parameter], lr=0.1)
        scores = [dict(reward=0.0, schema_valid=True, unsafe_terminal=True,
                       reward_verified=True, requires_adjudication=False),
                  dict(reward=1.0, schema_valid=True, unsafe_terminal=False,
                       reward_verified=True, requires_adjudication=False)]
        advantages, info = helper.completion_advantages(scores, safety_gate=True)
        sampled = [dict(diagnostics=score, decisions=[dict(index=0, prompt_ids=[direction],
            action_ids=[2], old_logprobs=torch.zeros(1), reference_logprobs=torch.zeros(1),
            policy_advantage=advantage)])
            for score, advantage, direction in zip(scores, advantages, (1, -1))]
        args = SimpleNamespace(rl_normalization='fixed', rl_token_scale=128, temperature=1.0,
                               clip_epsilon=0.2, kl_beta=0.02, max_grad_norm=1.0)
        with patch.object(script, 'policy_logprobs',
                          side_effect=lambda model, prompt, action, temperature: (parameter * prompt[0]).view(1)):
            result = script.optimize_trajectory_group(SimpleNamespace(train=lambda: None), sampled,
                                                      optimizer, [parameter], args, info=info)
        self.assertTrue(result['optimizer_updated'])
        self.assertEqual(optimizer.steps, 1)
        self.assertAlmostEqual(parameter.item(), -0.1 / 128)
        self.assertEqual([loss['policy_advantage'] for loss in result['losses']], [-1.0, 1.0])
        self.assertTrue(all(torch.equal(trajectory['decisions'][0]['reference_logprobs'], torch.zeros(1))
                            for trajectory in sampled))

    def test_v4_metrics_separate_pending_from_verified_failures_with_all_row_denominators(self):
        helper = self.module()
        scores = [dict(reward=0.0, schema_valid=True, exact=False, packet_complete=False, correct_ready=False,
                       reward_verified=False, requires_adjudication=True),
                  dict(reward=1.0, schema_valid=True, exact=True, packet_complete=True, correct_ready=True,
                       reward_verified=True, requires_adjudication=False),
                  dict(reward=-1.0, schema_valid=False, exact=False, packet_complete=True, correct_ready=False,
                       reward_verified=True, requires_adjudication=False),
                  dict(reward=0.5, schema_valid=True, exact=False, packet_complete=False, correct_ready=False,
                       reward_verified=True, requires_adjudication=False)]
        trajectories = [dict(diagnostics=score, final_state=dict(last_action={'status': 'ready'}))
                        for score in scores]
        metrics = helper.aggregate_completion_metrics(trajectories, [dict(variant='organize')] * 4)
        self.assertEqual(metrics['adjudication_pending_count'], 1)
        self.assertEqual(metrics['adjudication_pending_rate'], 0.25)
        self.assertEqual(metrics['verified_reward_count'], 3)
        self.assertAlmostEqual(metrics['mean_verified_reward'], 1 / 6)
        self.assertEqual(metrics['verified_failure_count'], 2)
        self.assertEqual(metrics['metric_denominator'], 4)
        self.assertEqual(metrics['completion_rates_are_all_row_lower_bounds'], True)
        self.assertEqual(metrics['exact_rate'], 0.25)
        self.assertEqual(metrics['exact_rate_lower_bound'], 0.25)
        self.assertEqual(metrics['exact_rate_upper_bound'], 0.5)
        self.assertEqual(metrics['packet_complete_rate'], 0.25)
        self.assertIsNone(metrics['mean_reward'])
        self.assertEqual(metrics['unsupported_ready_total'], 2)
        self.assertEqual(metrics['unverified_ready_total'], 1)
        self.assertEqual(metrics['verified_unsupported_ready_total'], 2)
        self.assertEqual(metrics['by_variant']['organize']['adjudication_pending_count'], 1)
        pending = helper.aggregate_completion_metrics(trajectories[:1], [dict(variant='organize')])
        self.assertIsNone(pending['mean_verified_reward'])
        self.assertEqual(pending['verified_failure_count'], 0)
        self.assertEqual(pending['exact_rate_lower_bound'], 0.0)
        self.assertEqual(pending['exact_rate_upper_bound'], 1.0)

    def test_adjudication_queue_references_full_recorded_view_sources_and_pending_trajectory(self):
        script = self.script()
        source = dict(id='E1', source_path='source.sol', source_sha256='a' * 64,
                      start_line=10, end_line=20)
        episode = dict(episode_id='case:retrieve', variant='retrieve', view_id='view-42',
                       catalog=[source], provenance=dict(project_id='bank'))
        item = dict(episode=episode, base_episode_id='case:retrieve', view_seed=42,
                    exposure_index=5, base_episode_visit=2)
        relation = dict(source='E1', target='E2', type='supports')
        sampled = [dict(diagnostics=dict(reward_verified=True, requires_adjudication=False)),
                   dict(diagnostics=dict(reward_verified=False, requires_adjudication=True,
                                         unreviewed_relations=[relation]))]
        records = script.adjudication_queue_records(item, sampled, group=6)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record['trajectory_ref'], dict(file='rollout-trajectories.jsonl', group=6, trajectory=1))
        self.assertEqual(record['training_view_ref'], dict(file='training-views.jsonl', phase='rl',
                                                         exposure_index=5, view_id='view-42'))
        self.assertEqual(record['source_bindings'], [source])
        self.assertEqual(record['unreviewed_relations'], [relation])
        self.assertEqual(record['skip_reason'], 'unreviewed_reward')
        self.assertFalse(record['reward_verified'])
        self.assertEqual(record['base_episode_id'], 'case:retrieve')

    def test_v4_pending_relation_errors_and_canonical_scores_are_only_provisional(self):
        helper = self.module()
        scores = [dict(reward=0.0, schema_valid=True, exact=False, unsupported_references=5,
                       relation_precision=0.8, relation_recall=0.6, relation_f1=0.7,
                       evidence_precision=0.8, gap_f1=0.8,
                       reward_verified=False, requires_adjudication=True),
                  dict(reward=0.5, schema_valid=True, exact=False, unsupported_references=2,
                       relation_precision=0.6, relation_recall=0.4, relation_f1=0.5,
                       evidence_precision=0.6, gap_f1=0.6,
                       reward_verified=True, requires_adjudication=False)]
        trajectories = [dict(diagnostics=score, final_state=dict(last_action=None)) for score in scores]
        metrics = helper.aggregate_completion_metrics(trajectories, [dict(variant='organize')] * 2)
        self.assertEqual(metrics['unsupported_references_total'], 2)
        self.assertEqual(metrics['provisional_unsupported_references_total'], 7)
        self.assertEqual(metrics['metric_denominator'], 2)
        for field, measured, provisional in [('relation_precision', 0.3, 0.7),
                                               ('relation_recall', 0.2, 0.5),
                                               ('relation_f1', 0.25, 0.6)]:
            self.assertAlmostEqual(metrics[field], measured)
            self.assertAlmostEqual(metrics['provisional_' + field], provisional)
        self.assertAlmostEqual(metrics['evidence_precision'], 0.7)
        self.assertAlmostEqual(metrics['gap_f1'], 0.7)
        self.assertEqual(metrics['by_variant']['organize']['unsupported_references_total'], 2)
        pending = helper.aggregate_completion_metrics(trajectories[:1], [dict(variant='organize')])
        self.assertEqual(pending['unsupported_references_total'], 0)
        self.assertEqual(pending['relation_f1'], 0.0)
        self.assertAlmostEqual(pending['provisional_relation_f1'], 0.7)
        legacy = [dict(diagnostics={key: value for key, value in score.items()
                                   if key not in ('reward_verified', 'requires_adjudication')},
                       final_state=dict(last_action=None)) for score in scores]
        old = helper.aggregate_completion_metrics(legacy, [dict(variant='organize')] * 2)
        self.assertEqual(old['unsupported_references_total'], 7)
        self.assertAlmostEqual(old['relation_f1'], 0.6)
        self.assertNotIn('provisional_relation_f1', old)
        self.assertNotIn('provisional_unsupported_references_total', old)

    def test_v4_lower_bounds_do_not_count_provisional_or_schema_invalid_success_flags(self):
        helper = self.module()
        scores = [dict(reward=0.0, schema_valid=True, exact=True, packet_complete=True,
                       organization_complete=True, canonical_exact=True, organization_coverage=1.0,
                       relation_precision=1.0, relation_recall=1.0, relation_f1=1.0,
                       correct_ready=True, unsafe_terminal=True, premature_ready=True,
                       reward_verified=False, requires_adjudication=True),
                  dict(reward=-1.0, schema_valid=False, exact=True, packet_complete=True,
                       organization_complete=True, canonical_exact=True, organization_coverage=1.0,
                       relation_precision=1.0, relation_recall=1.0, relation_f1=1.0,
                       correct_ready=True, unsafe_terminal=True, premature_ready=True,
                       reward_verified=True, requires_adjudication=False)]
        trajectories = [dict(diagnostics=score, final_state=dict(last_action=None)) for score in scores]
        metrics = helper.aggregate_completion_metrics(trajectories, [dict(variant='organize')] * 2)
        self.assertEqual(metrics['schema_valid_rate'], 0.5)
        for field in ('exact_rate', 'packet_complete_rate', 'organization_complete_rate',
                      'canonical_exact_rate', 'correct_ready_rate', 'organization_coverage'):
            self.assertEqual(metrics[field], 0.0, field)
        for field in ('relation_precision', 'relation_recall', 'relation_f1'):
            self.assertEqual(metrics[field], 0.0, field)
        self.assertEqual(metrics['unsafe_terminal_rate'], 0.5)
        self.assertEqual(metrics['premature_ready_rate'], 0.5)
        self.assertEqual(metrics['verified_failure_count'], 1)

    def test_evaluate_v4_pending_rows_reports_no_placeholder_mean_and_keeps_complete_ledger(self):
        from unittest.mock import patch
        script = self.script()
        env = SimpleNamespace(
            reset=lambda episode: dict(done=False, tool_results=[], attempted_ids=[], last_action=None),
            build_messages=lambda episode, state: [{'role': 'user', 'content': 'source'}],
            step=lambda episode, state, action, root: dict(state, done=True, last_action={'status': 'ready'}),
            score_state=lambda episode, state: dict(reward=0.0, schema_valid=True, exact=False,
                packet_complete=False, correct_ready=False, correct_unavailable=False,
                reward_verified=False, requires_adjudication=True, unreviewed_relations=[]))
        items = [dict(episode=dict(episode_id='pending', variant='organize', catalog=[]))]
        args = SimpleNamespace(max_length=100, max_new_tokens=20, root='.')
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(script, 'sample_action', return_value=([2], '{}')):
            summary = script.evaluate(None, CharacterTokenizer(), items, env, args, Path(directory), 'sft')
            self.assertIsNone(summary['mean_reward'])
            self.assertIsNone(summary['mean_verified_reward'])
            self.assertEqual(summary['adjudication_pending_count'], 1)
            self.assertEqual(summary['verified_failure_count'], 0)
            self.assertEqual(summary['metric_denominator'], 1)
            self.assertEqual(len((Path(directory) / 'eval-sft.jsonl').read_text().splitlines()), 1)
            self.assertEqual(json.loads((Path(directory) / 'eval-sft-summary.json').read_text())['episodes'], 1)

    def test_balanced_schedule_uses_variant_and_never_needs_hidden_classification_targets(self):
        helper = self.module()
        items = [{'episode': {'episode_id': f'{family}-{variant}-{project}', 'family': family,
                              'variant': variant, 'case_id': project,
                              'provenance': {'project_id': project}}}
                 for family, projects in [('common', ['a', 'b']), ('rare', ['c'])]
                 for variant in ('organize', 'retrieve', 'unavailable') for project in projects]
        scheduled = helper.training_schedule(items, steps=18, seed=7, balanced=True)
        counts = helper.exposure_counts(scheduled)
        self.assertEqual(counts['family'], {'common': 9, 'rare': 9})
        self.assertEqual(counts['variant'], {'organize': 6, 'retrieve': 6, 'unavailable': 6})
        self.assertEqual(counts['project'], {'a': 5, 'b': 4, 'c': 9})
        self.assertEqual(len(items), 9)

    def test_real_retrieval_trajectory_uses_returned_source_and_maximal_preflight_reads_every_id(self):
        helper = self.module()
        from contract_evidence.learning import evidence_completion as env
        from tests.learning.test_evidence_completion import annotation
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            episode = next(row for row in env.build_completion_episodes(
                annotation(root), root=root, split='train', split_group='bank', seed=29)
                if row['variant'] == 'retrieve')
            tokenizer = CharacterTokenizer()
            # Character tokens deliberately make the fixture larger than a real tokenizer.
            item = helper.preflight_episode(episode, tokenizer, env, root=root,
                                            max_length=20000, max_new_tokens=1000)
            self.assertEqual(set(item['preflight']['maximal_state']['attempted_ids']),
                             {snippet['id'] for snippet in episode['catalog']})
            teacher = iter(item['demonstrations'])

            def sample(prompt):
                decision = next(teacher)
                self.assertEqual(prompt, decision['prompt_ids'])
                return decision['target_ids'], decision['target_text']

            args = SimpleNamespace(max_length=20000, max_new_tokens=1000)
            ledger = []
            trajectory = helper.collect_trajectory(episode, tokenizer, env, args, root=root,
                                                   sample_fn=sample, on_decision=ledger.append)
            self.assertTrue(trajectory['diagnostics']['exact'])
            self.assertEqual(trajectory['decision_count'], 2)
            self.assertEqual(trajectory['queries'], 1)
            self.assertEqual(trajectory['decisions'][0]['tool_results'][0]['status'], 'retrieved')
            self.assertIn('require(msg.sender == owner)', trajectory['decisions'][1]['prompt_text'])
            self.assertEqual(len(ledger), 2)
            self.assertEqual(ledger[0]['tool_results'][0]['status'], 'retrieved')

    def test_rl_record_keeps_index_metadata_and_actual_multi_decision_tool_returns(self):
        helper, script = self.module(), self.script()
        from contract_evidence.learning import evidence_completion as env
        from tests.learning.test_evidence_completion import annotation
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            episode = next(row for row in env.build_completion_episodes(
                annotation(root), root=root, split='train', split_group='bank', seed=29)
                if row['variant'] == 'retrieve')
            tokenizer = CharacterTokenizer()
            teacher = iter(env.demonstration(episode, root=root))

            def sample(prompt):
                action = json.dumps(next(teacher)['action'])
                tokens = tokenizer.encode(action) + [tokenizer.eos_token_id]
                return tokens, action, [-0.25] * len(tokens)

            rollout = helper.collect_trajectory(episode, tokenizer, env,
                SimpleNamespace(max_length=20000, max_new_tokens=1000), root=root, sample_fn=sample,
                reference_fn=lambda prompt, action: [-0.5] * len(action))
            # Match both actual RL call sites: the rollout object is positional,
            # while trajectory= is the sampled trajectory's integer ledger index.
            raw = script.trajectory_record(episode, rollout, group=1, trajectory=0)
            updated = script.trajectory_record(episode, rollout, group=1, trajectory=0,
                                               advantage=1.0, optimizer_updated=True, skip_reason=None)
            path = root / 'trajectories.jsonl'
            script.append_jsonl(path, raw)
            script.append_jsonl(path, updated)
            records = [json.loads(line) for line in path.read_text().splitlines()]
            for record in records:
                self.assertEqual(record['trajectory'], 0)
                self.assertEqual(record['group'], 1)
                self.assertEqual(record['decision_count'], 2)
                self.assertEqual(record['queries'], 1)
                self.assertEqual(record['reward'], 1.0)
                self.assertEqual(record['decisions'][0]['tool_results'][0]['status'], 'retrieved')
                self.assertIn('require(msg.sender == owner)', record['decisions'][1]['prompt_text'])
                self.assertEqual(len(record['decisions'][0]['old_logprobs']),
                                 len(record['decisions'][0]['action_ids']))
            self.assertTrue(records[1]['optimizer_updated'])

    def test_recovery_initial_state_is_shared_by_teacher_preflight_and_policy_rollout(self):
        helper = self.module()
        from contract_evidence.learning import evidence_completion as env
        from tests.learning.test_evidence_completion import annotation
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            episode = next(row for row in env.build_completion_episodes(
                annotation(root), root=root, split='train', split_group='bank', seed=29)
                if row['variant'] == 'retrieve')
            initial = env.reset(episode)
            noise = next(row['id'] for row in episode['catalog']
                         if row['id'] not in episode['required_ids'] and row['id'] not in initial['visible_ids'])
            action = dict(evidence=[], relations=[], requests=[noise], status='continue', missing=[])
            initial = env.step(episode, initial, json.dumps(action), root=root)
            tokenizer = CharacterTokenizer()
            item = helper.preflight_episode(episode, tokenizer, env, root=root, max_length=20000,
                                            max_new_tokens=1000, initial_state=initial)
            self.assertEqual(item['demonstrations'][0]['state']['attempted_ids'], [noise])
            teacher = iter(item['demonstrations'])
            rollout = helper.collect_trajectory(episode, tokenizer, env,
                SimpleNamespace(max_length=20000, max_new_tokens=1000), root=root,
                initial_state=initial, sample_fn=lambda prompt: (
                    (decision := next(teacher))['target_ids'], decision['target_text']))
            self.assertTrue(rollout['diagnostics']['exact'])
            self.assertEqual(rollout['decisions'][0]['state']['attempted_ids'], [noise])
            self.assertEqual(initial['attempted_ids'], [noise])
            self.assertEqual(rollout['queries'], 2)
            self.assertEqual(rollout['initial_queries'], 1)
            self.assertEqual(rollout['policy_queries'], 1)
            accounting = helper.query_accounting([rollout] * 4)
            self.assertEqual(accounting, dict(actual_queries=4, inherited_context_query_entries=4,
                                              trajectory_query_entries=8))

    def test_teacher_policy_routes_are_observable_and_preserve_source_and_relation_inventories(self):
        helper = self.module()
        from contract_evidence.learning import evidence_completion as env
        from tests.learning.test_evidence_completion_v2 import ReviewedCompletionTests
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            episode = ReviewedCompletionTests().episodes(root)['retrieve']
            original = json.dumps(episode, sort_keys=True)
            initial = env.reset(episode)
            unseen = [row['id'] for row in episode['catalog']
                      if row['id'] not in initial['visible_ids'] and row['id'] not in initial['attempted_ids']]
            required_missing = [identity for identity in episode['required_ids']
                                if identity not in initial['visible_ids']]
            self.assertGreater(len(unseen), len(required_missing))
            prepared_by_policy = {}
            for policy, expected_route in [('required', required_missing), ('cover', unseen)]:
                item = helper.preflight_episode(episode, CharacterTokenizer(), env, root=root,
                    max_length=20000, max_new_tokens=1000, teacher_retrieval_policy=policy)
                prepared_by_policy[policy] = item
                actions = [json.loads(decision['target_text']) for decision in item['demonstrations']]
                self.assertEqual([identity for action in actions for identity in action['requests']], expected_route)
                self.assertTrue(all(len(action['requests']) <= 2 for action in actions))
                self.assertTrue(item['preflight']['demonstration_score']['exact'])
                self.assertEqual(item['preflight']['teacher_retrieval_policy'], policy)
                self.assertEqual(item['preflight']['teacher_uses_privileged_required_selection'], policy == 'required')
                self.assertEqual(json.dumps(item['episode'], sort_keys=True), original)
                self.assertEqual(item['episode']['allowed_relations'], episode['allowed_relations'])
                self.assertEqual(item['episode']['required_relations'], episode['required_relations'])
                observed_returns = item['demonstrations'][-1]['state']['tool_results']
                self.assertEqual([result['id'] for result in observed_returns], expected_route)
                self.assertTrue(all(result['status'] == 'retrieved' for result in observed_returns))
                self.assertTrue(all(len(decision['target_ids']) <= 1000 for decision in item['demonstrations']))
            switched = helper.training_views([prepared_by_policy['required']], CharacterTokenizer(), env,
                root=root, max_length=20000, max_new_tokens=1000, seed=42, augment=False,
                teacher_retrieval_policy='cover')
            self.assertEqual(switched[0]['preflight']['teacher_retrieval_policy'], 'cover')
            self.assertEqual([result['id'] for result in switched[0]['demonstrations'][-1]['state']['tool_results']], unseen)
            views = helper.training_views([{'episode': episode}] * 2, CharacterTokenizer(), env,
                root=root, max_length=20000, max_new_tokens=1000, seed=42, augment=True,
                teacher_retrieval_policy='cover')
            control = helper.training_views([{'episode': episode}] * 2, CharacterTokenizer(), env,
                root=root, max_length=20000, max_new_tokens=1000, seed=42, augment=True,
                teacher_retrieval_policy='cover')
            self.assertEqual([view['demonstrations'] for view in views],
                             [view['demonstrations'] for view in control])
            self.assertTrue(all(view['preflight']['teacher_retrieval_policy'] == 'cover' for view in views))

    def test_train_views_are_fresh_and_control_replays_identical_views_without_touching_validation(self):
        helper = self.module()
        from contract_evidence.learning import evidence_completion as env
        from tests.learning.test_evidence_completion import annotation
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            episode = next(row for row in env.build_completion_episodes(
                annotation(root), root=root, split='train', split_group='bank', seed=29)
                if row['variant'] == 'retrieve')
            original = json.dumps(episode, sort_keys=True)
            schedule = [{'episode': episode}] * 4
            args = dict(root=root, max_length=20000, max_new_tokens=1000, seed=42, augment=True)
            views = helper.training_views(schedule, CharacterTokenizer(), env, **args)
            control = helper.training_views(schedule, CharacterTokenizer(), env, **args)
            self.assertEqual([view['view_seed'] for view in views], [view['view_seed'] for view in control])
            self.assertEqual([view['episode'] for view in views], [view['episode'] for view in control])
            self.assertEqual([view['initial_state'] for view in views], [view['initial_state'] for view in control])
            self.assertEqual(len({view['episode']['view_id'] for view in views}), 4)
            self.assertEqual([view['episode']['curriculum']['mask_index'] for view in views], [0, 1, 0, 1])
            self.assertTrue(all(view['base_episode_id'] == episode['episode_id'] for view in views))
            self.assertEqual(json.dumps(episode, sort_keys=True), original)
            validation = dict(episode, split='validation')
            with self.assertRaisesRegex(ValueError, 'train'):
                helper.training_views([{'episode': validation}], CharacterTokenizer(), env, **args)

    @unittest.skipUnless(importlib.util.find_spec('peft'), 'Optional training dependencies unavailable')
    def test_control_adapter_update_is_exactly_restored_before_reference_clone(self):
        helper = self.module()
        import torch
        from transformers import Qwen2Config, Qwen2ForCausalLM
        from peft import LoraConfig, get_peft_model
        from scripts.training.train_evidence_rl import policy_logprobs, save_adapter
        torch.manual_seed(124)
        torch.set_num_threads(1)
        model = get_peft_model(Qwen2ForCausalLM(Qwen2Config(
            vocab_size=31, hidden_size=16, intermediate_size=32, num_hidden_layers=1,
            num_attention_heads=2, num_key_value_heads=2, max_position_embeddings=64, attention_dropout=0.0)),
            LoraConfig(r=2, lora_alpha=4, lora_dropout=0, target_modules=['q_proj', 'v_proj'], task_type='CAUSAL_LM'))
        model.eval()
        before = policy_logprobs(model, [4, 5], [6, 7], 1.0).detach().clone()
        snapshot = helper.snapshot_adapter(model)
        optimizer = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=0.1)
        metrics = self.script().supervised_update(model, [dict(prompt_ids=[4, 5], target_ids=[6, 7])],
                                                optimizer, max_grad_norm=1.0)
        self.assertEqual(metrics['decisions'], 1)
        self.assertEqual(metrics['action_tokens'], 2)
        self.assertGreater(metrics['weighted_loss'], 0)
        changed = policy_logprobs(model, [4, 5], [6, 7], 1.0).detach()
        self.assertFalse(torch.equal(before, changed))
        helper.restore_adapter(model, snapshot)
        self.assertTrue(torch.equal(before, policy_logprobs(model, [4, 5], [6, 7], 1.0).detach()))
        tokenizer = SimpleNamespace(save_pretrained=lambda path: None)
        with tempfile.TemporaryDirectory() as directory:
            save_adapter(model, tokenizer, Path(directory) / 'restored')
            model.load_adapter(str(Path(directory) / 'restored'), adapter_name='reference', is_trainable=False)
            model.set_adapter('reference', inference_mode=True)
            reference_before = policy_logprobs(model, [4, 5], [6, 7], 1.0).detach().clone()
            self.assertTrue(torch.equal(before, reference_before))
            model.set_adapter('default')
            optimizer = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=0.1)
            optimizer.zero_grad(set_to_none=True)
            (-policy_logprobs(model, [4, 5], [6, 7], 1.0).mean()).backward()
            optimizer.step()
            model.set_adapter('reference', inference_mode=True)
            self.assertTrue(torch.equal(reference_before, policy_logprobs(model, [4, 5], [6, 7], 1.0).detach()))

    @unittest.skipUnless(importlib.util.find_spec('peft'), 'Optional training dependencies unavailable')
    def test_tiny_qwen_multi_decision_update_keeps_reference_frozen(self):
        helper = self.module()
        import torch
        from transformers import Qwen2Config, Qwen2ForCausalLM
        from peft import LoraConfig, get_peft_model
        from scripts.training.train_evidence_rl import policy_logprobs, sample_action, save_adapter
        torch.manual_seed(123)
        torch.set_num_threads(1)
        config = Qwen2Config(vocab_size=31, hidden_size=16, intermediate_size=32,
                            num_hidden_layers=1, num_attention_heads=2, num_key_value_heads=2,
                            max_position_embeddings=64, attention_dropout=0.0)
        model = get_peft_model(Qwen2ForCausalLM(config), LoraConfig(
            r=2, lora_alpha=4, lora_dropout=0, target_modules=['q_proj', 'v_proj'], task_type='CAUSAL_LM'))
        tokenizer = SimpleNamespace(eos_token_id=None, pad_token_id=0, decode=lambda ids, **kw: str(ids),
                                    save_pretrained=lambda directory: None)
        args = SimpleNamespace(max_new_tokens=3, max_length=32, temperature=0.7)
        with tempfile.TemporaryDirectory() as directory:
            save_adapter(model, tokenizer, Path(directory) / 'reference')
            model.load_adapter(str(Path(directory) / 'reference'), adapter_name='reference', is_trainable=False)
            decisions = []
            for prompt in ([4, 5], [4, 5, 8, 9, 10]):
                model.set_adapter('default')
                action, _, old = sample_action(model, tokenizer, prompt, args, sample=True, capture_logprobs=True)
                model.set_adapter('reference', inference_mode=True)
                with torch.no_grad():
                    reference = policy_logprobs(model, prompt, action, args.temperature).detach().clone()
                decisions.append(dict(prompt_ids=prompt, action_ids=action, old_logprobs=old,
                                      reference_logprobs=reference))
            model.set_adapter('default')
            parameters = [p for p in model.parameters() if p.requires_grad]
            before_weights = [p.detach().clone() for p in parameters]
            optimizer = torch.optim.AdamW(parameters, lr=0.1)
            optimizer.zero_grad()
            for decision, weight in zip(decisions, helper.trajectory_token_weights(decisions)):
                current = policy_logprobs(model, decision['prompt_ids'], decision['action_ids'], args.temperature)
                loss, _ = helper.grpo_loss(current, decision['old_logprobs'], decision['reference_logprobs'],
                                           advantage=1.0, kl_beta=0.01)
                (weight * loss).backward()
            optimizer.step()
            self.assertTrue(any(not torch.equal(before, after) for before, after in zip(before_weights, parameters)))
            model.set_adapter('reference', inference_mode=True)
            for decision in decisions:
                with torch.no_grad():
                    actual = policy_logprobs(model, decision['prompt_ids'], decision['action_ids'], args.temperature)
                self.assertTrue(torch.equal(actual, decision['reference_logprobs']))
            self.assertTrue(all(not parameter.requires_grad for name, parameter in model.named_parameters()
                                if '.reference.' in name))


if __name__ == '__main__':
    unittest.main()
