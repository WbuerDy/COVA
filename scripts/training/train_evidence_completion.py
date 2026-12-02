#!/usr/bin/env python3
"""Train source-evidence completion through real, multi-decision retrieval trajectories.

Queries and tokens have no reward cost. The finite catalog bounds the protocol;
the terminal evidence-completion score is shared by all actions in a trajectory.
"""
from __future__ import annotations

import hashlib
import importlib
import importlib.metadata
import json
import math
from pathlib import Path
import random
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts import script_sources
from contract_evidence.common.paths import PROJECT_ROOT, package_sources, script_path
from contract_evidence.learning.evidence_completion_training import (
    aggregate_completion_metrics, collect_trajectory, completion_advantages, decision_policy_advantages,
    exposure_counts, exposure_identity,
    grpo_loss, preflight_episode, query_accounting, restore_adapter, select_verified_terminal_correction,
    snapshot_adapter, training_schedule,
    training_views, trajectory_token_weights,
)
from contract_evidence.learning.evidence_rl_training import read_episodes
from contract_evidence.learning.small_model_training import atomic_json, directory_hashes, file_sha256
from scripts.training.train_evidence_rl import (
    append_jsonl, json_hash, model_identity, parser as single_step_parser,
    policy_logprobs, sample_action, save_adapter, validate_args,
)


def parser():
    result = single_step_parser()
    result.description = __doc__
    result.set_defaults(reward_module='contract_evidence.learning.evidence_completion', sft_steps=36,
                        rl_steps=18, eval_episodes=100000)
    result.add_argument('--root', default='.', help='Root containing the immutable source-bound retrieval files')
    result.add_argument('--rl-normalization', choices=['fixed', 'trajectory'], default='trajectory',
                        help='Explicit GRPO-derived variant; fixed avoids per-rollout token-length normalization')
    result.add_argument('--rl-token-scale', type=float, default=128, help='Positive fixed action-token normalization scale')
    result.add_argument('--safe-terminal-advantages', action='store_true',
                        help='Constrained variant: clamp positive advantages for unsafe terminal actions')
    result.add_argument('--augment-train', action='store_true', help='Fresh source-bound train-only views per exposure')
    result.add_argument('--sft-control-steps', type=int, default=0,
                        help='Independent SFT continuation from the same warm start and matched RL-view schedule')
    result.add_argument('--teacher-retrieval-policy', choices=['required', 'cover'], default='required',
                        help='Demonstrations only: private required-ID selection or observable catalog coverage; sampled policy stays free')
    result.add_argument('--verified-terminal-correction', action='store_true',
                        help='Hybrid conditional terminal SFT after verified all-bad zero-variance TRAIN groups; default off')
    result._option_string_actions['--sft-steps'].help = 'Demonstrated trajectory updates (default 36); every decision is supervised; shorter smoke runs may omit cells'
    result._option_string_actions['--rl-steps'].help = 'Complete same-episode trajectory groups (default 18); shorter smoke runs may omit cells'
    result._option_string_actions['--eval-episodes'].help = 'Heldout episode count; default includes every available heldout row'
    result._option_string_actions['--balanced-exposure'].help = 'Rotate family/variant cells, then projects and cases, independently of rewards'
    return result


def serializable(value):
    if isinstance(value, dict):
        return {key: serializable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [serializable(item) for item in value]
    if hasattr(value, 'detach'):
        return value.detach().cpu().tolist()
    return value


def trajectory_record(episode, rollout, **metadata):
    return dict(**metadata, episode_id=episode['episode_id'], variant=episode['variant'],
                **serializable(rollout))


def adjudication_queue_records(item, trajectories, *, group):
    """Local review pointers retain the immutable view, source, and rollout links."""
    episode, records = item['episode'], []
    for index, trajectory in enumerate(trajectories):
        score = trajectory['diagnostics']
        if score.get('requires_adjudication') is not True:
            continue
        records.append(dict(episode_id=episode['episode_id'], variant=episode['variant'],
            base_episode_id=item['base_episode_id'], view_seed=item['view_seed'],
            reward_verified=False, requires_adjudication=True, skip_reason='unreviewed_reward',
            unreviewed_relations=serializable(score.get('unreviewed_relations', [])),
            trajectory_ref=dict(file='rollout-trajectories.jsonl', group=group, trajectory=index),
            training_view_ref=dict(file='training-views.jsonl', phase='rl',
                exposure_index=item['exposure_index'], view_id=episode.get('view_id')),
            source_bindings=serializable(episode['catalog'])))
    return records


def optimize_trajectory_group(model, sampled, optimizer, parameters, args, *, info):
    """Perform one physical update only when the complete group is trainable."""
    result = dict(losses=[], gradient_norm=None, optimizer_updated=False)
    if info['skip_reason'] is not None:
        return result
    import torch
    optimizer.zero_grad(set_to_none=True)
    model.train()
    for trajectory_index, trajectory in enumerate(sampled):
        if not trajectory['decisions']:
            continue
        for decision, weight in zip(trajectory['decisions'], trajectory_token_weights(trajectory['decisions'],
                normalization=args.rl_normalization, token_scale=args.rl_token_scale)):
            current = policy_logprobs(model, decision['prompt_ids'], decision['action_ids'], args.temperature)
            loss, metrics = grpo_loss(current, decision['old_logprobs'].to(current.device),
                decision['reference_logprobs'].to(current.device), advantage=decision['policy_advantage'],
                clip_epsilon=args.clip_epsilon, kl_beta=args.kl_beta)
            (loss * weight / len(sampled)).backward()
            result['losses'].append(dict(trajectory=trajectory_index, decision=decision['index'], decision_weight=weight,
                normalization=args.rl_normalization, token_scale=args.rl_token_scale,
                policy_advantage=decision['policy_advantage'], **metrics))
    result['gradient_norm'] = float(torch.nn.utils.clip_grad_norm_(parameters, args.max_grad_norm,
                                                                  error_if_nonfinite=True))
    optimizer.step()
    result['optimizer_updated'] = True
    return result


def supervised_update(model, demonstrations, optimizer, *, max_grad_norm):
    """Genuine action-only SFT shared by warmup, control and terminal correction."""
    import torch
    model.train()
    optimizer.zero_grad(set_to_none=True)
    token_count = sum(len(decision['target_ids']) for decision in demonstrations)
    if not token_count:
        raise ValueError('Supervised completion trajectory has no action tokens')
    decision_losses, weighted_loss = [], 0.0
    for decision in demonstrations:
        logprobs = policy_logprobs(model, decision['prompt_ids'], decision['target_ids'], 1.0)
        loss = -logprobs.mean()
        if not torch.isfinite(loss).item():
            raise ValueError('Nonfinite completion SFT loss')
        weight = len(decision['target_ids']) / token_count
        (loss * weight).backward()
        decision_losses.append(float(loss.detach()))
        weighted_loss += float(loss.detach()) * weight
    norm = torch.nn.utils.clip_grad_norm_([p for p in model.parameters() if p.requires_grad],
                                          max_grad_norm, error_if_nonfinite=True)
    optimizer.step()
    return dict(decisions=len(demonstrations), action_tokens=token_count, decision_losses=decision_losses,
                weighted_loss=weighted_loss, gradient_norm=float(norm))


def apply_verified_terminal_correction(model, item, trajectories, optimizer, args, *, info):
    """One conditional SFT step at the current actor optimizer/LR, never GRPO."""
    result = dict(optimizer_updated=False, selection=None, metrics=None)
    if not getattr(args, 'verified_terminal_correction', False):
        return result
    selection = select_verified_terminal_correction(item, trajectories, info=info)
    if selection is None:
        return result
    metrics = supervised_update(model, [selection['decision']], optimizer, max_grad_norm=args.max_grad_norm)
    return dict(optimizer_updated=True, selection=selection, metrics=metrics)


def rng_state_hashes():
    """Read CPU and available CUDA RNG states without drawing randomness."""
    import torch
    digest = lambda state: hashlib.sha256(bytes(state.cpu().tolist())).hexdigest()
    return dict(cpu_sha256=digest(torch.random.get_rng_state()),
                cuda_sha256=[digest(state) for state in torch.cuda.get_rng_state_all()]
                            if torch.cuda.is_available() else [])


def evaluate(model, tokenizer, items, environment, args, out, stage):
    trajectories = []
    start = time.time()
    for item in items:
        episode = item['episode']
        trajectory = collect_trajectory(episode, tokenizer, environment, args, root=args.root,
            sample_fn=lambda prompt: sample_action(model, tokenizer, prompt, args, sample=False),
            on_decision=lambda decision: append_jsonl(out / 'decision-ledger.jsonl', dict(stage=stage,
                episode_id=episode['episode_id'], variant=episode['variant'], **serializable(decision))))
        append_jsonl(out / f'eval-{stage}.jsonl', trajectory_record(episode, trajectory, stage=stage))
        trajectories.append(trajectory)
    summary = dict(episodes=len(trajectories),
        mean_reward=sum(trajectory['reward'] for trajectory in trajectories) / len(trajectories),
        decisions=sum(trajectory['decision_count'] for trajectory in trajectories),
        policy_queries=sum(trajectory['policy_queries'] for trajectory in trajectories),
        **query_accounting(trajectories),
        action_tokens=sum(trajectory['action_tokens'] for trajectory in trajectories),
        context_failures=sum(str(trajectory['final_state'].get('invalid_reason', '')).startswith('context_overflow')
                             for trajectory in trajectories),
        episode_ids=[item['episode']['episode_id'] for item in items],
        elapsed_seconds=time.time() - start)
    summary.update(aggregate_completion_metrics(trajectories, [item['episode'] for item in items]))
    atomic_json(out / f'eval-{stage}-summary.json', summary)
    return summary


def main(argv=None):
    args = parser().parse_args(argv)
    validate_args(args)
    if not math.isfinite(args.rl_token_scale) or args.rl_token_scale <= 0 or args.sft_control_steps < 0:
        raise ValueError('RL token scale must be positive finite and SFT control steps nonnegative')
    args.root = str(Path(args.root).resolve())
    out = Path(args.output)
    if out.exists() and any(out.iterdir()):
        raise ValueError('Use a new empty output directory; previous runs are never overwritten')
    out.mkdir(parents=True, exist_ok=True)
    status = dict(status='preparing', stage='validation', started_at=time.time(),
                  sft_optimizer_steps=0, sft_decisions=0, rl_optimizer_steps=0, optimizer_steps=0,
                  sft_control_optimizer_steps=0, sft_control_decisions=0,
                  teacher_correction_optimizer_steps=0, teacher_correction_decisions=0,
                  teacher_correction_action_tokens=0, policy_lineage_optimizer_steps=0,
                  rollout_groups=0, trajectories=0, decisions=0, actual_queries=0,
                  inherited_context_query_entries=0, trajectory_query_entries=0,
                  zero_variance_groups=0, all_invalid_groups=0, unreviewed_reward_groups=0)
    atomic_json(out / 'status.json', status)
    try:
        environment = importlib.import_module(args.reward_module)
        for name in ('reset', 'build_messages', 'step', 'score_state', 'demonstration'):
            if not callable(getattr(environment, name, None)):
                raise ValueError(f'Completion environment requires {name}')
        rows = read_episodes(args.data, args.eval_split)
        from transformers import AutoTokenizer
        tokenizer = AutoTokenizer.from_pretrained(args.model, local_files_only=True)
        if tokenizer.pad_token_id is None:
            tokenizer.pad_token_id = tokenizer.eos_token_id
        encoded, preprocessing = {}, {}
        randomizer = random.Random(args.seed)
        for split, split_rows in rows.items():
            accepted, rejected = [], []
            for episode in split_rows:
                try:
                    prepared = preflight_episode(episode, tokenizer, environment, root=args.root,
                        max_length=args.max_length, max_new_tokens=args.max_new_tokens,
                        teacher_retrieval_policy=args.teacher_retrieval_policy)
                    if args.safe_terminal_advantages and type(prepared['preflight']['demonstration_score'].get('unsafe_terminal')) is not bool:
                        raise ValueError('Safe terminal advantages require versioned unsafe_terminal diagnostics before model loading')
                    accepted.append(prepared)
                except ValueError as error:
                    if not str(error).startswith('overlength'):
                        raise
                    rejected.append(dict(episode_id=episode['episode_id'], reason=str(error)))
            preprocessing[split] = dict(input_rows=len(split_rows), length_eligible=len(accepted), rejected=rejected)
            atomic_json(out / 'preprocessing.json', preprocessing)
            # A capacity failure cannot silently alter the frozen evaluation scope.
            if rejected:
                raise ValueError(f'{len(rejected)} {split} episodes fail untruncated decision context preflight; see preprocessing.json')
            randomizer.shuffle(accepted)
            limit = args.train_episodes if split == 'train' else args.eval_episodes
            encoded[split] = accepted[:limit] if limit else accepted
            if not encoded[split]:
                raise ValueError(f'No {split} completion episodes')
            preprocessing[split].update(selected=len(encoded[split]),
                max_prompt_tokens=max(item['preflight']['max_prompt_tokens'] for item in encoded[split]),
                max_target_tokens=max(item['preflight']['max_target_tokens'] for item in encoded[split]),
                demonstration_decisions=sum(len(item['demonstrations']) for item in encoded[split]))
        def prepare_schedule(steps, phase_seed):
            schedule = training_schedule(encoded['train'], steps=steps, seed=phase_seed, balanced=args.balanced_exposure)
            return training_views(schedule, tokenizer, environment, root=args.root, max_length=args.max_length,
                max_new_tokens=args.max_new_tokens, seed=phase_seed, augment=args.augment_train,
                teacher_retrieval_policy=args.teacher_retrieval_policy)

        sft_schedule = prepare_schedule(args.sft_steps, args.seed)
        rl_schedule = prepare_schedule(args.rl_steps, args.seed + 1)
        control_schedule = prepare_schedule(args.sft_control_steps, args.seed + 1)
        shared_views = min(len(rl_schedule), len(control_schedule))
        if any(rl['episode'] != control['episode'] or rl['initial_state'] != control['initial_state']
               for rl, control in zip(rl_schedule, control_schedule)):
            raise ValueError('SFT control and RL do not share their scheduled training views')
        planned = dict(dataset=exposure_counts(encoded['train']), planned_sft_trajectories=exposure_counts(sft_schedule),
                       planned_sft_decisions=sum(len(item['demonstrations']) for item in sft_schedule),
                       planned_rl_groups=exposure_counts(rl_schedule),
                       planned_sft_control=exposure_counts(control_schedule),
                       planned_sft_control_decisions=sum(len(item['demonstrations']) for item in control_schedule),
                       control_rl_shared_prefix_views=shared_views,
                       control_rl_all_views_match=bool(control_schedule) and len(control_schedule) == len(rl_schedule))
        sft_seen, control_seen, rl_seen, rl_updated, correction_seen = [], [], [], [], []

        def write_exposures():
            atomic_json(out / 'exposure.json', dict(planned, actual_sft_trajectories=exposure_counts(sft_seen),
                actual_sft_optimizer_steps=status['sft_optimizer_steps'], actual_sft_decisions=status['sft_decisions'],
                actual_sft_control=exposure_counts(control_seen),
                actual_sft_control_optimizer_steps=status['sft_control_optimizer_steps'],
                actual_sft_control_decisions=status['sft_control_decisions'],
                actual_rl_groups=exposure_counts(rl_seen), actual_rl_optimizer_updates=exposure_counts(rl_updated),
                actual_teacher_corrections=exposure_counts(correction_seen),
                actual_teacher_correction_optimizer_steps=status['teacher_correction_optimizer_steps'],
                actual_teacher_correction_decisions=status['teacher_correction_decisions'],
                actual_teacher_correction_action_tokens=status['teacher_correction_action_tokens']))

        write_exposures()
        implementation = [*package_sources(), *script_sources(), Path(__file__), Path(environment.__file__),
            PROJECT_ROOT / 'contract_evidence/learning/evidence_completion_training.py',
            PROJECT_ROOT / 'contract_evidence/learning/evidence_rl_training.py',
            PROJECT_ROOT / 'contract_evidence/learning/evidence_rl.py',
            PROJECT_ROOT / 'contract_evidence/learning/small_model_schema.py',
            script_path('train_evidence_rl.py')]
        if args.augment_train:
            from contract_evidence.learning import evidence_completion_curriculum
            implementation.append(Path(evidence_completion_curriculum.__file__))
        run = dict(config=vars(args), algorithm=('multi-decision GRPO-derived evidence completion + reference KL'
            + (' + conditional terminal SFT (hybrid supervision)' if args.verified_terminal_correction else '')),
            algorithm_variants=dict(rl_normalization=args.rl_normalization, fixed_token_scale=args.rl_token_scale,
                terminal_safety_advantage_gate=args.safe_terminal_advantages,
                safety_gate_scope='last actual terminating policy decision only; earlier query actions use raw advantages',
                selective_verified_reward_groups=True,
                verified_terminal_correction=args.verified_terminal_correction,
                unreviewed_reward_policy='skip whole optimizer group before reward statistics; zero all advantages; no KL update',
                unmodified_grpo=False),
            sft_is_rl=False, environment='actual allowlisted source retrieval with terminal completion score',
            teacher_correction=dict(enabled=args.verified_terminal_correction, default_enabled=False, is_rl=False,
                supervision='existing verified exact teacher terminal; complete state and prompt-token match',
                eligibility='TRAIN only; all schema-valid verified negative failures; zero-variance GRPO skip; no pending',
                update='at most one action-only supervised update per group with current actor optimizer and RL learning rate',
                query_prefix_supervision=False),
            optimizer_accounting=dict(physical='warmup SFT + restored SFT control + GRPO + teacher correction',
                current_run_actor_lineage='warmup SFT + GRPO + teacher correction; excludes restored control and inherited updates',
                inherited='recorded separately by initial_adapter_files; zero inherited updates in current-run counters'),
            reference='frozen adapter cloned immediately before RL',
            loss_mask=(('only sampled-policy and matched-terminal-teacher action tokens'
                        if args.verified_terminal_correction else 'only policy actions')
                       + '; each decision prompt and every tool return are masked'),
            trajectory_normalization=('fixed action-token scale independent of sampled trajectory length'
                                      if args.rl_normalization == 'fixed' else 'legacy sampled-trajectory token mean'),
            sft_control=dict(steps=args.sft_control_steps, same_warm_start=True,
                shared_scheduled_views=shared_views, all_views_match=planned['control_rl_all_views_match'],
                learning_rate=args.learning_rate),
            teacher_retrieval=dict(policy=args.teacher_retrieval_policy,
                uses_privileged_required_selection=args.teacher_retrieval_policy == 'required',
                selection_rule=('private missing required IDs' if args.teacher_retrieval_policy == 'required' else
                    'public catalog order excluding visible and attempted IDs, batches of at most two'),
                scope='demonstrations only; sampled policy chooses its own requests and stopping actions'),
            evaluation_metric_scope='For source_packet_v3/v4, exact means sufficient organized source evidence, not a final semantic verdict. V4 pending adjudications have no measured reward or assigned error, retain all-row success lower/upper bounds, and skip whole RL groups. V4 public relation means zero pending and invalid rows with all-row denominators; unsupported counts use verified rows only. Raw canonical relation and unsupported diagnostics have provisional_ prefixes. Evidence/gap statistics remain independent source-fact diagnostics. Canonical relation comparisons are not unique semantic truth metrics.',
            reward_cost_terms=False, protocol_bound='finite catalog size + one terminal decision',
            query_accounting='actual_queries counts actual policy-step requests; inherited recovery/prefill ledger entries and total trajectory ledger entries are separate. Preflight and recovery data-preparation reads are not policy requests.',
            sampling=dict(temperature=args.temperature, top_k=0, top_p=1.0, repetition_penalty=1.0),
            data_files={split: file_sha256(Path(args.data) / f'{split}.jsonl') for split in rows},
            data_manifest_sha256=(file_sha256(Path(args.data) / 'manifest.json')
                                  if (Path(args.data) / 'manifest.json').is_file() else None),
            implementation={str(path): file_sha256(path) for path in implementation},
            software={package: importlib.metadata.version(package)
                      for package in ('torch', 'transformers', 'peft', 'safetensors')},
            model=model_identity(args.model), preprocessing=preprocessing,
            limits=['Controlled withheld-context workflow pilot, not natural insufficient closure or detector P/R/F1.',
                    'Few independent heldout projects and absent families limit interpretation.',
                    'No test-set checkpoint selection or automatic larger experiment.'])
        if args.init_adapter:
            run['initial_adapter_files'] = directory_hashes(args.init_adapter)
        atomic_json(out / 'run.json', run)
        atomic_json(out / 'preprocessing.json', preprocessing)
        for phase, schedule in [('sft', sft_schedule), ('sft-control', control_schedule), ('rl', rl_schedule)]:
            for item in schedule:
                append_jsonl(out / 'training-views.jsonl', dict(phase=phase,
                    base_episode_id=item['base_episode_id'], view_seed=item['view_seed'],
                    exposure_index=item['exposure_index'], base_episode_visit=item['base_episode_visit'],
                    training_view=item['episode'], initial_state=item['initial_state'],
                    demonstrations=item['demonstrations'], preflight=item['preflight']))
        for split, items in encoded.items():
            for item in items:
                append_jsonl(out / 'episode-preflight.jsonl', dict(split=split,
                    episode_id=item['episode']['episode_id'], variant=item['episode']['variant'], **item['preflight']))
                for index, decision in enumerate(item['demonstrations']):
                    append_jsonl(out / 'sft-demonstrations.jsonl', dict(split=split,
                        episode_id=item['episode']['episode_id'], decision=index, **decision))
        if args.dry_run:
            status.update(status='completed', stage='dry_run', completed_at=time.time(), model_loaded=False)
            atomic_json(out / 'status.json', status)
            atomic_json(out / 'receipt-checksums.json', {path.name:file_sha256(path)
                        for path in sorted(out.iterdir()) if path.is_file()})
            print(json.dumps(status), flush=True)
            return 0
        import torch
        from transformers import AutoModelForCausalLM, set_seed
        from peft import LoraConfig, PeftModel, get_peft_model
        if not torch.cuda.is_available():
            raise RuntimeError('GPU training requires CUDA; use --dry-run for CPU validation')
        set_seed(args.seed)
        torch.backends.cuda.matmul.allow_tf32 = False
        torch.backends.cudnn.benchmark = False
        torch.use_deterministic_algorithms(True, warn_only=True)
        status.update(status='running', stage='model_loading')
        atomic_json(out / 'status.json', status)
        model = AutoModelForCausalLM.from_pretrained(args.model, local_files_only=True,
                    dtype=torch.bfloat16, attn_implementation='sdpa').to('cuda')
        model.config.use_cache = False
        if getattr(model.config, 'attention_dropout', 0.0) != 0.0:
            raise ValueError('Base attention dropout must be zero to match sampling/update distributions')
        if args.init_adapter:
            model = PeftModel.from_pretrained(model, args.init_adapter, is_trainable=True, adapter_name='default')
        else:
            model = get_peft_model(model, LoraConfig(r=args.rank, lora_alpha=args.lora_alpha, lora_dropout=0.0,
                target_modules=['q_proj', 'k_proj', 'v_proj', 'o_proj', 'gate_proj', 'up_proj', 'down_proj'],
                bias='none', task_type='CAUSAL_LM'))
        for layer in model.modules():
            if isinstance(layer, torch.nn.Dropout):
                layer.p = 0.0
        model.enable_input_require_grads()
        model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={'use_reentrant': False})
        run['parameters'] = dict(trainable=sum(p.numel() for p in model.parameters() if p.requires_grad),
                                 total=sum(p.numel() for p in model.parameters()))
        run['device'] = dict(name=torch.cuda.get_device_name(0), dtype='bfloat16', gradient_checkpointing=True)
        atomic_json(out / 'run.json', run)
        summaries = {}
        if not args.skip_base_eval:
            status['stage'] = 'base_eval'
            atomic_json(out / 'status.json', status)
            with model.disable_adapter():
                summaries['base'] = evaluate(model, tokenizer, encoded[args.eval_split], environment, args, out, 'base')
        def supervised_phase(schedule, stage, counter_prefix, seen, learning_rate):
            if not schedule:
                return
            optimizer = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad],
                                         lr=learning_rate, weight_decay=0.0)
            for step, item in enumerate(schedule):
                started = time.time()
                metrics = supervised_update(model, item['demonstrations'], optimizer, max_grad_norm=args.max_grad_norm)
                seen.append(item)
                status[counter_prefix + '_optimizer_steps'] += 1
                status['optimizer_steps'] += 1
                if counter_prefix == 'sft':
                    status['policy_lineage_optimizer_steps'] += 1
                status[counter_prefix + '_decisions'] += metrics['decisions']
                status['stage'] = stage
                write_exposures()
                progress = dict(stage=stage, step=step + 1, exposure=exposure_identity(item),
                    base_episode_id=item['base_episode_id'], view_seed=item['view_seed'],
                    view_id=item['episode'].get('view_id'), actual_optimizer_steps=status[counter_prefix + '_optimizer_steps'],
                    learning_rate=learning_rate, **metrics, elapsed_seconds=time.time() - started)
                append_jsonl(out / f'{stage}-progress.jsonl', progress)
                atomic_json(out / 'status.json', status)
                print(json.dumps(progress), flush=True)
            del optimizer

        supervised_phase(sft_schedule, 'sft', 'sft', sft_seen, args.sft_learning_rate)
        run['sft_adapter_files'] = save_adapter(model, tokenizer, out / 'adapter-sft')
        run['sft_baseline_description'] = (
            'Demonstrated multi-decision SFT checkpoint from this run' if args.sft_steps else
            'Supplied initial adapter; zero new SFT updates in this run; '
            'see the recorded initial-adapter lineage for prior training' if args.init_adapter else
            'Freshly initialized adapter; zero SFT updates in this run')
        status['stage'] = 'sft_eval'
        atomic_json(out / 'status.json', status)
        summaries['sft'] = evaluate(model, tokenizer, encoded[args.eval_split], environment, args, out, 'sft')
        if control_schedule:
            baseline = snapshot_adapter(model)
            cpu_rng = torch.random.get_rng_state()
            cuda_rng = torch.cuda.get_rng_state_all()
            supervised_phase(control_schedule, 'sft-control', 'sft_control', control_seen, args.learning_rate)
            run['sft_control_adapter_files'] = save_adapter(model, tokenizer, out / 'adapter-sft-control')
            status['stage'] = 'sft_control_eval'
            atomic_json(out / 'status.json', status)
            summaries['sft-control'] = evaluate(model, tokenizer, encoded[args.eval_split], environment, args, out, 'sft-control')
            run['sft_restored_exact_after_control'] = restore_adapter(model, baseline)
            torch.random.set_rng_state(cpu_rng)
            torch.cuda.set_rng_state_all(cuda_rng)
            run['sft_control']['learning_rate'] = args.learning_rate
            run['sft_control']['rng_restored_before_rl'] = True
            del baseline
        run['reference_adapter_files'] = save_adapter(model, tokenizer, out / 'adapter-reference')
        if control_schedule and run['reference_adapter_files'].get('adapter_model.safetensors') != run['sft_adapter_files'].get('adapter_model.safetensors'):
            raise ValueError('Restored SFT/reference adapter file bytes differ from the saved baseline')
        model.load_adapter(str(out / 'adapter-reference'), adapter_name='reference', is_trainable=False)
        model.set_adapter('default')
        parameters = [parameter for parameter in model.parameters() if parameter.requires_grad]
        optimizer = torch.optim.AdamW(parameters, lr=args.learning_rate, weight_decay=0.0)
        run['rl_entry_rng'] = rng_state_hashes()
        atomic_json(out / 'run.json', run)
        for group, item in enumerate(rl_schedule):
            started = time.time()
            status.update(stage='rl_rollout', active_group=group + 1)
            atomic_json(out / 'status.json', status)

            def reference_logprobs(prompt, action):
                model.eval()
                with torch.no_grad():
                    try:
                        model.set_adapter('reference', inference_mode=True)
                        return policy_logprobs(model, prompt, action, args.temperature).detach().cpu()
                    finally:
                        model.set_adapter('default')

            sampled = []
            for trajectory_index in range(args.group_size):
                trajectory = collect_trajectory(item['episode'], tokenizer, environment, args, root=args.root,
                    initial_state=item['initial_state'],
                    sample_fn=lambda prompt: sample_action(model, tokenizer, prompt, args,
                                                           sample=True, capture_logprobs=True),
                    reference_fn=reference_logprobs,
                    on_decision=lambda decision: append_jsonl(out / 'decision-ledger.jsonl', dict(
                        stage='rl_rollout', group=group + 1, trajectory=trajectory_index,
                        episode_id=item['episode']['episode_id'], variant=item['episode']['variant'],
                        base_episode_id=item['base_episode_id'], view_seed=item['view_seed'],
                        view_id=item['episode'].get('view_id'),
                        **serializable(decision))))
                sampled.append(trajectory)
                append_jsonl(out / 'rollout-trajectories.jsonl', trajectory_record(item['episode'], trajectory,
                    group=group + 1, trajectory=trajectory_index, base_episode_id=item['base_episode_id'],
                    view_seed=item['view_seed'], training_view=item['episode']))
            advantages, info = completion_advantages([trajectory['diagnostics'] for trajectory in sampled],
                                                     safety_gate=args.safe_terminal_advantages)
            for trajectory, raw, terminal in zip(sampled, info['raw_advantages'], advantages):
                policy_advantages = decision_policy_advantages(trajectory['decisions'],
                    raw_advantage=raw, terminal_advantage=terminal)
                for decision, policy_advantage in zip(trajectory['decisions'], policy_advantages):
                    decision['policy_advantage'] = policy_advantage
            info['unique_trajectories'] = len({json_hash([decision['action_ids'] for decision in trajectory['decisions']])
                                               for trajectory in sampled})
            status['trajectories'] += len(sampled)
            status['decisions'] += sum(trajectory['decision_count'] for trajectory in sampled)
            for field, count in query_accounting(sampled).items():
                status[field] += count
            status['rollout_groups'] += 1
            rl_seen.append(item)
            if info['skip_reason'] is None:
                status['stage'] = 'rl_update'
                atomic_json(out / 'status.json', status)
            update = optimize_trajectory_group(model, sampled, optimizer, parameters, args, info=info)
            losses, gradient_norm = update['losses'], update['gradient_norm']
            if update['optimizer_updated']:
                rl_updated.append(item)
                status['rl_optimizer_steps'] += 1
                status['optimizer_steps'] += 1
                status['policy_lineage_optimizer_steps'] += 1
            correction = apply_verified_terminal_correction(model, item, sampled, optimizer, args, info=info)
            if correction['optimizer_updated']:
                correction_seen.append(item)
                status['teacher_correction_optimizer_steps'] += 1
                status['teacher_correction_decisions'] += correction['metrics']['decisions']
                status['teacher_correction_action_tokens'] += correction['metrics']['action_tokens']
                status['optimizer_steps'] += 1
                status['policy_lineage_optimizer_steps'] += 1
                append_jsonl(out / 'teacher-corrections.jsonl', dict(group=group + 1,
                    supervision='conditional terminal SFT', is_rl=False, **serializable(correction['selection']),
                    teacher_validation=serializable(item['preflight']['demonstration_score']),
                    training_view_ref=dict(file='training-views.jsonl', phase='rl',
                        exposure_index=item['exposure_index'], view_id=item['episode'].get('view_id')),
                    learning_rate=optimizer.param_groups[0]['lr'], metrics=correction['metrics'],
                    teacher_correction_optimizer_steps=status['teacher_correction_optimizer_steps']))
            status['zero_variance_groups'] += int(info['zero_variance'])
            status['all_invalid_groups'] += int(info['skip_reason'] == 'all_invalid')
            status['unreviewed_reward_groups'] += int(info['skip_reason'] == 'unreviewed_reward')
            for record in adjudication_queue_records(item, sampled, group=group + 1):
                append_jsonl(out / 'adjudication-queue.jsonl', record)
            for index, (trajectory, advantage) in enumerate(zip(sampled, advantages)):
                append_jsonl(out / 'trajectories.jsonl', trajectory_record(item['episode'], trajectory,
                    group=group + 1, trajectory=index, advantage=advantage, safe_terminal_advantage=advantage,
                    raw_advantage=info['raw_advantages'][index],
                    unsafe_terminal_clamped=info['raw_advantages'][index] > advantage,
                    base_episode_id=item['base_episode_id'], view_seed=item['view_seed'], training_view=item['episode'],
                    optimizer_updated=update['optimizer_updated'], skip_reason=info['skip_reason'],
                    teacher_correction_optimizer_updated=correction['optimizer_updated']))
            progress = dict(group=group + 1, **info, exposure=exposure_identity(item), losses=losses,
                base_episode_id=item['base_episode_id'], view_seed=item['view_seed'],
                view_id=item['episode'].get('view_id'),
                strict_success_rate=sum(trajectory['diagnostics']['exact'] is True for trajectory in sampled) / len(sampled),
                correct_ready_rate=sum(trajectory['diagnostics'].get('correct_ready') is True for trajectory in sampled) / len(sampled),
                correct_unavailable_rate=sum(trajectory['diagnostics'].get('correct_unavailable') is True for trajectory in sampled) / len(sampled),
                unsafe_terminal_rate=sum(trajectory['diagnostics'].get('unsafe_terminal') is True for trajectory in sampled) / len(sampled),
                premature_ready_rate=sum(trajectory['diagnostics'].get('premature_ready') is True for trajectory in sampled) / len(sampled),
                weighted_group_loss=sum(loss['decision_weight'] * loss['loss'] for loss in losses) / len(sampled) if losses else None,
                rl_optimizer_steps=status['rl_optimizer_steps'], decisions=status['decisions'],
                teacher_correction_optimizer_updated=correction['optimizer_updated'],
                teacher_correction_metrics=correction['metrics'],
                teacher_correction_optimizer_steps=status['teacher_correction_optimizer_steps'],
                teacher_correction_decisions=status['teacher_correction_decisions'],
                teacher_correction_action_tokens=status['teacher_correction_action_tokens'],
                optimizer_steps=status['optimizer_steps'],
                policy_lineage_optimizer_steps=status['policy_lineage_optimizer_steps'],
                unreviewed_reward_groups=status['unreviewed_reward_groups'],
                actual_queries=status['actual_queries'], gradient_norm=gradient_norm, elapsed_seconds=time.time() - started)
            progress.update(inherited_context_query_entries=status['inherited_context_query_entries'],
                            trajectory_query_entries=status['trajectory_query_entries'])
            if 'verified_reward_count' in info:
                progress.update(aggregate_completion_metrics(sampled, [item['episode']] * len(sampled)))
                progress['strict_success_rate'] = progress['exact_rate']
            write_exposures()
            append_jsonl(out / 'rl-progress.jsonl', progress)
            if args.save_every and (group + 1) % args.save_every == 0:
                checkpoint = out / f'checkpoint-rl-{group + 1:06d}'
                hashes = save_adapter(model, tokenizer, checkpoint)
                atomic_json(checkpoint / 'checkpoint-receipt.json', dict(group=group + 1,
                    rl_optimizer_steps=status['rl_optimizer_steps'],
                    teacher_correction_optimizer_steps=status['teacher_correction_optimizer_steps'],
                    teacher_correction_decisions=status['teacher_correction_decisions'],
                    teacher_correction_action_tokens=status['teacher_correction_action_tokens'],
                    optimizer_steps=status['optimizer_steps'],
                    policy_lineage_optimizer_steps=status['policy_lineage_optimizer_steps'],
                    adapter_files=hashes, resumable_optimizer_state=False))
            atomic_json(out / 'status.json', status)
            print(json.dumps(progress), flush=True)
        run['rl_adapter_files'] = save_adapter(model, tokenizer, out / 'adapter-rl')
        run['rl_adapter_weights_changed'] = (run['rl_adapter_files'].get('adapter_model.safetensors') !=
                                             run['reference_adapter_files'].get('adapter_model.safetensors'))
        status['stage'] = 'rl_eval'
        atomic_json(out / 'status.json', status)
        summaries['rl'] = evaluate(model, tokenizer, encoded[args.eval_split], environment, args, out, 'rl')
        atomic_json(out / 'evaluation-summary.json', summaries)
        run['max_cuda_memory_allocated_bytes'] = torch.cuda.max_memory_allocated()
        atomic_json(out / 'run.json', run)
        status.update(status='completed', stage='training', completed_at=time.time(),
                      elapsed_seconds=time.time() - status['started_at'],
                      policy_lineage_optimizer_steps=(status['sft_optimizer_steps'] + status['rl_optimizer_steps']
                                                       + status['teacher_correction_optimizer_steps']),
                      teacher_correction_updates_occurred=status['teacher_correction_optimizer_steps'] > 0,
                      rl_updates_occurred=status['rl_optimizer_steps'] > 0)
        atomic_json(out / 'status.json', status)
        atomic_json(out / 'receipt-checksums.json', {path.name:file_sha256(path)
                    for path in sorted(out.iterdir()) if path.is_file()})
        print(json.dumps(status), flush=True)
        return 0
    except BaseException as error:
        status.update(status='failed', failed_at=time.time(), error=f'{type(error).__name__}: {error}')
        atomic_json(out / 'status.json', status)
        raise


if __name__ == '__main__':
    raise SystemExit(main())
