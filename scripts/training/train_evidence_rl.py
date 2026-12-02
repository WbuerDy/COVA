#!/usr/bin/env python3
"""Train/evaluate a fresh evidence-plan LoRA with authentic on-policy GRPO.

Each trajectory is one sampled structured plan, not a multi-step environment.
SFT warmup is separately counted and saved, and is never reported as RL.
"""
from __future__ import annotations

import argparse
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
from contract_evidence.common.paths import PROJECT_ROOT, package_sources
from contract_evidence.learning.evidence_rl_training import (
    action_logprobs, aggregate_action_metrics, encode_episode, rollout_group_advantages, grpo_loss,
    exposure_counts, exposure_identity, pack_trajectory, read_episodes, training_schedule, validated_reward,
)
from contract_evidence.learning.small_model_training import atomic_json, directory_hashes, file_sha256


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--data', required=True, help='Directory containing train.jsonl and heldout JSONL')
    p.add_argument('--output', required=True, help='New empty run directory; existing artifacts are never overwritten')
    p.add_argument('--model', default='.models/Qwen2.5-Coder-3B-Instruct')
    p.add_argument('--reward-module', default='contract_evidence.learning.evidence_rl')
    p.add_argument('--eval-split', choices=['validation', 'test'], default='validation')
    p.add_argument('--init-adapter', help='Optional explicit starting adapter, copied into this new run')
    p.add_argument('--dry-run', action='store_true', help='CPU tokenizer and reward checks only; no model loading')
    p.add_argument('--sft-steps', type=int, default=0)
    p.add_argument('--rl-steps', type=int, default=4, help='Number of sampled groups; zero-variance groups skip optimizer updates')
    p.add_argument('--group-size', type=int, default=4)
    p.add_argument('--eval-episodes', type=int, default=4)
    p.add_argument('--train-episodes', type=int, default=0, help='Optional train subset size; 0 uses all eligible rows')
    p.add_argument('--max-length', type=int, default=4096)
    p.add_argument('--max-new-tokens', type=int, default=384)
    p.add_argument('--temperature', type=float, default=0.8)
    p.add_argument('--learning-rate', type=float, default=2e-5)
    p.add_argument('--sft-learning-rate', type=float, default=1e-4)
    p.add_argument('--clip-epsilon', type=float, default=0.2)
    p.add_argument('--kl-beta', type=float, default=0.02)
    p.add_argument('--max-grad-norm', type=float, default=1.0)
    p.add_argument('--rank', type=int, default=8)
    p.add_argument('--lora-alpha', type=int, default=16)
    p.add_argument('--seed', type=int, default=42)
    p.add_argument('--skip-base-eval', action='store_true')
    p.add_argument('--save-every', type=int, default=4, help='Save an adapter checkpoint every N rollout groups; 0 disables')
    p.add_argument('--balanced-exposure', action=argparse.BooleanOptionalAction, default=True,
                   help='Rotate family/assessment cells, then projects and cases, independently of rewards')
    return p


def validate_args(args):
    if args.group_size < 2:
        raise ValueError('group-size must be at least 2')
    if not 2 <= args.max_length <= 4096 or not 0 < args.max_new_tokens < args.max_length:
        raise ValueError('max-length must be <=4096 and greater than max-new-tokens')
    if min(args.sft_steps, args.rl_steps, args.train_episodes, args.save_every) < 0 or args.eval_episodes < 1:
        raise ValueError('Step counts must be nonnegative and eval-episodes positive')
    if not math.isfinite(args.temperature) or args.temperature <= 0:
        raise ValueError('Sampling temperature must be positive and finite')
    if not 0 < args.clip_epsilon < 1 or not math.isfinite(args.kl_beta) or args.kl_beta < 0:
        raise ValueError('Invalid clip-epsilon or kl-beta')
    for key in ('learning_rate', 'sft_learning_rate', 'max_grad_norm', 'rank', 'lora_alpha'):
        value = getattr(args, key)
        if not math.isfinite(value) or value <= 0:
            raise ValueError(f'{key} must be positive and finite')


def append_jsonl(path, value):
    with Path(path).open('a', encoding='utf-8') as stream:
        stream.write(json.dumps(value, ensure_ascii=False, allow_nan=False) + '\n')
        stream.flush()


def json_hash(value):
    import hashlib
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                    separators=(',', ':')).encode()).hexdigest()


def model_identity(path):
    """Bind the local immutable model bytes; never contact the model hub."""
    root = Path(path)
    names = sorted(item for item in root.iterdir()
                   if item.is_file() and (item.suffix in ('.json', '.safetensors') or item.name in ('merges.txt', 'vocab.json')))
    if not any(item.suffix == '.safetensors' for item in names):
        raise ValueError('Local base model has no safetensors weights')
    return dict(path=str(root.resolve()), files={item.name: file_sha256(item) for item in names})


def save_adapter(model, tokenizer, path):
    model.set_adapter('default')
    model.save_pretrained(str(path), selected_adapters=['default'], safe_serialization=True)
    tokenizer.save_pretrained(path)
    return directory_hashes(path)


def sample_action(model, tokenizer, prompt_ids, args, *, sample, capture_logprobs=False):
    import torch
    from transformers import GenerationConfig
    model.eval()
    device = next(model.parameters()).device
    inputs = torch.tensor([prompt_ids], dtype=torch.long, device=device)
    config = GenerationConfig(max_new_tokens=args.max_new_tokens, do_sample=sample,
                              eos_token_id=tokenizer.eos_token_id,
                              pad_token_id=tokenizer.pad_token_id,
                              use_cache=True, repetition_penalty=1.0,
                              return_dict_in_generate=capture_logprobs, output_scores=capture_logprobs)
    if sample:
        config.temperature = args.temperature
        config.top_k = 0
        config.top_p = 1.0
    with torch.no_grad():
        output = model.generate(input_ids=inputs, attention_mask=torch.ones_like(inputs),
                                generation_config=config)
    sequence = output.sequences if capture_logprobs else output
    action_ids = sequence[0, len(prompt_ids):].tolist()
    pack_trajectory(prompt_ids, action_ids, args.max_length)
    action_text = tokenizer.decode(action_ids, skip_special_tokens=True)
    if capture_logprobs:
        # These are the actual processed logits used to sample each token. Using
        # a later full-sequence forward can differ numerically from cached BF16
        # decoding, so it must not stand in for the behavior-policy likelihood.
        if len(output.scores) != len(action_ids):
            raise ValueError('Generated tokens and behavior-policy score count differ')
        logprobs = torch.stack([torch.log_softmax(scores[0].float(), dim=-1)[token].detach().cpu()
                               for scores, token in zip(output.scores, action_ids)])
        return action_ids, action_text, logprobs
    return action_ids, action_text


def policy_logprobs(model, prompt_ids, action_ids, temperature):
    import torch
    device = next(model.parameters()).device
    inputs = torch.tensor([prompt_ids + action_ids], dtype=torch.long, device=device)
    logits = model(input_ids=inputs, attention_mask=torch.ones_like(inputs), use_cache=False,
                   logits_to_keep=len(action_ids) + 1).logits
    return action_logprobs(logits, action_ids, temperature)


def evaluate(model, tokenizer, encoded, reward_module, args, out, stage):
    records = []
    start = time.time()
    for item in encoded:
        action_ids, action_text = sample_action(model, tokenizer, item['prompt_ids'], args, sample=False)
        reward = reward_module.score_action(item['episode'], action_text)
        record = dict(stage=stage, episode_id=item['episode']['episode_id'],
                      prompt_sha256=json_hash(item['prompt_ids']), action=action_text,
                      action_token_ids=action_ids, reward=validated_reward(reward), diagnostics=reward,
                      hit_token_limit=len(action_ids) == args.max_new_tokens,
                      eos_terminated=bool(action_ids and action_ids[-1] == tokenizer.eos_token_id))
        append_jsonl(out / f'eval-{stage}.jsonl', record)
        records.append(record)
    summary = dict(episodes=len(records), mean_reward=sum(row['reward'] for row in records) / len(records),
                   truncated=sum(row['hit_token_limit'] for row in records),
                   mean_action_tokens=sum(len(row['action_token_ids']) for row in records) / len(records),
                   episode_ids=[row['episode_id'] for row in records], elapsed_seconds=time.time() - start,
                   **aggregate_action_metrics([row['diagnostics'] for row in records]))
    atomic_json(out / f'eval-{stage}-summary.json', summary)
    return summary


def main(argv=None):
    args = parser().parse_args(argv)
    validate_args(args)
    out = Path(args.output)
    if out.exists() and any(out.iterdir()):
        raise ValueError('Use a new empty output directory; this command never overwrites a previous run')
    out.mkdir(parents=True, exist_ok=True)
    status = dict(status='preparing', stage='validation', started_at=time.time(),
                  sft_optimizer_steps=0, rl_optimizer_steps=0, optimizer_steps=0,
                  rollout_groups=0, trajectories=0, zero_variance_groups=0, all_invalid_groups=0)
    atomic_json(out / 'status.json', status)
    try:
        reward_module = importlib.import_module(args.reward_module)
        rows = read_episodes(args.data, args.eval_split)
        from transformers import AutoTokenizer
        tokenizer = AutoTokenizer.from_pretrained(args.model, local_files_only=True)
        if tokenizer.pad_token_id is None:
            tokenizer.pad_token_id = tokenizer.eos_token_id
        randomizer = random.Random(args.seed)
        encoded, preprocessing = {}, {}
        for split, split_rows in rows.items():
            accepted, rejected = [], []
            for row in split_rows:
                try:
                    accepted.append(encode_episode(row, tokenizer, reward_module,
                                    max_length=args.max_length, max_new_tokens=args.max_new_tokens))
                except ValueError as error:
                    if not str(error).startswith('overlength'):
                        raise
                    rejected.append(dict(episode_id=row['episode_id'], reason=str(error)))
            randomizer.shuffle(accepted)
            limit = args.train_episodes if split == 'train' else args.eval_episodes
            encoded[split] = accepted[:limit] if limit else accepted
            if not encoded[split]:
                raise ValueError(f'No length-eligible {split} episodes')
            if split == 'train' and args.sft_steps and any(item['target_ids'] is None for item in encoded[split]):
                raise ValueError('SFT requires target_action for every selected train episode')
            preprocessing[split] = dict(input_rows=len(split_rows), length_eligible=len(accepted),
                                        selected=len(encoded[split]), rejected=rejected,
                                        max_prompt_tokens=max(len(item['prompt_ids']) for item in encoded[split]))
        paths = [*package_sources(), *script_sources(), Path(__file__), PROJECT_ROOT / 'contract_evidence/learning/evidence_rl_training.py',
                 Path(reward_module.__file__)]
        sft_schedule = training_schedule(encoded['train'], steps=args.sft_steps, seed=args.seed,
                                          balanced=args.balanced_exposure)
        rl_schedule = training_schedule(encoded['train'], steps=args.rl_steps, seed=args.seed + 1,
                                         balanced=args.balanced_exposure)
        exposures = dict(dataset=exposure_counts(encoded['train']),
                         planned_sft=exposure_counts(sft_schedule), planned_rl_groups=exposure_counts(rl_schedule))
        sft_seen, rl_seen, rl_updated = [], [], []
        def write_exposures():
            atomic_json(out / 'exposure.json', dict(exposures, actual_sft=exposure_counts(sft_seen),
                        actual_rl_groups=exposure_counts(rl_seen), actual_rl_optimizer_updates=exposure_counts(rl_updated)))
        write_exposures()
        run = dict(config=vars(args), algorithm='single-step sampled on-policy token-mean clipped GRPO + reference KL',
                   sft_is_rl=False, environment_steps_per_trajectory=1,
                   sampling=dict(temperature=args.temperature, top_k=0, top_p=1.0, repetition_penalty=1.0),
                   reference='frozen adapter cloned immediately before RL',
                   normalization='population std within same-prompt group; skip zero-variance groups',
                   exposure_policy='family/assessment cell then project/case rotation' if args.balanced_exposure else 'input order cycle',
                   loss_mask='sampled action tokens including generated EOS; no prompt/padding targets',
                   data_files={split: file_sha256(Path(args.data) / f'{split}.jsonl') for split in rows},
                   implementation={str(path): file_sha256(path) for path in paths},
                   software={package: importlib.metadata.version(package)
                             for package in ('torch', 'transformers', 'peft', 'safetensors')},
                   preprocessing=preprocessing, model=model_identity(args.model),
                   limits=['Pilot evidence reward is not detector accuracy or generalization evidence.',
                           'Each sampled action is one evidence plan; no multi-step environment is claimed.'])
        if args.init_adapter:
            run['initial_adapter_files'] = directory_hashes(args.init_adapter)
        atomic_json(out / 'run.json', run)
        atomic_json(out / 'preprocessing.json', preprocessing)
        for split, items in encoded.items():
            for item in items:
                target_score = reward_module.score_action(item['episode'], item['target_text']) if item['target_ids'] else None
                if target_score is not None:
                    validated_reward(target_score)
                    if target_score.get('schema_valid') is not True:
                        raise ValueError(f'Invalid supervised target action for {item["episode"]["episode_id"]}')
                append_jsonl(out / 'prompt-manifest.jsonl', dict(split=split, episode_id=item['episode']['episode_id'],
                             messages=item['messages'], prompt_token_ids=item['prompt_ids'],
                             prompt_sha256=json_hash(item['prompt_ids']), target_reward=target_score))
        if args.dry_run:
            status.update(status='completed', stage='dry_run', completed_at=time.time(), model_loaded=False)
            atomic_json(out / 'status.json', status)
            receipt_files = [path for path in out.iterdir() if path.is_file()]
            atomic_json(out / 'receipt-checksums.json', {path.name: file_sha256(path) for path in sorted(receipt_files)})
            print(json.dumps(status))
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
            raise ValueError('Base attention dropout must be zero to match rollout/update distributions')
        if args.init_adapter:
            model = PeftModel.from_pretrained(model, args.init_adapter, is_trainable=True, adapter_name='default')
        else:
            model = get_peft_model(model, LoraConfig(r=args.rank, lora_alpha=args.lora_alpha,
                    lora_dropout=0.0, target_modules=['q_proj', 'k_proj', 'v_proj', 'o_proj',
                                                   'gate_proj', 'up_proj', 'down_proj'],
                    bias='none', task_type='CAUSAL_LM'))
        # Matching rollout/update distributions requires no train-mode dropout.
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
                summaries['base'] = evaluate(model, tokenizer, encoded[args.eval_split], reward_module, args, out, 'base')
        if args.sft_steps:
            optimizer = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad],
                                         lr=args.sft_learning_rate, weight_decay=0.0)
            for step, item in enumerate(sft_schedule):
                step_start = time.time()
                model.train()
                optimizer.zero_grad(set_to_none=True)
                logprobs = policy_logprobs(model, item['prompt_ids'], item['target_ids'], 1.0)
                loss = -logprobs.mean()
                if not torch.isfinite(loss).item():
                    raise ValueError('Nonfinite SFT loss')
                loss.backward()
                norm = torch.nn.utils.clip_grad_norm_([p for p in model.parameters() if p.requires_grad],
                                                       args.max_grad_norm, error_if_nonfinite=True)
                optimizer.step()
                sft_seen.append(item)
                write_exposures()
                status.update(stage='sft', sft_optimizer_steps=step + 1, optimizer_steps=step + 1)
                append_jsonl(out / 'sft-progress.jsonl', dict(step=step + 1, episode_id=item['episode']['episode_id'],
                             loss=float(loss.detach()), grad_norm=float(norm),
                             exposure=exposure_identity(item), elapsed_seconds=time.time() - step_start,
                             prompt_tokens=len(item['prompt_ids']), action_tokens=len(item['target_ids'])))
                atomic_json(out / 'status.json', status)
            del optimizer
        run['sft_adapter_files'] = save_adapter(model, tokenizer, out / 'adapter-sft')
        run['sft_baseline_description'] = ('SFT warmup checkpoint' if args.sft_steps else
                                          'Initial adapter; zero SFT steps, not an SFT-trained baseline')
        status['stage'] = 'sft_baseline_eval'
        atomic_json(out / 'status.json', status)
        summaries['sft'] = evaluate(model, tokenizer, encoded[args.eval_split], reward_module, args, out, 'sft')
        run['reference_adapter_files'] = save_adapter(model, tokenizer, out / 'adapter-reference')
        model.load_adapter(str(out / 'adapter-reference'), adapter_name='reference', is_trainable=False)
        model.set_adapter('default')
        parameters = [parameter for parameter in model.parameters() if parameter.requires_grad]
        optimizer = torch.optim.AdamW(parameters, lr=args.learning_rate, weight_decay=0.0)
        atomic_json(out / 'run.json', run)
        for group, item in enumerate(rl_schedule):
            sampled = []
            group_start = time.time()
            status.update(stage='rl_rollout', active_group=group + 1)
            atomic_json(out / 'status.json', status)
            for trajectory in range(args.group_size):
                action_ids, action_text, old = sample_action(model, tokenizer, item['prompt_ids'], args,
                                                             sample=True, capture_logprobs=True)
                score = reward_module.score_action(item['episode'], action_text)
                reward = validated_reward(score)
                model.eval()
                with torch.no_grad():
                    try:
                        model.set_adapter('reference', inference_mode=True)
                        reference = policy_logprobs(model, item['prompt_ids'], action_ids, args.temperature).detach().cpu()
                    finally:
                        model.set_adapter('default')
                sampled.append(dict(action_ids=action_ids, action_text=action_text, reward=reward,
                                    diagnostics=score, old_logprobs=old, reference_logprobs=reference))
            advantages, group_info = rollout_group_advantages([trajectory['diagnostics'] for trajectory in sampled])
            group_info['unique_actions'] = len({trajectory['action_text'] for trajectory in sampled})
            status['trajectories'] += len(sampled)
            status['rollout_groups'] += 1
            rl_seen.append(item)
            gradient_norm = None
            losses = []
            optimizer.zero_grad(set_to_none=True)
            if group_info['skip_reason'] is None:
                model.train()
                status['stage'] = 'rl_update'
                atomic_json(out / 'status.json', status)
                for trajectory, advantage in zip(sampled, advantages):
                    current = policy_logprobs(model, item['prompt_ids'], trajectory['action_ids'], args.temperature)
                    loss, metrics = grpo_loss(current, trajectory['old_logprobs'].to(current.device),
                                              trajectory['reference_logprobs'].to(current.device),
                                              advantage=advantage, clip_epsilon=args.clip_epsilon, kl_beta=args.kl_beta)
                    (loss / len(sampled)).backward()
                    losses.append(metrics)
                gradient_norm = float(torch.nn.utils.clip_grad_norm_(parameters, args.max_grad_norm,
                                                                     error_if_nonfinite=True))
                optimizer.step()
                rl_updated.append(item)
                status['rl_optimizer_steps'] += 1
                status['optimizer_steps'] += 1
            if group_info['zero_variance']:
                status['zero_variance_groups'] += 1
            if group_info['skip_reason'] == 'all_invalid':
                status['all_invalid_groups'] += 1
            for index, (trajectory, advantage) in enumerate(zip(sampled, advantages)):
                packed = pack_trajectory(item['prompt_ids'], trajectory['action_ids'], args.max_length)
                append_jsonl(out / 'trajectories.jsonl', dict(group=group + 1, trajectory=index,
                             episode_id=item['episode']['episode_id'], prompt_token_ids=item['prompt_ids'],
                             prompt_sha256=json_hash(item['prompt_ids']), action_token_ids=trajectory['action_ids'],
                             action=trajectory['action_text'], reward=trajectory['reward'],
                             diagnostics=trajectory['diagnostics'], advantage=advantage,
                             old_logprobs=trajectory['old_logprobs'].tolist(),
                             reference_logprobs=trajectory['reference_logprobs'].tolist(),
                             shifted_action_mask=packed['shifted_action_mask'],
                             prompt_tokens=packed['prompt_tokens'], action_tokens=packed['action_tokens'],
                             eos_terminated=trajectory['action_ids'][-1] == tokenizer.eos_token_id,
                             hit_token_limit=len(trajectory['action_ids']) == args.max_new_tokens,
                             optimizer_updated=group_info['skip_reason'] is None,
                             skip_reason=group_info['skip_reason']))
            progress = dict(group=group + 1, **group_info, rl_optimizer_steps=status['rl_optimizer_steps'],
                            trajectories=status['trajectories'], gradient_norm=gradient_norm, losses=losses,
                            exposure=exposure_identity(item),
                            elapsed_seconds=time.time() - group_start)
            write_exposures()
            append_jsonl(out / 'rl-progress.jsonl', progress)
            if args.save_every and (group + 1) % args.save_every == 0:
                checkpoint = out / f'checkpoint-rl-{group + 1:06d}'
                hashes = save_adapter(model, tokenizer, checkpoint)
                atomic_json(checkpoint / 'checkpoint-receipt.json', dict(
                    group=group + 1, rl_optimizer_steps=status['rl_optimizer_steps'],
                    adapter_files=hashes, resumable_optimizer_state=False))
            atomic_json(out / 'status.json', status)
            print(json.dumps(progress), flush=True)
        run['rl_adapter_files'] = save_adapter(model, tokenizer, out / 'adapter-rl')
        run['rl_adapter_weights_changed'] = (run['rl_adapter_files'].get('adapter_model.safetensors') !=
                                             run['reference_adapter_files'].get('adapter_model.safetensors'))
        status['stage'] = 'rl_eval'
        atomic_json(out / 'status.json', status)
        summaries['rl'] = evaluate(model, tokenizer, encoded[args.eval_split], reward_module, args, out, 'rl')
        atomic_json(out / 'evaluation-summary.json', summaries)
        run['max_cuda_memory_allocated_bytes'] = torch.cuda.max_memory_allocated()
        atomic_json(out / 'run.json', run)
        status.update(status='completed', stage='training', completed_at=time.time(),
                      elapsed_seconds=time.time() - status['started_at'],
                      rl_updates_occurred=status['rl_optimizer_steps'] > 0)
        atomic_json(out / 'status.json', status)
        receipt_files = [path for path in out.iterdir() if path.is_file()]
        atomic_json(out / 'receipt-checksums.json', {path.name: file_sha256(path) for path in sorted(receipt_files)})
        print(json.dumps(status), flush=True)
        return 0
    except BaseException as error:
        status.update(status='failed', failed_at=time.time(), error=f'{type(error).__name__}: {error}')
        atomic_json(out / 'status.json', status)
        raise


if __name__ == '__main__':
    raise SystemExit(main())
