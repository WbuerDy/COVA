"""Auditable single-step, sampled on-policy evidence-plan optimization.

This module keeps pure validation separate from optional PyTorch operations.
The policy receives build_messages(episode), never the episode's target action.
"""
from __future__ import annotations

import json
import math
import random
from collections import Counter, defaultdict
from pathlib import Path
from statistics import fmean


def validated_reward(result):
    value = result.get('reward') if isinstance(result, dict) else result
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f'Reward must be finite and numeric, received {value!r}')
    return float(value)


def group_relative_advantages(rewards, epsilon=1e-8):
    if len(rewards) < 2:
        raise ValueError('Group-relative rewards require at least two sampled actions')
    rewards = [validated_reward(value) for value in rewards]
    mean = fmean(rewards)
    std = math.sqrt(fmean((value - mean) ** 2 for value in rewards))
    zero_variance = std <= epsilon
    advantages = [0.0] * len(rewards) if zero_variance else [(value - mean) / std for value in rewards]
    return advantages, dict(mean_reward=mean, reward_std=std, zero_variance=zero_variance)


def rollout_group_advantages(scores):
    """Never turn differing malformed-output penalties into a successful update."""
    advantages, info = group_relative_advantages([validated_reward(score) for score in scores])
    valid = [score.get('schema_valid') for score in scores]
    if any(not isinstance(value, bool) for value in valid):
        raise ValueError('Reward diagnostics must include boolean schema_valid')
    info['valid_actions'] = sum(valid)
    info['invalid_actions'] = len(valid) - sum(valid)
    info['skip_reason'] = 'all_invalid' if not any(valid) else ('zero_variance' if info['zero_variance'] else None)
    if info['skip_reason']:
        advantages = [0.0] * len(scores)
    return advantages, info


def aggregate_action_metrics(scores):
    """All rows, including invalid generations, remain in metric denominators."""
    if not scores:
        raise ValueError('Cannot aggregate an empty evaluation')
    metrics = {}
    rates = {'schema_valid': 'schema_valid_rate', 'assessment_correct': 'assessment_accuracy',
             'exact': 'exact_rate'}
    means = [f'{part}_{measure}' for part in ('evidence', 'relation', 'gap')
             for measure in ('precision', 'recall', 'f1')]
    for source, destination in rates.items():
        if any(source in score for score in scores):
            metrics[destination] = sum(score.get(source) is True for score in scores) / len(scores)
    for field in means:
        if any(field in score for score in scores):
            metrics[field] = fmean(validated_reward(score.get(field, 0.0)) for score in scores)
    for field in ('unsupported_references', 'required_omissions'):
        if any(field in score for score in scores):
            metrics[field + '_total'] = sum(score.get(field, 0) for score in scores)
    return metrics


def exposure_identity(item):
    row = item['episode']
    target = row.get('target_action', {})
    if isinstance(target, str):
        target = json.loads(target)
    return dict(family=row.get('family', 'unassigned'), assessment=target.get('assessment', 'unassigned'),
                project=row.get('provenance', {}).get('project_id', row.get('project_id', row.get('split_group', 'unassigned'))),
                case=row.get('case_id', row['episode_id']))


def exposure_counts(items):
    identities = [exposure_identity(item) for item in items]
    result = {key: dict(sorted(Counter(identity[key] for identity in identities).items()))
              for key in ('family', 'assessment', 'project', 'case')}
    result['family_assessment'] = dict(sorted(Counter(
        identity['family'] + '/' + identity['assessment'] for identity in identities).items()))
    result['exposures'] = len(items)
    result['unique_episodes'] = len({item['episode']['episode_id'] for item in items})
    return result


def training_schedule(items, *, steps, seed, balanced=True):
    """Deterministic cell/project/case rotation, independent of reward outcomes.

    Repeated exposures do not create new dataset rows. Missing cells are never
    fabricated; the schedule balances only cells actually present in train.
    """
    if not items or steps < 0:
        raise ValueError('Training schedule needs episodes and a nonnegative step count')
    if not balanced:
        return [items[index % len(items)] for index in range(steps)]
    cells = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
    for item in items:
        identity = exposure_identity(item)
        if identity['family'] == 'unassigned' or identity['assessment'] not in ('supported', 'refuted', 'insufficient'):
            raise ValueError('Balanced exposure requires family and target_action.assessment labels')
        cells[(identity['family'], identity['assessment'])][identity['project']][identity['case']].append(item)
    rng = random.Random(seed)
    states = ('supported', 'refuted', 'insufficient')
    families = sorted({family for family, _ in cells})
    ordered_cells = [(family, state) for state in states for family in families if (family, state) in cells]
    projects, cases = {}, {}
    for cell in ordered_cells:
        projects[cell] = sorted(cells[cell])
        rng.shuffle(projects[cell])
        for project in projects[cell]:
            cases[cell, project] = sorted(cells[cell][project])
            rng.shuffle(cases[cell, project])
            for case in cases[cell, project]:
                cells[cell][project][case].sort(key=lambda item: item['episode']['episode_id'])
                rng.shuffle(cells[cell][project][case])
    cell_visits, project_visits, case_visits = Counter(), Counter(), Counter()
    schedule = []
    for step in range(steps):
        cell = ordered_cells[step % len(ordered_cells)]
        project = projects[cell][cell_visits[cell] % len(projects[cell])]
        case = cases[cell, project][project_visits[cell, project] % len(cases[cell, project])]
        choices = cells[cell][project][case]
        schedule.append(choices[case_visits[cell, project, case] % len(choices)])
        cell_visits[cell] += 1
        project_visits[cell, project] += 1
        case_visits[cell, project, case] += 1
    return schedule


def pack_trajectory(prompt_ids, action_ids, max_length=4096):
    if not prompt_ids or not action_ids:
        raise ValueError('A trajectory needs both prompt and sampled action tokens')
    if len(prompt_ids) + len(action_ids) > max_length:
        raise ValueError('overlength trajectory; prompt or sampled actions may not be silently truncated')
    return dict(input_ids=list(prompt_ids) + list(action_ids),
                labels=[-100] * len(prompt_ids) + list(action_ids),
                shifted_action_mask=[0] * (len(prompt_ids) - 1) + [1] * len(action_ids),
                prompt_tokens=len(prompt_ids), action_tokens=len(action_ids))


def action_logprobs(logits, action_ids, temperature=1.0):
    """Causal targets: action token 0 is predicted at the last prompt position.

    logits may contain the whole sequence or only its final len(action)+1
    positions. The final logit predicts an unobserved token and is excluded.
    """
    import torch
    if temperature <= 0 or not action_ids:
        raise ValueError('Positive temperature and nonempty action tokens required')
    if logits.ndim != 3 or logits.shape[0] != 1 or logits.shape[1] < len(action_ids) + 1:
        raise ValueError('Expected one causal sequence with action_tokens + 1 logits')
    selected = logits[0, -(len(action_ids) + 1):-1, :].float() / temperature
    targets = torch.tensor(action_ids, device=selected.device, dtype=torch.long)
    return torch.log_softmax(selected, dim=-1).gather(-1, targets[:, None]).squeeze(-1)


def grpo_loss(current_logprobs, old_logprobs, reference_logprobs, *, advantage,
              clip_epsilon=0.2, kl_beta=0.02):
    """Token-mean clipped group-relative surrogate plus sampled k3 KL.

    A single optimizer update follows a complete group of on-policy samples.
    Every likelihood uses the same untruncated temperature-scaled distribution.
    """
    import torch
    if not 0 < clip_epsilon < 1 or kl_beta < 0 or not math.isfinite(advantage):
        raise ValueError('Invalid clipping, KL coefficient, or advantage')
    old = old_logprobs.detach()
    reference = reference_logprobs.detach()
    if current_logprobs.shape != old.shape or old.shape != reference.shape or current_logprobs.numel() == 0:
        raise ValueError('Action log probability shapes must be equal and nonempty')
    if not all(torch.isfinite(values).all().item() for values in (current_logprobs, old, reference)):
        raise ValueError('Nonfinite action log probability')
    ratio = torch.exp(current_logprobs - old)
    surrogate = torch.minimum(ratio * advantage,
                              ratio.clamp(1 - clip_epsilon, 1 + clip_epsilon) * advantage)
    log_ratio = reference - current_logprobs
    # A numerical guard is recorded; normal LoRA pilot ratios are much smaller.
    bounded_log_ratio = log_ratio.clamp(-20, 20)
    kl = torch.exp(bounded_log_ratio) - bounded_log_ratio - 1
    loss = (-surrogate + kl_beta * kl).mean()
    if not torch.isfinite(loss).item():
        raise ValueError('Nonfinite GRPO loss')
    return loss, dict(loss=float(loss.detach()), policy_loss=float(-surrogate.detach().mean()),
                      kl=float(kl.detach().mean()), ratio_mean=float(ratio.detach().mean()),
                      clip_fraction=float(((ratio.detach() - 1).abs() > clip_epsilon).float().mean()),
                      kl_guard_fraction=float((log_ratio.detach().abs() > 20).float().mean()))


def read_episodes(data, eval_split='validation'):
    """Read explicit train/heldout files; projects may never cross these splits."""
    root = Path(data)
    rows = {}
    seen = set()
    group_splits = {}
    provenance_splits = {'project_id': {}, 'source_sha256': {}}
    for split in ('train', eval_split):
        path = root / f'{split}.jsonl'
        rows[split] = []
        for line in path.read_text(encoding='utf-8').splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            identity = row.get('episode_id', row.get('id'))
            if not isinstance(identity, str) or not identity or identity in seen:
                raise ValueError('Episodes require unique nonempty episode_id values across splits')
            if row.get('split', split) != split:
                raise ValueError(f'Episode {identity} belongs to a different split')
            group = row.get('split_group')
            if not isinstance(group, str) or not group.strip():
                raise ValueError(f'Episode {identity} requires nonempty split_group')
            if group in group_splits and group_splits[group] != split:
                raise ValueError(f'split_group {group!r} occurs in both {group_splits[group]} and {split}')
            group_splits[group] = split
            for field, owners in provenance_splits.items():
                value = row.get('provenance', {}).get(field, row.get(field))
                if value is not None:
                    if not isinstance(value, str) or not value.strip():
                        raise ValueError(f'Episode {identity} has invalid {field}')
                    if value in owners and owners[value] != split:
                        raise ValueError(f'{field} {value!r} occurs in both {owners[value]} and {split}')
                    owners[value] = split
            seen.add(identity)
            row = dict(row, episode_id=identity)
            rows[split].append(row)
        if not rows[split]:
            raise ValueError(f'No {split} episodes')
    return rows


def encode_episode(episode, tokenizer, reward_module, *, max_length, max_new_tokens):
    messages = reward_module.build_messages(episode)
    if not messages or messages[-1].get('role') != 'user':
        raise ValueError('Evidence prompt must end in a user message before generation')
    if any(message.get('role') == 'assistant' for message in messages):
        raise ValueError('Target/assistant messages must not enter the evidence policy prompt')
    prompt_ids = tokenizer.apply_chat_template(messages, tokenize=True, add_generation_prompt=True, return_dict=False)
    if not isinstance(prompt_ids, list) or any(type(token) is not int for token in prompt_ids):
        raise ValueError('Tokenizer must return a flat integer prompt token sequence')
    if not prompt_ids or len(prompt_ids) + max_new_tokens > max_length:
        raise ValueError(f'overlength prompt: {len(prompt_ids)} + {max_new_tokens} > {max_length}')
    target = episode.get('target_action')
    target_text = target if isinstance(target, str) else json.dumps(target, separators=(',', ':'), ensure_ascii=False)
    target_ids = tokenizer.encode(target_text, add_special_tokens=False)
    if tokenizer.eos_token_id is not None:
        target_ids.append(tokenizer.eos_token_id)
    if target is not None:
        pack_trajectory(prompt_ids, target_ids, max_length)
    return dict(episode=episode, messages=messages, prompt_ids=prompt_ids,
                prompt_text=tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True),
                target_text=target_text, target_ids=target_ids if target is not None else None)
