"""Multi-decision evidence rollouts around the audited action-only GRPO helpers."""
from __future__ import annotations

from collections import Counter, defaultdict
from copy import deepcopy
import json
import math
import random

from contract_evidence.learning.evidence_rl_training import (
    aggregate_action_metrics, grpo_loss, pack_trajectory, rollout_group_advantages,
    validated_reward,
)


def encode_decision(episode, state, tokenizer, environment, *, max_length, max_new_tokens, action=None):
    messages = environment.build_messages(episode, state)
    if not messages or messages[-1].get('role') != 'user':
        raise ValueError('Completion state prompt must end with a user message')
    if any(message.get('role') == 'assistant' for message in messages):
        raise ValueError('Supervised/assistant actions may not enter the state prompt')
    prompt = tokenizer.apply_chat_template(messages, tokenize=True, add_generation_prompt=True, return_dict=False)
    if not isinstance(prompt, list) or not prompt or any(type(token) is not int for token in prompt):
        raise ValueError('Tokenizer must return a nonempty flat integer sequence')
    if len(prompt) + max_new_tokens > max_length:
        raise ValueError(f'overlength decision: {len(prompt)} + {max_new_tokens} > {max_length}')
    target_text, target_ids = None, None
    if action is not None:
        target_text = action if isinstance(action, str) else json.dumps(action, separators=(',', ':'), ensure_ascii=False)
        target_ids = tokenizer.encode(target_text, add_special_tokens=False)
        if tokenizer.eos_token_id is not None:
            target_ids.append(tokenizer.eos_token_id)
        pack_trajectory(prompt, target_ids, max_length)
        if len(target_ids) > max_new_tokens:
            raise ValueError(f'overlength supervised action: {len(target_ids)} > max-new-tokens {max_new_tokens}')
    return dict(messages=messages, prompt_ids=prompt,
                prompt_text=tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True),
                target_text=target_text, target_ids=target_ids, state=deepcopy(state))


def trajectory_token_weights(decisions, *, normalization='trajectory', token_scale=128):
    """Legacy trajectory mean or a fixed, rollout-length-independent scale."""
    lengths = [len(decision['action_ids']) for decision in decisions]
    if not lengths or any(length <= 0 for length in lengths):
        raise ValueError('A trajectory requires nonempty action tokens at every decision')
    if normalization not in ('fixed', 'trajectory'):
        raise ValueError('Unknown RL token normalization')
    if not math.isfinite(token_scale) or token_scale <= 0:
        raise ValueError('RL token scale must be positive and finite')
    total = token_scale if normalization == 'fixed' else sum(lengths)
    return [length / total for length in lengths]


def reward_verification_metrics(scores):
    """Keep pending adjudication separate from measured rewards and failures.

    Legacy environments have no verification fields and retain their summaries.
    A versioned score must provide both flags, consistently, for every row.
    """
    if not any('reward_verified' in score or 'requires_adjudication' in score for score in scores):
        return {}
    for score in scores:
        verified, pending = score.get('reward_verified'), score.get('requires_adjudication')
        if type(verified) is not bool or type(pending) is not bool or verified == pending:
            raise ValueError('Versioned rewards require complementary boolean reward_verified and requires_adjudication')
        validated_reward(score)
    verified = [score for score in scores if score['reward_verified']]
    pending_count = len(scores) - len(verified)
    return dict(adjudication_pending_count=pending_count,
                adjudication_pending_rate=pending_count / len(scores),
                verified_reward_count=len(verified),
                mean_verified_reward=(sum(validated_reward(score) for score in verified) / len(verified)
                                      if verified else None),
                verified_failure_count=sum(score.get('schema_valid') is not True or score.get('exact') is not True
                                           for score in verified))


def completion_advantages(scores, *, safety_gate):
    """Skip unreviewed groups; optionally gate unsafe terminating policy credit.

    An unreviewed numerical placeholder must never enter a GRPO baseline. These
    selective verified-reward and safety-gated variants are logged explicitly.
    """
    verification = reward_verification_metrics(scores)
    if verification.get('adjudication_pending_count', 0):
        if len(scores) < 2:
            raise ValueError('Group-relative rewards require at least two sampled actions')
        if any(type(score.get('schema_valid')) is not bool for score in scores):
            raise ValueError('Reward diagnostics must include boolean schema_valid')
        raw = [0.0] * len(scores)
        info = dict(mean_reward=None, reward_std=None, zero_variance=False,
                    valid_actions=sum(score['schema_valid'] for score in scores),
                    invalid_actions=sum(not score['schema_valid'] for score in scores),
                    skip_reason='unreviewed_reward', raw_advantages=list(raw), used_advantages=list(raw),
                    unsafe_terminal_clamps=0, safety_gate_enabled=bool(safety_gate), **verification)
        return raw, info
    raw, info = rollout_group_advantages(scores)
    if safety_gate and any(type(score.get('unsafe_terminal')) is not bool for score in scores):
        raise ValueError('Safe terminal advantages require boolean unsafe_terminal diagnostics')
    used = [min(value, 0.0) if safety_gate and score.get('unsafe_terminal') is True else value
            for value, score in zip(raw, scores)]
    info.update(raw_advantages=list(raw), used_advantages=list(used),
                unsafe_terminal_clamps=sum(before > after for before, after in zip(raw, used)),
                safety_gate_enabled=bool(safety_gate))
    info.update(verification)
    return used, info


def decision_policy_advantages(decisions, *, raw_advantage, terminal_advantage):
    """Gate the terminating policy action, retaining raw credit for query prefixes."""
    return [terminal_advantage if index == len(decisions) - 1 and decision['next_state']['done']
            else raw_advantage for index, decision in enumerate(decisions)]


def select_verified_terminal_correction(item, trajectories, *, info):
    """Select one existing terminal teacher for a verified all-bad TRAIN group.

    The teacher is the already validated preflight demonstration, never a newly
    generated action. Full pre-action states and tokenized prompts must both
    match an actual sampled terminal. Duplicate samples only add receipt indices.
    """
    episode = item['episode']
    if (episode.get('split') != 'train' or info.get('skip_reason') != 'zero_variance'
            or info.get('zero_variance') is not True or not trajectories):
        return None
    for trajectory in trajectories:
        score = trajectory['diagnostics']
        if (score.get('schema_valid') is not True or score.get('reward_verified') is not True
                or score.get('requires_adjudication') is not False or score.get('exact') is not False):
            return None
        try:
            reward = validated_reward(score)
        except ValueError:
            return None
        if reward >= 0 or trajectory.get('reward') != reward:
            return None
        decisions = trajectory.get('decisions', [])
        if not decisions:
            return None
        terminal = decisions[-1].get('next_state', {})
        if (terminal.get('done') is not True or terminal != trajectory.get('final_state')
                or terminal.get('invalid_reason') or not isinstance(terminal.get('last_action'), dict)
                or terminal['last_action'].get('status') not in ('ready', 'unavailable')):
            return None
    teacher_score = item.get('preflight', {}).get('demonstration_score', {})
    if (teacher_score.get('schema_valid') is not True or teacher_score.get('exact') is not True
            or teacher_score.get('reward_verified') is not True
            or teacher_score.get('requires_adjudication') is not False):
        return None
    demonstrations = item.get('demonstrations', [])
    if not demonstrations:
        return None
    decision = demonstrations[-1]
    state = decision.get('state', {})
    if state.get('done') is not False or state.get('invalid_reason'):
        return None
    for field in ('prompt_ids', 'target_ids'):
        tokens = decision.get(field)
        if not isinstance(tokens, list) or not tokens or any(type(token) is not int for token in tokens):
            return None
    try:
        # Reuse the existing protocol parser without any source reads or replay.
        from contract_evidence.learning.evidence_completion import _parse_action
        action = _parse_action(decision['target_text'])
    except (KeyError, TypeError, ValueError):
        return None
    if action['status'] not in ('ready', 'unavailable'):
        return None
    matched = [index for index, trajectory in enumerate(trajectories)
               if trajectory['decisions'][-1].get('state') == state
               and trajectory['decisions'][-1].get('prompt_ids') == decision['prompt_ids']]
    if not matched:
        return None
    return dict(decision=decision, teacher_decision_index=len(demonstrations) - 1,
                matched_trajectory_indices=matched,
                base_episode_id=item.get('base_episode_id', episode['episode_id']),
                view_id=episode.get('view_id'), view_seed=item.get('view_seed'))


def snapshot_adapter(model):
    """Independent CPU copies keep a control optimizer from mutating its baseline."""
    from peft import get_peft_model_state_dict
    model.set_adapter('default')
    return {key: value.detach().cpu().clone()
            for key, value in get_peft_model_state_dict(model, adapter_name='default').items()}


def restore_adapter(model, snapshot):
    """Restore every baseline adapter tensor and verify exact values and dtypes."""
    import torch
    from peft import get_peft_model_state_dict, set_peft_model_state_dict
    model.set_adapter('default')
    set_peft_model_state_dict(model, snapshot, adapter_name='default')
    actual = get_peft_model_state_dict(model, adapter_name='default')
    if (set(actual) != set(snapshot) or any(actual[key].dtype != saved.dtype
            or not torch.equal(actual[key].detach().cpu(), saved) for key, saved in snapshot.items())):
        raise ValueError('SFT baseline adapter was not restored exactly after its control')
    return True


def exposure_identity(item):
    episode = item['episode']
    return dict(family=episode.get('family', 'unassigned'), variant=episode['variant'],
                project=episode.get('provenance', {}).get('project_id', episode.get('split_group', 'unassigned')),
                case=episode.get('case_id', episode['episode_id']))


def exposure_counts(items):
    identities = [exposure_identity(item) for item in items]
    counts = {key: dict(sorted(Counter(identity[key] for identity in identities).items()))
              for key in ('family', 'variant', 'project', 'case')}
    counts['family_variant'] = dict(sorted(Counter(
        identity['family'] + '/' + identity['variant'] for identity in identities).items()))
    counts['exposures'] = len(items)
    counts['unique_episodes'] = len({item['episode']['episode_id'] for item in items})
    counts['episode_ids'] = sorted({item['episode']['episode_id'] for item in items})
    counts['unique_views'] = len({item['episode'].get('view_id', item['episode']['episode_id']) for item in items})
    return counts


def training_schedule(items, *, steps, seed, balanced=True):
    if not items or steps < 0:
        raise ValueError('Completion schedule needs episodes and nonnegative steps')
    if not balanced:
        return [items[index % len(items)] for index in range(steps)]
    cells = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
    for item in items:
        identity = exposure_identity(item)
        if identity['family'] == 'unassigned' or identity['variant'] not in ('organize', 'retrieve', 'unavailable'):
            raise ValueError('Balanced completion exposure requires a family and valid variant')
        cells[identity['family'], identity['variant']][identity['project']][identity['case']].append(item)
    rng = random.Random(seed)
    families = sorted({family for family, _ in cells})
    ordered = [(family, variant) for variant in ('organize', 'retrieve', 'unavailable')
               for family in families if (family, variant) in cells]
    projects, cases = {}, {}
    for cell in ordered:
        projects[cell] = sorted(cells[cell])
        rng.shuffle(projects[cell])
        for project in projects[cell]:
            cases[cell, project] = sorted(cells[cell][project])
            rng.shuffle(cases[cell, project])
            for case in cases[cell, project]:
                cells[cell][project][case].sort(key=lambda item: item['episode']['episode_id'])
                rng.shuffle(cells[cell][project][case])
    cell_visits, project_visits, case_visits, scheduled = Counter(), Counter(), Counter(), []
    for step in range(steps):
        cell = ordered[step % len(ordered)]
        project = projects[cell][cell_visits[cell] % len(projects[cell])]
        case = cases[cell, project][project_visits[cell, project] % len(cases[cell, project])]
        choices = cells[cell][project][case]
        scheduled.append(choices[case_visits[cell, project, case] % len(choices)])
        cell_visits[cell] += 1
        project_visits[cell, project] += 1
        case_visits[cell, project, case] += 1
    return scheduled


def preflight_episode(episode, tokenizer, environment, *, root, max_length, max_new_tokens,
                      initial_state=None, teacher_retrieval_policy='required'):
    """Replay demonstrations and real all-catalog retrieval before model loading."""
    if teacher_retrieval_policy not in ('required', 'cover'):
        raise ValueError('Unknown teacher retrieval policy')
    demonstrations = []
    state = environment.reset(episode) if initial_state is None else deepcopy(initial_state)
    teacher_options = dict(root=root)
    if initial_state is not None:
        teacher_options['initial_state'] = deepcopy(initial_state)
    # Omitting the default keeps old required-policy environment APIs compatible.
    if teacher_retrieval_policy != 'required':
        teacher_options['retrieval_policy'] = teacher_retrieval_policy
    teacher = environment.demonstration(episode, **teacher_options)
    for pair in teacher:
        if pair['state'] != state:
            raise ValueError('Demonstration state differs from actual environment replay')
        encoded = encode_decision(episode, state, tokenizer, environment,
                                  max_length=max_length, max_new_tokens=max_new_tokens, action=pair['action'])
        state = environment.step(episode, state, encoded['target_text'], root=root)
        demonstrations.append(encoded)
    score = environment.score_state(episode, state)
    validated_reward(score)
    if not demonstrations or not state.get('done') or score.get('schema_valid') is not True or score.get('exact') is not True:
        raise ValueError('Every supervised demonstration must finish with exact valid completion')
    # All requests are actually executed. Including irrelevant available snippets
    # and unavailable outcomes gives a conservative maximum for current-state prompts.
    maximal = environment.reset(episode) if initial_state is None else deepcopy(initial_state)
    maximal_encodings = [encode_decision(episode, maximal, tokenizer, environment,
                         max_length=max_length, max_new_tokens=max_new_tokens)]
    for entry in episode['catalog']:
        identity = entry['id']
        if identity in maximal['attempted_ids']:
            continue
        action = dict(evidence=list(maximal['visible_ids']), relations=[], requests=[identity], status='continue', missing=[])
        maximal = environment.step(episode, maximal, json.dumps(action), root=root)
        if maximal.get('invalid_reason'):
            raise ValueError('Maximal-state preflight produced an invalid retrieval: ' + str(maximal['invalid_reason']))
        maximal_encodings.append(encode_decision(episode, maximal, tokenizer, environment,
                                 max_length=max_length, max_new_tokens=max_new_tokens))
    return dict(episode=episode, initial_state=(environment.reset(episode) if initial_state is None
                                              else deepcopy(initial_state)), demonstrations=demonstrations,
                preflight=dict(demonstration_decisions=len(demonstrations), maximal_states=len(maximal_encodings),
                               teacher_retrieval_policy=teacher_retrieval_policy,
                               teacher_uses_privileged_required_selection=teacher_retrieval_policy == 'required',
                               max_prompt_tokens=max(len(item['prompt_ids']) for item in demonstrations + maximal_encodings),
                               max_target_tokens=max(len(item['target_ids']) for item in demonstrations),
                               demonstration_score=score, maximal_state=maximal))


def training_views(schedule, tokenizer, environment, *, root, max_length, max_new_tokens, seed, augment,
                   teacher_retrieval_policy='required'):
    """Materialize reproducible train-only views, shared by control and RL.

    Per-base visit numbers cycle masks continuously. Using a global exposure
    index can accidentally repeat one mask when its period divides a schedule.
    """
    if any(item['episode'].get('split') != 'train' for item in schedule):
        raise ValueError('Training views may only transform the train split')
    if teacher_retrieval_policy not in ('required', 'cover'):
        raise ValueError('Unknown teacher retrieval policy')
    if augment:
        import contract_evidence.learning.evidence_completion_curriculum as curriculum
    visits, mask_counts, prepared = Counter(), {}, []
    for index, item in enumerate(schedule):
        base = item['episode']
        identity = base['episode_id']
        view_seed = None
        if augment:
            if identity not in mask_counts:
                probe = curriculum.augment_episode(base, seed=seed)
                mask_counts[identity] = probe['curriculum']['mask_count']
                if type(mask_counts[identity]) is not int or mask_counts[identity] < 1:
                    raise ValueError('Curriculum requires a positive mask_count')
            view_seed = seed * mask_counts[identity] + visits[identity]
            episode = curriculum.augment_episode(base, seed=view_seed)
            initial = curriculum.recovery_state(episode, root=root, seed=view_seed)
            transformed = preflight_episode(episode, tokenizer, environment, root=root, max_length=max_length,
                max_new_tokens=max_new_tokens, initial_state=initial,
                teacher_retrieval_policy=teacher_retrieval_policy)
        else:
            initial = deepcopy(item.get('initial_state', environment.reset(base)))
            if item.get('preflight', {}).get('teacher_retrieval_policy', 'required') == teacher_retrieval_policy:
                transformed = dict(item)
                transformed['initial_state'] = initial
            else:
                transformed = preflight_episode(base, tokenizer, environment, root=root, max_length=max_length,
                    max_new_tokens=max_new_tokens, initial_state=initial,
                    teacher_retrieval_policy=teacher_retrieval_policy)
        transformed.update(base_episode_id=identity, view_seed=view_seed, exposure_index=index,
                           base_episode_visit=visits[identity])
        prepared.append(transformed)
        visits[identity] += 1
    return prepared


def collect_trajectory(episode, tokenizer, environment, args, *, root, sample_fn, reference_fn=None,
                       on_decision=None, initial_state=None):
    """Sample a full trajectory; only a real terminal environment state is scored."""
    state = environment.reset(episode) if initial_state is None else deepcopy(initial_state)
    starting_state, decisions = deepcopy(state), []
    # Continue must consume >=1 previously unattempted ID; one terminal action
    # follows the finite catalog. This is a protocol bound, without query cost.
    for index in range(len(episode['catalog']) + 1):
        if state['done']:
            break
        try:
            encoded = encode_decision(episode, state, tokenizer, environment,
                                      max_length=args.max_length, max_new_tokens=args.max_new_tokens)
        except ValueError as error:
            if not str(error).startswith('overlength'):
                raise
            state = dict(deepcopy(state), done=True, invalid_reason='context_overflow: ' + str(error))
            break
        sampled = sample_fn(encoded['prompt_ids'])
        action_ids, action_text = sampled[:2]
        packed = pack_trajectory(encoded['prompt_ids'], action_ids, args.max_length)
        reference = reference_fn(encoded['prompt_ids'], action_ids) if reference_fn is not None else None
        next_state = environment.step(episode, state, action_text, root=root)
        decision = dict(index=index, **encoded, action_ids=action_ids, action_text=action_text,
                        next_state=deepcopy(next_state), shifted_action_mask=packed['shifted_action_mask'],
                        eos_terminated=bool(action_ids and action_ids[-1] == tokenizer.eos_token_id),
                        hit_token_limit=len(action_ids) == args.max_new_tokens,
                        tool_results=deepcopy(next_state['tool_results'][len(state['tool_results']):]))
        if len(sampled) == 3:
            decision['old_logprobs'] = sampled[2]
        if reference is not None:
            decision['reference_logprobs'] = reference
        decisions.append(decision)
        if on_decision is not None:
            on_decision(decision)
        state = next_state
    if not state['done']:
        state = dict(deepcopy(state), done=True, invalid_reason='decision_bound_exhausted')
    score = environment.score_state(episode, state)
    reward = validated_reward(score)
    if decisions:
        trajectory_token_weights(decisions)
    return dict(decisions=decisions, initial_state=starting_state, final_state=deepcopy(state), diagnostics=score, reward=reward,
                action_tokens=sum(len(decision['action_ids']) for decision in decisions),
                queries=len(state['attempted_ids']), initial_queries=len(starting_state['attempted_ids']),
                policy_queries=len(state['attempted_ids']) - len(starting_state['attempted_ids']), decision_count=len(decisions))


def query_accounting(trajectories):
    """Inherited tool context is ledger data, not another policy execution."""
    return dict(actual_queries=sum(trajectory['policy_queries'] for trajectory in trajectories),
                inherited_context_query_entries=sum(trajectory['initial_queries'] for trajectory in trajectories),
                trajectory_query_entries=sum(trajectory['queries'] for trajectory in trajectories))


def _completion_score_metrics(scores):
    """Use all-row denominators; relation adjudication does not change source facts.

    V4 public relation means zero pending/invalid rows and unsupported counts use
    verified rows only. Raw canonical comparisons remain explicitly provisional.
    Evidence and gap diagnostics describe independent observed source facts.
    """
    verification = reward_verification_metrics(scores)
    measured = scores
    if verification:
        measured = [score if score['reward_verified'] and score.get('schema_valid') is True else
                    dict(score, exact=False, correct_ready=False, correct_unavailable=False,
                         packet_complete=False, canonical_exact=False, organization_complete=False,
                         organization_coverage=0.0) for score in scores]
        for score, measurement in zip(scores, measured):
            if measurement is score:
                continue
            if not score['reward_verified'] and 'unsupported_references' in score:
                measurement['unsupported_references'] = 0
            for field in ('relation_precision', 'relation_recall', 'relation_f1'):
                if field in score:
                    measurement[field] = 0.0
    metrics = aggregate_action_metrics(measured)
    for field in ('correct_ready', 'correct_unavailable'):
        metrics[field + '_rate'] = sum(score.get(field) is True for score in measured) / len(scores)
    for field in ('packet_complete', 'canonical_exact', 'organization_complete'):
        if any(field in score for score in scores):
            metrics[field + '_rate'] = sum(score.get('schema_valid') is True and score.get(field) is True
                                           for score in measured) / len(scores)
    if any('organization_coverage' in score for score in scores):
        metrics['organization_coverage'] = sum(
            validated_reward(score.get('organization_coverage', 0.0)) if score.get('schema_valid') is True else 0.0
            for score in measured) / len(scores)
    if verification:
        metrics.update(verification, metric_denominator=len(scores),
                       completion_rates_are_all_row_lower_bounds=True,
                       mean_reward=(None if verification['adjudication_pending_count']
                                    else verification['mean_verified_reward']))
        provisional = aggregate_action_metrics(scores)
        for field in ('unsupported_references_total', 'relation_precision', 'relation_recall', 'relation_f1'):
            if field in provisional:
                metrics['provisional_' + field] = provisional[field]
        successes = sum(score.get('exact') is True for score in measured)
        metrics['exact_rate_lower_bound'] = successes / len(scores)
        metrics['exact_rate_upper_bound'] = (successes + verification['adjudication_pending_count']) / len(scores)
        for field in ('unsafe_terminal', 'premature_ready'):
            if any(field in score for score in scores):
                metrics[field + '_rate'] = sum(score['reward_verified'] and score.get(field) is True
                                               for score in scores) / len(scores)
    return metrics


def aggregate_completion_metrics(trajectories, episodes):
    scores = [trajectory['diagnostics'] for trajectory in trajectories]
    metrics = _completion_score_metrics(scores)
    metrics['unsupported_ready_total'] = sum(
        (trajectory['final_state'].get('last_action') or {}).get('status') == 'ready'
        and trajectory['diagnostics'].get('correct_ready') is not True for trajectory in trajectories)
    if 'verified_reward_count' in metrics:
        metrics['verified_unsupported_ready_total'] = sum(
            trajectory['diagnostics']['reward_verified']
            and (trajectory['final_state'].get('last_action') or {}).get('status') == 'ready'
            and trajectory['diagnostics'].get('correct_ready') is not True for trajectory in trajectories)
        metrics['unsupported_ready_total'] = metrics['verified_unsupported_ready_total']
        metrics['unverified_ready_total'] = sum(
            not trajectory['diagnostics']['reward_verified']
            and (trajectory['final_state'].get('last_action') or {}).get('status') == 'ready'
            for trajectory in trajectories)
    metrics['by_variant'] = {}
    for variant in ('organize', 'retrieve', 'unavailable'):
        selected = [score for score, episode in zip(scores, episodes) if episode['variant'] == variant]
        if selected:
            metrics['by_variant'][variant] = dict(episodes=len(selected), **_completion_score_metrics(selected))
    return metrics
