"""Bounded neural hypotheses with source-owned diversity and complete accounting.

The source sidecar is independently rebuilt by collection. Its seals are checked
here, but it never supplies prompts, graph edges, native votes, or source geometry.
Only active batches own response tries; token caches have fixed per-call bounds.
"""
from collections import Counter, OrderedDict
import copy
import json
import math
import re

from contract_evidence.learning.neural_anchor_schema import (
    _whitelist, anchor_messages, canonical_json, parse_anchor_prediction,
)
from contract_evidence.source.atomic_spans import policy_metadata
from contract_evidence.collection.neural_target_groups import canonical_target_group_id
from .neural_anchor_inference import TokenTrie, _generate_batch, sha256, validate_identity

_WIRE_KEYS = {'query_id', 'query_sha256', 'model_identity', 'raw_response'}
_NULL = canonical_json(dict(swc_id=None, ast_node_id=None))
_HEX = re.compile('[0-9a-f]{64}')


def _budget(value):
    if type(value) is not int or not 0 <= value <= 3:
        raise ValueError('max_new_proposals must be an integer in [0,3]')


def _immutable(identity):
    identity = validate_identity(identity)
    return identity['base_revision'], identity['adapter_sha256']


def _queries(queries):
    queries = list(queries)
    ids = [q.get('id') if isinstance(q, dict) else None for q in queries]
    if any(not isinstance(qid, str) for qid in ids) or len(set(ids)) != len(ids):
        raise ValueError('Invalid or duplicate query IDs')
    return queries, dict(zip(ids, queries))


def _primary_inventory(queries, artifact, declared, expected_identity=None):
    """Validate the entire declared legacy inventory before copying any record."""
    if artifact is None:
        if declared is not None:
            raise ValueError('primary_query_ids requires a primary artifact')
        return {}, []
    if not isinstance(artifact, dict):
        raise ValueError('Invalid primary artifact')
    if declared is None:
        declared = list(queries)
    elif isinstance(declared, (str, bytes)):
        raise ValueError('Invalid primary query inventory')
    else:
        declared = list(declared)
    if (any(not isinstance(qid, str) for qid in declared)
            or len(set(declared)) != len(declared) or not set(declared) <= set(queries)):
        raise ValueError('Invalid primary query inventory')
    expected = set(declared)
    found = {}
    identities = set()
    for kind in ('predictions', 'rejected'):
        records = artifact.get(kind)
        if not isinstance(records, list):
            raise ValueError('Invalid primary artifact inventory')
        for row in records:
            if not isinstance(row, dict):
                raise ValueError('Invalid primary record')
            qid = row.get('query_id')
            if qid not in expected or qid in found:
                raise ValueError('Incomplete or duplicate primary inventory')
            query = queries[qid]
            _whitelist(query)
            if row.get('query_sha256') != query['query_sha256']:
                raise ValueError('Primary query/hash mismatch')
            if kind == 'predictions':
                if set(row) != _WIRE_KEYS or not parse_anchor_prediction(row['raw_response'], query)['valid']:
                    raise ValueError('Invalid primary prediction wire')
                identities.add(_immutable(row['model_identity']))
            elif not isinstance(row.get('reason'), str) or not row['reason']:
                raise ValueError('Invalid primary rejection')
            found[qid] = (kind, row)
    if set(found) != expected:
        raise ValueError('Incomplete primary inventory')
    if len(identities) > 1 or (expected_identity is not None and any(i != _immutable(expected_identity) for i in identities)):
        raise ValueError('Primary immutable model identity mismatch')
    prompts = artifact.get('prompts', [])
    if not isinstance(prompts, list):
        raise ValueError('Invalid primary prompt inventory')
    prompt_ids = set()
    for row in prompts:
        if (not isinstance(row, dict) or row.get('query_id') not in expected
                or row['query_id'] in prompt_ids or not _HEX.fullmatch(str(row.get('prompt_sha256', '')))
                or type(row.get('prompt_tokens')) is not int or row['prompt_tokens'] < 1):
            raise ValueError('Invalid primary prompt binding')
        prompt_ids.add(row['query_id'])
    return found, prompts


def _sealed(value):
    return (isinstance(value, dict)
            and value.get('integrity_sha256') == sha256({k: v for k, v in value.items() if k != 'integrity_sha256'}))


def _sidecar_inventory(queries, sidecar):
    """Return verified per-query groups and explicit failures, never guessed groups."""
    groups, errors = {}, {}
    try:
        envelope_ok = (_sealed(sidecar) and sidecar.get('schema') == 'neural-target-sidecar-v1'
                       and isinstance(sidecar.get('queries'), dict) and isinstance(sidecar.get('audit'), dict))
    except (ValueError, TypeError):
        envelope_ok = False
    if not envelope_ok:
        return {}, {qid: 'sidecar_envelope_invalid' for qid in queries}
    for qid, query in queries.items():
        try:
            _whitelist(query)
            entry = sidecar['queries'].get(qid)
            if not (_sealed(entry) and entry.get('schema') == 'neural-target-groups-v1'
                    and entry.get('query_id') == qid and entry.get('query_sha256') == query['query_sha256']
                    and entry.get('file') == query['file'] and entry.get('snapshot_id') == query['snapshot_id']
                    and entry.get('coordinate_mode') in {'char', 'byte', 'equivalent'}
                    and _HEX.fullmatch(str(entry.get('compiler_binding_sha256', '')))
                    and entry.get('policy') == policy_metadata()):
                raise ValueError('sidecar_query_binding_invalid')
            nodes = entry.get('nodes')
            allowed = {str(n['ast_node_id']): n for n in query['allowed_nodes']}
            if not isinstance(nodes, dict) or set(nodes) != set(allowed):
                raise ValueError('sidecar_node_inventory_invalid')
            for ident, node in nodes.items():
                if (not isinstance(node, dict) or not {'eligible', 'group_id', 'reason', 'source_ast_binding', 'boundary'} <= set(node)
                        or type(node['eligible']) is not bool):
                    raise ValueError('sidecar_node_invalid')
                actual = node['source_ast_binding']; binding = query['bindings'][ident]
                if (not isinstance(actual, dict) or actual.get('ast_node_id') != int(ident)
                        or any(actual.get(k) != binding.get(k) for k in ('kind', 'function_ast_id', 'file', 'snapshot_id'))
                        or type(actual.get('start')) is not int or type(actual.get('end')) is not int
                        or not 0 <= actual['start'] < actual['end']):
                    raise ValueError('sidecar_source_binding_invalid')
                if entry['coordinate_mode'] in {'char', 'equivalent'} and any(actual[k] != binding[k] for k in ('start', 'end')):
                    raise ValueError('sidecar_coordinate_binding_invalid')
                # Byte inputs were normalized against the full compiler source by
                # collection. UTF-8 character offsets can never exceed byte offsets.
                if entry['coordinate_mode'] == 'byte' and any(actual[k] > binding[k] for k in ('start', 'end')):
                    raise ValueError('sidecar_coordinate_binding_invalid')
                if node['eligible']:
                    boundary = node['boundary']
                    required = {'boundary_ast_id', 'boundary_kind', 'start', 'end', 'function_ast_id', 'file', 'snapshot_id', 'quote_sha256'}
                    if (allowed[ident]['context_only'] or not isinstance(boundary, dict) or set(boundary) != required
                            or type(boundary['boundary_ast_id']) is not int or boundary['boundary_ast_id'] < 0
                            or not isinstance(boundary['boundary_kind'], str)
                            or any(boundary[k] != actual[k] for k in ('function_ast_id', 'file', 'snapshot_id'))
                            or type(boundary['function_ast_id']) is not int
                            or type(boundary['start']) is not int or type(boundary['end']) is not int
                            or not 0 <= boundary['start'] <= actual['start'] < actual['end'] <= boundary['end']
                            or not _HEX.fullmatch(str(boundary['quote_sha256']))
                            or node['group_id'] != canonical_target_group_id(boundary, entry['policy'])):
                        raise ValueError('sidecar_atomic_group_invalid')
                elif node['group_id'] is not None or node['boundary'] is not None or not isinstance(node['reason'], str) or not node['reason']:
                    raise ValueError('sidecar_exclusion_invalid')
            groups[qid] = nodes
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            errors[qid] = str(exc)
    return groups, errors


class _TokenCache:
    def __init__(self, limit):
        self.limit = limit
        self.values = OrderedDict()

    def get(self, key, compute):
        if key in self.values:
            value = self.values.pop(key)
        else:
            value = compute()
        self.values[key] = value
        while len(self.values) > self.limit:
            self.values.popitem(last=False)
        return value


def _prompt(query, tokenizer, cache):
    _whitelist(query)
    def encode():
        tokens = tokenizer.apply_chat_template(anchor_messages(query), tokenize=True,
            add_generation_prompt=True, return_dict=False)
        if hasattr(tokens, 'tolist'):
            tokens = tokens.tolist()
        if not isinstance(tokens, list) or not tokens or any(type(token) is not int for token in tokens):
            raise ValueError('Tokenizer must return a flat token list')
        return tokens
    return cache.get(query['query_sha256'], encode)


def _prepare_round(state, tokenizer, response_cache, max_length):
    query, index = state['query'], len(state['outcome']['rounds'])
    if tokenizer.eos_token_id is None:
        raise ValueError('Tokenizer EOS required')
    eligible = ([n['ast_node_id'] for n in query['allowed_nodes']] if index == 0 else
        [int(ident) for ident, node in state['nodes'].items()
         if node['eligible'] and node['group_id'] not in state['selected']])
    options = [_NULL] + [canonical_json(dict(swc_id=swc, ast_node_id=ident))
                         for swc in query['allowed_swc_ids'] for ident in eligible]
    sequences = [response_cache.get(text, lambda text=text:
        list(tokenizer.encode(text, add_special_tokens=False)) + [tokenizer.eos_token_id]) for text in options]
    reserve = max(map(len, sequences))
    if len(state['input_ids']) + reserve > max_length:
        raise ValueError(f'overlength:{len(state["input_ids"])}+{reserve}>{max_length}')
    return dict(query=query, input_ids=state['input_ids'], trie=TokenTrie(sequences), max_new_tokens=reserve,
                prompt_sha256=sha256(state['input_ids']), prompt_tokens=len(state['input_ids']),
                round_index=index, eligible_ast_ids=eligible)


def infer_candidate_proposals(queries, tokenizer, model, identity, *, target_groups,
        primary_artifact=None, primary_query_ids=None, max_new_proposals=3,
        batch_size=16, max_length=8192, generate_batch=None, on_event=None):
    """Keep verified primary wires and generate at most three new atomic groups.

    ``generate_batch`` replaces only the heavyweight generation call for CPU
    checks. The actual path reuses the original greedy constrained generator.
    Outer historical file seals are the orchestration caller's responsibility.
    """
    _budget(max_new_proposals)
    identity = validate_identity(identity)
    if type(batch_size) is not int or batch_size < 1 or type(max_length) is not int or max_length < 1:
        raise ValueError('Positive batch size and max_length required')
    queries, by_id = _queries(queries)
    primary, old_prompts = _primary_inventory(by_id, primary_artifact, primary_query_ids, identity)
    nodes, sidecar_errors = _sidecar_inventory(by_id, target_groups)
    result = dict(schema='neural-proposals-v1', predictions=[], rejected=[], outcomes=[], events=[], prompts=[])
    prompt_cache, response_cache = _TokenCache(64), _TokenCache(4096)
    old_prompts = {p['query_id']: p for p in old_prompts}

    def event(value):
        result['events'].append(value)
        if on_event:
            on_event(value)

    def reject(state, reason, *, reused=False, original=None, raw_response=None):
        query = state['query']
        rejection = copy.deepcopy(original) if original is not None else dict(
            query_id=query['id'], query_sha256=query['query_sha256'], reason=reason)
        if raw_response is not None:
            rejection['raw_response'] = raw_response
        index = len(result['rejected'])
        result['rejected'].append(rejection)
        round_index = len(state['outcome']['rounds'])
        state['outcome']['rounds'].append(dict(index=round_index, status='rejected', reused=reused, rejection_index=index))
        state['outcome']['terminal_reason'] = ('primary_rejected' if round_index == 0 and reused else
            'overlength' if reason.startswith('overlength') else 'generation_error' if reason.startswith('generation_error:') else 'rejected')
        event(dict(kind='round_rejected', round_index=round_index, **rejection))

    def accept(state, raw, *, reused=False, original=None):
        query = state['query']; index = len(state['outcome']['rounds'])
        parsed = parse_anchor_prediction(raw, query)
        if not parsed['valid']:
            reject(state, 'invalid_response:' + str(parsed['error']), raw_response=raw)
            return
        proposal = parsed['proposal']
        if index and proposal is not None:
            node = state['nodes'].get(str(proposal['ast_node_id']))
            if node is None or not node['eligible'] or node['group_id'] in state['selected']:
                reject(state, 'excluded_atomic_target', raw_response=raw)
                return
        round_row = dict(index=index, status='abstained' if proposal is None else 'accepted', reused=reused)
        if index == 0 or proposal is not None:
            round_row['prediction_index'] = len(result['predictions'])
            result['predictions'].append(copy.deepcopy(original) if original is not None else dict(
                query_id=query['id'], query_sha256=query['query_sha256'], model_identity=dict(identity), raw_response=raw))
        else:
            round_row['raw_response'] = raw
        state['outcome']['rounds'].append(round_row)
        if proposal is None:
            state['outcome']['terminal_reason'] = 'abstained'
        elif state['nodes'] is not None:
            node = state['nodes'][str(proposal['ast_node_id'])]
            if node['eligible']:
                state['selected'].add(node['group_id'])

    def execute(batch, states):
        try:
            raw = generate_batch(batch) if generate_batch is not None else _generate_batch(batch, tokenizer, model)
            if not isinstance(raw, (list, tuple)) or len(raw) != len(batch):
                raise ValueError('Incomplete generated batch')
        except Exception as exc:
            oom = 'out of memory' in str(exc).lower() or type(exc).__name__ == 'OutOfMemoryError'
            if oom and len(batch) > 1:
                middle = len(batch) // 2
                event(dict(kind='oom_retry', round_index=batch[0]['round_index'], batch_size=len(batch), retry_size=middle))
                if generate_batch is None:
                    import torch
                    torch.cuda.empty_cache()
                execute(batch[:middle], states[:middle]); execute(batch[middle:], states[middle:])
                return
            for state in states:
                reject(state, 'generation_error:' + type(exc).__name__ + ': ' + str(exc))
            return
        for state, text in zip(states, raw):
            accept(state, text)

    for start in range(0, len(queries), batch_size):
        active = []
        for query in queries[start:start + batch_size]:
            qid = query['id']
            outcome = dict(query_id=qid, query_sha256=query.get('query_sha256'), rounds=[], terminal_reason=None)
            result['outcomes'].append(outcome)
            state = dict(query=query, outcome=outcome, selected=set(), nodes=nodes.get(qid))
            if qid in old_prompts:
                # A supplied historical prompt seal is part of reuse identity,
                # including at budget zero; mismatch must reject reuse outright.
                state['input_ids'] = _prompt(query, tokenizer, prompt_cache)
                prompt = dict(query_id=qid, prompt_sha256=sha256(state['input_ids']), prompt_tokens=len(state['input_ids']))
                if prompt != old_prompts[qid]:
                    raise ValueError('Primary prompt binding mismatch')
                result['prompts'].append(prompt)
            if qid in primary:
                kind, row = primary[qid]
                if kind == 'predictions':
                    accept(state, row['raw_response'], reused=True, original=row)
                else:
                    reject(state, row['reason'], reused=True, original=row)
            if outcome['terminal_reason'] is not None:
                continue
            # Zero-budget reuse never tokenizes or regenerates historical wires.
            if outcome['rounds'] and max_new_proposals == 0:
                outcome['terminal_reason'] = 'budget'
                continue
            if outcome['rounds']:
                if state['nodes'] is None:
                    outcome['terminal_reason'] = 'sidecar_invalid'
                    event(dict(kind='continuation_unavailable', query_id=qid, reason=sidecar_errors[qid]))
                    continue
                if not any(node['eligible'] and node['group_id'] not in state['selected'] for node in state['nodes'].values()):
                    outcome['terminal_reason'] = 'exhausted'
                    continue
            try:
                if 'input_ids' not in state:
                    state['input_ids'] = _prompt(query, tokenizer, prompt_cache)
                prompt = dict(query_id=qid, prompt_sha256=sha256(state['input_ids']), prompt_tokens=len(state['input_ids']))
                if qid not in old_prompts:
                    result['prompts'].append(prompt)
            except Exception as exc:
                reject(state, str(exc))
                continue
            active.append(state)
        while active:
            batch, states = [], []
            for state in active:
                outcome, qid = state['outcome'], state['query']['id']
                if outcome['terminal_reason'] is not None:
                    continue
                index = len(outcome['rounds'])
                if index > max_new_proposals:
                    outcome['terminal_reason'] = 'budget'
                    continue
                if index:
                    if state['nodes'] is None:
                        outcome['terminal_reason'] = 'sidecar_invalid'
                        event(dict(kind='continuation_unavailable', query_id=qid, reason=sidecar_errors[qid]))
                        continue
                    if not any(node['eligible'] and node['group_id'] not in state['selected'] for node in state['nodes'].values()):
                        outcome['terminal_reason'] = 'exhausted'
                        continue
                try:
                    batch.append(_prepare_round(state, tokenizer, response_cache, max_length)); states.append(state)
                except Exception as exc:
                    reject(state, str(exc))
            if not batch:
                break
            execute(batch, states)
            # Release tries and batch-only arrays before building the next round.
            del batch, states
    return result


def validate_proposal_inventory(queries, artifact, *, target_groups, max_new_proposals,
        primary_artifact=None, primary_query_ids=None):
    """Audit every wire, round, terminal state, source mask and model identity."""
    issues = []
    counts = Counter(queries=0, predictions=0, rejected=0, attempted_rounds=0, reused_primaries=0,
                     nonnull_proposals=0, extra_proposals=0, abstentions=0, exhausted=0, sidecar_failures=0)
    try:
        _budget(max_new_proposals)
        queries, by_id = _queries(queries)
        primary, historical_prompts = _primary_inventory(by_id, primary_artifact, primary_query_ids)
        groups, sidecar_errors = _sidecar_inventory(by_id, target_groups)
    except (ValueError, TypeError, KeyError) as exc:
        return dict(valid=False, issues=[str(exc)], **counts)
    counts['queries'] = len(queries)
    for query in queries:
        try:
            _whitelist(query)
        except (ValueError, TypeError, KeyError) as exc:
            issues.append(str(query.get('id')) + ':invalid_frozen_query:' + str(exc))
    if not isinstance(artifact, dict) or artifact.get('schema') != 'neural-proposals-v1':
        return dict(valid=False, issues=['invalid_proposal_schema'], **counts)
    arrays = {name: artifact.get(name) for name in ('predictions', 'rejected', 'outcomes', 'events', 'prompts')}
    if any(not isinstance(value, list) for value in arrays.values()):
        return dict(valid=False, issues=['invalid_artifact_inventory'], **counts)
    counts['predictions'], counts['rejected'] = len(arrays['predictions']), len(arrays['rejected'])
    references = {'predictions': Counter(), 'rejected': Counter()}
    identities, observed = set(), set()

    def issue(qid, reason):
        issues.append(str(qid) + ':' + reason)

    for outcome in arrays['outcomes']:
        if not isinstance(outcome, dict):
            issues.append('invalid_outcome'); continue
        qid = outcome.get('query_id')
        if not isinstance(qid, str) or qid not in by_id or qid in observed:
            issue(qid, 'unknown_or_duplicate_outcome'); continue
        observed.add(qid); query = by_id[qid]
        if outcome.get('query_sha256') != query.get('query_sha256'):
            issue(qid, 'outcome_query_hash_mismatch')
        rounds = outcome.get('rounds')
        if not isinstance(rounds, list) or not rounds or len(rounds) > 1 + max_new_proposals:
            issue(qid, 'invalid_round_inventory'); continue
        selected, stopped = set(), False
        for index, round_row in enumerate(rounds):
            counts['attempted_rounds'] += 1
            if not isinstance(round_row, dict) or type(round_row.get('index')) is not int or round_row['index'] != index:
                issue(qid, 'noncontiguous_rounds'); continue
            if stopped:
                issue(qid, 'continuation_after_stop')
            if index and (qid not in groups or not any(
                    n['eligible'] and n['group_id'] not in selected for n in groups.get(qid, {}).values())):
                issue(qid, 'extra_attempt_without_source_mask')
            reused = round_row.get('reused')
            if type(reused) is not bool or reused != (index == 0 and qid in primary):
                issue(qid, 'invalid_reused_flag')
            if reused:
                counts['reused_primaries'] += 1
            pred_ref, reject_ref = 'prediction_index' in round_row, 'rejection_index' in round_row
            status = round_row.get('status')
            if pred_ref and reject_ref:
                issue(qid, 'multiple_round_references')
            if pred_ref or reject_ref:
                kind = 'predictions' if pred_ref else 'rejected'
                ref = round_row.get('prediction_index' if pred_ref else 'rejection_index')
                if type(ref) is not int or not 0 <= ref < len(arrays[kind]):
                    issue(qid, 'invalid_round_reference'); continue
                references[kind][ref] += 1
                row = arrays[kind][ref]
                if not isinstance(row, dict) or row.get('query_id') != qid or row.get('query_sha256') != query.get('query_sha256'):
                    issue(qid, 'wire_query_hash_mismatch'); continue
                if reused and (kind, row) != primary.get(qid):
                    issue(qid, 'primary_not_preserved')
                if reject_ref:
                    if status != 'rejected' or not isinstance(row.get('reason'), str) or not row.get('reason'):
                        issue(qid, 'invalid_rejection')
                    stopped = True
                    continue
                try:
                    identities.add(_immutable(row.get('model_identity')))
                except (ValueError, TypeError):
                    issue(qid, 'invalid_model_identity')
                parsed = parse_anchor_prediction(row.get('raw_response'), query)
                if set(row) != _WIRE_KEYS or not parsed['valid']:
                    issue(qid, 'invalid_prediction_wire'); continue
                proposal = parsed['proposal']
                if proposal is None:
                    if index != 0 or status != 'abstained':
                        issue(qid, 'extra_null_wire_or_status')
                    counts['abstentions'] += 1; stopped = True
                elif status != 'accepted':
                    issue(qid, 'invalid_accepted_status')
                else:
                    counts['nonnull_proposals'] += 1
                    if index:
                        counts['extra_proposals'] += 1
                    node = groups.get(qid, {}).get(str(proposal['ast_node_id']))
                    if index and (node is None or not node['eligible'] or node['group_id'] in selected):
                        issue(qid, 'ineligible_or_duplicate_atomic_group')
                    if node is not None and node['eligible']:
                        selected.add(node['group_id'])
            elif index > 0 and status == 'abstained' and parse_anchor_prediction(round_row.get('raw_response'), query) == dict(valid=True, proposal=None, error=None):
                counts['abstentions'] += 1; stopped = True
            else:
                issue(qid, 'missing_round_reference')
        terminal = outcome.get('terminal_reason')
        last = rounds[-1] if isinstance(rounds[-1], dict) else {}
        if not isinstance(terminal, str):
            issue(qid, 'unknown_terminal_reason')
            continue
        if terminal == 'budget':
            if stopped or len(rounds) != 1 + max_new_proposals:
                issue(qid, 'premature_budget_terminal')
        elif terminal == 'abstained':
            if last.get('status') != 'abstained':
                issue(qid, 'invalid_abstention_terminal')
        elif terminal == 'exhausted':
            counts['exhausted'] += 1
            if stopped or qid not in groups or any(n['eligible'] and n['group_id'] not in selected for n in groups.get(qid, {}).values()):
                issue(qid, 'unproven_exhaustion')
        elif terminal == 'sidecar_invalid':
            counts['sidecar_failures'] += 1
            if stopped or qid not in sidecar_errors or len(rounds) != 1 or max_new_proposals == 0:
                issue(qid, 'invalid_sidecar_failure_terminal')
        elif terminal in {'rejected', 'generation_error', 'overlength', 'primary_rejected'}:
            if last.get('status') != 'rejected':
                issue(qid, 'failure_without_rejection')
            else:
                ref = last.get('rejection_index')
                if type(ref) is int and 0 <= ref < len(arrays['rejected']) and isinstance(arrays['rejected'][ref], dict):
                    reason = arrays['rejected'][ref].get('reason', '')
                    if isinstance(reason, str):
                        expected_terminal = ('primary_rejected' if last.get('reused') and len(rounds) == 1 else
                            'overlength' if reason.startswith('overlength') else
                            'generation_error' if reason.startswith('generation_error:') else 'rejected')
                        if terminal != expected_terminal:
                            issue(qid, 'failure_reason_mismatch')
        else:
            issue(qid, 'unknown_terminal_reason')
    if observed != set(by_id):
        issues.append('incomplete_outcome_inventory')
    for kind in references:
        if references[kind] != Counter(range(len(arrays[kind]))):
            issues.append('orphan_or_repeated_' + kind)
    if len(identities) > 1:
        issues.append('immutable_model_identity_mismatch')
    prompt_ids = set()
    historical_prompts = {p['query_id']: p for p in historical_prompts}
    for prompt in arrays['prompts']:
        if (not isinstance(prompt, dict) or not isinstance(prompt.get('query_id'), str) or prompt.get('query_id') not in by_id
                or prompt.get('query_id') in prompt_ids or not _HEX.fullmatch(str(prompt.get('prompt_sha256', '')))
                or type(prompt.get('prompt_tokens')) is not int or prompt['prompt_tokens'] < 1):
            issues.append('invalid_prompt_inventory')
        else:
            prompt_ids.add(prompt['query_id'])
            if prompt['query_id'] in historical_prompts and prompt != historical_prompts[prompt['query_id']]:
                issues.append('historical_prompt_binding_mismatch')
    if not set(historical_prompts) <= prompt_ids:
        issues.append('missing_historical_prompt_binding')
    return dict(valid=not issues, issues=sorted(set(issues)), **counts)


def proposal_count_metrics(artifact):
    """Report emitted hypotheses and attempted decoding cost without any labels."""
    sizes = []
    counts = Counter(predictions=len(artifact.get('predictions', [])), rejected=len(artifact.get('rejected', [])),
        nonnull_proposals=0, extra_proposals=0, attempted_rounds=0, reused_primaries=0,
        abstentions=0, exhausted=0, sidecar_failures=0, oom_retries=0)
    for outcome in artifact.get('outcomes', []):
        size = 0
        for round_row in outcome['rounds']:
            counts['attempted_rounds'] += 1
            counts['reused_primaries'] += bool(round_row.get('reused'))
            counts['abstentions'] += round_row.get('status') == 'abstained'
            if 'prediction_index' in round_row:
                raw = artifact['predictions'][round_row['prediction_index']]['raw_response']
                if json.loads(raw)['ast_node_id'] is not None:
                    size += 1
                    counts['nonnull_proposals'] += 1
                    counts['extra_proposals'] += round_row['index'] > 0
        sizes.append(size)
        counts['exhausted'] += outcome.get('terminal_reason') == 'exhausted'
        counts['sidecar_failures'] += outcome.get('terminal_reason') == 'sidecar_invalid'
    counts['oom_retries'] = sum(e.get('kind') == 'oom_retry' for e in artifact.get('events', []))
    return dict(counts, queries=len(sizes), mean_proposals=sum(sizes) / len(sizes) if sizes else 0,
        p95_proposals=sorted(sizes)[math.ceil(.95 * len(sizes)) - 1] if sizes else 0)


def score_candidate_proposals(rows, artifact, *, target_groups):
    """External top-one scores and source/finding atomic set recall, separately.

    Query rows accept ``target`` and/or ``positive_targets``. A positive carries
    ``target:{swc_id,ast_node_id}``, ``atomic_group_id`` and ``finding_ids``.
    ``required_positive_targets`` additionally accepts flattened source/finding
    records, including groups absent from every whitelist. Denominator-only rows
    have ``query:None`` and contribute no artificial prompt or top-one example.
    This evaluator never supplies labels back to decoding or source grouping.
    Inventory validation, including historical primary seals, precedes scoring.
    """
    from contract_evidence.collection.semantic_alignment import compatible
    rows = list(rows)
    by_id, sources = {}, {}
    for row in rows:
        query = row.get('query')
        if query is None:
            continue
        qid = query['id']; _whitelist(query)
        if qid in by_id and by_id[qid] != query:
            raise ValueError('Conflicting scorer query inventory')
        by_id[qid] = query
        source = row.get('source_sha256', query['snapshot_id'])
        if qid in sources and sources[qid] != source:
            raise ValueError('Conflicting scorer source identity')
        sources[qid] = source
    if not isinstance(artifact, dict) or artifact.get('schema') != 'neural-proposals-v1':
        raise ValueError('Scorer requires the multi-proposal artifact')
    groups, sidecar_errors = _sidecar_inventory(by_id, target_groups)
    outcomes, proposals, primary = {}, {}, {}
    references = Counter()
    immutable_models = set()
    emitted = {}
    for outcome in artifact.get('outcomes', []):
        qid = outcome.get('query_id')
        if qid not in by_id or qid in outcomes or outcome.get('query_sha256') != by_id[qid]['query_sha256']:
            raise ValueError('Scorer outcome/query inventory mismatch')
        outcomes[qid] = outcome
        proposals[qid] = []
        for round_row in outcome.get('rounds', []):
            if 'prediction_index' not in round_row:
                continue
            ref = round_row['prediction_index']
            if type(ref) is not int or not 0 <= ref < len(artifact['predictions']):
                raise ValueError('Scorer prediction reference invalid')
            references[ref] += 1
            wire = artifact['predictions'][ref]
            if set(wire) != _WIRE_KEYS or wire['query_id'] != qid or wire['query_sha256'] != by_id[qid]['query_sha256']:
                raise ValueError('Scorer wire/query mismatch')
            immutable_models.add(_immutable(wire['model_identity']))
            parsed = parse_anchor_prediction(wire['raw_response'], by_id[qid])
            if not parsed['valid']:
                raise ValueError('Scorer prediction invalid')
            proposal = parsed['proposal']
            if round_row['index'] == 0:
                primary[qid] = proposal
            if proposal is not None:
                proposals[qid].append(proposal)
                node = groups.get(qid, {}).get(str(proposal['ast_node_id']))
                if node and node['eligible']:
                    emitted.setdefault((sources[qid], node['group_id']), set()).add(proposal['swc_id'])
    if (set(outcomes) != set(by_id) or references != Counter(range(len(artifact.get('predictions', []))))
            or len(immutable_models) > 1):
        raise ValueError('Scorer incomplete or conflicting proposal inventory')
    top1 = Counter(examples=0, pointer_correct=0, category_correct=0, pair_correct=0,
        abstained=0, invalid_or_missing=0, context_targets=0, unsupported_targets=0,
        null_control_examples=0, null_control_nonnull=0)
    set_scores = Counter(examples=0, pointer_correct=0, pair_correct=0,
        supported_positive_targets=0, atomic_targets_hit=0, category_compatible_atomic_targets_hit=0)
    required = {}

    def add_positive(row, positive, *, fallback_finding):
        if not isinstance(positive, dict):
            raise ValueError('Invalid external positive target')
        target = positive.get('target', positive)
        group_id = positive.get('atomic_group_id')
        if group_id is None and row.get('query') is not None:
            node = groups.get(row['query']['id'], {}).get(str(target.get('ast_node_id')))
            group_id = node['group_id'] if node and node['eligible'] else None
        # Unsupported/context positives remain reported outside atomic recall.
        if group_id is None:
            return
        source = positive.get('source_sha256', row.get('source_sha256', (row.get('query') or {}).get('snapshot_id')))
        findings = positive.get('finding_ids') or [positive.get('finding_id', fallback_finding)]
        swc = target.get('swc_id', positive.get('swc_id'))
        if not isinstance(source, str) or not isinstance(group_id, str) or not group_id or not isinstance(swc, str):
            raise ValueError('External positive source/group/category required')
        for finding in findings:
            if not isinstance(finding, str) or not finding:
                raise ValueError('External positive finding identity required')
            required.setdefault((source, finding, group_id), set()).add(swc)

    for row_index, row in enumerate(rows):
        query = row.get('query')
        fallback = row.get('finding_id', row.get('id', query['id'] if query else 'row:' + str(row_index)))
        for positive in row.get('positive_targets', []):
            add_positive(row, positive, fallback_finding=fallback)
        for positive in row.get('required_positive_targets', []):
            add_positive(row, positive, fallback_finding=fallback)
        if query is None:
            continue
        qid = query['id']; top1['examples'] += 1; set_scores['examples'] += 1
        targets = ([row['target']] if 'target' in row else
            [positive['target'] for positive in row.get('positive_targets', [])])
        if 'target' in row and not row.get('positive_targets') and row['target'].get('ast_node_id') is not None:
            add_positive(row, dict(target=row['target']), fallback_finding=fallback)
        if qid not in primary:
            top1['invalid_or_missing'] += 1
        else:
            actual = primary[qid]
            if actual is None:
                top1['abstained'] += 1
                actual = dict(swc_id=None, ast_node_id=None)
            else:
                node = groups.get(qid, {}).get(str(actual['ast_node_id']))
                public = next(n for n in query['allowed_nodes'] if n['ast_node_id'] == actual['ast_node_id'])
                top1['context_targets'] += public['context_only']
                top1['unsupported_targets'] += not public['context_only'] and (node is None or not node['eligible'])
            top1['pointer_correct'] += any(actual['ast_node_id'] == t['ast_node_id'] for t in targets)
            top1['category_correct'] += any(actual['swc_id'] == t['swc_id'] for t in targets)
            top1['pair_correct'] += actual in targets
        null_control = bool(targets) and all(t == dict(swc_id=None, ast_node_id=None) for t in targets)
        top1['null_control_examples'] += null_control
        top1['null_control_nonnull'] += null_control and bool(proposals[qid])
        candidates = proposals[qid]
        if qid in primary and primary[qid] is None:
            candidates = candidates + [dict(swc_id=None, ast_node_id=None)]
        set_scores['pointer_correct'] += any(p['ast_node_id'] == t['ast_node_id'] for p in candidates for t in targets)
        set_scores['pair_correct'] += any(p == t for p in candidates for t in targets)
    set_scores['supported_positive_targets'] = len(required)
    for (source, _finding, group_id), categories in required.items():
        predicted_categories = emitted.get((source, group_id), set())
        set_scores['atomic_targets_hit'] += bool(predicted_categories)
        set_scores['category_compatible_atomic_targets_hit'] += any(compatible(p, t) for p in predicted_categories for t in categories)
    top1 = dict(top1)
    for name in ('pointer_correct', 'category_correct', 'pair_correct'):
        top1[name + '_accuracy'] = top1[name] / top1['examples'] if top1['examples'] else None
    set_scores = dict(set_scores)
    denominator = set_scores['supported_positive_targets']
    set_scores['atomic_recall'] = set_scores['atomic_targets_hit'] / denominator if denominator else None
    set_scores['category_compatible_atomic_recall'] = set_scores['category_compatible_atomic_targets_hit'] / denominator if denominator else None
    set_scores['pointer_accuracy'] = set_scores['pointer_correct'] / set_scores['examples'] if set_scores['examples'] else None
    set_scores['pair_accuracy'] = set_scores['pair_correct'] / set_scores['examples'] if set_scores['examples'] else None
    return dict(top1=top1, set=set_scores, cost=proposal_count_metrics(artifact), sidecar_unavailable_queries=len(sidecar_errors))
