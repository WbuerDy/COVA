"""Actual response-trie decision supervision, with no constant-token loss.

Each canonical response is tokenized whole, exactly as the runtime does. The
teacher-forced chat continuation must contain those same complete token IDs.
"""
from collections import defaultdict
import math

from .neural_anchor_schema import (anchor_messages, canonical_json,
    parse_anchor_prediction, response_options)
from .small_model_training import chat_ids
from contract_evidence.runtime.neural_anchor_inference import TokenTrie


def encode_decision_row(row, tokenizer, max_length):
    if type(max_length) is not int or max_length <= 0:
        raise ValueError('max_length must be positive')
    query = row['query']; messages = anchor_messages(query)
    if tokenizer.eos_token_id is None: raise ValueError('actual tokenizer EOS required')
    prompt = chat_ids(tokenizer, messages, generation=True)
    sequences = [list(tokenizer.encode(text, add_special_tokens=False)) + [tokenizer.eos_token_id]
                 for text in response_options(query)]
    trie = TokenTrie(sequences)
    unique, by_atomic = [], defaultdict(list)
    seen = set()
    for positive in row['positive_targets']:
        target = positive['target']
        text = canonical_json(dict(swc_id=target['swc_id'], ast_node_id=target['ast_node_id']))
        parsed = parse_anchor_prediction(text, query)
        if not parsed['valid'] or parsed['proposal'] is None:
            raise ValueError('verified positive must be an actual allowed paired target')
        key = (positive['atomic_group_id'], text)
        if key in seen: continue
        seen.add(key); unique.append((positive, text)); by_atomic[key[0]].append(text)
    if not unique: raise ValueError('at least one verified positive target required')
    features = []
    for positive, text in unique:
        full = chat_ids(tokenizer, messages + [dict(role='assistant', content=text)])
        sequence = list(tokenizer.encode(text, add_special_tokens=False)) + [tokenizer.eos_token_id]
        if full[:len(prompt)] != prompt or full[len(prompt):len(prompt) + len(sequence)] != sequence:
            raise ValueError('whole canonical response tokenization does not align with actual chat continuation')
        if len(full) > max_length:
            raise ValueError('training row exceeds max_length; truncation forbidden')
        labels, decisions = [-100] * len(full), []
        for offset, token in enumerate(sequence):
            allowed = trie.allowed(sequence[:offset])
            if token not in allowed: raise ValueError('canonical target outside actual response trie')
            if len(allowed) > 1:
                position = len(prompt) + offset
                labels[position] = token
                decisions.append(dict(position=position, allowed_token_ids=allowed, target_token_id=token))
        if not decisions: raise ValueError('no actual response decisions')
        atomic = positive['atomic_group_id']
        features.append(dict(input_ids=full, attention_mask=[1] * len(full), labels=labels,
            decisions=decisions, weight=1.0 / (len(by_atomic) * len(by_atomic[atomic])),
            atomic_group_id=atomic, query_id=query['id'], finding_ids=list(positive.get('finding_ids', []))))
    return features


def pad_decision_features(features, pad_token_id):
    if not features: raise ValueError('nonempty decision features required')
    width = max(len(f['input_ids']) for f in features)
    result = {key: [] for key in ('input_ids', 'attention_mask', 'labels', 'decisions', 'weights')}
    for feature in features:
        extra = width - len(feature['input_ids'])
        result['input_ids'].append(feature['input_ids'] + [pad_token_id] * extra)
        result['attention_mask'].append(feature['attention_mask'] + [0] * extra)
        result['labels'].append(feature['labels'] + [-100] * extra)
        result['decisions'].append(feature['decisions'])
        result['weights'].append(float(feature['weight']))
    return result


def constrained_decision_loss(logits, decisions, weights=None):
    """Causal next-token CE normalized over allowed children at real branches."""
    import torch
    if logits.ndim != 3 or len(decisions) != logits.shape[0]:
        raise ValueError('decision/logit batch mismatch')
    weights = [1.0] * len(decisions) if weights is None else weights
    if len(weights) != len(decisions): raise ValueError('decision weight batch mismatch')
    terms = []
    for batch, (choices, weight) in enumerate(zip(decisions, weights)):
        if not choices or not math.isfinite(float(weight)) or float(weight) <= 0:
            raise ValueError('positive finite example weights and decisions required')
        branches = []
        for choice in choices:
            position = choice['position']; allowed = choice['allowed_token_ids']; target = choice['target_token_id']
            if (type(position) is not int or not 1 <= position < logits.shape[1]
                    or len(allowed) < 2 or len(set(allowed)) != len(allowed)
                    or target not in allowed or min(allowed) < 0 or max(allowed) >= logits.shape[2]):
                raise ValueError('invalid actual trie branch')
            selection = logits[batch, position - 1, allowed].float()
            branches.append(torch.logsumexp(selection, dim=0) - selection[allowed.index(target)])
        terms.append(torch.stack(branches).mean() * float(weight))
    return torch.stack(terms).sum() / len(terms)


def checkpoint_is_better(candidate, previous):
    def key(value):
        recall = float(value['atomic_set_recall']); loss = float(value['decision_loss'])
        if not math.isfinite(recall) or not math.isfinite(loss): raise ValueError('finite checkpoint metrics required')
        return (-recall, int(value['emitted_targets']), loss, float(value['epoch']))
    return previous is None or key(candidate) < key(previous)


def encode_decision_corpus(rows, tokenizer, max_length):
    """Equal total mass per finding, then distinct site, then equivalent views.

    Normalize weights to mean one so minibatch size, rather than each batch's
    observed weight sum, is the loss denominator. A repeated alarm then cannot
    gain influence merely by landing alone in an optimizer minibatch.
    """
    features, sites, counts = [], defaultdict(set), defaultdict(int)
    for row in rows:
        for feature in encode_decision_row(row,tokenizer,max_length):
            findings = feature['finding_ids'] or ['query:'+row['query']['id']]
            identities = [(row.get('source_sha256',row['query'].get('snapshot_id')),f,feature['atomic_group_id']) for f in findings]
            feature['_finding_sites'] = identities
            for source,finding,atomic in identities:
                sites[(source,finding)].add(atomic); counts[(source,finding,atomic)] += 1
            features.append(feature)
    for feature in features:
        feature['weight'] = sum(1.0/(len(sites[(s,f)])*counts[(s,f,a)]) for s,f,a in feature.pop('_finding_sites'))
    if features:
        mean = sum(f['weight'] for f in features)/len(features)
        for feature in features: feature['weight'] /= mean
    return features
