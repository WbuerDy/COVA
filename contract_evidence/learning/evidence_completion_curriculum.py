"""Train-only views of controlled, source-bound evidence completion tasks.

Views vary identifiers, packet masks and recoverable organization. They are not
new independent cases or examples of naturally missing downstream evidence.
"""
from __future__ import annotations

import copy
import hashlib
from itertools import combinations
import json
import random
import re

import contract_evidence.learning.evidence_completion as environment


def _digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def _rng(episode, seed, purpose):
    return random.Random(int(_digest(f'{purpose}:{episode["episode_id"]}:{seed}')[:16],16))


def _train_episode(episode, seed):
    if episode.get('split')!='train':
        raise ValueError('Evidence curriculum is restricted to split=train')
    if type(seed) is not int:
        raise ValueError('Curriculum seed must be an integer')
    if episode.get('variant') not in ('organize','retrieve','unavailable'):
        raise ValueError('A declared completion variant is required')
    ids=[row['id'] for row in episode['catalog']]
    required=episode['required_ids']
    if (len(ids)!=len(set(ids)) or any(not isinstance(key,str) or not re.fullmatch(r'E\d+',key) for key in ids)
            or len(required)<2 or len(required)!=len(set(required)) or not set(required)<=set(ids)
            or not set(episode['initial_visible_ids'])<=set(ids)):
        raise ValueError('Distinct catalog IDs and source-bound required/visible IDs are required')
    if not set(episode['initial_visible_ids'])-set(required):
        raise ValueError('An initially visible reviewed distractor must be preserved')


def _mask_options(episode):
    required=list(episode['required_ids'])
    options=[(key,) for key in required]
    if len(required)>2:
        # All singletons and bounded two-snippet gaps; no view hides every premise.
        options.extend(combinations(required,2))
    distractors=set(episode['initial_visible_ids'])-set(required)
    def disconnects(hidden):
        visible=set(required)-set(hidden)
        return len(visible)>=2 and not any(
            witnesses<=visible|distractors
            for edge in episode['required_relations']
            for witnesses in environment._support_sets(episode,(edge['from'],edge['relation'],edge['to'])))
    cuts=[hidden for hidden in options if disconnects(hidden)]
    if cuts:
        prioritized=[cuts[0]]
        original_hidden=set(required)-set(episode['initial_visible_ids'])
        if len(original_hidden)==1:
            original=(next(iter(original_hidden)),)
            if original not in prioritized:prioritized.append(original)
        for hidden in cuts+options:
            if hidden not in prioritized:prioritized.append(hidden)
        return prioritized
    return options


def augment_episode(episode, *, seed):
    """Return a deterministic deep-copied train view, preserving its base identity.

    seed % mask_count cycles every required singleton and the legal double masks.
    All source paths, hashes, quotes, code and project/case provenance are copied
    unchanged. Private truth ID references are renamed consistently.
    """
    _train_episode(episode,seed)
    result=copy.deepcopy(episode)
    rng=_rng(episode,seed,'identifiers-and-order')
    old_ids=[row['id'] for row in episode['catalog']]
    numbers=[number for number in range(10,999) if 'E'+str(number) not in old_ids]
    if len(numbers)<len(old_ids):
        raise ValueError('Insufficient distinct E-number identifiers')
    mapping=dict(zip(old_ids,('E'+str(number) for number in rng.sample(numbers,len(old_ids)))))
    for row in result['catalog']:
        row['id']=mapping[row['id']]
    for field in ('required_relations','allowed_relations','rejected_relations'):
        for edge in result.get(field,[]):
            edge['from']=mapping[edge['from']];edge['to']=mapping[edge['to']]
    for field in ('relation_supports','rejected_relation_supports'):
        for support in result.get(field,[]):
            support['from']=mapping[support['from']];support['to']=mapping[support['to']]
            support['evidence']=[mapping[key] for key in support['evidence']]
    required=list(episode['required_ids'])
    reviewed=[key for key in episode['initial_visible_ids'] if key not in required]
    reviewed_id=rng.choice(reviewed)
    options=[()] if episode['variant']=='organize' else _mask_options(episode)
    mask_index=seed%len(options)
    hidden=set(options[mask_index])
    result['required_ids']=[mapping[key] for key in required]
    result['initial_visible_ids']=[mapping[key] for key in required if key not in hidden]+[mapping[reviewed_id]]
    result['unavailable_ids']=([mapping[rng.choice(sorted(hidden))]]
                               if episode['variant']=='unavailable' else [])
    rng.shuffle(result['catalog']);rng.shuffle(result['initial_visible_ids']);rng.shuffle(result['required_ids'])
    view_id='ecv-'+_digest(json.dumps(dict(base=episode['episode_id'],seed=seed,
                            mapping=mapping,hidden=sorted(hidden)),sort_keys=True))[:20]
    result['view_id']=view_id
    result['curriculum']=dict(schema='controlled-evidence-training-view-v1',seed=seed,
        base_episode_id=episode['episode_id'],view_id=view_id,id_mapping=mapping,
        hidden_required_ids=sorted(mapping[key] for key in hidden),mask_index=mask_index,
        mask_count=len(options),mask_kind=('none' if not hidden else 'singleton' if len(hidden)==1 else 'double'),
        controlled_source_mask=True,independent_new_case=False)
    return result


def recovery_state(episode, *, root, seed):
    """Return reset or a real irrelevant-read prefix with recoverable selection.

    seed % 3 selects reset, a harmless extra read, or an extra read whose current
    organization omits visible required premises. No tool return is fabricated,
    and no unreviewed edge is declared false to create an artificial mistake.
    """
    _train_episode(episode,seed)
    state=environment.reset(episode)
    mode=seed%3
    if mode==0:
        return state
    required=set(episode['required_ids'])
    visible=set(state['visible_ids'])
    irrelevant=[row['id'] for row in episode['catalog'] if row['id'] not in required|visible]
    if not irrelevant:
        raise ValueError('Recovery needs an unseen nonrequired source snippet')
    rng=_rng(episode,seed,'recovery')
    request=rng.choice(irrelevant)
    selected=list(state['visible_ids']) if mode==1 else [rng.choice(sorted(visible-required))]
    action=dict(evidence=selected,relations=[],requests=[request],status='continue',missing=[])
    state=environment.step(episode,state,json.dumps(action),root=root)
    if state.get('invalid_reason'):
        raise ValueError('Recovery source integrity failure: '+state['invalid_reason'])
    if state['tool_results'][-1]['status']!='retrieved':
        raise ValueError('A recovery distractor must be a real available source return')
    return state
