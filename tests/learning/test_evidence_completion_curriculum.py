"""Training views must vary IDs and gaps without inventing source facts."""
import copy
import hashlib
import importlib
import json
from pathlib import Path
import tempfile
import unittest

from contract_evidence.learning import evidence_completion as environment


SOURCE = (
    'pragma solidity ^0.8.0;\n'
    'contract Bank {\n'
    'function pay(uint amount) external {\n'
    'require(amount > 0);\n'
    '(bool sent,) = recipient.call{value:amount}("");\n'
    'require(sent);\n'
    '}\n'
    'function other() external pure returns(uint) { return 10; }\n'
    'function another() external pure returns(uint) { return 11; }\n'
    '}\n'
)


def module():
    try:
        return importlib.import_module('contract_evidence.learning.evidence_completion_curriculum')
    except ModuleNotFoundError as error:
        raise AssertionError('The train-only evidence completion curriculum is missing') from error


def episodes(root):
    path = root/'source.sol';path.write_text(SOURCE)
    edges = [['entry','passes_value_to','guard'], ['guard','guards','call'],
             ['result','checks_result_of','call']]
    case = dict(case_id='train-bank', source_record_id='train-source', source_path=path.name,
        source_sha256=hashlib.sha256(path.read_bytes()).hexdigest(), project_id='train-project',
        family='call_result_handling', claim_true='pay checks amount and requires the call result.',
        claim_false='pay discards the call result.',
        evidence_spans=[dict(key=key,start_line=n,end_line=n,quote=SOURCE.splitlines()[n-1])
            for key,n in [('entry',3),('guard',4),('call',5),('result',6),('other',8),('another',9)]],
        required_keys=['entry','guard','call','result'], relation=edges,
        allowed_relations=edges+[['entry','precedes','result']], missing_key='guard',
        review=dict(rationale='Direct source review of the local check/call/result sequence.',
                    relation_inventory_rationale='Includes the supported entry-to-result order.',
                    required_scope_rationale='The amount check, call and result check are the scoped chain.'))
    rows=environment.build_completion_episodes(case,root=root,split='train',split_group='project-bank')
    for ep in rows:
        ep['relation_supports']=[dict(edge,evidence=[edge['from'],edge['to']])
                                 for edge in ep['allowed_relations']]
        # The function entry establishes the scope tying the guard to this call.
        for support in ep['relation_supports']:
            if support['relation']=='guards':support['evidence'].append(ep['required_ids'][0])
    return {ep['variant']:ep for ep in rows}


def edge_set(edges):
    return {(row['from'],row['relation'],row['to']) for row in edges}


class EvidenceCompletionCurriculumTests(unittest.TestCase):
    def test_remapping_is_consistent_reproducible_and_source_immutable(self):
        with tempfile.TemporaryDirectory() as tmp:
            original=episodes(Path(tmp))['retrieve'];before=copy.deepcopy(original)
            augmented=module().augment_episode(original,seed=13)
            self.assertEqual(original,before)
            self.assertEqual(augmented,module().augment_episode(original,seed=13))
            self.assertEqual(augmented['episode_id'],original['episode_id'])
            self.assertNotEqual(augmented['view_id'],module().augment_episode(original,seed=14)['view_id'])
            mapping=augmented['curriculum']['id_mapping']
            self.assertEqual(set(mapping),{row['id'] for row in original['catalog']})
            self.assertEqual(len(set(mapping.values())),len(mapping))
            self.assertFalse(set(mapping)&set(mapping.values()))
            self.assertTrue(all(value[0]=='E' and value[1:].isdigit() for value in mapping.values()))
            by_id={row['id']:row for row in augmented['catalog']}
            for row in original['catalog']:
                expected=dict(row,id=mapping[row['id']])
                self.assertEqual(by_id[mapping[row['id']]],expected)
            self.assertEqual(augmented['provenance'],original['provenance'])
            for field in ('required_relations','allowed_relations'):
                expected={(mapping[a],relation,mapping[b]) for a,relation,b in edge_set(original[field])}
                self.assertEqual(edge_set(augmented[field]),expected)
            for old,new in zip(original['relation_supports'],augmented['relation_supports']):
                self.assertEqual(new,dict(old,**{'from':mapping[old['from']],
                    'to':mapping[old['to']],'evidence':[mapping[key] for key in old['evidence']]}))
            self.assertEqual(set(augmented['required_ids']),{mapping[key] for key in original['required_ids']})
            augmented['catalog'][0]['quote']='modified only in returned copy'
            self.assertEqual(original,before)

    def test_masks_cover_all_singletons_and_a_disconnected_two_hidden_view(self):
        with tempfile.TemporaryDirectory() as tmp:
            for variant in ('retrieve','unavailable'):
                base=episodes(Path(tmp))[variant];original_required=set(base['required_ids'])
                singletons=set();pairs=set();disconnected=False
                for seed in range(30):
                    ep=module().augment_episode(base,seed=seed);mapping=ep['curriculum']['id_mapping']
                    inverse={v:k for k,v in mapping.items()}
                    required=set(ep['required_ids']);visible=set(ep['initial_visible_ids'])
                    hidden=required-visible
                    self.assertTrue(1<=len(hidden)<=2)
                    self.assertTrue(required&visible)
                    reviewed=set(base['initial_visible_ids'])-original_required
                    self.assertTrue(visible&{mapping[key] for key in reviewed})
                    if len(hidden)==1:singletons|={inverse[next(iter(hidden))]}
                    else:pairs.add(tuple(sorted(inverse[key] for key in hidden)))
                    visible_required=required&visible
                    if len(visible_required)>=2 and not any(
                        edge['from'] in visible_required and edge['to'] in visible_required
                        for edge in ep['required_relations']):disconnected=True
                    if variant=='unavailable':
                        self.assertEqual(len(ep['unavailable_ids']),1)
                        self.assertTrue(set(ep['unavailable_ids'])<=hidden)
                    else:self.assertEqual(ep['unavailable_ids'],[])
                self.assertEqual(singletons,original_required)
                self.assertTrue(pairs)
                self.assertTrue(disconnected)

    def test_organize_keeps_required_visible_but_changes_order_and_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=episodes(Path(tmp))['organize'];orders=set()
            for seed in range(8):
                ep=module().augment_episode(base,seed=seed)
                self.assertTrue(set(ep['required_ids'])<=set(ep['initial_visible_ids']))
                self.assertEqual(ep['unavailable_ids'],[])
                inverse={v:k for k,v in ep['curriculum']['id_mapping'].items()}
                orders.add(tuple(inverse[row['id']] for row in ep['catalog']))
            self.assertGreater(len(orders),1)

    def test_validation_and_test_cannot_enter_curriculum_or_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            for split in ('validation','test'):
                base=episodes(Path(tmp))['retrieve'];base['split']=split
                for method,extra in [(module().augment_episode,{}),(module().recovery_state,{'root':Path(tmp)})]:
                    with self.assertRaisesRegex(ValueError,'train'):
                        method(base,seed=0,**extra)

    def test_recovery_uses_real_irrelevant_reads_or_reset_and_keeps_no_cost(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);base=episodes(root)['retrieve']
            ep=module().augment_episode(base,seed=1)
            self.assertEqual(module().recovery_state(ep,root=root,seed=0),environment.reset(ep))
            for seed in (1,2):
                state=module().recovery_state(ep,root=root,seed=seed)
                self.assertFalse(state['done']);self.assertIsNone(state['invalid_reason'])
                self.assertEqual(len(state['attempted_ids']),1)
                result=state['tool_results'][0];self.assertEqual(result['status'],'retrieved')
                self.assertNotIn(result['id'],ep['required_ids'])
                self.assertNotIn(result['id'],ep['initial_visible_ids'])
                snippet=next(row for row in ep['catalog'] if row['id']==result['id'])
                self.assertEqual(result['code'],snippet['code'])
                self.assertEqual(result['source_sha256'],hashlib.sha256((root/'source.sol').read_bytes()).hexdigest())
                self.assertEqual(state['unsupported_history'],0)
                if seed==2:
                    self.assertFalse(set(state['last_action']['evidence'])&set(ep['required_ids']))
                    self.assertTrue(set(state['visible_ids'])&set(ep['required_ids']))

    def test_teacher_repairs_every_view_via_real_steps_and_exact_terminal_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for base in episodes(root).values():
                for seed in range(18):
                    ep=module().augment_episode(base,seed=seed)
                    state=module().recovery_state(ep,root=root,seed=seed)
                    trajectory=environment.demonstration(ep,root=root,initial_state=state)
                    supports={(row['from'],row['relation'],row['to']):set(row['evidence'])
                              for row in ep['relation_supports']}
                    for decision in trajectory:
                        self.assertEqual(decision['state'],state)
                        for edge in decision['action']['relations']:
                            self.assertTrue(supports[(edge['from'],edge['relation'],edge['to'])]
                                            <=set(state['visible_ids']))
                        state=environment.step(ep,state,json.dumps(decision['action']),root=root)
                    score=environment.score_state(ep,state)
                    self.assertTrue(score['exact'],(base['variant'],seed,score))
                    self.assertEqual(score['reward'],1.0)
                    prompt=json.dumps(environment.build_messages(ep,environment.reset(ep)))
                    for private in ('curriculum','id_mapping','view_id','hidden_required_ids'):
                        self.assertNotIn(private,prompt)

    def test_mask_can_hide_a_bridge_while_leaving_the_edge_endpoints_visible(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);base=episodes(root)['retrieve'];covered=False
            for seed in range(30):
                ep=module().augment_episode(base,seed=seed);state=environment.reset(ep)
                visible=set(state['visible_ids'])
                for support in ep['relation_supports']:
                    if ({support['from'],support['to']}<=visible and not set(support['evidence'])<=visible):
                        covered=True
                        first=environment.demonstration(ep,root=root,initial_state=state)[0]['action']
                        self.assertNotIn((support['from'],support['relation'],support['to']),edge_set(first['relations']))
            self.assertTrue(covered)

    def test_first_three_node_mask_cuts_center_then_preserves_original_decisive_gap(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=episodes(Path(tmp))['retrieve'];entry,guard,call,result=base['required_ids']
            distractor=next(key for key in base['initial_visible_ids'] if key not in base['required_ids'])
            base['required_ids']=[entry,call,result]
            base['required_relations']=[dict(from_=entry,relation='passes_value_to',to=call),
                                        dict(from_=result,relation='checks_result_of',to=call)]
            for edge in base['required_relations']:edge['from']=edge.pop('from_')
            base['allowed_relations']=copy.deepcopy(base['required_relations'])
            base['relation_supports']=[dict(edge,evidence=[edge['from'],edge['to']])
                                      for edge in base['required_relations']]
            base['initial_visible_ids']=[call,result,distractor]
            first=module().augment_episode(base,seed=0)
            second=module().augment_episode(base,seed=1)
            self.assertEqual(first['curriculum']['hidden_required_ids'],[first['curriculum']['id_mapping'][call]])
            self.assertEqual(second['curriculum']['hidden_required_ids'],[second['curriculum']['id_mapping'][entry]])

    def test_first_four_node_mask_is_a_graph_cut_and_full_cycle_is_unique(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=episodes(Path(tmp))['retrieve'];required=base['required_ids']
            original_hidden=set(required)-set(base['initial_visible_ids'])
            first=module().augment_episode(base,seed=0)
            visible=set(first['initial_visible_ids'])
            self.assertEqual(len(first['curriculum']['hidden_required_ids']),2)
            self.assertGreaterEqual(len(visible&set(first['required_ids'])),2)
            supports={(row['from'],row['relation'],row['to']):set(row['evidence'])
                      for row in first['relation_supports']}
            self.assertFalse(any(supports[(edge['from'],edge['relation'],edge['to'])]<=visible
                                 for edge in first['required_relations']))
            second=module().augment_episode(base,seed=1)
            self.assertEqual(set(second['curriculum']['hidden_required_ids']),
                             {second['curriculum']['id_mapping'][key] for key in original_hidden})
            masks=[]
            for seed in range(first['curriculum']['mask_count']):
                ep=module().augment_episode(base,seed=seed)
                inverse={v:k for k,v in ep['curriculum']['id_mapping'].items()}
                masks.append(frozenset(inverse[key] for key in ep['curriculum']['hidden_required_ids']))
            self.assertEqual(len(masks),10)
            self.assertEqual(len(set(masks)),10)
            self.assertEqual({mask for mask in masks if len(mask)==1},{frozenset([key]) for key in required})

    def test_tampered_source_cannot_be_injected_as_a_recovery_return(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);ep=module().augment_episode(episodes(root)['retrieve'],seed=1)
            before=copy.deepcopy(ep);(root/'source.sol').write_text(SOURCE+'// changed\n')
            with self.assertRaisesRegex(ValueError,'integrity|hash'):
                module().recovery_state(ep,root=root,seed=1)
            self.assertEqual(ep,before)


if __name__=='__main__':unittest.main()
