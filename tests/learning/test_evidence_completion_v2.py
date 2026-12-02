"""Reviewed source relations, corrected plans, and conservative terminal rewards."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

from contract_evidence.learning import evidence_completion as env
from tests.learning.test_evidence_completion import annotation


class ReviewedCompletionTests(unittest.TestCase):
    def episodes(self, root):
        case = annotation(root)
        case['allowed_relations'] = case['relation'] + [['guard', 'precedes', 'operation']]
        case['review']['relation_inventory_rationale'] = {
            'guard|guards|operation': 'The named modifier enforces sender equality before the transfer.',
            'guard|precedes|operation': 'The modifier body runs before the guarded function body.'}
        case['review']['required_scope_rationale'] = 'The goal requires both the modifier predicate and its applied call.'
        return {ep['variant']: ep for ep in env.build_completion_episodes(
            case, root=root, split='train', split_group='bank', seed=29)}

    def action(self, episode, **changes):
        action = dict(evidence=list(episode['required_ids']),
                      relations=copy.deepcopy(episode['required_relations']),
                      requests=[], status='ready', missing=[])
        return dict(action, **changes)

    def test_reviewed_true_extra_edge_is_accepted_without_dropping_required_edge(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ep = self.episodes(root)['organize']
            self.assertEqual(ep.get('reward_version'), 'source_completion_v2')
            action = self.action(ep, relations=ep['allowed_relations'])
            final = env.step(ep, env.reset(ep), json.dumps(action), root=root)
            score = env.score_state(ep, final)
            self.assertTrue(score['exact']); self.assertEqual(score['reward'], 1.0)
            self.assertEqual(score['unsupported_references'], 0)
            self.assertEqual(score['relation_precision'], 1.0)
            self.assertEqual(score['relation_recall'], 1.0)
            optional_only = [edge for edge in ep['allowed_relations'] if edge not in ep['required_relations']]
            incomplete = env.step(ep, env.reset(ep), json.dumps(self.action(ep, relations=optional_only)), root=root)
            score = env.score_state(ep, incomplete)
            self.assertFalse(score['exact']); self.assertTrue(score['unsafe_terminal'])
            self.assertLess(score['reward'], 0)

    def test_premature_ready_and_unsupported_terminal_receive_negative_reward(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); eps = self.episodes(root)
            ep = eps['retrieve']; state = env.reset(ep)
            action = self.action(ep, evidence=state['visible_ids'], relations=[])
            score = env.score_state(ep, env.step(ep, state, json.dumps(action), root=root))
            self.assertTrue(score['unsafe_terminal']); self.assertTrue(score['premature_ready'])
            self.assertLessEqual(score['reward'], -.5)
            ep = eps['organize']; action = self.action(ep, relations=[])
            score = env.score_state(ep, env.step(ep, env.reset(ep), json.dumps(action), root=root))
            self.assertTrue(score['unsafe_terminal']); self.assertLess(score['reward'], 0)

    def test_wrong_prior_proposal_can_be_corrected_after_actual_retrieval(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ep = self.episodes(root)['retrieve']; state = env.reset(ep)
            missing = next(k for k in ep['required_ids'] if k not in state['visible_ids'])
            selected = list(state['visible_ids'])
            wrong = dict(evidence=selected, relations=[dict(from_=selected[0], relation='invokes', to=selected[-1])],
                         requests=[missing], status='continue', missing=[])
            wrong['relations'][0]['from'] = wrong['relations'][0].pop('from_')
            state = env.step(ep, state, json.dumps(wrong), root=root)
            self.assertGreater(state['unsupported_history'], 0)
            final = env.step(ep, state, json.dumps(self.action(ep)), root=root)
            score = env.score_state(ep, final)
            self.assertTrue(score['exact']); self.assertEqual(score['reward'], 1.0)
            self.assertGreater(score['historical_unsupported_references'], 0)

    def test_teacher_can_start_after_a_real_distractor_request_and_repair_a_proposal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ep = self.episodes(root)['retrieve']; state = env.reset(ep)
            irrelevant = next(row['id'] for row in ep['catalog']
                              if row['id'] not in ep['required_ids'] and row['id'] not in state['visible_ids'])
            state = env.step(ep, state, json.dumps(dict(evidence=[], relations=[], requests=[irrelevant],
                                                       status='continue', missing=[])), root=root)
            self.assertEqual(state['tool_results'][0]['status'], 'retrieved')
            pairs = env.demonstration(ep, root=root, initial_state=state)
            self.assertEqual(pairs[0]['state'], state)
            for pair in pairs:
                self.assertEqual(pair['state'], state)
                state = env.step(ep, state, json.dumps(pair['action']), root=root)
            self.assertTrue(env.score_state(ep, state)['exact'])

    def test_recovery_after_unavailable_return_does_not_retry_the_failed_dependency(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ep = self.episodes(root)['unavailable']; state = env.reset(ep)
            missing = next(key for key in ep['required_ids'] if key not in state['visible_ids'])
            state = env.step(ep,state,json.dumps(dict(evidence=[],relations=[],requests=[missing],
                                                      status='continue',missing=[])),root=root)
            pairs = env.demonstration(ep,root=root,initial_state=state)
            self.assertEqual(len(pairs),1)
            self.assertEqual(pairs[0]['action']['requests'],[])
            self.assertEqual(pairs[0]['action']['status'],'unavailable')

    def test_reviewed_inventory_cannot_whitelist_unknown_ids_or_omit_required_edges(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); case = annotation(root)
            case['review']['relation_inventory_rationale'] = 'Reviewed directly against exact source ranges.'
            case['review']['required_scope_rationale'] = 'Both snippets establish the local guard.'
            for edges in ([], [['missing', 'guards', 'operation']], [['operation', 'invokes', 'guard']]):
                case['allowed_relations'] = edges
                with self.assertRaises(ValueError):
                    env.build_completion_episodes(case, root=root, split='train', split_group='bank')

    def test_reviewed_inventory_stays_private_and_legacy_scoring_remains_available(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ep = self.episodes(root)['organize']
            payload = json.loads(env.build_messages(ep, env.reset(ep))[-1]['content'])
            self.assertNotIn('allowed_relations', payload)
            self.assertNotIn('required_relations', payload)
            old = next(row for row in env.build_completion_episodes(annotation(root), root=root,
                       split='train', split_group='bank', seed=29) if row['variant'] == 'organize')
            extra = dict(old['required_relations'][0], relation='precedes')
            final = env.step(old, env.reset(old), json.dumps(self.action(old,
                             relations=old['required_relations'] + [extra])), root=root)
            self.assertFalse(env.score_state(old, final)['exact'])

    def test_visible_edge_endpoints_do_not_replace_a_missing_call_bridge(self):
        source = ('contract Bank {\n'
                  'modifier ownerOnly() { require(msg.sender == owner); _; }\n'
                  'function pay() external ownerOnly {\n'
                  'send();\n'
                  '}\n'
                  'function send() internal { payable(msg.sender).transfer(1); }\n'
                  'function other() external pure returns(uint) { return 10; }\n'
                  'function another() external pure returns(uint) { return 11; }\n'
                  '}\n')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); case = annotation(root)
            (root / case['source_path']).write_text(source)
            import hashlib
            case['source_sha256'] = hashlib.sha256(source.encode()).hexdigest()
            text = source.splitlines()
            case['evidence_spans'] = [dict(key=key, start_line=a, end_line=b,
                quote='\n'.join(text[a-1:b])) for key, a, b in
                [('guard',2,2),('bridge',3,5),('operation',6,6),('other',7,7),('another',8,8)]]
            case['required_keys'] = ['guard','bridge','operation']; case['missing_key'] = 'bridge'
            case['allowed_relations'] = case['relation']
            case['review'].update(required_scope_rationale='The caller establishes that the modifier covers this helper call.',
                relation_inventory_rationale={'guard|guards|operation': {
                    'rationale':'The guarded caller invokes the operation helper.',
                    'support_keys':['guard','bridge','operation']}})
            ep = next(row for row in env.build_completion_episodes(case,root=root,split='train',split_group='bank')
                      if row['variant']=='unavailable')
            pairs = env.demonstration(ep,root=root)
            self.assertEqual(pairs[0]['action']['relations'], [])
            self.assertEqual(pairs[-1]['action']['relations'], [])
            state = pairs[-1]['state']
            hallucination = dict(pairs[-1]['action'], relations=ep['required_relations'])
            score = env.score_state(ep,env.step(ep,state,json.dumps(hallucination),root=root))
            self.assertFalse(score['exact']); self.assertGreater(score['unsupported_references'],0)
            valid = env.step(ep,state,json.dumps(pairs[-1]['action']),root=root)
            self.assertTrue(env.score_state(ep,valid)['exact'])


if __name__ == '__main__':
    unittest.main()
