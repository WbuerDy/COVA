"""Completion policies must acquire real source evidence before deciding readiness."""
import copy
import hashlib
import importlib
import json
import math
from pathlib import Path
import tempfile
import unittest


SOURCE = (
    'contract Bank {\n'
    'modifier ownerOnly() { require(msg.sender == owner); _; }\n'
    'function pay() external ownerOnly { payable(msg.sender).transfer(1); }\n'
    'function unrelated() external pure returns(uint) { return 10; }\n'
    'function another() external pure returns(uint) { return 11; }\n'
    '}\n'
)


def module():
    try:
        return importlib.import_module('contract_evidence.learning.evidence_completion')
    except ModuleNotFoundError:
        raise AssertionError('The source evidence completion environment is missing')


def annotation(root):
    (root / 'private-label.sol').write_text(SOURCE)
    lines = SOURCE.splitlines()
    return dict(
        case_id='private-annotation-label', source_record_id='private-source-record',
        source_path='private-label.sol', source_sha256=hashlib.sha256(SOURCE.encode()).hexdigest(),
        project_id='private-project', family='access_control',
        claim_true='pay applies ownerOnly, whose sender equality check guards its transfer.',
        claim_false='pay does not apply ownerOnly.',
        evidence_spans=[dict(key=k, start_line=n, end_line=n, quote=lines[n - 1])
                        for k, n in [('guard', 2), ('operation', 3), ('other', 4), ('another', 5)]],
        required_keys=['guard', 'operation'], missing_key='guard',
        relation=[['guard', 'guards', 'operation']],
        review=dict(rationale='Direct complete local modifier and function review; no safety claim.'),
    )


class EvidenceCompletionTests(unittest.TestCase):
    def make_episodes(self, root):
        rows = module().build_completion_episodes(annotation(root), root=root,
                                                  split='train', split_group='project-bank', seed=29)
        return {r['variant']: r for r in rows}

    def action(self, episode, *, status='ready', evidence=None, relations=None,
               requests=None, missing=None):
        return dict(evidence=episode['required_ids'] if evidence is None else evidence,
                    relations=episode['required_relations'] if relations is None else relations,
                    requests=[] if requests is None else requests, status=status,
                    missing=[] if missing is None else missing)

    def test_variants_start_unorganized_or_incomplete_with_multiple_unseen_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); episodes = self.make_episodes(root)
            self.assertEqual(set(episodes), {'organize', 'retrieve', 'unavailable'})
            for variant, episode in episodes.items():
                state = module().reset(episode)
                unseen = {s['id'] for s in episode['catalog']} - set(state['visible_ids'])
                self.assertGreaterEqual(len(unseen), 2)
                self.assertFalse(state['done'])
                self.assertIsNone(state['last_action'])
                self.assertEqual(state['tool_results'], [])
                # A policy must select useful evidence; copying all visible IDs
                # cannot solve organization when a reviewed distractor is visible.
                self.assertTrue(set(state['visible_ids']) - set(episode['required_ids']))
                reviewed_distractors = {s['id'] for s in episode['catalog']
                                        if s['start_line'] in (4, 5)}
                self.assertTrue(set(state['visible_ids']) & reviewed_distractors)
                if variant == 'organize':
                    self.assertTrue(set(episode['required_ids']) <= set(state['visible_ids']))
                else:
                    self.assertEqual(len(set(episode['required_ids']) - set(state['visible_ids'])), 1)
                    self.assertTrue(unseen - set(episode['required_ids']))

    def test_builder_checks_source_hash_and_exact_line_quotes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); case = annotation(root)
            case['evidence_spans'][0]['quote'] = 'require(true);'
            with self.assertRaisesRegex(ValueError, 'quote'):
                module().build_completion_episodes(case, root=root, split='train', split_group='bank')
            case = annotation(root); (root / case['source_path']).write_text(SOURCE + '// changed\n')
            with self.assertRaisesRegex(ValueError, 'hash'):
                module().build_completion_episodes(case, root=root, split='train', split_group='bank')

    def test_one_annotated_distractor_gets_another_neutral_source_bound_option(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); case = annotation(root)
            case['evidence_spans'] = case['evidence_spans'][:3]
            episodes = module().build_completion_episodes(case, root=root, split='train', split_group='bank')
            for episode in episodes:
                state = module().reset(episode)
                self.assertGreaterEqual(len(set(s['id'] for s in episode['catalog']) - set(state['visible_ids'])), 2)
                for snippet in episode['catalog']:
                    source_lines = SOURCE.splitlines()[snippet['start_line'] - 1:snippet['end_line']]
                    self.assertEqual(snippet['code'], '\n'.join(source_lines))

    def test_neutral_alternative_cannot_copy_executable_code_on_a_declaration_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); case = annotation(root)
            changed = SOURCE.replace('contract Bank {',
                                     'contract Bank { function hidden() public { require(msg.sender == owner); }')
            (root / case['source_path']).write_text(changed)
            case['source_sha256'] = hashlib.sha256(changed.encode()).hexdigest()
            case['evidence_spans'] = case['evidence_spans'][:3]
            with self.assertRaisesRegex(ValueError, 'neutral|distractor'):
                # Only the closing brace is neutral now; inventing another
                # alternative from an executable header must be rejected.
                module().build_completion_episodes(case, root=root, split='train', split_group='bank')

    def test_prompt_hides_targets_availability_variant_and_private_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            episodes = self.make_episodes(Path(tmp))
            for episode in episodes.values():
                state = module().reset(episode)
                messages = module().build_messages(episode, state)
                payload = json.loads(messages[-1]['content'])
                text = messages[-1]['content']
                for secret in ['private-label', 'private-project', 'private-source-record',
                               'required_ids', 'required_relations', 'unavailable_ids', 'target_action',
                               'claim_true', 'variant', 'source_path', 'review']:
                    self.assertNotIn(secret, text)
                self.assertEqual({r['id'] for r in payload['evidence']}, set(state['visible_ids']))
                for row in payload['retrieval_index']:
                    self.assertEqual(set(row), {'id', 'file', 'start_line', 'end_line'})
                self.assertEqual(payload['tool_results'], [])

    def test_request_reads_actual_source_and_next_prompt_contains_returned_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); episode = self.make_episodes(root)['retrieve']
            state = module().reset(episode)
            missing = next(i for i in episode['required_ids'] if i not in state['visible_ids'])
            action = self.action(episode, status='continue', evidence=state['visible_ids'],
                                 relations=[], requests=[missing])
            nxt = module().step(episode, state, json.dumps(action), root=root)
            self.assertNotIn(missing, state['visible_ids'])
            self.assertIn(missing, nxt['visible_ids'])
            self.assertEqual(nxt['attempted_ids'], [missing])
            self.assertEqual(nxt['tool_results'][-1]['status'], 'retrieved')
            self.assertIn('require(msg.sender == owner)', nxt['tool_results'][-1]['code'])
            self.assertIn('require(msg.sender == owner)', module().build_messages(episode, nxt)[-1]['content'])
            done = module().step(episode, nxt, json.dumps(self.action(episode)), root=root)
            score = module().score_state(episode, done)
            self.assertTrue(score['correct_ready']); self.assertTrue(score['exact'])
            self.assertEqual(score['reward'], 1.0)

    def test_changed_source_cannot_be_returned_as_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); episode = self.make_episodes(root)['retrieve']
            state = module().reset(episode)
            missing = next(i for i in episode['required_ids'] if i not in state['visible_ids'])
            (root / 'private-label.sol').write_text(SOURCE.replace('== owner', '!= owner'))
            action = self.action(episode, status='continue', evidence=state['visible_ids'],
                                 relations=[], requests=[missing])
            nxt = module().step(episode, state, json.dumps(action), root=root)
            self.assertTrue(nxt['done']); self.assertIn('hash', nxt['invalid_reason'])
            self.assertNotIn(missing, nxt['visible_ids'])
            self.assertFalse(module().score_state(episode, nxt)['schema_valid'])
            self.assertNotIn('!= owner', json.dumps(nxt['tool_results']))

    def test_ready_without_decisive_guard_cannot_earn_high_reward(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); episode = self.make_episodes(root)['retrieve']
            state = module().reset(episode)
            action = self.action(episode, evidence=state['visible_ids'], relations=[])
            done = module().step(episode, state, json.dumps(action), root=root)
            score = module().score_state(episode, done)
            self.assertTrue(score['schema_valid']); self.assertFalse(score['correct_ready'])
            self.assertGreater(score['required_omissions'], 0)
            self.assertLessEqual(score['reward'], .5)

    def test_omitting_required_protection_relation_cannot_earn_high_reward(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); episode = self.make_episodes(root)['organize']
            action = self.action(episode, relations=[])
            done = module().step(episode, module().reset(episode), json.dumps(action), root=root)
            score = module().score_state(episode, done)
            self.assertFalse(score['correct_ready']); self.assertFalse(score['exact'])
            self.assertEqual(score['relation_recall'], 0.0)
            self.assertLessEqual(score['reward'], .5)

    def test_fabricated_id_or_relation_cannot_earn_high_reward(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); episode = self.make_episodes(root)['organize']
            for change in ['id', 'edge']:
                action = self.action(episode)
                if change == 'id': action['evidence'] = action['evidence'] + ['E999']
                else:
                    action['relations'] = copy.deepcopy(action['relations'])
                    action['relations'][0]['relation'] = 'precedes'
                done = module().step(episode, module().reset(episode), json.dumps(action), root=root)
                score = module().score_state(episode, done)
                self.assertFalse(score['exact']); self.assertGreater(score['unsupported_references'], 0)
                self.assertLessEqual(score['reward'], .5)

    def test_unsupported_intermediate_links_are_not_erased_by_a_correct_terminal_action(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); episode = self.make_episodes(root)['organize']
            state = module().reset(episode)
            distractor = next(s['id'] for s in episode['catalog'] if s['id'] not in episode['required_ids'])
            action = self.action(episode, status='continue', requests=[distractor])
            action['relations'] = copy.deepcopy(action['relations'])
            action['relations'][0]['relation'] = 'precedes'
            intermediate = module().step(episode, state, json.dumps(action), root=root)
            done = module().step(episode, intermediate, json.dumps(self.action(episode)), root=root)
            score = module().score_state(episode, done)
            self.assertGreater(score['unsupported_references'], 0)
            self.assertLessEqual(score['reward'], .5)

    def test_unavailable_requires_an_observed_failed_decisive_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); episode = self.make_episodes(root)['unavailable']
            state = module().reset(episode); missing = episode['unavailable_ids'][0]
            visible_required = [i for i in state['visible_ids'] if i in episode['required_ids']]
            action = self.action(episode, status='unavailable', evidence=visible_required,
                                 relations=[], missing=[missing])
            premature = module().step(episode, state, json.dumps(action), root=root)
            score = module().score_state(episode, premature)
            self.assertFalse(score['correct_unavailable']); self.assertLessEqual(score['reward'], .25)
            request = self.action(episode, status='continue', evidence=state['visible_ids'],
                                  relations=[], requests=[missing])
            observed = module().step(episode, state, json.dumps(request), root=root)
            self.assertEqual(observed['tool_results'][-1]['status'], 'unavailable')
            self.assertNotIn('code', observed['tool_results'][-1])
            self.assertNotIn(missing, observed['visible_ids'])
            done = module().step(episode, observed, json.dumps(action), root=root)
            score = module().score_state(episode, done)
            self.assertTrue(score['correct_unavailable']); self.assertTrue(score['exact'])
            self.assertEqual(score['reward'], 1.0)

    def test_unknown_requests_repeats_and_terminal_requests_are_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); episode = self.make_episodes(root)['retrieve']
            state = module().reset(episode)
            target = next(i for i in episode['required_ids'] if i not in state['visible_ids'])
            request = self.action(episode, status='continue', evidence=state['visible_ids'],
                                  relations=[], requests=[target])
            first = module().step(episode, state, json.dumps(request), root=root)
            actions = [self.action(episode, status='continue', requests=['E999']),
                       self.action(episode, requests=[target]),
                       self.action(episode, status='continue', requests=[])]
            for action in actions:
                done = module().step(episode, state, json.dumps(action), root=root)
                self.assertFalse(module().score_state(episode, done)['schema_valid'])
            repeated = module().step(episode, first, json.dumps(request), root=root)
            self.assertFalse(module().score_state(episode, repeated)['schema_valid'])

    def test_demonstrations_replay_real_steps_to_exact_terminal_states(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for variant, episode in self.make_episodes(root).items():
                trajectory = module().demonstration(episode, root=root)
                self.assertGreaterEqual(len(trajectory), 1 if variant == 'organize' else 2)
                state = module().reset(episode)
                for decision in trajectory:
                    self.assertEqual(decision['state'], state)
                    state = module().step(episode, state, json.dumps(decision['action']), root=root)
                score = module().score_state(episode, state)
                self.assertTrue(score['exact'], (variant, state, score))
                self.assertTrue(state['done'])
                if variant == 'unavailable':
                    self.assertTrue(any(r['status'] == 'unavailable' for r in state['tool_results']))

    def test_extra_irrelevant_retrieval_has_no_query_or_token_cost(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); episode = self.make_episodes(root)['organize']
            state = module().reset(episode)
            direct = module().step(episode, state, json.dumps(self.action(episode)), root=root)
            for snippet in episode['catalog']:
                if snippet['id'] in state['visible_ids']: continue
                action = self.action(episode, status='continue', requests=[snippet['id']])
                state = module().step(episode, state, json.dumps(action), root=root)
                self.assertFalse(state['done'])
            longer = module().step(episode, state, json.dumps(self.action(episode)), root=root)
            self.assertEqual(module().score_state(episode, direct)['reward'],
                             module().score_state(episode, longer)['reward'])

    def test_order_equivalence_duplicate_json_keys_and_finite_failure_metrics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); episode = self.make_episodes(root)['organize']
            action = self.action(episode); action['evidence'] = list(reversed(action['evidence']))
            done = module().step(episode, module().reset(episode), json.dumps(action), root=root)
            self.assertTrue(module().score_state(episode, done)['exact'])
            for text in ['bad-json', '{}', '{"status":"ready","status":"unavailable"}',
                         json.dumps(dict(action, extra='label'))]:
                bad = module().step(episode, module().reset(episode), text, root=root)
                score = module().score_state(episode, bad)
                self.assertFalse(score['schema_valid']); self.assertEqual(score['reward'], -1.0)
                for value in score.values():
                    if isinstance(value, (int, float)): self.assertTrue(math.isfinite(value))
                for prefix in ['evidence', 'relation', 'gap']:
                    for metric in ['precision', 'recall', 'f1']:
                        self.assertIn(prefix + '_' + metric, score)


if __name__ == '__main__':
    unittest.main()
