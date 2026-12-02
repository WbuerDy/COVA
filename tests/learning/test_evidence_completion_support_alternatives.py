"""Reviewed disjunctive witnesses are source packets, never implicit assumptions."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from contract_evidence.learning import evidence_completion as env
from contract_evidence.learning import evidence_completion_curriculum as curriculum


def alternative_case(root):
    source = ('pragma solidity 0.8.15;\n'
              'contract Bank {\n'
              'uint256 public number;\n'
              'function set(uint256 value) external {\n'
              'require(msg.sender == owner);\n'
              'number = value;\n'
              '}\n'
              'function other() external {}\n'
              'function another() external {}\n'
              '}\n')
    (root / 'bank.sol').write_text(source)
    lines = source.splitlines()
    required = ['entry', 'guard', 'write']
    mandatory = [['guard', 'guards', 'write'], ['entry', 'precedes', 'guard']]
    storage = ['write', 'updates_state_after', 'guard']
    return dict(case_id='reviewed-alternatives', source_record_id='source-bank',
        source_path='bank.sol', source_sha256=hashlib.sha256(source.encode()).hexdigest(),
        project_id='bank', family='access_control', claim_true='The guard precedes the shown assignments.',
        claim_false='The shown assignments precede the guard.',
        evidence_spans=[dict(key=key, start_line=a, end_line=b, quote='\n'.join(lines[a-1:b]))
            for key, a, b in [('compiler_version', 1, 1), ('declaration', 3, 3), ('entry', 4, 4),
                              ('guard', 5, 5), ('write', 6, 7), ('other', 8, 8), ('another', 9, 9)]],
        required_keys=required, missing_key='guard', relation=mandatory,
        allowed_relations=mandatory + [storage],
        review=dict(rationale='Reviewed exact local source.', required_scope_rationale='The three function spans.',
            relation_inventory_rationale={
                'guard|guards|write': dict(rationale='The require gates the write.', support_keys=['guard', 'write']),
                'entry|precedes|guard': dict(rationale='The guard follows entry.', support_keys=['entry', 'guard']),
                'write|updates_state_after|guard': dict(rationale='Two reviewed persistent-write proofs.',
                    support_keys=['write', 'guard', 'entry', 'declaration'],
                    alternative_support_keys=[['write', 'guard', 'entry', 'compiler_version']])}))


class AlternativeSupportTests(unittest.TestCase):
    def episode(self, root, record=None, version='source_packet_v4', variant='organize'):
        record = record or alternative_case(root)
        episode = next(e for e in env.build_packet_episodes(record, root=root, split='train',
            split_group='bank', seed=29, reward_version=version) if e['variant'] == variant)
        return episode

    def ids(self, episode):
        by_line = {s['start_line']: s['id'] for s in episode['catalog']}
        return dict(compiler_version=by_line[1], declaration=by_line[3], entry=by_line[4],
                    guard=by_line[5], write=by_line[6], other=by_line[8])

    def observed(self, root, episode, keys):
        ids = self.ids(episode)
        episode['initial_visible_ids'] = list(episode['required_ids']) + [ids['other']]
        state = env.reset(episode)
        for key in keys:
            state = env.step(episode, state, json.dumps(dict(evidence=[], relations=[],
                requests=[ids[key]], status='continue', missing=[])), root=root)
        return state

    def packet(self, episode, evidence):
        storage = next(e for e in episode['allowed_relations'] if e['relation'] == 'updates_state_after')
        return dict(evidence=evidence, relations=[storage], requests=[], status='ready', missing=[])

    def test_exact_visible_pragma_and_complete_function_accept_without_selected_declaration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); episode = self.episode(root); ids = self.ids(episode)
            state = self.observed(root, episode, ['compiler_version'])
            for supports in (episode['relation_supports'], list(reversed(episode['relation_supports']))):
                episode['relation_supports'] = supports
                final = env.step(episode, state, json.dumps(self.packet(episode,
                    episode['required_ids'] + [ids['compiler_version']])), root=root)
                score = env.score_state(episode, final)
                self.assertTrue(score['exact'])
                self.assertTrue(score['reward_verified'])
                self.assertEqual(score['reward'], 1.0)
                self.assertEqual(score['unsupported_references'], 0)
                self.assertEqual(score['evidence_precision'], 1.0)
                self.assertTrue(score['organization_complete'])
                self.assertNotIn(ids['declaration'], final['visible_ids'])
                self.assertFalse(score['canonical_exact'])

    def test_declaration_proof_accepts_without_pragma(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); episode = self.episode(root); ids = self.ids(episode)
            state = self.observed(root, episode, ['declaration'])
            final = env.step(episode, state, json.dumps(self.packet(episode,
                episode['required_ids'] + [ids['declaration']])), root=root)
            self.assertTrue(env.score_state(episode, final)['exact'])
            self.assertNotIn(ids['compiler_version'], final['visible_ids'])

    def test_no_complete_selected_observed_proof_stays_verified_unsupported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); episode = self.episode(root); ids = self.ids(episode)
            for requested, selected in [([], episode['required_ids']),
                    (['compiler_version'], episode['required_ids']),
                    ([], episode['required_ids'] + [ids['compiler_version']]),
                    (['compiler_version'], [ids['guard'], ids['write'], ids['compiler_version']])]:
                with self.subTest(requested=requested, selected=selected):
                    state = self.observed(root, episode, requested)
                    final = env.step(episode, state, json.dumps(self.packet(episode, selected)), root=root)
                    score = env.score_state(episode, final)
                    self.assertTrue(score['reward_verified'])
                    self.assertFalse(score['exact'])
                    self.assertGreater(score['unsupported_references'], 0)
                    self.assertLess(score['reward'], 0)

    def test_builder_emits_separate_reviewed_sets_without_union(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); episode = self.episode(root); ids = self.ids(episode)
            edge = next(e for e in episode['allowed_relations'] if e['relation'] == 'updates_state_after')
            rows = [r for r in episode['relation_supports'] if r['relation'] == 'updates_state_after']
            self.assertEqual(len(rows), 2)
            expected = [{ids[k] for k in ('write', 'guard', 'entry', 'declaration')},
                        {ids[k] for k in ('write', 'guard', 'entry', 'compiler_version')}]
            self.assertEqual(env._support_sets(episode, (edge['from'], edge['relation'], edge['to'])), expected)
            self.assertEqual([set(r['evidence']) for r in rows], expected)

    def test_alternatives_do_not_enter_prompts_and_all_rows_remap(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); episode = self.episode(root); original = copy.deepcopy(episode)
            view = curriculum.augment_episode(episode, seed=31)
            mapping = view['curriculum']['id_mapping']
            self.assertEqual(len(view['relation_supports']), 4)
            for old, new in zip(episode['relation_supports'], view['relation_supports']):
                self.assertEqual(new['evidence'], [mapping[k] for k in old['evidence']])
            prompt = env.build_messages(episode, env.reset(episode))
            altered = copy.deepcopy(episode); altered['relation_supports'] = []
            altered['provenance']['annotation_review'] = {'alternative_support_keys': 'private'}
            self.assertEqual(env.build_messages(altered, env.reset(altered)), prompt)
            self.assertNotIn('alternative_support_keys', json.dumps(prompt))
            self.assertEqual(episode, original)

    def test_teacher_and_reference_keep_relation_when_either_required_set_survives(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); record = alternative_case(root)
            proof = record['review']['relation_inventory_rationale']['guard|guards|write']
            proof['support_keys'] = ['guard', 'write', 'entry']
            proof['alternative_support_keys'] = [['guard', 'write']]
            record['missing_key'] = 'entry'
            episode = self.episode(root, record, variant='unavailable')
            pairs = env.demonstration(episode, root=root)
            self.assertEqual([edge['relation'] for edge in pairs[-1]['action']['relations']], ['guards'])
            state = pairs[-1]['state']
            final = env.step(episode, state, json.dumps(pairs[-1]['action']), root=root)
            score = env.score_state(episode, final)
            self.assertTrue(score['exact'])
            self.assertEqual(score['required_organization_pairs'], 1)
            self.assertEqual(score['required_organization_components'], 1)

    def test_curriculum_cut_uses_any_complete_support_instead_of_last_row(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); episode = self.episode(root, variant='retrieve'); ids = self.ids(episode)
            guard = next(r for r in episode['relation_supports'] if r['relation'] == 'guards')
            episode['relation_supports'].append(dict(guard, evidence=guard['evidence'] + [ids['entry']]))
            view = curriculum.augment_episode(episode, seed=0)
            self.assertEqual(view['curriculum']['hidden_required_ids'],
                             [view['curriculum']['id_mapping'][ids['guard']]])

    def test_v4_rejects_malformed_unknown_and_duplicate_alternatives(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); original = alternative_case(root)
            bad = [None, 'entry', [], [['write', 'guard', 'entry', 'missing']],
                   [['write', 'entry']], [['write', 'guard', 'guard']],
                   [['write', 'guard', 'entry', 'declaration']],
                   [['write', 'guard', 'entry', 'compiler_version'],
                    ['compiler_version', 'entry', 'guard', 'write']]]
            for alternative in bad:
                with self.subTest(alternative=alternative):
                    record = copy.deepcopy(original)
                    record['review']['relation_inventory_rationale']['write|updates_state_after|guard'][
                        'alternative_support_keys'] = alternative
                    with self.assertRaises(ValueError):
                        self.episode(root, record)

    def test_mandatory_alternative_witnesses_cannot_add_optional_requirements(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); record = alternative_case(root)
            record['review']['relation_inventory_rationale']['guard|guards|write'][
                'alternative_support_keys'] = [['guard', 'write', 'compiler_version']]
            with self.assertRaisesRegex(ValueError, 'Mandatory'):
                self.episode(root, record)

    def test_v3_and_direct_completion_ignore_alternative_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); record = alternative_case(root)
            record['review']['relation_inventory_rationale']['write|updates_state_after|guard'][
                'alternative_support_keys'] = 'ignored legacy metadata'
            episode = self.episode(root, record, version='source_packet_v3')
            self.assertEqual(len(episode['relation_supports']), 3)
            rows = env.build_completion_episodes(record, root=root, split='train', split_group='bank')
            self.assertTrue(all(len(e['relation_supports']) == 3 for e in rows))
            state = self.observed(root, episode, ['compiler_version']); ids = self.ids(episode)
            final = env.step(episode, state, json.dumps(self.packet(episode,
                episode['required_ids'] + [ids['compiler_version']])), root=root)
            self.assertFalse(env.score_state(episode, final)['exact'])


if __name__ == '__main__':
    unittest.main()
