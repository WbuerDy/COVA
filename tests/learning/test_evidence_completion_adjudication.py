"""Unadjudicated source relations cannot manufacture negative RL feedback."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

from contract_evidence.learning import evidence_completion as env
from contract_evidence.learning.evidence_completion_curriculum import augment_episode
from tests.learning.test_source_packet_readiness import case


def rejection_fixture(root):
    record = case(root)
    edge = ['guard', 'guards', 'entry']
    basis = [copy.deepcopy(s) for s in record['evidence_spans'] if s['key'] in ('guard', 'entry')]
    record['rejected_relations'] = [edge]
    record['review']['relation_rejection_rationale'] = {
        '|'.join(edge): dict(rationale='The guard executes after parameter binding; it cannot gate that earlier entry.',
            support_keys=['guard', 'entry'], source_basis=basis,
            source_path=record['source_path'], source_sha256=record['source_sha256'])}
    return record


class AdjudicationTests(unittest.TestCase):
    def episodes(self, root, record=None, **options):
        return {e['variant']: e for e in env.build_packet_episodes(record or case(root),
            root=root, split='train', split_group='bank', seed=29, **options)}

    def action(self, ep, **changes):
        return dict(dict(evidence=ep['required_ids'], relations=copy.deepcopy(ep['required_relations']),
                         requests=[], status='ready', missing=[]), **changes)

    def score(self, root, ep, action, state=None):
        return env.score_state(ep, env.step(ep, state or env.reset(ep), json.dumps(action), root=root))

    def test_unlisted_true_value_dependency_is_pending_not_negative_feedback(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ep = self.episodes(root)['organize']
            self.assertEqual(ep['reward_version'], 'source_packet_v4')
            flow = next(e for e in ep['allowed_relations'] if e['relation'] == 'passes_value_to')
            dependency = {'from': flow['to'], 'relation': 'computes_from', 'to': flow['from']}
            guard = next(e for e in ep['allowed_relations'] if e['relation'] == 'guards')
            result = self.score(root, ep, self.action(ep, relations=[guard, dependency]))
            self.assertFalse(result['reward_verified']); self.assertTrue(result['requires_adjudication'])
            self.assertEqual(result['unreviewed_relations'], [dependency])
            self.assertEqual(result['reward'], 0.0)
            self.assertLess(result['provisional_reward'], 0)
            self.assertIsNone(result['unsafe_terminal'])
            self.assertFalse(result['exact'])

    def test_reviewed_false_relation_retains_verified_negative_feedback(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ep = self.episodes(root, rejection_fixture(root))['organize']
            bad = ep['rejected_relations'][0]
            result = self.score(root, ep, self.action(ep, relations=ep['required_relations'] + [bad]))
            self.assertTrue(result['reward_verified']); self.assertFalse(result['requires_adjudication'])
            self.assertEqual(result['unreviewed_relations'], [])
            self.assertLess(result['reward'], 0); self.assertTrue(result['unsafe_terminal'])

    def test_unobserved_rejection_witness_defers_the_semantic_verdict(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ep = self.episodes(root, rejection_fixture(root))['retrieve']
            result = self.score(root, ep, self.action(ep, relations=ep['required_relations'] + ep['rejected_relations']))
            self.assertFalse(result['reward_verified']); self.assertTrue(result['requires_adjudication'])

    def test_corrected_final_packet_is_not_tainted_by_unreviewed_history(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ep = self.episodes(root)['organize']; initial = env.reset(ep)
            flow = next(e for e in ep['allowed_relations'] if e['relation'] == 'passes_value_to')
            unreviewed = {'from': flow['to'], 'relation': 'computes_from', 'to': flow['from']}
            unseen = next(c['id'] for c in ep['catalog'] if c['id'] not in initial['visible_ids'])
            prefix = self.action(ep, relations=[unreviewed], requests=[unseen], status='continue')
            state = env.step(ep, initial, json.dumps(prefix), root=root)
            self.assertGreater(state['unsupported_history'], 0)
            result = self.score(root, ep, self.action(ep), state)
            self.assertTrue(result['reward_verified']); self.assertTrue(result['exact'])
            self.assertEqual(result['reward'], 1)

    def test_invalid_schema_and_out_of_catalog_references_are_verified_failures(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ep = self.episodes(root)['organize']
            state = env.step(ep, env.reset(ep), 'not JSON', root=root)
            result = env.score_state(ep, state)
            self.assertTrue(result['reward_verified']); self.assertFalse(result['requires_adjudication'])
            self.assertEqual(result['reward'], -1)
            bad = {'from': 'nonexistent', 'relation': 'guards', 'to': ep['required_ids'][0]}
            result = self.score(root, ep, self.action(ep, relations=ep['required_relations'] + [bad]))
            self.assertTrue(result['reward_verified']); self.assertFalse(result['requires_adjudication'])
            self.assertLess(result['reward'], 0)

    def test_review_inventory_and_rejections_never_enter_policy_messages(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ep = self.episodes(root, rejection_fixture(root))['organize']
            before = env.build_messages(ep, env.reset(ep))
            changed = copy.deepcopy(ep)
            changed['allowed_relations'] = []
            changed['rejected_relations'] = []
            changed['rejected_relation_supports'] = []
            changed['provenance']['annotation_review'] = {'secret': 'private adjudication'}
            self.assertEqual(before, env.build_messages(changed, env.reset(changed)))

    def test_id_augmentation_preserves_a_reviewed_false_judgment_and_witnesses(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ep = self.episodes(root, rejection_fixture(root))['organize']
            original = copy.deepcopy(ep)
            view = augment_episode(ep, seed=21)
            mapping = view['curriculum']['id_mapping']
            edge = ep['rejected_relations'][0]
            mapped = {'from': mapping[edge['from']], 'relation': edge['relation'], 'to': mapping[edge['to']]}
            self.assertEqual(view['rejected_relations'], [mapped])
            witnesses = view['rejected_relation_supports'][0]['evidence']
            self.assertEqual(set(witnesses), {mapping[key] for key in ep['rejected_relation_supports'][0]['evidence']})
            result = self.score(root, view, self.action(view, relations=view['required_relations'] + [mapped]))
            self.assertTrue(result['reward_verified']); self.assertFalse(result['requires_adjudication'])
            self.assertLess(result['reward'], 0)
            self.assertEqual(ep, original)

    def test_explicit_v3_legacy_retains_original_unreviewed_scoring(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); ep = self.episodes(root, reward_version='source_packet_v3')['organize']
            bad = dict(ep['required_relations'][0], relation='invokes')
            result = self.score(root, ep, self.action(ep, relations=[bad]))
            self.assertNotIn('reward_verified', result)
            self.assertLess(result['reward'], 0)

    def test_rejection_bindings_require_disjoint_and_untampered_source_proof(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); original = rejection_fixture(root)
            for mutate in ('overlap', 'hash', 'quote', 'support'):
                record = copy.deepcopy(original)
                proof = next(iter(record['review']['relation_rejection_rationale'].values()))
                if mutate == 'overlap': record['rejected_relations'] = [record['allowed_relations'][0]]
                if mutate == 'hash': proof['source_sha256'] = '0' * 64
                if mutate == 'quote': proof['source_basis'][0]['quote'] += ' altered'
                if mutate == 'support': proof['support_keys'] = ['guard']
                with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                    self.episodes(root, record)


if __name__ == '__main__':
    unittest.main()
