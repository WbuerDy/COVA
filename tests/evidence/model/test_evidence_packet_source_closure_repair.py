"""Source witnesses for the three reviewed packet-data closure repairs."""
from tests.support.paths import PROJECT_ROOT
import copy
import hashlib
import json
import unittest

from contract_evidence.learning import evidence_completion as env


ROOT = PROJECT_ROOT
DATA_ROOT = ROOT / 'datasets/public-evidence-rl-20261115'
ANNOTATIONS_PATH = DATA_ROOT / 'annotations-reviewed-v8.json'


def case(identity):
    return next(item for item in json.loads(ANNOTATIONS_PATH.read_text())['cases']
                if item['case_id'] == identity)


def episode(item):
    return env.build_packet_episodes(item, root=ROOT, split='train',
                                    split_group='source-closure-review', seed=42)[0]


def source_id(ep, item, key):
    span = next(span for span in item['evidence_spans'] if span['key'] == key)
    return next(row['id'] for row in ep['catalog']
                if all(row[field] == span[field] for field in ('start_line', 'end_line', 'quote')))


def supports(item, edge):
    return set(item['review']['relation_inventory_rationale']['|'.join(edge)]['support_keys'])


class EvidencePacketSourceClosureRepairTests(unittest.TestCase):
    def test_receiver_storage_has_complete_scope_and_an_alternative_organization(self):
        item = case('ev_2b0f5941884026')
        spans = {span['key']: span for span in item['evidence_spans']}
        self.assertIn('binding_context', item['required_keys'],
                      'The old packet omits the function binding before its storage assertion.')
        required = [spans[key] for key in item['required_keys']]
        self.assertEqual([(span['start_line'], span['end_line']) for span in required],
                         [(43, 58), (59, 64), (65, 66)])
        self.assertEqual(supports(item, ['prover_assignment', 'updates_state_after',
                                        'stored_version_check']), set(item['required_keys']))
        ep = episode(item)
        c, s, a = [source_id(ep, item, key) for key in item['required_keys']]
        alternative = dict(evidence=[c, s, a], relations=[
            {'from': c, 'relation': 'passes_value_to', 'to': s},
            {'from': s, 'relation': 'guards', 'to': a}],
            requests=[], status='ready', missing=[])
        final = env.step(ep, env.reset(ep), json.dumps(alternative), root=ROOT)
        self.assertTrue(env.score_state(ep, final)['exact'])

    def test_receiver_failed_binding_fetch_cannot_leak_through_other_fragments(self):
        item = case('ev_2b0f5941884026')
        self.assertIn('binding_context', item['required_keys'])
        for hidden_key in ('binding_context', 'prover_assignment'):
            with self.subTest(hidden=hidden_key):
                ep = episode(item)
                hidden = source_id(ep, item, hidden_key)
                hidden_row = next(row for row in ep['catalog'] if row['id'] == hidden)
                for row in ep['catalog']:
                    if row['id'] != hidden:
                        self.assertTrue(row['end_line'] < hidden_row['start_line'] or
                                        hidden_row['end_line'] < row['start_line'])
                ep['initial_visible_ids'] = [key for key in ep['initial_visible_ids'] if key != hidden]
                ep['unavailable_ids'] = [hidden]
                state = env.reset(ep)
                for view in env.demonstration(ep, root=ROOT):
                    state = env.step(ep, state, json.dumps(view['action']), root=ROOT)
                self.assertEqual(state['last_action']['status'], 'unavailable')
                self.assertEqual(state['last_action']['missing'], [hidden])
                self.assertIn({'id': hidden, 'status': 'unavailable'}, state['tool_results'])
                self.assertNotIn(hidden, state['visible_ids'])
                self.assertTrue(env.score_state(ep, state)['exact'])
                wrong = copy.deepcopy(state)
                storage = next(edge for edge in ep['allowed_relations']
                               if edge['relation'] == 'updates_state_after')
                wrong['last_action']['relations'].append(storage)
                self.assertFalse(env.score_state(ep, wrong)['exact'])

    def test_l1_storage_and_parameter_edges_require_the_intervening_scope(self):
        item = case('acfix-l1block-depositor-guard')
        expected = set(item['required_keys'])
        self.assertEqual(supports(item, ['assignments', 'updates_state_after', 'depositor_check']),
                         expected | {'number_storage_decl'},
                         'Nonlocal scalar state alone does not exclude transient storage.')
        self.assertNotIn('number_storage_decl', item['required_keys'])
        for edge in (['entry', 'passes_value_to', 'assignments'],
                     ['assignments', 'computes_from', 'entry']):
            self.assertEqual(supports(item, edge), expected)

    def test_l1_failed_optional_declaration_fetch_does_not_prevent_other_ready_proofs(self):
        item = case('acfix-l1block-depositor-guard')
        spans = {span['key']: span for span in item['evidence_spans']}
        self.assertIn('number_storage_decl', spans,
                      'The persistent scalar witness must be real source, not an unseen compiler version.')
        self.assertEqual((spans['number_storage_decl']['start_line'],
                          spans['number_storage_decl']['end_line'],
                          spans['number_storage_decl']['quote']), (24, 24, '    uint64 public number;'))
        ep = episode(item)
        declaration = source_id(ep, item, 'number_storage_decl')
        ep['initial_visible_ids'] = [key for key in ep['initial_visible_ids'] if key != declaration]
        constructor = source_id(ep, item, 'constructor')
        if constructor not in ep['initial_visible_ids']:
            ep['initial_visible_ids'].append(constructor)
        ep['unavailable_ids'] = [declaration]
        state = env.reset(ep)
        for view in env.demonstration(ep, root=ROOT, retrieval_policy='cover'):
            state = env.step(ep, state, json.dumps(view['action']), root=ROOT)
        self.assertIn({'id': declaration, 'status': 'unavailable'}, state['tool_results'])
        self.assertNotIn(declaration, state['visible_ids'])
        self.assertEqual(state['last_action']['status'], 'ready')
        self.assertEqual(state['last_action']['missing'], [])
        self.assertTrue(env.score_state(ep, state)['exact'])
        storage = next(edge for edge in ep['allowed_relations'] if edge['relation'] == 'updates_state_after')
        self.assertNotIn(storage, state['last_action']['relations'])
        wrong = copy.deepcopy(state)
        wrong['last_action']['relations'].append(storage)
        self.assertFalse(env.score_state(ep, wrong)['exact'])

        # When the optional witness is actually returned and selected, this
        # additional storage relation is valid without changing required3.
        available = copy.deepcopy(ep)
        available['unavailable_ids'] = []
        state = env.reset(available)
        for view in env.demonstration(available, root=ROOT, retrieval_policy='cover'):
            state = env.step(available, state, json.dumps(view['action']), root=ROOT)
        state['last_action']['evidence'].append(declaration)
        state['last_action']['relations'].append(storage)
        self.assertTrue(env.score_state(available, state)['exact'])

    def test_l1_either_selected_reviewed_persistent_witness_route_is_sufficient(self):
        item = case('acfix-l1block-depositor-guard')
        spans = {span['key']: span for span in item['evidence_spans']}
        self.assertIn('compiler_version', spans,
                      'The alternative proof must use an explicit, source-bound selectable pragma.')
        self.assertEqual((spans['compiler_version']['start_line'],
                          spans['compiler_version']['end_line'],
                          spans['compiler_version']['quote']), (2, 2, 'pragma solidity 0.8.15;'))
        proof = item['review']['relation_inventory_rationale'][
            'assignments|updates_state_after|depositor_check']
        self.assertEqual(proof['alternative_support_keys'],
                         [['assignments', 'depositor_check', 'entry', 'compiler_version']])
        for route in ('number_storage_decl', 'compiler_version'):
            with self.subTest(route=route):
                ep = episode(item)
                witness = {key: source_id(ep, item, key)
                           for key in ('number_storage_decl', 'compiler_version')}
                ep['initial_visible_ids'] = [key for key in ep['initial_visible_ids']
                                             if key not in witness.values()]
                constructor = source_id(ep, item, 'constructor')
                if constructor not in ep['initial_visible_ids']:
                    ep['initial_visible_ids'].append(constructor)
                other = next(key for key in witness if key != route)
                ep['unavailable_ids'] = [witness[other]]
                state = env.reset(ep)
                for view in env.demonstration(ep, root=ROOT, retrieval_policy='cover'):
                    state = env.step(ep, state, json.dumps(view['action']), root=ROOT)
                self.assertIn(witness[route], state['visible_ids'])
                self.assertIn({'id': witness[other], 'status': 'unavailable'}, state['tool_results'])
                storage = next(edge for edge in ep['allowed_relations']
                               if edge['relation'] == 'updates_state_after')
                # Observed but unselected witnesses do not establish either route.
                state['last_action']['relations'].append(storage)
                self.assertFalse(env.score_state(ep, state)['exact'])
                state['last_action']['evidence'].append(witness[route])
                score = env.score_state(ep, state)
                self.assertTrue(score['exact'], score)
                self.assertTrue(score['reward_verified'])

        ep = episode(item)
        support_sets = [set(row['evidence']) for row in ep['relation_supports']
                        if row['relation'] == 'updates_state_after']
        expected = [{source_id(ep, item, key) for key in keys}
                    for keys in [proof['support_keys']] + proof['alternative_support_keys']]
        self.assertEqual(support_sets, expected)

    def test_compound_shows_actual_asset_and_local_snapshot_binding(self):
        item = case('ev_2b2269cbd40736')
        spans = {span['key']: span for span in item['evidence_spans']}
        origin = spans['claim_authority']['quote']
        self.assertIn('IERC20(IVaultV2(parentVault).asset())', origin,
                      'A suggestive local variable name is not the parent-asset binding.')
        self.assertIn('uint256 balanceBefore', origin)
        self.assertIn('uint256 balanceAfter', origin)
        self.assertEqual([(spans[key]['start_line'], spans[key]['end_line'])
                          for key in item['required_keys']], [(94, 112), (113, 121), (122, 124)])
        expected = set(item['required_keys'])
        for edge in (['receipt_check', 'checks_result_of', 'snapshot_and_call'],
                     ['snapshot_and_call', 'passes_value_to', 'receipt_check'],
                     ['receipt_check', 'computes_from', 'snapshot_and_call'],
                     ['claim_authority', 'guards', 'receipt_check'],
                     ['claim_authority', 'invokes', 'receipt_check']):
            self.assertEqual(supports(item, edge), expected)

    def test_all_eligible_cover_teachers_use_actual_sources_and_private_prompts(self):
        document = json.loads(ANNOTATIONS_PATH.read_text())
        assignments = {row['case_id']: row for row in json.loads(
            (DATA_ROOT / 'completion-pilot-v8/manifest.json').read_text())['case_assignments']}
        total = 0
        for item in document['cases']:
            if item['case_id'] not in assignments:
                continue
            assignment = assignments[item['case_id']]
            for ep in env.build_packet_episodes(item, root=ROOT, split=assignment['split'],
                                               split_group=assignment['split_group'], seed=42):
                state = env.reset(ep)
                for view in env.demonstration(ep, root=ROOT, retrieval_policy='cover'):
                    self.assertEqual(view['state'], state)
                    public = json.dumps(env.build_messages(ep, state))
                    for private in ('source_path', 'source_sha256', 'annotation_review',
                                    'required_ids', 'allowed_relations', 'relation_supports',
                                    'rejected_relations', 'rejection_review_scope'):
                        self.assertNotIn(private, public)
                    state = env.step(ep, state, json.dumps(view['action']), root=ROOT)
                result = env.score_state(ep, state)
                self.assertTrue(result['exact'], (ep['episode_id'], result))
                self.assertTrue(result['reward_verified'])
                total += 1
        self.assertEqual(total, 42)

    def test_original_v8_and_annotation_receipts_remain_immutable(self):
        for path, expected in {
            'annotations-reviewed-v5.json': 'd660d951e9ec84c0ea4970a8e7e629ec011bfd6f4395f5eeb9881a9204d753bc',
            'completion-pilot-v8/manifest.json': '54588851a815a069ff4760dee88acadff34ca1b5e88238e3c0e539308324f898',
            'completion-pilot-v8/train.jsonl': '44b5e5d13807f29aff4d0f5ab40a434f63f8f863e54d671d357122866c6875c6',
            'completion-pilot-v8/validation.jsonl': '94c368e336dbe341985f3c2909bca0d5cadd9f029fa594a51cb5cd739597ecff',
            'completion-pilot-v8/test.jsonl': 'd6b969875caa185dcb298fb89d4714ed604859ce7116be21144aff4517e0faac',
            'annotations-reviewed-v6.json': '29322103e747fd9527212a5ee9e9dddee725365e513c334ad6279971510f6f09',
            'completion-pilot-v9/manifest.json': 'f0d97dd4a6816c58c64da4aa3b4c281f2ed3930ee0bb4f33b0d4ab7f05556dd2',
            'completion-pilot-v9/train.jsonl': '2a83f5d3392555b1d7e8199f8982cdbc23238633331d65d3fcfb907ed579edf7',
            'completion-pilot-v9/validation.jsonl': '0d27a45f7c6a4786c22d4c2dae9d8a14af701a6fec8832bbbcc23d23af418c44',
            'completion-pilot-v9/test.jsonl': 'd6b969875caa185dcb298fb89d4714ed604859ce7116be21144aff4517e0faac',
            'annotations-reviewed-v7.json': 'c36c399d87dc52b44408a7066a37a5cea41215fd934a6a8b2790c64315c6ef3b',
            'completion-pilot-v10/manifest.json': 'c0ce8c4dcb7b9c3676b39c59daabd0fcbcc0cc6b024e3115d4cbcd8f631d0826',
            'completion-pilot-v10/train.jsonl': '2a83f5d3392555b1d7e8199f8982cdbc23238633331d65d3fcfb907ed579edf7',
            'completion-pilot-v10/validation.jsonl': 'daa4aff2020f2aa45550b74155749d5c387c920ee24d26f7652cdec03eebc281',
            'completion-pilot-v10/test.jsonl': 'd6b969875caa185dcb298fb89d4714ed604859ce7116be21144aff4517e0faac',
        }.items():
            self.assertEqual(hashlib.sha256((DATA_ROOT / path).read_bytes()).hexdigest(), expected)


if __name__ == '__main__':
    unittest.main()
