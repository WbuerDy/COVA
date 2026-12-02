"""Complete candidates can share nonadjacent dependency closures safely."""
import copy
import json
import unittest

from contract_evidence.evidence.model.evidence_groups import expand_packet, plan_requests, render, select_packet
from contract_evidence.evidence.model.evidence_packet import validate_packet


LABELS = {'SWC-104': 'Unchecked call', 'no_target': 'None'}
POLICY = 'dependency_overlap_v1'


def packet(assignments=None, *, wide=()):
    assignments = assignments or {'C1': ['O1'], 'C2': ['O2'], 'C3': ['O1'], 'C4': ['O2']}
    facts = []
    for oid in sorted({key for values in assignments.values() for key in values}):
        number = oid[1:]
        function, guard = 'F' + number, 'G' + number
        condition = dict(kind='literal', literal_kind='boolean', value=True)
        if oid in wide:
            condition = dict(kind='tuple', operands=[copy.deepcopy(condition) for _ in range(80)])
        facts.extend([
            dict(id=function, kind='function', function_kind='function', visibility='public'),
            dict(id=guard, kind='guard', guard_kind='if', function_id=function, condition=condition),
            dict(id=oid, kind='operation', operation='external_call', function_id=function, order=1,
                 control_path=[dict(guard_id=guard, branch='true_branch')]),
        ])
    value = dict(schema_version=1, source_policy='strict_no_source', evidence=facts,
                 candidates=[dict(id=key, category='SWC-104', evidence_ids=list(values), tool_observations=[])
                             for key, values in assignments.items()])
    validate_packet(value)
    return value


class FunctionCostTokenizer:
    """A complete function costs 500 tokens, each hypothesis adds 25."""
    def count(self, messages):
        value = expand_packet(json.loads(messages[1]['content'])['evidence'])
        return 100 + 500 * sum(f['kind'] == 'function' for f in value['evidence']) + 25 * len(value['candidates'])


class FlatTokenizer:
    def count(self, messages):
        return 100


class ContextPackingTests(unittest.TestCase):
    def plan(self, value=None, tokenizer=None, *, packing_policy=POLICY, **kwargs):
        options = dict(context_window=1200, total_budget=100000, max_output_tokens=512,
                       candidate_output_tokens=128)
        options.update(kwargs)
        return plan_requests(value or packet(), tokenizer or FunctionCostTokenizer(), LABELS, 'Review',
                             packing_policy=packing_policy, **options)

    def test_nonadjacent_candidates_share_dependencies_without_new_citation_permissions(self):
        value = packet()
        before = copy.deepcopy(value)
        packed = self.plan(value)
        self.assertEqual([g['candidate_ids'] for g in packed['groups']], [['C1', 'C3'], ['C2', 'C4']])
        self.assertEqual(packed['candidate_ids'], ['C1', 'C2', 'C3', 'C4'])
        self.assertEqual(packed['initial_input_tokens'], 1300)
        self.assertEqual([g['input_tokens'] for g in packed['groups']], [650, 650])
        self.assertEqual(packed['packing_policy'], POLICY)
        for group, suffix in zip(packed['groups'], ('1', '2')):
            selected = select_packet(value, group['candidate_ids'])
            actual = expand_packet(json.loads(render(selected, LABELS, 'Review')[1]['content'])['evidence'])
            self.assertEqual({f['id'] for f in actual['evidence']}, {'F' + suffix, 'G' + suffix, 'O' + suffix})
            for candidate in actual['candidates']:
                self.assertEqual(candidate['evidence_ids'], ['O' + suffix])
        self.assertEqual(value, before)

    def test_default_legacy_plan_retains_numeric_groups_and_original_reservation(self):
        legacy = self.plan(packing_policy=None)
        without_argument = plan_requests(packet(), FunctionCostTokenizer(), LABELS, 'Review',
            context_window=1200, total_budget=100000, max_output_tokens=512, candidate_output_tokens=128)
        self.assertEqual(legacy, without_argument)
        self.assertNotIn('packing_policy', legacy)
        self.assertNotIn('selection_capacity_policy', legacy)
        self.assertEqual([g['candidate_ids'] for g in legacy['groups']], [['C1'], ['C2'], ['C3'], ['C4']])
        self.assertEqual(legacy['initial_input_tokens'], 2500)
        self.assertEqual(legacy['selection_reserve_tokens'], 3760)
        self.assertEqual(legacy['required_tokens'], 8308)

    def test_packing_and_one_callable_selection_reservation_make_the_total_budget_fit(self):
        packed = self.plan(total_budget=4000)
        self.assertIsNone(packed['blocked_reason'])
        self.assertEqual(packed['selection_capacity_policy'], 'context_bound_v1')
        self.assertEqual(packed['selection_reserve_tokens'], 1200)
        self.assertEqual(packed['required_tokens'], 3524)
        self.assertEqual(packed['planned_calls'], 3)
        legacy = self.plan(packing_policy=None, total_budget=4000)
        self.assertEqual(legacy['blocked_reason'], 'evidence_request_exceeds_budget')
        blocked = self.plan(total_budget=3523)
        self.assertEqual(blocked['blocked_reason'], 'evidence_request_exceeds_budget')
        self.assertEqual(blocked['candidate_ids'], ['C1', 'C2', 'C3', 'C4'])

    def test_seed_uses_largest_closure_and_group_members_keep_natural_id_order(self):
        value = packet({'C10': ['O1'], 'C1': ['O2'], 'C2': ['O1']}, wide=('O1',))
        packed = self.plan(value)
        self.assertEqual(packed['candidate_ids'], ['C1', 'C2', 'C10'])
        self.assertEqual([g['candidate_ids'] for g in packed['groups']], [['C2', 'C10'], ['C1']])
        shuffled = copy.deepcopy(value)
        shuffled['candidates'].reverse()
        shuffled['evidence'].reverse()
        self.assertEqual(packed, self.plan(shuffled))

    def test_overlap_is_weighted_by_fact_bytes_instead_of_fact_count(self):
        value = packet({'C1': ['O1', 'O2', 'O3', 'O4', 'O5'],
                        'C2': ['O2', 'O3', 'O4', 'O5'], 'C3': ['O1']}, wide=('O1',))
        packed = self.plan(value, FlatTokenizer())
        # O1's large guard outweighs all four small function closures together.
        self.assertEqual([g['candidate_ids'] for g in packed['groups']], [['C1', 'C3'], ['C2']])

    def test_equal_overlap_prefers_fewer_new_fact_bytes_before_candidate_id(self):
        value = packet({'C1': ['O%02d' % n for n in range(1, 13)],
                        'C2': ['O%02d' % n for n in range(1, 8)] + ['O13', 'O14'],
                        'C3': ['O%02d' % n for n in range(1, 7)]})
        packed = self.plan(value, FlatTokenizer())
        # Identically sized closures give overlap 7/14 and 6/12; C3 adds nothing.
        self.assertEqual(packed['groups'][0]['candidate_ids'], ['C1', 'C3'])

    def test_an_over_context_proposal_does_not_hide_another_candidate_that_fits(self):
        class PairCostTokenizer(FlatTokenizer):
            def count(self, messages):
                value = json.loads(messages[1]['content'])['evidence']
                ids = [c['id'] for c in value['candidates']]
                return 1000 if ids == ['C1', 'C2'] else 100
        value = packet({'C1': ['O1', 'O2', 'O3'], 'C2': ['O1', 'O2'], 'C3': ['O4']})
        packed = self.plan(value, PairCostTokenizer(), context_window=900)
        self.assertEqual([g['candidate_ids'] for g in packed['groups']], [['C1', 'C3'], ['C2']])
        self.assertTrue(all(g['input_tokens'] + 512 <= 900 for g in packed['groups']))

    def test_indivisible_singleton_failure_keeps_all_candidate_ids_and_zero_reservation(self):
        class TooLargeTokenizer(FlatTokenizer):
            def count(self, messages):
                return 1000
        packed = self.plan(tokenizer=TooLargeTokenizer(), context_window=900)
        self.assertEqual(packed['blocked_reason'], 'evidence_request_exceeds_context')
        self.assertEqual(packed['blocked_candidate_ids'], ['C1'])
        self.assertEqual(packed['blocked_input_tokens'], 1000)
        self.assertEqual(packed['candidate_ids'], ['C1', 'C2', 'C3', 'C4'])
        self.assertEqual(packed['groups'], [])
        self.assertEqual([packed[k] for k in ('initial_input_tokens', 'selection_reserve_tokens',
                                            'required_tokens', 'planned_calls')], [0, 0, 0, 0])

    def test_output_limit_still_splits_candidates_with_identical_dependencies(self):
        value = packet({'C1': ['O1'], 'C2': ['O1'], 'C3': ['O1']})
        packed = self.plan(value, FlatTokenizer(), max_output_tokens=768, thinking_token_budget=256)
        self.assertEqual([g['candidate_ids'] for g in packed['groups']], [['C1', 'C2'], ['C3']])
        self.assertEqual(packed['answer_output_tokens'], 512)
        blocked = self.plan(value, FlatTokenizer(), max_output_tokens=300)
        self.assertEqual(blocked['blocked_reason'], 'joint_output_capacity_exceeded')
        self.assertEqual(blocked['blocked_candidate_ids'], ['C1', 'C2', 'C3'])

    def test_no_principal_selection_keeps_its_zero_reserve_and_plan_version(self):
        packed = self.plan(select_principal=False)
        self.assertEqual(packed['version'], 4)
        self.assertEqual(packed['selection_reserve_tokens'], 0)
        self.assertEqual(packed['required_tokens'], 2324)
        self.assertEqual(packed['planned_calls'], 2)

    def test_unknown_packing_policy_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'packing policy'):
            self.plan(packing_policy='unregistered')


if __name__ == '__main__':
    unittest.main()
