import unittest

from tests.collection.test_general_stage1 import AUTH, DOS, book, point


class RefinedStagesTests(unittest.TestCase):
    def test_a_fixed_v8_family_precedes_new_offers_at_capacity(self):
        from contract_evidence.collection.refined_stage1 import allocate_refined
        state = book(native={DOS: [point(1, DOS)]}, core={AUTH: {}})
        state['previous_general'] = {}
        state['general'] = {'arithmetic': [point(4, 'arithmetic')]}
        self.assertEqual(allocate_refined({'test': state}), {'test': [DOS, AUTH]})

    def test_dos_priority_preserves_native_and_ranks_impact_before_strength(self):
        from contract_evidence.collection.refined_ranking import select_sites
        native = dict(point(1, DOS), native={'report_id': 'alert'}, stage_source='native_tool_coordinate')
        weak = dict(point(2, DOS), rule='single_guard', strength=1.0)
        dependency = dict(point(3, DOS), rule='external_result_required', strength=.9)
        loop = dict(point(4, DOS), rule='dynamic_loop_work', strength=.5)
        prior = {'source_snap_operations': [native, weak, dependency]}
        sites = select_sites(DOS, prior, [native, weak, dependency, loop], impact=True)
        self.assertEqual([p['ast_id'] for p in sites], [1, 4, 3])

    def test_legacy_emitters_follow_their_bound_impact(self):
        from contract_evidence.collection.refined_ranking import select_sites
        prior = {'source_snap_operations': []}
        for loop in ('input_grown_storage_loop_work', 'storage_sized_iteration_with_effect'):
            for gate in ('dependency_result_gates_keyed_progress', 'state_commit_and_mandatory_external_call'):
                with self.subTest(loop=loop, gate=gate):
                    pool = [dict(point(i, DOS), rule=rule) for i,rule in enumerate(
                        ('mutable_state_rejection_condition', gate, loop), start=1)]
                    selected = select_sites(DOS, prior, pool, impact=True)
                    self.assertEqual([p['ast_id'] for p in selected], [3, 2, 1])

    def test_a_call_only_gate_preserves_local_order(self):
        from contract_evidence.collection.refined_ranking import select_sites
        weak = dict(point(1, DOS), rule='single_guard')
        local = dict(point(2, DOS), rule='external_result_required', effect_scope='current_call_only')
        strong = dict(point(3, DOS), rule='external_result_required', effect_scope='shared_progress_effect')
        chosen = select_sites(DOS, {'source_snap_operations': []}, [weak, local, strong], impact=True)
        self.assertEqual([p['ast_id'] for p in chosen], [3, 1, 2])
