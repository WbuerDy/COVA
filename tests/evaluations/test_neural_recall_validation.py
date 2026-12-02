"""Fixed-policy geometry for the bounded neural recall experiment."""
import copy
import unittest

from contract_evidence.evaluations.neural_recall_validation import build_pool_geometry, select_external_budget
from contract_evidence.collection.candidates import align_candidates
from contract_evidence.collection.neural_candidates import augment_candidate_pool, build_neural_queries
from tests.collection.test_semantic_alignment import compiled, report, CALL_SOURCE


class NeuralRecallGeometryTests(unittest.TestCase):
    def example(self):
        record = compiled(CALL_SOURCE, [report(CALL_SOURCE, 'u', category='unknown', lines=[4])])
        native = align_candidates(record)
        baseline = augment_candidate_pool(record, native, [])
        query = build_neural_queries(record, native)['queries'][0]
        target = next(n['ast_node_id'] for n in query['allowed_nodes'] if n['sink_kind'])
        wire = dict(query_id=query['id'], query_sha256=query['query_sha256'],
                    model_identity=dict(base_revision='488639f1ff808d1d3d0ba301aef8c11461451ec5',
                                        adapter_sha256=None, run_id='test'),
                    raw_response='{"swc_id":"SWC-107","ast_node_id":'+str(target)+'}')
        pool = augment_candidate_pool(record, native, [wire])
        return record, native, baseline, pool

    def test_fixed_atomic_geometry_preserves_native_and_validates_neural(self):
        record, native, baseline, pool = self.example()
        before = copy.deepcopy((record, native, baseline, pool))
        result = build_pool_geometry(record, native, pool, baseline)
        self.assertFalse(result['validation']['issues'])
        self.assertTrue(result['atomic']['spans'])
        self.assertEqual(result['atomic']['policy_id'], 'atomic-statement-v1')
        base = build_pool_geometry(record, native, baseline, baseline)
        base_ranges = {(s['file'], s['start'], s['end']) for s in base['atomic']['spans']}
        new_ranges = {(s['file'], s['start'], s['end']) for s in result['atomic']['spans']}
        self.assertLessEqual(base_ranges, new_ranges)
        self.assertEqual((record, native, baseline, pool), before)

    def test_forged_neural_coordinate_is_fatal(self):
        record, native, baseline, pool = self.example()
        anchor = next(a for e in pool['entries'] for a in e['neural_anchors'])
        anchor['end'] += 1
        with self.assertRaises(ValueError):
            build_pool_geometry(record, native, pool, baseline)

    def test_budget_selection_is_external_recall_with_explicit_tie(self):
        candidates = [dict(max_new_proposals=0, recall=0.7),
                      dict(max_new_proposals=1, recall=0.9),
                      dict(max_new_proposals=2, recall=0.85),
                      dict(max_new_proposals=3, recall=0.9)]
        self.assertEqual(select_external_budget(candidates)['max_new_proposals'], 3)
        with self.assertRaises(ValueError):
            select_external_budget([dict(max_new_proposals=4, recall=1.0)])


if __name__ == '__main__':
    unittest.main()
