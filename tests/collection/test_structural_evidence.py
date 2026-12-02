import copy
import importlib
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.collection.neural_candidates import augment_candidate_pool
from contract_evidence.evaluations.neural_recall_validation import build_pool_geometry
from tests.collection.test_semantic_alignment import compiled, report

try:
    structural = importlib.import_module('contract_evidence.collection.structural_evidence')
except ModuleNotFoundError:
    structural = None

SOURCE = '''pragma solidity ^0.4.26;
contract Example {
 uint seed = 7;
 uint result;
 function update(uint n) public {
  result = seed + n;
 }
}
'''

class StructuralEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(structural, 'structural evidence integration missing')
        self.record = compiled(SOURCE, [report(SOURCE, 'r', category='SWC-101', quote='result = seed + n')])
        self.native = align_candidates(self.record)
        self.pool = augment_candidate_pool(self.record, self.native, [])
        self.atomic = build_pool_geometry(self.record, self.native, self.pool, self.pool)['atomic']

    def build(self):
        return structural.build_structural_evidence(self.record, self.native, self.pool, self.atomic)

    def test_separate_overlay_preserves_every_candidate_and_declares_metric_units(self):
        original = copy.deepcopy((self.record, self.native, self.pool, self.atomic))
        overlay = self.build()
        self.assertEqual(original, (self.record, self.native, self.pool, self.atomic))
        self.assertEqual(overlay['schema'], 'structural-evidence-overlay-v1')
        self.assertTrue(overlay['preservation']['valid'])
        self.assertFalse(overlay['preservation']['numeric_precision_certified'])
        self.assertEqual(overlay['policy']['typed_roles'], ['function_signature', 'global_initializer', 'modifier_invocation'])
        self.assertEqual(overlay['policy']['diagnostic_roles'], ['closing_delimiter_context'])
        self.assertNotIn('candidate_pool', overlay)
        self.assertNotIn('neural_hypotheses', overlay)

    def test_typed_geometry_adds_exact_header_and_initializer_without_body_blanket(self):
        overlay = self.build()
        result = structural.validate_structural_evidence(self.record, self.native, self.pool, self.atomic, overlay)
        self.assertTrue(result['valid'], result['issues'])
        self.assertEqual(result['ranges']['atomic'], self.atomic['spans'])
        signature = next(x for x in overlay['items'] if x['role'] == 'function_signature')
        p = signature['projection']
        self.assertEqual(SOURCE[p['start']:p['end']], 'function update(uint n) public {')
        self.assertLess(p['end'], signature['ast_binding']['end'])
        initializer = next(x for x in overlay['items'] if x['role'] == 'global_initializer')
        p = initializer['projection']
        self.assertEqual(SOURCE[p['start']:p['end']], 'uint seed = 7;')
        self.assertTrue(all(x['context_only'] and x['static_vote'] is False and x['hypothesis_added'] is False for x in overlay['items']))
        self.assertTrue(any(r.get('role') == 'global_initializer' for r in result['ranges']['typed']))

    def test_delimiters_are_diagnostic_and_never_typed_core(self):
        result = structural.validate_structural_evidence(self.record, self.native, self.pool, self.atomic, self.build())
        self.assertTrue(result['valid'], result['issues'])
        self.assertFalse(any(r.get('role') == 'closing_delimiter_context' for r in result['ranges']['typed']))
        self.assertTrue(any(r.get('role') == 'closing_delimiter_context' for r in result['ranges']['envelope']))

    def test_broadened_function_projection_wrong_association_or_added_claim_is_rejected(self):
        value = self.build()
        for field in ('projection', 'association', 'claim', 'unknown_role'):
            forged = copy.deepcopy(value)
            item = next(x for x in forged['items'] if x['role'] == 'function_signature')
            if field == 'projection': item['projection']['end'] = item['ast_binding']['end']
            elif field == 'association': item['associations'][0]['entry_id'] = 'invented'
            elif field == 'claim': item['hypothesis_added'] = True
            else: item['role'] = 'whole_function'
            # Resealing metadata cannot substitute for independent source proof.
            forged['integrity_sha256'] = structural.overlay_digest(forged)
            result = structural.validate_structural_evidence(self.record, self.native, self.pool, self.atomic, forged)
            self.assertFalse(result['valid'], field)
            self.assertEqual(result['ranges'], {})

    def test_missing_context_is_rejected_even_with_recomputed_integrity(self):
        forged = self.build(); forged['items'].pop()
        forged['integrity_sha256'] = structural.overlay_digest(forged)
        self.assertFalse(structural.validate_structural_evidence(self.record,self.native,self.pool,self.atomic,forged)['valid'])

    def test_stale_source_and_forged_atomic_geometry_cannot_generate_overlay(self):
        value = copy.deepcopy(self.record); value['source'] += '\n'
        with self.assertRaises(ValueError):
            structural.build_structural_evidence(value, self.native, self.pool, self.atomic)
        atomic = copy.deepcopy(self.atomic); atomic['spans'][0]['end'] += 1
        with self.assertRaises(ValueError):
            structural.build_structural_evidence(self.record, self.native, self.pool, atomic)

    def test_source_policy_has_no_annotation_or_truth_argument(self):
        with self.assertRaises(TypeError):
            structural.build_structural_evidence(self.record,self.native,self.pool,self.atomic,truth={'line':6})

    def test_extraction_typed_and_diagnostic_metric_ids_are_distinct(self):
        policy = self.build()['policy']
        self.assertEqual(policy.get('id'), 'structural-evidence-extraction-v1')
        self.assertEqual(policy.get('typed_metric_id'), 'typed-structural-evidence-v1')
        self.assertEqual(policy.get('envelope_metric_id'), 'diagnostic-evidence-envelope-v1')
        self.assertEqual(len({policy['id'],policy['typed_metric_id'],policy['envelope_metric_id']}),3)

if __name__ == '__main__':
    unittest.main()
