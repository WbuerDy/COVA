"""Inherited failure prefixes require complete source-bound invocation context."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
import unittest

import jsonschema

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import bindings, validate_assessment
from tests.verification.execution.test_failure_scope_protocol import old_case, LABELS

ROOT = PROJECT_ROOT


class FailureContextProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packet, _, cls.policy = old_case('c022-1', 73)
        comparison = json.loads((ROOT / 'work/failure-continuation-20261114/pipeline-validation/after/post-run-comparison-final.json').read_text())
        cls.old_check = next(r['current_assessment'] for r in comparison['target_candidates']
                            if r['record_id'] == 'c022' and r['original_candidate_id'] == 'C9')

    def test_completed_inherited_prefixes_cannot_refute_actual_failed_call(self):
        packet = copy.deepcopy(self.packet)
        candidate = next(c for c in packet['candidates'] if c['id'] == 'C9')
        bound = bindings(packet, candidate)
        for identifier in ('G6', 'G7', 'O3'):
            self.assertIn(identifier, bound['protection_scope'])
            self.assertNotIn(identifier, bound['blocking_protection_scope'])
        with self.assertRaises(ValueError):
            validate_assessment(packet, candidate, self.old_check)

    def test_actual_false_refutation_is_rejected_before_generation_and_parse(self):
        from contract_evidence.evidence.model.evidence_groups import select_packet
        packet = select_packet(self.packet, ['C9'])
        value = dict(checks={'C9': self.old_check})
        schema = grounded.response_format(packet, LABELS, assessment_policy=self.policy)
        self.assertFalse(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value))
        with self.assertRaises(ValueError):
            grounded.parse_checks(json.dumps(value), packet, LABELS, assessment_policy=self.policy)

    def test_shared_modifier_does_not_connect_an_unrelated_entry(self):
        candidate = next(c for c in self.packet['candidates'] if c['id'] == 'C9')
        bound = bindings(self.packet, candidate)
        self.assertIn('F7', bound['function_scope'])
        self.assertIn('F2', bound['function_scope'])
        self.assertNotIn('F8', bound['function_scope'])
        self.assertNotIn('G5', bound['blocking_protection_scope'])


if __name__ == '__main__':
    unittest.main()
