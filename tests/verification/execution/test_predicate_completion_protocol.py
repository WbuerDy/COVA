"""Only proven protection dependencies may be removed from gap requests."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
import unittest

import jsonschema

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import constraints, validate_assessment
from contract_evidence.evidence.model.evidence_groups import select_packet
from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from tests.verification.execution.test_failure_scope_protocol import LABELS
from tests.support.smartbugs_fixtures import frozen_verifier_input

ROOT = PROJECT_ROOT


class PredicateCompletionProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = frozen_verifier_input('c059')
        frozen = json.loads((ROOT / 'work/error95-evidence-20261114/final-v3-audit/packets/c059.json').read_text())
        cls.packet = prepare_evidence(raw, LABELS, identity_maps=frozen['current_id_maps'])['packet']
        cls.old_check = json.loads((ROOT / 'work/failure-continuation-20261114/residual-c014-final.json').read_text())['observed_check']

    def case(self):
        packet = copy.deepcopy(self.packet)
        return packet, next(c for c in packet['candidates'] if c['id'] == 'C14')

    def test_predicate_query_closes_protection_side_only(self):
        packet, candidate = self.case()
        option = dict(kind='call_target', evidence_id='D19')
        self.assertNotIn(option, grounded.assessment_gap_options(packet, candidate, 'protection'))
        self.assertIn(option, grounded.assessment_gap_options(packet, candidate, 'risk'))
        self.assertEqual(constraints(packet, candidate)['completed_assessment_gaps'], [dict(option, affects='protection')])

    def test_old_nondecisive_request_rejected_by_schema_parser_and_assessment(self):
        packet, candidate = self.case()
        with self.assertRaisesRegex(ValueError, 'completed_assessment_gap'):
            validate_assessment(packet, candidate, self.old_check)
        packet = select_packet(packet, ['C14'])
        value = dict(checks={'C14': self.old_check})
        schema = grounded.response_format(packet, LABELS)['json_schema']['schema']
        self.assertFalse(jsonschema.Draft202012Validator(schema).is_valid(value))
        with self.assertRaises(ValueError):
            grounded.parse_checks(json.dumps(value), packet, LABELS)

    def test_absent_certificate_keeps_query_unresolved(self):
        packet, candidate = self.case()
        for fact in packet['evidence']:
            fact.pop('predicate_completions', None)
        validate_packet(packet)
        self.assertIn(dict(kind='call_target', evidence_id='D19'), grounded.assessment_gap_options(packet, candidate, 'protection'))

    def test_deferred_facts_cannot_borrow_another_candidates_completion(self):
        packet, candidate = self.case()
        candidate['evidence_ids'].remove('D19')
        candidate['deferred_evidence_ids'] = ['D19']
        validate_packet(packet)
        selected = select_packet(packet, ['C14'])
        self.assertIn('D19', {f['id'] for f in selected['evidence']})
        self.assertNotIn('D19', selected['candidates'][0]['evidence_ids'])
        self.assertFalse(constraints(selected, selected['candidates'][0]).get('completed_assessment_gaps'))

    def test_instruction_explains_completed_query_without_asserting_a_verdict(self):
        packet, _ = self.case()
        instruction = grounded.instruction(select_packet(packet, ['C14']))
        self.assertIn('completed_entry_predicate_query', instruction)
        self.assertIn('protection-side', instruction)

    def test_every_original_candidate_group_retains_trace_dependencies_without_permissions(self):
        for candidate in self.packet['candidates']:
            with self.subTest(candidate=candidate['id']):
                selected = select_packet(self.packet, [candidate['id']])
                self.assertEqual(selected['candidates'][0]['evidence_ids'], candidate['evidence_ids'])
                validate_packet(selected)


if __name__ == '__main__':
    unittest.main()
