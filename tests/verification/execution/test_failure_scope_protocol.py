"""Actual old false refutations cannot cite already-completed entry checks."""
from tests.support.paths import PROJECT_ROOT
import json
import unittest

import jsonschema

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import bindings, validate_assessment
from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from contract_evidence.evidence.model.evidence_groups import select_packet
from contract_evidence.common.taxonomy import expand_native_labels
from tests.support.smartbugs_fixtures import frozen_label_configuration, frozen_verifier_input

ROOT = PROJECT_ROOT
BASE = ROOT / 'work/error95-evidence-20261114/paired-pilot'
CONFIG = frozen_label_configuration()
LABELS = expand_native_labels(CONFIG['evaluation_labels'], family_policy=CONFIG['family_policy'])


def old_case(request_id, seed):
    request = next(r for r in json.loads((BASE/'final/requests.json').read_text()) if r['id'] == request_id)
    response = json.loads((BASE/'final/responses'/f'{seed}-{request_id}.json').read_text())
    value = json.loads(response['response']['choices'][0]['message']['content'])
    sample = request['sample_id']
    raw = frozen_verifier_input(sample)
    frozen = json.loads((BASE.parent/'final-v3-audit/packets'/f'{sample}.json').read_text())
    fresh = prepare_evidence(raw, LABELS, identity_maps=frozen['current_id_maps'])['packet']
    packet = select_packet(fresh, [c['id'] for c in request['packet']['candidates']])
    return packet, value, request['assessment_policy']


class FailureScopeProtocolTests(unittest.TestCase):
    def test_real_authority_false_refutations_are_excluded_before_generation_and_parse(self):
        for rid, seed, targets in [('c027-0', 42, ['C6', 'C9'])]:
            p, value, policy = old_case(rid, seed)
            for target in targets:
                with self.subTest(record=rid, target=target):
                    c = next(c for c in p['candidates'] if c['id'] == target)
                    self.assertEqual(value['checks'][target]['verdict'], 'refuted')
                    with self.assertRaises(ValueError):
                        validate_assessment(p, c, value['checks'][target])
                    schema = grounded.response_format(p, LABELS, assessment_policy=policy)
                    self.assertFalse(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value))
                    with self.assertRaises(ValueError):
                        grounded.parse_checks(json.dumps(value), p, LABELS, assessment_policy=policy)

    def test_preconditions_remain_available_for_explaining_nonblocking(self):
        p, _, _ = old_case('c027-0', 42)
        c = next(c for c in p['candidates'] if c['id'] == 'C6')
        bound = bindings(p, c)
        self.assertIn('G4', bound['protection_scope'])
        self.assertNotIn('G4', bound['blocking_protection_scope'])
        self.assertNotIn('O7', bound['blocking_protection_scope'])

    def test_inherited_c022_without_complete_context_keeps_unresolved_preconditions(self):
        p, _, _ = old_case('c022-1', 73)
        for fact in p['evidence']:
            fact.pop('failure_context', None)
        c = next(c for c in p['candidates'] if c['id'] == 'C9')
        bound = bindings(p, c)
        self.assertIn('G6', bound['blocking_protection_scope'])
        self.assertIn('G7', bound['blocking_protection_scope'])
