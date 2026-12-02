"""A missing relationship can defer only the assessment it can change."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import tempfile
import unittest

import jsonschema
import xgrammar as xgr

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import validate_assessment
from contract_evidence.evidence.runtime.evidence_inference import output_constraint
from scripts.analysis.prepare_compiler_ast import prepare_record
from tests.verification.core.test_evidence_causality import LABELS
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.evidence.model.test_evidence_packet import record


class GapDependencyPolicyTests(unittest.TestCase):
    def test_unestablished_mechanisms_cannot_defer_protection(self):
        from contract_evidence.verification.core.evidence_gap_dependencies import gap_assessment_sides
        for kind in ('risk_relation', 'loss_mechanism'):
            with self.subTest(kind=kind):
                self.assertEqual(gap_assessment_sides(kind), ('risk',))

    def test_unresolved_context_preserves_both_assessment_sides(self):
        from contract_evidence.verification.core.evidence_gap_dependencies import gap_assessment_sides
        for kind in ('library_body', 'control_flow', 'call_target', 'modifier_binding',
                     'expression_structure', 'source_location', 'state_binding',
                     'dependency_source', 'compiler_semantics', 'type_semantics',
                     'candidate_context', 'reentry_mechanism'):
            with self.subTest(kind=kind):
                self.assertEqual(gap_assessment_sides(kind), ('risk', 'protection'))

    def test_unknown_gap_does_not_gain_assessment_permission(self):
        from contract_evidence.verification.core.evidence_gap_dependencies import gap_assessment_sides
        for kind in ('', 'caller_entitlement', 'Risk_relation'):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                gap_assessment_sides(kind)

    def test_filter_keeps_shared_gaps_without_reordering_or_mutating(self):
        from contract_evidence.verification.core.evidence_gap_dependencies import filter_gap_options
        options = [dict(kind='candidate_context', evidence_id='R2'),
                   dict(kind='risk_relation', evidence_id='R1'),
                   dict(kind='state_binding', evidence_id='D1'),
                   dict(kind='loss_mechanism', evidence_id='R3'),
                   dict(kind='reentry_mechanism', evidence_id='R4')]
        before = copy.deepcopy(options)
        self.assertEqual(filter_gap_options(options, 'protection'), [
            dict(kind='candidate_context', evidence_id='R2'),
            dict(kind='state_binding', evidence_id='D1'),
            dict(kind='reentry_mechanism', evidence_id='R4')])
        self.assertEqual(filter_gap_options(options, 'risk'), before)
        self.assertEqual(options, before)

    def test_filter_rejects_unknown_assessment_and_gap_kinds(self):
        from contract_evidence.verification.core.evidence_gap_dependencies import filter_gap_options
        with self.assertRaises(ValueError):
            filter_gap_options([], 'verdict')
        with self.assertRaises(ValueError):
            filter_gap_options([dict(kind='invented', evidence_id='R1')], 'risk')


class ReentryGapCompatibilityTests(unittest.TestCase):
    def test_shared_kind_does_not_override_the_bound_native_claim(self):
        from contract_evidence.verification.core.evidence_gap_dependencies import gap_assessment_sides
        from contract_evidence.verification.execution.evidence_reentry_claims import validate
        from tests.verification.execution.test_reentry_claims import REPLAY, unresolved
        packet = copy.deepcopy(REPLAY['cases']['applied_lock']['packet'])
        candidate = packet['candidates'][0]
        review = unresolved(packet)['checks'][candidate['id']]
        # The existing claim explicitly binds an unknown protection_relation.
        # Generic side permission neither proves risk nor changes that binding.
        self.assertEqual(gap_assessment_sides('reentry_mechanism'), ('risk', 'protection'))
        validate(packet, candidate, review)
        bad = copy.deepcopy(review)
        bad['missing'][0]['affects'] = 'risk'
        with self.assertRaisesRegex(ValueError, 'reentry_claim_gap'):
            validate(packet, candidate, bad)


class CompiledGapDependencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = PROJECT_ROOT
        source = ('pragma solidity 0.4.26;contract C{function f() public{'
                  'msg.sender.transfer(address(this).balance);}}')
        with tempfile.TemporaryDirectory() as tmp:
            item = prepare_record(record(source, [
                ('SWC-105', 'msg.sender.transfer(address(this).balance)')]),
                root / '.local-runtime/solcx', Path(tmp) / 'compile',
                compiler=root / '.local-runtime/solcx/solc-v0.4.26')
        if item['compiler_ast']['status'] != 'ok':
            raise AssertionError('The payout fixture must use a real compiler AST')
        cls.packet = grounded.prepare_evidence(item, LABELS)['packet']
        cls.schema = grounded.response_format(cls.packet, LABELS)
        grammar = output_constraint(cls.schema, 'compact_grammar')['structured_outputs']['grammar']
        cls.grammar = xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(grammar)

    def response(self, affects):
        return answer(self.packet,
            risk='unknown' if affects == 'risk' else 'met',
            protection='not_applicable' if affects == 'risk' else 'unknown',
            verdict='insufficient',
            missing=[dict(kind='risk_relation', evidence_id='R1', affects=affects)])

    def test_only_gap_is_unestablished_payout_risk(self):
        self.assertEqual(grounded.gap_options(self.packet, self.packet['candidates'][0]),
                         [dict(kind='risk_relation', evidence_id='R1')])

    def test_risk_only_gap_cannot_defer_protection_in_schema_or_grammar(self):
        value = self.response('protection')
        with self.subTest(boundary='schema'):
            self.assertFalse(jsonschema.Draft202012Validator(
                self.schema['json_schema']['schema']).is_valid(value))
        with self.subTest(boundary='grammar'):
            self.assertFalse(xgr.GrammarMatcher(self.grammar).accept_string(
                json.dumps(value, separators=(',', ':'))))

    def test_risk_only_gap_cannot_defer_protection_in_parser_or_semantic_validator(self):
        value = self.response('protection')
        with self.subTest(boundary='parser'), self.assertRaises(ValueError):
            grounded.parse_checks(json.dumps(value), self.packet, LABELS)
        with self.subTest(boundary='semantic_validator'), self.assertRaises(ValueError):
            validate_assessment(self.packet, self.packet['candidates'][0], value['checks']['C1'])

    def test_unestablished_risk_remains_insufficient(self):
        value = self.response('risk')
        self.assertTrue(jsonschema.Draft202012Validator(
            self.schema['json_schema']['schema']).is_valid(value))
        self.assertTrue(xgr.GrammarMatcher(self.grammar).accept_string(
            json.dumps(value, separators=(',', ':'))))
        checks, _ = grounded.parse_checks(json.dumps(value), self.packet, LABELS)
        self.assertEqual(checks[0]['candidate_id'], 'C1')
        self.assertEqual(checks[0]['verdict'], 'insufficient')
        validate_assessment(self.packet, self.packet['candidates'][0], value['checks']['C1'])


if __name__ == '__main__':
    unittest.main()
