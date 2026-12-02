"""Protocol invariants: stable context requests and neutral context expansion."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import tempfile
import unittest

import jsonschema
import xgrammar as xgr

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.evidence.runtime.evidence_inference import analyze_evidence, output_constraint
from contract_evidence.evidence.model.evidence_packet import prepare_evidence as extract
from scripts.analysis.prepare_compiler_ast import prepare_record
from tests.evidence.model.test_evidence_focus import CASES
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.evidence.model.test_evidence_groups import Tokenizer
from tests.evidence.model.test_evidence_packet import record


LABELS = {'SWC-101': 'Arithmetic', 'no_target': 'No retained target'}
ROOT = PROJECT_ROOT


class StableContextAnchorTests(unittest.TestCase):
    def assert_accepted(self, request, packet, candidate):
        try:
            accepted = grounded.validate_requests(request, packet, candidate, 'insufficient')
        except ValueError as error:
            self.fail('Candidate-owned context request was rejected: ' + str(error))
        self.assertEqual(accepted, request)

    def packet(self):
        packet = copy.deepcopy(CASES['c094']['packet'])
        candidate = packet['candidates'][0]
        report = next(f for f in packet['evidence'] if f['kind'] == 'report')
        candidate['evidence_ids'].remove(report['id'])
        packet['evidence'].remove(report)
        packet['evidence'].extend(dict(copy.deepcopy(report), id=key) for key in ('R2', 'R10', 'R3'))
        candidate['evidence_ids'].extend(['R2', 'R10'])
        candidate['deferred_evidence_ids'] = ['O999']
        return packet, candidate

    def test_every_candidate_owned_report_is_an_equivalent_context_anchor(self):
        packet, candidate = self.packet()
        for anchor in ('R2', 'R10'):
            request = [dict(kind='candidate_context', evidence_id=anchor)]
            with self.subTest(anchor=anchor):
                self.assert_accepted(request, packet, candidate)

    def test_accepted_anchor_survives_unrelated_supplement_reference_sorting(self):
        packet, candidate = self.packet()
        request = [dict(kind='candidate_context', evidence_id='R2')]
        self.assert_accepted(request, packet, candidate)
        candidate['evidence_ids'].sort()
        self.assert_accepted(request, packet, candidate)

    def test_foreign_report_and_duplicate_requests_stay_invalid(self):
        packet, candidate = self.packet()
        request = dict(kind='candidate_context', evidence_id='R2')
        for requests in ([dict(kind='candidate_context', evidence_id='R3')], [request, request]):
            with self.subTest(requests=requests), self.assertRaises(ValueError):
                grounded.validate_requests(requests, packet, candidate, 'insufficient')


class RefutationContextTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = {}
        for name, guard in (
                ('protected', 'if(credit[msg.sender]<qty) return false;'),
                ('bypass', 'if(credit[msg.sender]>qty) return false;'),
                ('optional', 'if(enabled) {if(credit[msg.sender]<qty) return false;}'),
                ('external', 'if(credit[msg.sender]<qty && permit.allowed(msg.sender)) return false;'),
                ('unguarded', '')):
            source = ('pragma solidity 0.4.26; contract Permit {function allowed(address who) public returns(bool);}'
                      'contract Ledger {mapping(address=>uint) credit; bool enabled; Permit permit; '
                      'function seed() public {credit[msg.sender]=100;} '
                      'function take(uint qty) public returns(bool) {' + guard +
                      'credit[msg.sender]-=qty; return true;}}')
            with tempfile.TemporaryDirectory() as temporary:
                item = prepare_record(record(source, [('SWC-101', 'credit[msg.sender]-=qty')]),
                                      ROOT / '.local-runtime/solcx', Path(temporary) / 'ast')
            if item['compiler_ast']['status'] != 'ok':
                raise AssertionError(item['compiler_ast'])
            cls.records[name] = item

    def assert_accepted(self, packet, value):
        schema = grounded.response_format(packet, LABELS)
        self.assertTrue(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value),
                        'Source-grounded assessment must be representable by the generation schema')
        grammar = output_constraint(schema, 'compact_grammar')['structured_outputs']['grammar']
        compiled = xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(grammar)
        self.assertTrue(xgr.GrammarMatcher(compiled).accept_string(json.dumps(value, separators=(',', ':'))))
        return grounded.parse_checks(json.dumps(value), packet, LABELS)

    def test_guarded_subtraction_refutation_is_representable_after_context_resolution(self):
        packet = grounded.prepare_evidence(self.records['protected'], LABELS)['packet']
        value = answer(packet, protection='blocks', verdict='refuted')
        value['checks']['C1']['protection_evidence'] = ['G1', 'G2']
        checks, prediction = self.assert_accepted(packet, value)
        self.assertEqual(checks[0]['verdict'], 'refuted')
        self.assertEqual(prediction['label'], 'no_target')
        # The seed write is real context; revealing it grants no automatic verdict.
        self.assertIn('O1', packet['candidates'][0]['evidence_ids'])
        self.assertEqual(packet['candidates'][0]['deferred_evidence_ids'], [])

    def test_bypass_and_optional_guard_keep_supported_assessments_available(self):
        for name in ('bypass', 'optional'):
            with self.subTest(name=name):
                packet = grounded.prepare_evidence(self.records[name], LABELS)['packet']
                self.assertEqual(packet['candidates'][0]['deferred_evidence_ids'], [])
                value = answer(packet, protection='does_not_block')
                value['checks']['C1']['protection_evidence'] = ['G1']
                checks, _ = self.assert_accepted(packet, value)
                self.assertEqual(checks[0]['verdict'], 'supported')
                self.assertEqual(grounded.constraints(packet, packet['candidates'][0])['blocking_proofs'], [])

    def test_external_protection_gap_remains_explicit(self):
        packet = grounded.prepare_evidence(self.records['external'], LABELS)['packet']
        self.assertEqual(packet['candidates'][0]['deferred_evidence_ids'], [])
        options = grounded.gap_options(packet, packet['candidates'][0])
        gap = next(option for option in options if option['kind'] == 'call_target')
        value = answer(packet, protection='unknown', verdict='insufficient',
                       missing=[dict(gap, affects='protection')])
        checks, prediction = self.assert_accepted(packet, value)
        self.assertEqual(checks[0]['verdict'], 'insufficient')
        self.assertIsNone(prediction)

    def test_unguarded_arithmetic_keeps_context_deferral(self):
        packet = grounded.prepare_evidence(self.records['unguarded'], LABELS)['packet']
        self.assertEqual(packet['candidates'][0]['deferred_evidence_ids'], ['O1'])

    def test_context_resolution_preserves_original_facts_and_candidate_permissions(self):
        item = self.records['protected']
        normalized, _ = grounded.normalize_record(item, LABELS)
        original = extract(normalized, LABELS)['packet']
        prepared = grounded.prepare_evidence(item, LABELS)['packet']
        self.assertEqual({f['id']: f for f in prepared['evidence']},
                         {f['id']: f for f in original['evidence']})
        self.assertEqual(set(prepared['candidates'][0]['evidence_ids']),
                         set(original['candidates'][0]['evidence_ids']))

    def test_expanded_context_still_passes_through_preflight_budget_gate(self):
        def unexpected_transport(*args):
            self.fail('Budget failure must occur before transport')
        row = analyze_evidence(self.records['protected'], Tokenizer(), 'fixed', 'http://unused/v1',
            labels=LABELS, execution_steps=True, reasoning_method='grounded_evidence_v2',
            context_window=100, transport=unexpected_transport)
        self.assertEqual(row['status'], 'incomplete')
        self.assertEqual(row['calls'], 0)
        self.assertEqual(row['evidence_packet']['candidates'][0]['deferred_evidence_ids'], [])


if __name__ == '__main__':
    unittest.main()
