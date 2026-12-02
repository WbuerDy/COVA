"""The callback guard obligation agrees across semantics, schema and grammar."""
from tests.support.paths import PROJECT_ROOT
import json
import unittest

import jsonschema
import xgrammar as xgr

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.collection.candidate_discovery import discover_candidates
from contract_evidence.evidence.model.evidence_focus import reveal_context
from contract_evidence.verification.core.evidence_grounding import validate_assessment
from contract_evidence.evidence.model.evidence_groups import select_packet
from contract_evidence.evidence.runtime.evidence_inference import output_constraint
from contract_evidence.common.taxonomy import expand_native_labels
from tests.evidence.protocol.test_evidence_grounded import answer


BASE = PROJECT_ROOT / 'tests/fixtures/recovery-controls'
LABELS = expand_native_labels(json.loads((BASE / 'labels.json').read_text()))


def control(name='locked_negative', closed=False):
    source = next(r for r in json.loads((BASE / 'records.json').read_text()) if r['id'] == name)
    discovered, _ = discover_candidates(source, LABELS)
    p = grounded.prepare_evidence(discovered, LABELS)['packet']
    candidate = next(c for c in p['candidates'] if c['category'] == 'SWC-107')
    if closed:
        normalized, _ = grounded.normalize_record(discovered, LABELS)
        full = grounded.extract(normalized, LABELS)['packet']
        p, _ = reveal_context(p, full, candidate['id'])
    return select_packet(p, [candidate['id']])


def native_mutex(closed=False, unmodeled=True):
    fixture = json.loads((BASE / 'native-mutex.json').read_text())
    record = fixture['record']
    if not unmodeled:
        record['evidence'][0].pop('description')
    p = grounded.prepare_evidence(record, fixture['labels'])['packet']
    if closed:
        normalized, _ = grounded.normalize_record(record, fixture['labels'])
        full = grounded.extract(normalized, fixture['labels'])['packet']
        p, _ = reveal_context(p, full, 'C1')
    return p


def native_answer(packet, gap=None, repeat=False):
    value = answer(packet, protection='blocks' if repeat else 'unknown',
        verdict='refuted' if repeat else 'insufficient',
        missing=[dict(kind=gap, evidence_id='R1', affects='protection')] if gap else [])
    claim = dict(mechanism='ether_repeat_withdrawal' if repeat else 'unresolved_reentry',
        loss_condition='payout_exceeds_committed_credit' if repeat else 'unestablished',
        operation_ids=['O9'], entry_ids=['F3'],
        protection_relation='blocks_same_mechanism' if repeat else 'not_established')
    value['checks']['C1'] = dict(reentry_claim=claim, **value['checks']['C1'])
    return value


class CallbackGuardProtocolTests(unittest.TestCase):
    def accepts(self, packet, value, expected):
        schema = grounded.response_format(packet, LABELS)
        self.assertEqual(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value), expected)
        wire = output_constraint(schema, 'compact_grammar')
        compiled = xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(wire['structured_outputs']['grammar'])
        self.assertEqual(xgr.GrammarMatcher(compiled).accept_string(json.dumps(value, separators=(',', ':'))), expected)
        candidate = packet['candidates'][0]
        if expected:
            validate_assessment(packet, candidate, value['checks'][candidate['id']])
            return grounded.parse_checks(json.dumps(value), packet, LABELS)
        with self.assertRaises(ValueError):
            validate_assessment(packet, candidate, value['checks'][candidate['id']])
        with self.assertRaises(ValueError):
            grounded.parse_checks(json.dumps(value), packet, LABELS)

    # The model must see the actual applied modifier and the pending-context rule.
    def test_reasoning_card_exposes_obligation_without_a_blocking_certificate(self):
        p = control()
        rules = grounded.constraints(p, p['candidates'][0])
        self.assertTrue(rules.get('callback_guard_context_required'))
        self.assertEqual(rules['protection_obligations'][0]['guard_id'], 'G2')
        self.assertFalse(rules['blocking_proofs'])
        rendered = grounded.render(p, LABELS, grounded.instruction(p))
        card = json.loads(rendered[1]['content'])['reasoning_cards'][0]
        self.assertEqual(card['constraints']['protection_obligations'], rules['protection_obligations'])

    # Both premature vulnerability and safety decisions discard deferred context.
    def test_deferred_guard_disallows_supported_and_refuted_states(self):
        p = control()
        for protection, verdict in [('not_applicable', 'supported'),
                                    ('does_not_block', 'supported'), ('blocks', 'refuted')]:
            with self.subTest(protection=protection):
                value = answer(p, protection=protection, verdict=verdict)
                value['checks']['C4']['protection_evidence'] = ['G2']
                self.accepts(p, value, False)

    # The bounded mutex observation does not establish harmful reentry by itself.
    def test_pending_context_preserves_risk_and_protection_unknown_paths(self):
        p = control()
        for risk, protection, affects in [('met', 'unknown', 'protection'),
                                          ('unknown', 'not_applicable', 'risk')]:
            with self.subTest(affects=affects):
                value = answer(p, risk=risk, protection=protection, verdict='insufficient',
                    missing=[dict(kind='candidate_context', evidence_id='R1', affects=affects)])
                self.assertIsNone(self.accepts(p, value, True)[1])

    # A different gap cannot be substituted for the explicit context expansion.
    def test_pending_context_disallows_unrelated_or_mixed_gap_requests(self):
        p = control()
        context = dict(kind='candidate_context', evidence_id='R1', affects='protection')
        state = dict(kind='state_binding', evidence_id='D1', affects='protection')
        for missing in [[state], [context, state]]:
            with self.subTest(missing=missing):
                value = answer(p, protection='unknown', verdict='insufficient', missing=missing)
                self.accepts(p, value, False)

    # Closing context restores both model assessments, each bound to the application.
    def test_after_context_both_protection_assessments_cite_the_applied_modifier(self):
        p = control(closed=True)
        self.assertFalse(p['candidates'][0]['deferred_evidence_ids'])
        self.assertFalse(grounded.constraints(p, p['candidates'][0]).get('callback_guard_context_required'))
        for protection, verdict in [('blocks', 'refuted'), ('does_not_block', 'supported')]:
            for ids, accepted in [(['G2'], True), (['G1'], False), (['O2'], False)]:
                with self.subTest(protection=protection, ids=ids):
                    value = answer(p, protection=protection, verdict=verdict)
                    value['checks']['C4']['protection_evidence'] = ids
                    self.accepts(p, value, accepted)
        self.accepts(p, answer(p), False)

    # A callback without a matching applied mutex must remain supportable.
    def test_unprotected_control_keeps_supported_state_despite_deferred_context(self):
        p = control('reentrant_positive')
        rules = grounded.constraints(p, p['candidates'][0])
        self.assertFalse(rules.get('callback_guard_context_required'))
        self.assertEqual(self.accepts(p, answer(p), True)[1]['label'], 'SWC-107')

    # Native proof scope must not eliminate the unresolved context-expansion state.
    def test_native_mutex_unmodeled_claim_can_expand_context_without_narrowing(self):
        p = native_mutex()
        rules = grounded.constraints(p, p['candidates'][0])
        self.assertTrue(rules['callback_guard_context_required'])
        self.assertFalse(rules['reentry_claim_policy']['repeat_withdrawal_available'])
        self.assertEqual(rules['reentry_check_evaluations'][0]['protection_kind'], 'mutex')
        self.assertIsNone(self.accepts(p, native_answer(p, 'candidate_context'), True)[1])
        self.accepts(p, native_answer(p, 'reentry_mechanism'), False)
        value = native_answer(p, repeat=True)
        value['checks']['C1']['protection_evidence'] = ['O9', 'G3']
        self.accepts(p, value, False)

    # Expanded context cannot convert an unmodeled claim to a repeat-withdrawal proof.
    def test_native_mutex_keeps_unmodeled_mechanism_unknown_after_context(self):
        p = native_mutex(closed=True)
        rules = grounded.constraints(p, p['candidates'][0])
        self.assertFalse(rules.get('callback_guard_context_required'))
        self.assertFalse(rules['reentry_claim_policy']['repeat_withdrawal_available'])
        self.assertIsNone(self.accepts(p, native_answer(p, 'reentry_mechanism'), True)[1])
        self.accepts(p, native_answer(p, 'candidate_context'), False)
        value = native_answer(p, repeat=True)
        value['checks']['C1']['protection_evidence'] = ['O9', 'G3']
        self.accepts(p, value, False)

    # Native mechanism evidence and the applied modifier are independent witnesses.
    def test_native_repeat_proof_and_callback_guard_both_require_citations(self):
        p = native_mutex(closed=True, unmodeled=False)
        for ids, accepted in [(['G3'], False), (['O9'], False),
                              (['O9', 'G3'], True), (['G3', 'O9'], True),
                              (['O1', 'G3', 'O9'], True), (['O9', 'O1', 'G3'], True),
                              (['G3', 'O9', 'O1'], True)]:
            with self.subTest(ids=ids):
                value = native_answer(p, repeat=True)
                value['checks']['C1']['protection_evidence'] = ids
                self.accepts(p, value, accepted)


if __name__ == '__main__':
    unittest.main()
