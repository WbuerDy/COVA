"""Local funding counterevidence opens only a cited SWC-105 risk assessment."""
import json
import unittest

import jsonschema
import xgrammar as xgr

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import validate_assessment
from contract_evidence.evidence.runtime.evidence_inference import output_constraint
from tests.verification.effects.test_current_call_value_proof import packet, LABELS
from tests.evidence.protocol.test_evidence_grounded import answer


class CurrentCallValueProtocolTests(unittest.TestCase):
    def accepts(self, p, value, expected):
        schema = grounded.response_format(p, LABELS)
        self.assertEqual(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value), expected)
        wire = output_constraint(schema, 'compact_grammar')
        compiled = xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(wire['structured_outputs']['grammar'])
        self.assertEqual(xgr.GrammarMatcher(compiled).accept_string(json.dumps(value, separators=(',', ':'))), expected)
        if expected:
            validate_assessment(p, p['candidates'][0], value['checks']['C1'])
            return grounded.parse_checks(json.dumps(value), p, LABELS)
        with self.assertRaises(ValueError):
            validate_assessment(p, p['candidates'][0], value['checks']['C1'])
        with self.assertRaises(ValueError):
            grounded.parse_checks(json.dumps(value), p, LABELS)

    # Dropping the funding relation prevents the legitimate local risk refutation.
    def test_exact_current_value_forwarding_has_cited_risk_counterevidence(self):
        p = packet()
        rules = grounded.constraints(p, p['candidates'][0])
        self.assertEqual(rules['counterevidence_ids'], ['O2'])
        self.assertFalse(rules['blocking_proofs'])
        value = answer(p, risk='not_met', verdict='refuted')
        checks, _ = self.accepts(p, value, True)
        self.assertEqual(checks[0]['assessment']['risk_evidence'], ['O2'])
        # Counterevidence licenses a bounded assessment; it is not an automatic
        # blocking verdict covering other possible entitlement relationships.
        self.accepts(p, answer(p), True)

    # A caller failure check cannot substitute for the proven value exit.
    def test_not_met_requires_the_exact_payout_counterevidence(self):
        p = packet()
        value = answer(p, risk='not_met', verdict='refuted')
        value['checks']['C1']['risk_evidence'] = ['O3']
        self.accepts(p, value, False)

    # Ordinary msg.value spelling without the full source certificate proves nothing.
    def test_missing_completeness_keeps_not_met_unavailable(self):
        p = packet()
        entry = next(f for f in p['evidence'] if f['kind'] == 'function')
        entry.pop('current_call_value_shape')
        self.assertFalse(grounded.constraints(p, p['candidates'][0])['counterevidence_ids'])
        self.accepts(p, answer(p, risk='not_met', verdict='refuted'), False)


if __name__ == '__main__':
    unittest.main()
