"""Exact report sites and replayed feasible inputs, without assuming state reachability."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import jsonschema
import xgrammar as xgr

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import constraints, validate_assessment
from contract_evidence.evidence.runtime.evidence_inference import output_constraint
from scripts.analysis.prepare_compiler_ast import prepare_record
from tests.evidence.model.test_evidence_packet import record
from tests.evidence.protocol.test_evidence_grounded import answer

ROOT = PROJECT_ROOT
LABELS = ['SWC-101', 'no_target']


def compiled(body, quotes, params='uint x,uint y,bool flag', declarations='uint n;', modifiers=''):
    source = 'pragma solidity 0.4.26;contract C{' + declarations + 'function f(' + params + ')public ' + modifiers + '{' + body + '}}'
    item = record(source, [('SWC-101', quotes[0])])
    item['evidence'][0]['quotes'] = quotes
    with tempfile.TemporaryDirectory() as tmp:
        item = prepare_record(item, ROOT / '.local-runtime/solcx', Path(tmp) / 'compile',
                              compiler=ROOT / '.local-runtime/solcx/solc-v0.4.26')
    if item['compiler_ast']['status'] != 'ok':
        raise AssertionError(item['compiler_ast'])
    return grounded.prepare_evidence(item, LABELS)['packet']


class ArithmeticReportSiteTests(unittest.TestCase):
    def test_two_exact_quotes_retain_both_sites_and_universal_protection(self):
        packet = compiled('if(flag){require(x>=y);n=x-y;}else{require(y>=x);n=y-x;}', ['x-y', 'y-x'])
        report = next(f for f in packet['evidence'] if f['kind'] == 'report')
        self.assertEqual(len(report['direct_operation_ids']), 2)
        self.assertEqual(set(report['direct_operation_ids']), set(report['operation_ids']))
        proofs = constraints(packet, packet['candidates'][0])['blocking_proofs']
        self.assertEqual({p['operation_id'] for p in proofs}, set(report['operation_ids']))

    def test_one_safe_site_cannot_refute_the_unsafe_companion(self):
        packet = compiled('if(flag){require(x>=y);n=x-y;}else{n=y-x;}', ['x-y', 'y-x'])
        self.assertFalse(constraints(packet, packet['candidates'][0])['blocking_proofs'])

    def test_ambiguous_or_unaccounted_quotes_do_not_gain_direct_binding(self):
        for body, quotes in (
            ('if(flag){require(x>=y);n=x-y;}else{require(x>=y);n=x-y;}', ['x-y', 'x-y']),
            ('if(flag){require(x>=y);n=x-y;}else{require(y>=x);n=y-x;}', ['x-y', 'absent_site']),
            ('require(x>=y);n=x-y;', ['require(x>=y);n=x-y;']),
        ):
            with self.subTest(quotes=quotes):
                packet = compiled(body, quotes)
                reports = [f for f in packet['evidence'] if f['kind'] == 'report']
                self.assertTrue(reports)
                self.assertTrue(all(not r.get('direct_operation_ids') for r in reports))
                self.assertFalse(constraints(packet, packet['candidates'][0])['blocking_proofs'])


class ArithmeticExecutionWitnessTests(unittest.TestCase):
    def witnesses(self, packet):
        return constraints(packet, packet['candidates'][0]).get('arithmetic_execution_witnesses', [])

    def unsafe(self):
        return compiled('if(flag){require(x>=y);n=x-y;}else{n=y-x;}', ['x-y', 'y-x'])

    def test_mixed_branch_has_a_replayable_persistent_underflow(self):
        packet = self.unsafe()
        rows = self.witnesses(packet)
        self.assertEqual(len(rows), 1)
        witness = rows[0]
        values = witness['input_witness']['parameters']
        self.assertIs(values['V4'], False)
        self.assertLess(values['V3'], values['V2'])
        self.assertEqual(witness['effect_value'], (values['V3']-values['V2']) % 2**256)
        self.assertEqual(witness['operation_id'], 'O5')
        self.assertEqual(witness['effect_id'], 'O4')
        self.assertFalse(grounded.gap_options(packet, packet['candidates'][0]))

    def test_unsigned_width_and_renaming_replay_without_unbounded_inputs(self):
        for bits in (8, 128, 256):
            packet = compiled('n=amount-quantity;', ['amount-quantity'],
                              params=f'uint{bits} amount,uint{bits} quantity', declarations=f'uint{bits} n;')
            rows = self.witnesses(packet)
            self.assertEqual(len(rows), 1, bits)
            values = rows[0]['input_witness']['parameters']
            self.assertTrue(all(type(v) is int and 0 <= v < 2**bits for v in values.values()))
            self.assertLess(values['V2'], values['V3'])
            self.assertEqual(rows[0]['effect_value'], (values['V2']-values['V3']) % 2**bits)

    def test_rollback_overwrite_or_mutation_cannot_produce_a_persistent_witness(self):
        for body, quote in (
            ('n=x-y;require(x>=y);', 'x-y'),
            ('n=x-y;assert(!(x<y));', 'x-y'),
            ('n=x-y;n=0;', 'x-y'),
            ('x=0;n=x-y;', 'x-y'),
            ('n=n-y;', 'n-y'),
            ('while(flag){n=x-y;}', 'x-y'),
            ('uint z=x;n=z-y;', 'z-y'),
            ('n=x-y;require(flag?x>=y:true);', 'x-y'),
        ):
            with self.subTest(body=body):
                packet = compiled(body, [quote])
                self.assertFalse(self.witnesses(packet))

    def test_other_branch_checks_do_not_roll_back_the_selected_path(self):
        packet = compiled('if(flag){n=x-y;}else{require(x>=y);n=0;}', ['x-y'])
        rows = self.witnesses(packet)
        self.assertEqual(len(rows), 1)
        self.assertIs(rows[0]['input_witness']['parameters']['V4'], True)

    def test_successful_entry_proof_covers_post_checks_and_every_reported_site(self):
        for body, quotes in (
            ('n=x-y;require(x>=y);', ['x-y']),
            ('n=x-y;assert(!(x<y));', ['x-y']),
            ('if(flag){require(x>=y);n=x-y;}else{n=y-x;require(y>=x);}', ['x-y', 'y-x']),
        ):
            with self.subTest(body=body):
                packet = compiled(body, quotes)
                rules = constraints(packet, packet['candidates'][0])
                operations = next(f for f in packet['evidence'] if f['kind'] == 'report')['operation_ids']
                self.assertEqual({p['operation_id'] for p in rules['blocking_proofs']}, set(operations))
                self.assertFalse(self.witnesses(packet))
                value = answer(packet, protection='does_not_block', verdict='supported')
                with self.assertRaises(ValueError):grounded.parse_checks(json.dumps(value), packet, LABELS)

    def test_optional_or_reversed_post_check_cannot_be_a_universal_proof(self):
        for body in ('n=x-y;if(flag){require(x>=y);}', 'n=x-y;require(x<=y);',
                     'if(flag){n=x-y;require(x>=y);}else{n=y-x;}'):
            packet = compiled(body, ['x-y', 'y-x'] if 'y-x' in body else ['x-y'])
            self.assertFalse(constraints(packet, packet['candidates'][0])['blocking_proofs'])
            self.assertTrue(self.witnesses(packet))

    def test_unknown_solver_does_not_prove_successful_entry_safety(self):
        import z3
        from contract_evidence.verification.core.evidence_semantics import _guard_contradiction
        packet = compiled('n=x-y;require(x>=y);', ['x-y'])
        _guard_contradiction.cache_clear()
        try:
            with patch.object(z3.Solver, 'check', return_value=z3.unknown):
                rules = constraints(packet, packet['candidates'][0])
                self.assertFalse(rules['blocking_proofs'])
                self.assertFalse(rules.get('arithmetic_execution_witnesses'))
        finally:
            _guard_contradiction.cache_clear()

    def test_missing_metadata_or_wrong_compiler_preserves_uncertainty(self):
        packet = self.unsafe()
        for field in ('body_shape', 'branch_count', 'modifier_count'):
            broken = copy.deepcopy(packet)
            for fact in broken['evidence']:
                if fact['kind'] == 'function':
                    fact.pop(field, None)
            self.assertFalse(self.witnesses(broken), field)
        for change in ('inventory', 'compiler', 'deferred'):
            broken = copy.deepcopy(packet)
            if change == 'inventory':
                broken['candidates'][0]['operation_inventory'][0]['indexed_operation_count'] += 1
            elif change == 'compiler':
                broken['compiler'] = dict(status='known', version=[0, 8, 0])
            else:
                broken['candidates'][0]['deferred_evidence_ids'] = ['O5']
            self.assertFalse(self.witnesses(broken), change)

    def test_solver_unknown_is_not_a_certificate(self):
        import z3
        from contract_evidence.verification.core.evidence_semantics import _guard_contradiction
        packet = self.unsafe()
        _guard_contradiction.cache_clear()
        try:
            with patch.object(z3.Solver, 'check', return_value=z3.unknown):
                self.assertFalse(self.witnesses(packet))
        finally:
            _guard_contradiction.cache_clear()

    def test_incorrect_solver_assignment_fails_independent_replay(self):
        packet = self.unsafe()
        from contract_evidence.verification.arithmetic.evidence_arithmetic_witness import arithmetic_execution_witnesses
        for values in ({'V2': 0, 'V3': 1, 'V4': True},
                       {'V2': 1, 'V3': 0, 'V4': True},
                       {'V2': 2**256, 'V3': 0, 'V4': False},
                       {'V2': True, 'V3': 0, 'V4': False}, {}):
            with self.subTest(values=values), patch(
                    'contract_evidence.verification.arithmetic.evidence_arithmetic_witness._guard_contradiction',
                    return_value=dict(parameters=values, message_sender=None)):
                self.assertFalse(arithmetic_execution_witnesses(packet, packet['candidates'][0]))

    def test_helpers_modifiers_and_external_calls_do_not_gain_a_certificate(self):
        cases = [
            compiled('n=x-y;h();', ['x-y'], declarations='uint n;function h()internal{revert();}'),
            compiled('n=x-y;', ['x-y'], declarations='uint n;modifier gate(){require(false);_;}', modifiers='gate'),
            compiled('n=x-y;msg.sender.call("");', ['x-y']),
        ]
        for packet in cases:
            self.assertFalse(self.witnesses(packet))

    def test_query_order_does_not_change_frozen_witness_values(self):
        from contract_evidence.verification.core.evidence_semantics import _guard_contradiction
        packet = self.unsafe()
        _guard_contradiction.cache_clear()
        first = self.witnesses(packet)
        _guard_contradiction.cache_clear()
        self.witnesses(compiled('n=x-y;', ['x-y'], params='uint8 x,uint8 y', declarations='uint8 n;'))
        self.assertEqual(first, self.witnesses(packet))

    def test_published_input_witness_does_not_mutate_cached_solver_model(self):
        from contract_evidence.verification.core.evidence_semantics import _guard_contradiction
        packet = self.unsafe()
        _guard_contradiction.cache_clear()
        try:
            first = self.witnesses(packet)
            original = copy.deepcopy(first)
            self.assertTrue(first)
            first[0]['input_witness']['parameters']['V4'] = True
            self.assertEqual(self.witnesses(packet), original)
        finally:
            _guard_contradiction.cache_clear()

    def test_certified_operation_closes_only_its_completed_judgment(self):
        packet = self.unsafe()
        schema = grounded.response_format(packet, LABELS)
        grammar = output_constraint(schema, 'compact_grammar')['structured_outputs']['grammar']
        compiler = xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(grammar)
        for risk, protection, verdict, valid in (
            ('met', 'does_not_block', 'supported', True),
            ('met', 'blocks', 'refuted', False),
            ('unknown', 'not_applicable', 'insufficient', False),
        ):
            with self.subTest(verdict=verdict):
                value = answer(packet, risk=risk, protection=protection, verdict=verdict,
                    missing=[dict(kind='risk_relation', evidence_id='R1', affects='risk')] if risk=='unknown' else [])
                review = value['checks']['C1']
                review['risk_evidence'] = review['evidence'] = ['O5']
                review['protection_evidence'] = ['G1']
                self.assertEqual(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value), valid)
                self.assertEqual(xgr.GrammarMatcher(compiler).accept_string(json.dumps(value, separators=(',', ':'))), valid)
                if valid:
                    grounded.parse_checks(json.dumps(value), packet, LABELS)
                    validate_assessment(packet, packet['candidates'][0], review)
                else:
                    with self.assertRaises(ValueError):grounded.parse_checks(json.dumps(value), packet, LABELS)
                    with self.assertRaises(ValueError):validate_assessment(packet, packet['candidates'][0], review)
        # A supported claim must cite the witnessed unsafe site, not its safe companion.
        wrong = answer(packet)
        wrong['checks']['C1']['risk_evidence'] = wrong['checks']['C1']['evidence'] = ['O3']
        with self.assertRaises(ValueError):grounded.parse_checks(json.dumps(wrong), packet, LABELS)


if __name__ == '__main__':
    unittest.main()
