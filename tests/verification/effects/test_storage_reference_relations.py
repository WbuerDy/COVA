"""Checked storage-binding relations reach the model without changing verdict choices."""
import copy
import json
import unittest

import jsonschema
import xgrammar as xgr

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import validate_assessment
from contract_evidence.evidence.runtime.evidence_inference import output_constraint
from contract_evidence.evidence.model.evidence_encoding import POLICY, expand_shared
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.verification.effects.test_storage_counterevidence import initialized_packet, packet, rule, LABELS


def card(value):
    messages = grounded.render(value, LABELS, grounded.instruction(value), input_encoding=POLICY)
    return expand_shared(json.loads(messages[1]['content']))['reasoning_cards'][0]


def rows(value):
    return card(value)['constraints'].get('storage_reference_relations', [])


class StorageReferenceRelationTests(unittest.TestCase):
    def test_rendered_initialized_relation_preserves_assignment_direction_and_write_identity(self):
        value = initialized_packet()
        before = copy.deepcopy(value)
        actual = rows(value)
        self.assertEqual(len(actual), 1)
        relation = actual[0]
        self.assertEqual(relation['relation'], 'initialized_storage_reference_write')
        self.assertEqual(relation['function_id'], 'F1')
        self.assertEqual(relation['initializer_operation_id'], 'O1')
        self.assertEqual(relation['reference_symbol_id'], 'V2')
        self.assertEqual(relation['initializer_source_state_path'], {
            'kind': 'index', 'base': {'kind': 'symbol', 'id': 'V1', 'role': 'state'},
            'index': {'kind': 'symbol', 'id': 'V3', 'role': 'parameter'}})
        self.assertEqual(relation['reported_write_id'], 'O2')
        self.assertEqual(relation['reported_write_target'], {
            'kind': 'member', 'base': {'kind': 'symbol', 'id': 'V2', 'role': 'referenced_symbol'},
            'member_id': 'X1'})
        self.assertTrue(relation['initializer_precedes_reported_write'])
        self.assertFalse(relation['reference_rebound'])
        self.assertEqual(rule(value)['counterevidence_ids'], ['O2'])
        self.assertEqual(value, before)
        # A consumer cannot alter the original packet through a proof row.
        proof = rule(value)['storage_reference_relations'][0]
        proof['initializer_source_state_path']['base']['id'] = 'V999'
        self.assertEqual(value, before)

    def test_rendered_memory_relation_names_exact_reference_without_initializer_claim(self):
        value = packet()
        actual = rows(value)
        self.assertEqual(len(actual), 1)
        relation = actual[0]
        self.assertEqual(relation['relation'], 'memory_reference_write')
        self.assertEqual(relation['reference_symbol_id'], 'V1')
        self.assertEqual(relation['data_location'], 'memory')
        self.assertEqual(relation['reported_write_id'], 'O1')
        self.assertEqual(relation['reported_write_target'], {
            'kind': 'member', 'base': {'kind': 'symbol', 'id': 'V1', 'role': 'referenced_symbol'},
            'member_id': 'X1'})
        self.assertNotIn('initializer_operation_id', relation)
        self.assertNotIn('initializer_source_state_path', relation)

    def test_canonical_state_relation_does_not_invent_a_removed_local_identity(self):
        value = initialized_packet(binding='Pair storage a=entries[0];')
        actual = rows(value)
        self.assertEqual(len(actual), 1)
        relation = actual[0]
        self.assertEqual(relation['relation'], 'canonical_state_write')
        self.assertEqual(relation['state_symbol_id'], 'V1')
        self.assertEqual(relation['reported_write_id'], 'O2')
        self.assertEqual(relation['reported_write_target'], {
            'kind': 'member', 'base': {'kind': 'index',
                'base': {'kind': 'symbol', 'id': 'V1', 'role': 'state'},
                'index': {'kind': 'literal', 'literal_kind': 'integer', 'value': 0}},
            'member_id': 'X1'})
        self.assertNotIn('reference_symbol_id', relation)
        self.assertNotIn('initializer_operation_id', relation)
        self.assertNotIn('initializer_source_state_path', relation)

    def test_rebinding_incomplete_and_ambiguous_proofs_never_emit_a_relation(self):
        for options in (dict(binding='Pair a;'), dict(before='a=saved;'), dict(after='a=saved;'),
                        dict(before='if(flag){saved.x=1;}')):
            with self.subTest(options=options):
                value = initialized_packet(**options)
                self.assertEqual(rows(value), [])
                self.assertEqual(rule(value)['counterevidence_ids'], [])
        for mutation in ('inventory', 'certificate', 'unknown_source', 'different_reference', 'ambiguous_type'):
            value = initialized_packet()
            facts = {fact['id']: fact for fact in value['evidence']}
            if mutation == 'inventory':
                value['candidates'][0]['operation_inventory'][0]['indexed_operation_count'] += 1
            elif mutation == 'certificate':
                facts['F1'].pop('reference_binding_body')
            elif mutation == 'unknown_source':
                facts['O1']['expression']['operands'][1] = {'kind': 'unknown_expression'}
            elif mutation == 'different_reference':
                facts['O1']['expression']['operands'][0]['id'] = 'V999'
            else:
                next(t for t in value['symbol_types'] if t['id'] == 'V2')['status'] = 'ambiguous'
            with self.subTest(mutation=mutation):
                self.assertEqual(rule(value).get('storage_reference_relations', []), [])
                self.assertEqual(rule(value)['counterevidence_ids'], [])

    def test_mixed_reported_writes_cannot_expose_a_partial_binding_proof(self):
        value = packet('Pair memory a;Pair b;a.x=1;b.x=2;', ['a.x=1', 'b.x=2'])
        value['candidates'][0]['alignment'] = 'aligned'
        for fact in value['evidence']:
            if fact['kind'] == 'report': fact['alignment'] = 'aligned'
        self.assertEqual(rows(value), [])
        self.assertEqual(rule(value)['counterevidence_ids'], [])

    def test_relation_preserves_positive_refuted_and_unknown_transport_branches(self):
        value = initialized_packet()
        self.assertTrue(rows(value))
        candidate = value['candidates'][0]
        gap = next(g for g in grounded.gap_options(value, candidate) if g['kind'] == 'state_binding')
        alternatives = [answer(value), answer(value, risk='not_met', verdict='refuted'),
            answer(value, risk='unknown', verdict='insufficient', missing=[dict(gap, affects='risk')])]
        schema = grounded.response_format(value, LABELS)
        grammar = output_constraint(schema, 'compact_grammar')['structured_outputs']['grammar']
        compiler = xgr.GrammarCompiler(xgr.TokenizerInfo([]))
        for alternative in alternatives:
            with self.subTest(status=alternative['checks']['C1']['risk_status']):
                jsonschema.Draft202012Validator(schema['json_schema']['schema']).validate(alternative)
                matcher = xgr.GrammarMatcher(compiler.compile_grammar(grammar))
                self.assertTrue(matcher.accept_string(json.dumps(alternative, separators=(',', ':'))))
                validate_assessment(value, candidate, alternative['checks']['C1'])
                grounded.parse_checks(json.dumps(alternative), value, LABELS)
        self.assertEqual(rule(value)['conditional_risk'], [])
        self.assertEqual(rule(value)['blocking_proofs'], [])


if __name__ == '__main__':
    unittest.main()
