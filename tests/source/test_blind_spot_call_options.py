"""Malformed compiler option metadata cannot establish scope completeness."""
import copy
import unittest

from contract_evidence.source.blind_spots import structure_blind_spots
from contract_evidence.source.source_index import _ast_walk, _node_kind, build_program_index
from contract_evidence.source.semantic_dependencies import build_semantic_graph
from contract_evidence.verification.effects.evidence_value_flow import current_call_value_counterevidence
from tests.source.test_structure_blind_spots import program
from tests.verification.effects.test_current_call_value_proof import packet


MALFORMED_OPTIONS = (
    ('nested_name', {'names': [['value']]}),
    ('boolean_name', {'names': [True]}),
    ('mapping_name', {'names': [{'value': 'value'}]}),
    ('boolean_names', {'names': True}),
    ('mapping_names', {'names': {'value': 'value'}}),
    ('missing_names', {'names': None}),
    ('string_names', {'names': 'value'}),
    ('empty_name', {'names': ['']}),
    ('boolean_options', {'options': True}),
    ('mapping_options', {'options': {'value': True}}),
    ('missing_options', {'options': None}),
    ('boolean_operand', {'options': [True]}),
    ('mapping_operand', {'options': [{}]}),
    ('extra_name', {'names': ['value', 'gas']}),
    ('missing_option', {'options': []}),
)


def alter_options(root, mutation):
    options = next(node for node, _ in _ast_walk(root)
                   if _node_kind(node) == 'FunctionCallOptions')
    options.update(copy.deepcopy(mutation))


class BlindSpotCallOptionsTests(unittest.TestCase):
    def test_malformed_options_refuse_scope_instead_of_proving_blind_spots(self):
        # Ignoring invalid option metadata would admit unsupported absence proofs;
        # tuple declarations must validate it before inspecting native call roles.
        for body in ('a.call{value:n}("");', '(bool ok,)=a.call{value:n}("");'):
            index = program(body, version='0.8.28')
            for name, mutation in MALFORMED_OPTIONS:
                with self.subTest(body=body, mutation=name):
                    artifact = copy.deepcopy(index['compiler_ast'])
                    alter_options(artifact['ast'], mutation)
                    altered = build_program_index(index['source'], index['snapshot_id'], artifact)
                    graph = build_semantic_graph(altered, 'contract.sol')
                    result = structure_blind_spots(altered, 'contract.sol', graph)
                    self.assertEqual(result['hits'], [])
                    self.assertEqual(result['features'], [])
                    self.assertTrue(result['refusals'])
                    self.assertTrue(all(row['status'] == 'unknown' for row in result['refusals']))
                    self.assertIn('incomplete_or_unsupported_function_scope', result['refusal_counts'])

    def test_malformed_options_cannot_gain_current_value_certificate(self):
        for name, mutation in MALFORMED_OPTIONS:
            with self.subTest(mutation=name):
                value = packet(mutate_ast=lambda root: alter_options(root, mutation))
                self.assertFalse(any(fact.get('current_call_value_shape')
                                     for fact in value['evidence']))
                self.assertEqual(current_call_value_counterevidence(value, value['candidates'][0]), [])

    def test_valid_native_value_and_gas_options_retain_structural_observations(self):
        for options in ('value:n', 'gas:50000', 'value:n,gas:50000', 'gas:50000,value:n'):
            with self.subTest(options=options):
                index = program('a.call{' + options + '}("");', version='0.8.28')
                graph = build_semantic_graph(index, 'contract.sol')
                result = structure_blind_spots(index, 'contract.sol', graph)
                self.assertEqual({hit['rule_id'] for hit in result['hits']},
                                 {'BS1', 'BS2'} if 'value:' in options else {'BS1'})
                self.assertFalse(result['refusals'])


if __name__ == '__main__':
    unittest.main()
