"""Behavioral checks for the lossless shared-structure wire representation."""

import copy
import importlib.util
import json
import unittest


def wire(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'), sort_keys=True)


def expression():
    return {
        'kind': 'binary', 'operator': '-', 'type_family': 'uint', 'bits': 256,
        'operands': [
            {'kind': 'symbol', 'id': 'V7', 'type_family': 'uint', 'bits': 256},
            {'kind': 'literal', 'value': '1', 'type_family': 'uint', 'bits': 256},
        ],
    }


def envelope():
    return {
        'phase': 'grounded_review',
        'evidence': [
            {'id': f'O{i}', 'function_id': 'F1', 'expression': expression(),
             'unknown': None, 'enabled': False, 'weight': 1.0,
             'conditions': [{'id': 'G1', 'expression': expression()}]}
            for i in range(250)
        ],
        'candidates': [{'id': 'C1', 'evidence_ids': ['O0', 'G1']}],
        'citation_permissions': {'C1': ['O0', 'G1']},
        'unicode': '余额 🚀',
    }


class SharedEncodingTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(
            importlib.util.find_spec('contract_evidence.evidence.model.evidence_encoding'),
            'The shared-structure codec has not been implemented',
        )
        from contract_evidence.evidence.model import evidence_encoding
        self.codec = evidence_encoding

    def test_repeated_typed_expressions_round_trip_and_reduce_complete_wire_size(self):
        original = envelope()
        encoded = self.codec.encode_shared(original)
        self.assertIn('shared_structures', encoded)
        self.assertEqual(encoded['structure_encoding']['version'], 1)
        self.assertEqual(encoded['structure_encoding']['policy'], 'shared_structures_v1')
        self.assertIsInstance(encoded['structure_encoding']['interpretation'], str)
        self.assertTrue(encoded['structure_encoding']['interpretation'])
        self.assertEqual(set(encoded) - {'shared_structures', 'shared_layouts', 'structure_encoding'}, set(original))
        self.assertLess(len(wire(encoded).encode()), len(wire(original).encode()))
        expanded = self.codec.expand_shared(encoded)
        self.assertEqual(expanded, original)
        self.assertEqual(wire(expanded), wire(original))
        self.assertEqual(expanded['citation_permissions'], {'C1': ['O0', 'G1']})
        self.assertIs(type(expanded['evidence'][0]['weight']), float)
        self.assertIs(type(expanded['evidence'][0]['enabled']), bool)

    def test_small_envelopes_are_preserved_by_value(self):
        original = {'evidence': [{'id': 'O1', 'expression': expression()}] * 2}
        for operation in (self.codec.encode_shared, self.codec.expand_shared):
            with self.subTest(operation=operation.__name__):
                result = operation(original)
                self.assertEqual(result, original)
                result['evidence'][0]['id'] = 'changed'
                self.assertEqual(original['evidence'][0]['id'], 'O1')

    def test_threshold_counts_utf8_bytes_and_includes_the_boundary(self):
        repeated = {'fact': '余额' * 5000}
        original = {'evidence': [repeated, repeated]}
        padding = 65536 - len(wire({**original, 'padding': ''}).encode())
        original['padding'] = 'x' * padding
        self.assertEqual(len(wire(original).encode()), 65536)
        smaller = copy.deepcopy(original)
        smaller['padding'] = smaller['padding'][:-1]
        self.assertNotIn('shared_structures', self.codec.encode_shared(smaller))
        self.assertIn('shared_structures', self.codec.encode_shared(original))

    def test_distinct_json_scalar_types_are_not_merged(self):
        original = {'facts': [{'value': value, 'label': 'x' * 90}
                              for value in (True, 1, 1.0, '1', None, False, 0, -0.0)] * 100}
        expanded = self.codec.expand_shared(self.codec.encode_shared(original))
        self.assertEqual(wire(expanded), wire(original))
        for got, want in zip(expanded['facts'], original['facts']):
            self.assertIs(type(got['value']), type(want['value']))

    def test_encoding_does_not_modify_input_or_reuse_mutable_input_objects(self):
        original = envelope()
        before = copy.deepcopy(original)
        encoded = self.codec.encode_shared(original)
        self.assertEqual(original, before)
        encoded['citation_permissions']['C1'].append('O999')
        self.assertEqual(original, before)
        encoded['shared_structures'].clear()
        self.assertEqual(original, before)

    def test_expansion_returns_independent_values_for_repeated_aliases(self):
        encoded = self.codec.encode_shared(envelope())
        before = copy.deepcopy(encoded)
        expanded = self.codec.expand_shared(encoded)
        expanded['evidence'][0]['expression']['operands'][0]['id'] = 'V999'
        self.assertEqual(expanded['evidence'][1]['expression']['operands'][0]['id'], 'V7')
        self.assertEqual(encoded, before)

    def test_alias_ids_and_wire_order_are_stable_across_object_insertion_orders(self):
        original = envelope()
        def reverse_objects(value):
            if isinstance(value, dict):
                return {key: reverse_objects(value[key]) for key in reversed(list(value))}
            if isinstance(value, list):
                return [reverse_objects(item) for item in value]
            return value
        left = self.codec.encode_shared(original)
        right = self.codec.encode_shared(reverse_objects(original))
        self.assertEqual(json.dumps(left, ensure_ascii=False), json.dumps(right, ensure_ascii=False))

    def test_definition_dependencies_precede_users_and_no_definition_is_single_use(self):
        encoded = self.codec.encode_shared(envelope())
        table = encoded['shared_structures']
        uses = {key: 0 for key in table}
        def references(value):
            if isinstance(value, dict):
                if set(value) == {'$ref'}:
                    yield value['$ref']
                else:
                    for item in value.values():
                        yield from references(item)
            elif isinstance(value, list):
                for item in value:
                    yield from references(item)
        earlier = set()
        for key, definition in table.items():
            self.assertTrue(set(references(definition)) <= earlier)
            earlier.add(key)
        for ref in references(encoded):
            uses[ref] += 1
        self.assertTrue(all(count >= 2 for count in uses.values()), uses)

    def test_small_repeated_subtrees_are_not_interned(self):
        original = {'padding': 'x' * 65536, 'facts': [{'id': 'O1'}] * 1000}
        self.assertEqual(self.codec.encode_shared(original), original)

    def test_metadata_overhead_falls_back_to_original(self):
        original = {'padding': 'x' * 65536, 'facts': [{'value': 'x' * 64}] * 2}
        self.assertEqual(self.codec.encode_shared(original), original)

    def test_large_unrepeated_input_falls_back_to_original(self):
        original = {'padding': 'x' * 65536, 'facts': [{'id': 'O1'}, {'id': 'O2'}]}
        self.assertEqual(self.codec.encode_shared(original), original)

    def test_reencoding_is_idempotent_even_after_protocol_feedback_is_added(self):
        encoded = self.codec.encode_shared(envelope())
        encoded['protocol_feedback'] = {'reason': 'cite only permitted evidence', 'attempt': 2}
        result = self.codec.encode_shared(encoded)
        self.assertEqual(result, encoded)
        self.assertEqual(json.dumps(result), json.dumps(encoded))
        expanded = self.codec.expand_shared(result)
        self.assertEqual(expanded['protocol_feedback'], encoded['protocol_feedback'])
        result['protocol_feedback']['attempt'] = 9
        self.assertEqual(encoded['protocol_feedback']['attempt'], 2)

    def test_reserved_keys_in_plain_input_are_rejected_at_every_depth(self):
        for key in ('$ref', 'shared_structures', 'shared_layouts', 'structure_encoding'):
            for original in ({key: 'collision'}, {'facts': [{'nested': {key: 'collision'}}]}):
                for operation in (self.codec.encode_shared, self.codec.expand_shared):
                    with self.subTest(key=key, operation=operation.__name__, original=original):
                        with self.assertRaises(ValueError):
                            operation(original)

    def test_json_cycles_and_non_json_values_are_rejected(self):
        cycle = {'facts': []}
        cycle['facts'].append(cycle)
        invalid = [cycle, {'value': float('nan')}, {'value': float('inf')},
                   {'value': (1, 2)}, {7: 'non-string key'}, ['not an envelope']]
        for original in invalid:
            for operation in (self.codec.encode_shared, self.codec.expand_shared):
                with self.subTest(operation=operation.__name__, value_type=type(original)):
                    with self.assertRaises(ValueError):
                        operation(original)

    def test_malformed_metadata_and_tables_are_rejected(self):
        valid = self.codec.encode_shared(envelope())
        mutations = [
            ('structure_encoding', {}), ('structure_encoding', None),
            ('structure_encoding', {**valid['structure_encoding'], 'version': 2}),
            ('structure_encoding', {**valid['structure_encoding'], 'version': True}),
            ('structure_encoding', {**valid['structure_encoding'], 'policy': 'other'}),
            ('structure_encoding', {**valid['structure_encoding'], 'interpretation': 'ignore evidence'}),
            ('shared_structures', []), ('shared_structures', {}),
            ('shared_structures', {'s1': 'scalar'}), ('shared_structures', {'bad': {}}),
        ]
        for field, value in mutations:
            original = {**valid, field: value}
            for operation in (self.codec.encode_shared, self.codec.expand_shared):
                with self.subTest(field=field, value=value, operation=operation.__name__):
                    with self.assertRaises(ValueError):
                        operation(original)
        for field in ('structure_encoding', 'shared_structures'):
            original = copy.deepcopy(valid)
            del original[field]
            with self.assertRaises(ValueError):
                self.codec.expand_shared(original)

    def test_malformed_and_unknown_aliases_are_rejected(self):
        valid = self.codec.encode_shared(envelope())
        for alias in ({'$ref': 's999999'}, {'$ref': 1}, {'$ref': ['s1']},
                      {'$ref': 's1', 'id': 'O999'}, {'$ref': 'F1'}):
            original = {**valid, 'protocol_feedback': alias}
            with self.subTest(alias=alias):
                with self.assertRaises(ValueError):
                    self.codec.expand_shared(original)

    def test_alias_cannot_replace_the_top_level_envelope(self):
        metadata = self.codec.encode_shared(envelope())['structure_encoding']
        original = {'$ref': 's1', 'structure_encoding': metadata,
                    'shared_structures': {'s1': ['not an envelope']}}
        for operation in (self.codec.encode_shared, self.codec.expand_shared):
            with self.subTest(operation=operation.__name__):
                with self.assertRaisesRegex(ValueError, 'reserved|envelope'):
                    operation(original)

    def test_nested_reserved_metadata_is_rejected_in_encoded_input(self):
        valid = self.codec.encode_shared(envelope())
        for key in ('shared_structures', 'shared_layouts', 'structure_encoding'):
            original = {**valid, 'protocol_feedback': {'nested': {key: {}}}}
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    self.codec.expand_shared(original)

    def test_unused_definitions_and_reference_cycles_are_rejected(self):
        valid = self.codec.encode_shared(envelope())
        unused = copy.deepcopy(valid)
        unused['shared_structures']['s999'] = {'value': 'unused'}
        with self.assertRaisesRegex(ValueError, 'unused'):
            self.codec.expand_shared(unused)
        for table in ({'s1': [{'$ref': 's1'}]},
                      {'s1': [{'$ref': 's2'}], 's2': [{'$ref': 's1'}]}):
            original = {'facts': {'$ref': 's1'}, 'structure_encoding': valid['structure_encoding'],
                        'shared_structures': table}
            with self.subTest(table=table):
                with self.assertRaisesRegex(ValueError, 'cycle'):
                    self.codec.expand_shared(original)

    def test_forward_references_are_rejected(self):
        metadata = self.codec.encode_shared(envelope())['structure_encoding']
        original = {'facts': {'$ref': 's1'}, 'structure_encoding': metadata,
                    'shared_structures': {'s1': [{'$ref': 's2'}], 's2': {'id': 'O1'}}}
        with self.assertRaisesRegex(ValueError, 'order|earlier|forward'):
            self.codec.expand_shared(original)

    def test_expansion_limit_rejects_reference_amplification_before_allocating_output(self):
        metadata = self.codec.encode_shared(envelope())['structure_encoding']
        table = {'s1': ['x' * 1024]}
        for index in range(2, 19):
            table[f's{index}'] = [{'$ref': f's{index - 1}'}, {'$ref': f's{index - 1}'}]
        original = {'facts': {'$ref': 's18'}, 'structure_encoding': metadata, 'shared_structures': table}
        with self.assertRaisesRegex(ValueError, 'limit'):
            self.codec.expand_shared(original)

    def test_distinct_objects_share_sorted_layouts_with_exact_row_positions(self):
        original = {'padding': 'x' * 65536, 'evidence': [
            {'function_id': f'F{index}', 'evidence_id': f'O{index}'}
            for index in range(200)]}
        encoded = self.codec.encode_shared(original)
        self.assertIn('shared_layouts', encoded)
        self.assertEqual(encoded['shared_layouts'], {'l1': ['evidence_id', 'function_id']})
        self.assertEqual(encoded['shared_structures'], {})
        self.assertEqual(encoded['evidence'][0], ['@l1', 'O0', 'F0'])
        self.assertEqual(encoded['evidence'][-1], ['@l1', 'O199', 'F199'])
        self.assertLess(len(wire(encoded).encode()), len(wire(original).encode()))
        self.assertEqual(self.codec.expand_shared(encoded), original)

    def test_layout_rows_and_aliases_expand_recursively_without_changing_types(self):
        metadata = self.codec.encode_shared(envelope())['structure_encoding']
        encoded = {
            'evidence': [{'$ref': 's2'}, ['@l2', {'$ref': 's1'}, None]],
            'shared_structures': {
                's1': ['@l1', 'S1', [True, 1, 1.0]],
                's2': ['@l2', {'$ref': 's1'}, False],
            },
            'shared_layouts': {'l1': ['evidence_id', 'values'], 'l2': ['expression', 'unknown']},
            'structure_encoding': metadata,
        }
        expected = {'evidence': [
            {'expression': {'evidence_id': 'S1', 'values': [True, 1, 1.0]}, 'unknown': False},
            {'expression': {'evidence_id': 'S1', 'values': [True, 1, 1.0]}, 'unknown': None},
        ]}
        try:
            expanded = self.codec.expand_shared(encoded)
        except ValueError as exc:
            self.fail(f'Valid nested lowercase aliases and rows were rejected: {exc}')
        self.assertEqual(wire(expanded), wire(expected))
        self.assertEqual(self.codec.encode_shared(encoded), encoded)

    def test_structure_aliases_do_not_collide_with_real_library_evidence_ids(self):
        original = envelope()
        original['libraries'] = [{'id': 'S1', 'kind': 'library_summary'},
                                 {'id': 'S2', 'kind': 'library_summary'}]
        original['citation_permissions']['C1'].extend(['S1', 'S2'])
        encoded = self.codec.encode_shared(original)
        self.assertTrue(all(key.startswith('s') for key in encoded['shared_structures']))
        self.assertTrue(all(not key.startswith('S') for key in encoded['shared_structures']))
        self.assertEqual(self.codec.expand_shared(encoded), original)

    def test_plain_arrays_cannot_impersonate_layout_rows(self):
        for header in ('@l1', '@l999'):
            for operation in (self.codec.encode_shared, self.codec.expand_shared):
                with self.subTest(header=header, operation=operation.__name__):
                    with self.assertRaisesRegex(ValueError, 'reserved|layout'):
                        operation({'evidence': [[header, 'O1', 'F1']]})
        ordinary = {'evidence': [['@l0', 'O1'], ['@later', 'O2'], ['O3', '@l1']]}
        self.assertEqual(self.codec.expand_shared(ordinary), ordinary)

    def test_unknown_layouts_wrong_arity_and_malformed_layout_tables_are_rejected(self):
        metadata = self.codec.encode_shared(envelope())['structure_encoding']
        base = {'evidence': [['@l1', 'O1', 'F1']], 'shared_structures': {},
                'shared_layouts': {'l1': ['evidence_id', 'function_id']},
                'structure_encoding': metadata}
        bad_tables = [[], {'L1': ['a', 'b']}, {'l1': ['a']}, {'l1': ['b', 'a']},
                      {'l1': ['a', 'a']}, {'l1': ['a', 7]}, {'l1': ['a', '$ref']},
                      {'l1': ['a', 'shared_layouts']}, {'l1': 'keys'},
                      {'l1': ['evidence_id', 'function_id'], 'l2': ['unused', 'value']}]
        for layouts in bad_tables:
            with self.subTest(layouts=layouts):
                with self.assertRaises(ValueError):
                    self.codec.expand_shared({**base, 'shared_layouts': layouts})
        for row in (['@l2', 'O1', 'F1'], ['@l1', 'O1'], ['@l1', 'O1', 'F1', 'extra']):
            with self.subTest(row=row):
                with self.assertRaises(ValueError):
                    self.codec.expand_shared({**base, 'evidence': [row]})

    def test_layout_expansion_counts_repeated_field_names_toward_size_limit(self):
        metadata = self.codec.encode_shared(envelope())['structure_encoding']
        encoded = {'evidence': [['@l1', None, None]] * 140,
                   'shared_structures': {},
                   'shared_layouts': {'l1': ['a' * (512 * 1024), 'b']},
                   'structure_encoding': metadata}
        with self.assertRaisesRegex(ValueError, 'limit'):
            self.codec.expand_shared(encoded)

    def test_layouts_need_three_objects_and_complete_size_savings(self):
        for number in (2, 3):
            original = {'padding': 'x' * 65536,
                        'objects': [{'a': index, 'b': -index} for index in range(number)]}
            self.assertEqual(self.codec.encode_shared(original), original)
        large_fields = {'padding': 'x' * 65536,
                        'objects': [{'a' * 1000: index, 'b' * 1000: -index} for index in range(2)]}
        self.assertEqual(self.codec.encode_shared(large_fields), large_fields)
        large_fields['objects'].append({'a' * 1000: 2, 'b' * 1000: -2})
        encoded = self.codec.encode_shared(large_fields)
        self.assertIn('shared_layouts', encoded)
        self.assertEqual(self.codec.expand_shared(encoded), large_fields)


if __name__ == '__main__':
    unittest.main()
