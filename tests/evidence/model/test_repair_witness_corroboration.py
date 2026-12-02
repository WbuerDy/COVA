import unittest

from contract_evidence.evidence.model.repair_witness_corroboration import corroborate_witnesses


class RepairWitnessCorroborationTest(unittest.TestCase):
    def setUp(self):
        self.code = {2: 'value = limit;', 5: 'total += increment;', 7: 'check(total);'}
        self.material = {
            'sources': [{'file': 'unit', 'snapshot': 'source-hash',
                         'lines': {str(n): code for n, code in self.code.items()}}],
            'cards': {'one': {'sites': []}, 'two': {'sites': []}},
        }

    def witness(self, number, correction='Restore the associated invariant.'):
        location = dict(file='unit', snapshot='source-hash', line=number, quote=self.code[number])
        return dict(operation=location, consequence=location, correction=correction)

    def review(self, families, differential=None, attestations=None, working=None, diagnosis=None):
        parsed = dict(families=families, rejected=[{'index': 4, 'reason': 'unbound'}])
        return corroborate_witnesses(self.material, parsed, differential or {}, attestations or {},
                                     working or {}, diagnosis or {})

    def test_retains_both_located_witnesses_and_all_supported_families(self):
        early, later, unrelated = [self.witness(n) for n in (2, 5, 7)]
        receipts = dict(differential={'findings': {'one': early}},
                        attestations={'one': {'status': 'SUPPORTED', 'witness': later}},
                        working={'primary': {'family': 'two', 'operation': 7}},
                        diagnosis={'lead': 'two', 'line': 7})
        result = self.review({'two': [unrelated], 'one': [later, unrelated, early, later]}, **receipts)
        self.assertEqual(result, self.review({'one': [early, later, unrelated], 'two': [unrelated]}, **receipts))
        self.assertEqual(list(result), ['one', 'two'])
        self.assertEqual(result['one']['basis'], 'independently_localized_repair')
        self.assertEqual(result['one']['witness'], early)
        self.assertEqual(result['one']['corroboration'], ['differential_operation'])
        self.assertEqual([(item['witness'], item['corroboration']) for item in
                          result['one']['supported_witnesses']],
                         [(early, ['differential_operation']), (later, ['targeted_operation'])])
        self.assertEqual(result['two']['supported_witnesses'][0]['witness'], unrelated)

    def test_refutation_applies_only_to_its_own_operation(self):
        early, later = self.witness(2), self.witness(5)
        result = self.review({'one': [early, later]}, differential={'findings': {'one': later}},
                             attestations={'one': {'status': 'REFUTED', 'witness': early}},
                             working={'primary': {'family': 'one', 'operation': 2}},
                             diagnosis={'lead': 'one', 'line': 2})
        self.assertEqual([entry['witness'] for entry in result['one']['supported_witnesses']], [later])

    def test_multiple_proposed_witnesses_cannot_corroborate_one_another(self):
        self.assertEqual(self.review({'one': [self.witness(2), self.witness(5)]}), {})
        self.assertEqual(self.review({}), {})

    def test_different_explanations_at_same_location_survive_in_stable_order(self):
        first, second = self.witness(2, 'Check the bound.'), self.witness(2, 'Validate the input.')
        receipts = {'findings': {'one': first}}
        forward = self.review({'one': [first, second]}, differential=receipts)
        backward = self.review({'one': [second, first]}, differential=receipts)
        self.assertEqual(forward, backward)
        self.assertEqual([entry['witness'] for entry in forward['one']['supported_witnesses']],
                         [first, second])

    def test_bound_source_is_checked_for_every_witness(self):
        good = self.witness(2)
        stale = self.witness(5)
        stale['operation'] = dict(stale['operation'], snapshot='other')
        with self.assertRaisesRegex(ValueError, 'Unbound repair witness'):
            self.review({'one': [good, stale]}, differential={'findings': {'one': good}})
