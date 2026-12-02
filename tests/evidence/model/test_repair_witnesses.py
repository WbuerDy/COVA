import json
import unittest

from contract_evidence.evidence.model.repair_review import parse as parse_original
from contract_evidence.evidence.model.repair_witnesses import parse_witnesses


class RepairWitnessesTests(unittest.TestCase):
    def setUp(self):
        self.material = dict(sources=[dict(file='F1', snapshot='abc', lines={
            '1':'first();', '2':'second();', '3':'return result;'})], cards={'alpha':{}, 'beta':{}})

    def witness(self, family='alpha', operation=1, consequence=3, correction='Validate the result.'):
        return dict(family=family, operation=operation, consequence=consequence,
                    violated_property='The required check is absent.', correction=correction)

    def parse(self, *items):
        return parse_witnesses(json.dumps({'findings': list(items)}), self.material)

    def test_all_distinct_evidence_for_each_family_is_preserved_in_order(self):
        first = self.witness()
        another_site = self.witness(operation=2)
        another_property = self.witness(correction='Use the validated value.')
        other_family = self.witness(family='beta')
        items = (first, another_site, another_property, other_family, dict(first))
        result = self.parse(*items)
        self.assertEqual(list(result['families']), ['alpha','beta'])
        expect = lambda row: parse_original(json.dumps({'findings':[row]}), self.material)[row['family']]
        self.assertEqual(result['families']['alpha'], [expect(row) for row in items[:3]])
        self.assertEqual(result['families']['beta'], [expect(other_family)])

    def test_bad_item_only_rejects_its_original_index(self):
        bad = self.witness(operation=4)
        rest = self.witness(operation=2)
        result = self.parse(self.witness(), bad, rest)
        self.assertEqual(result['rejected'], [
            dict(index=1, reason='Corrective citation falls outside supplied source')])
        self.assertEqual([r['operation']['line'] for r in result['families']['alpha']], [1,2])

    def test_empty_and_all_invalid_evidence(self):
        self.assertEqual(self.parse(), dict(families={},rejected=[]))
        result = self.parse(self.witness(family='other'), self.witness(correction='   '))
        self.assertEqual(result['families'], {})
        self.assertEqual([r['index'] for r in result['rejected']], [0,1])

    def test_malformed_input_structure_raises(self):
        for raw in (None, {}, 'not-json', '[]', '{"findings":null}', '{"findings":[],"extra":1}',
                    '{"findings":[{}]}', '{"findings":[null]}', '{"findings":[],"findings":[]}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_witnesses(raw, self.material)

    def test_malformed_input_material_cannot_be_recast_as_bad_item(self):
        self.material['sources'].append(dict(file='F2',snapshot='d',lines={'1':'different();'}))
        with self.assertRaises(ValueError):
            self.parse(self.witness())
