"""The model must see output fields before constrained decoding begins."""
import copy
import json
import unittest

import jsonschema

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.evidence.model.evidence_encoding import POLICY, expand_shared
from contract_evidence.evidence.model.evidence_groups import compact_packet, select_packet
from contract_evidence.common.schema import dumps
from tests.verification.effects.test_loss_witness import clock_packet
from tests.verification.effects.test_randomness_relations import packet as randomness_packet
from tests.verification.execution.test_reentry_claims import REPLAY
from tests.verification.effects.test_storage_counterevidence import packet as storage_packet
from tests.compiler.test_storage_identity import compiled
from tests.support.semantic_alignment import refresh_cloned_candidate_links


LABELS = ['SWC-105', 'SWC-107', 'SWC-109', 'SWC-114', 'SWC-116', 'SWC-120', 'no_target']
COMMON = {'risk_observation', 'risk_status', 'risk_evidence', 'protection_observation',
          'protection_status', 'protection_evidence', 'verdict', 'evidence', 'reason', 'missing'}


def branches(schema):
    if 'anyOf' in schema:
        return [leaf for choice in schema['anyOf'] for leaf in branches(choice)]
    return [schema]


def shape_keys(schema):
    """Compare nested required field shapes independently of enum expansion."""
    result = set()
    for node in branches(schema):
        if node.get('type') == 'object':
            result.add(tuple(sorted(node['required'])))
    return result


class VisibleResponseContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packets = {
            'storage': storage_packet('Pair a;a.x=1;'),
            'randomness': randomness_packet(),
            'timestamp': clock_packet('function play() public payable{if(now%15==0){msg.sender.transfer(this.balance);}}')[1],
            'clock_only': clock_packet('function f() public {recorded=now;}')[1],
            'reentry': copy.deepcopy(REPLAY['cases']['applied_lock']['packet']),
        }
        source = ('contract C{uint reward;function set() public payable{reward=msg.value;}'
                  'function pay() public{msg.sender.transfer(reward);}}')
        for name, category in [('payout', 'SWC-105'), ('ordering', 'SWC-114')]:
            item, _ = compiled(source, [(category, 'msg.sender.transfer(reward)')])
            cls.packets[name] = grounded.prepare_evidence(item, LABELS)['packet']

    def rendered(self, packet, **kwargs):
        messages = grounded.render(packet, LABELS, grounded.instruction(packet), **kwargs)
        envelope = expand_shared(json.loads(messages[1]['content']))
        self.assertTrue('response_contract' in envelope,
                        'The real model envelope omits the assessment output contract')
        return messages, envelope, envelope['response_contract']

    def test_real_render_exposes_root_and_every_schema_required_field(self):
        for name, packet in self.packets.items():
            with self.subTest(name=name):
                _, _, contract = self.rendered(packet)
                schema = grounded.response_format(packet, LABELS)['json_schema']['schema']
                checks = schema['properties']['checks']['properties']
                self.assertEqual(set(contract['root']), set(schema['required']))
                self.assertIsInstance(contract['root']['checks'], dict)
                self.assertEqual(set(contract['root']['checks']), set(checks))
                self.assertEqual(set(contract['assessment']['required']), COMMON)
                for cid, candidate in checks.items():
                    extra = contract.get('candidate_fields', {}).get(cid, {})
                    visible = set(contract['assessment']['properties']) | set(extra.get('properties', {}))
                    for choice in branches(candidate):
                        self.assertEqual(visible, set(choice['required']))
                    self.assertEqual(contract['root']['checks'][cid], 'assessment')

    def test_observations_are_factual_strings_and_statuses_separate_enums(self):
        for name in ('storage', 'randomness'):
            with self.subTest(name=name):
                _, _, contract = self.rendered(self.packets[name])
                fields = contract['assessment']['properties']
                for field in ('risk_observation', 'protection_observation'):
                    self.assertEqual(fields[field]['type'], 'string')
                    self.assertIn('factual', fields[field]['description'])
                    self.assertNotIn('enum', fields[field])
                for field in ('risk_status', 'protection_status', 'verdict'):
                    actual = grounded.response_format(self.packets[name], LABELS)['json_schema']['schema']
                    choices = actual['properties']['checks']['properties']['C1']['anyOf']
                    expected = {value for choice in choices for value in choice['properties'][field]['enum']}
                    self.assertEqual(set(fields[field]['enum']), expected)
                text = contract['instructions']
                self.assertIn('No prediction field', text)
                self.assertIn('not evidence', text)
                self.assertIn('not a validator', text)
                self.assertIn('status enums', text)

    def test_missing_requests_have_actual_required_object_fields(self):
        for name in ('storage', 'randomness', 'timestamp', 'reentry'):
            with self.subTest(name=name):
                _, _, contract = self.rendered(self.packets[name])
                missing = contract['assessment']['properties']['missing']
                self.assertEqual(missing['type'], 'array')
                for request in branches(missing['items']):
                    self.assertEqual(set(request['required']), {'kind', 'evidence_id', 'affects'})
                    self.assertEqual(request['properties']['kind']['type'], 'string')
                    self.assertEqual(request['properties']['evidence_id']['type'], 'string')
                    self.assertTrue(set(request['properties']['affects']['enum']) <= {'risk', 'protection'})
                self.assertIn('decisive_gap_options', missing['description'])

    def test_claim_shapes_and_mechanisms_come_from_actual_candidate_schema(self):
        for name, claim_name in [('timestamp', 'loss_claim'), ('clock_only', 'loss_claim'),
                                 ('reentry', 'reentry_claim')]:
            with self.subTest(name=name):
                packet = self.packets[name]
                _, _, contract = self.rendered(packet)
                extra = contract['candidate_fields']['C1']
                self.assertEqual(extra['required'], [claim_name])
                shown = extra['properties'][claim_name]
                actual = grounded.response_format(packet, LABELS)['json_schema']['schema']
                actual_claims = [choice['properties'][claim_name] for choice in
                                 actual['properties']['checks']['properties']['C1']['anyOf']]
                self.assertEqual(shape_keys(shown), set().union(*(shape_keys(x) for x in actual_claims)))
                expected = set()
                for claim in actual_claims:
                    for variant in branches(claim):
                        expected.add(tuple((key, tuple(node['enum'])) for key, node in
                                           sorted(variant['properties'].items()) if 'enum' in node))
                observed = {tuple((key, tuple(node['enum'])) for key, node in
                                  sorted(variant['properties'].items()) if 'enum' in node)
                            for variant in branches(shown)}
                self.assertEqual(observed, expected)
                for variant in branches(shown):
                    for field, node in variant['properties'].items():
                        if field.endswith('_ids'):
                            self.assertEqual(node['type'], 'array')
                            self.assertEqual(node['items'], {'type': 'string'})

    def test_disabled_loss_claim_categories_do_not_get_invented_fields(self):
        for name in ('payout', 'ordering', 'storage', 'randomness'):
            with self.subTest(name=name):
                _, _, contract = self.rendered(self.packets[name])
                self.assertNotIn('loss_claim', dumps(contract))
                self.assertNotIn('reentry_claim', dumps(contract))
                self.assertFalse(contract.get('candidate_fields'))

    def test_render_does_not_change_evidence_schema_gaps_or_system_instruction(self):
        for name, packet in self.packets.items():
            with self.subTest(name=name):
                before = copy.deepcopy(packet)
                schema = grounded.response_format(packet, LABELS)
                gaps = [grounded.gap_options(packet, c) for c in packet['candidates']]
                messages, envelope, _ = self.rendered(packet)
                expected = compact_packet(before)
                for candidate in expected['candidates']:
                    candidate.pop('operation_inventory', None)
                self.assertEqual(envelope['evidence'], expected)
                self.assertEqual(packet, before)
                self.assertEqual(grounded.response_format(packet, LABELS), schema)
                self.assertEqual([grounded.gap_options(packet, c) for c in packet['candidates']], gaps)
                self.assertEqual(messages[0]['content'], grounded.instruction(packet))

    def test_multiple_candidates_and_selected_groups_get_exact_root_keys(self):
        packet = copy.deepcopy(self.packets['randomness'])
        second = copy.deepcopy(packet['candidates'][0])
        second['id'] = 'C2'
        packet['candidates'].append(second)
        for fact in packet['evidence']:
            if 'C1' in fact.get('candidate_ids', []):
                fact['candidate_ids'].append('C2')
        packet['coverage']['target_candidate_count'] = 2
        refresh_cloned_candidate_links(packet)
        _, _, contract = self.rendered(packet)
        self.assertEqual(set(contract['root']['checks']), {'C1', 'C2'})
        selected = select_packet(packet, ['C2'])
        _, _, contract = self.rendered(selected)
        self.assertEqual(set(contract['root']['checks']), {'C2'})

    def test_shared_encoding_restores_the_exact_visible_contract(self):
        # Protocol feedback is an existing envelope field and exercises the real
        # shared codec threshold without altering source facts or permissions.
        feedback = {'details': [{'detail': 'repeated diagnostic detail ' * 200}] * 20}
        packet = self.packets['reentry']
        _, plain, _ = self.rendered(packet, feedback=feedback)
        messages, shared, _ = self.rendered(packet, feedback=feedback, input_encoding=POLICY)
        self.assertIn('structure_encoding', json.loads(messages[1]['content']))
        self.assertEqual(shared, plain)

    def test_contract_omits_evidence_enum_and_prefix_branch_expansion(self):
        for name, packet in self.packets.items():
            with self.subTest(name=name):
                _, _, contract = self.rendered(packet)
                encoded = dumps(contract)
                self.assertNotIn('prefixItems', encoded)
                self.assertLess(len(encoded), 6000)
                def enum_values(value):
                    if isinstance(value, dict):
                        yield from value.get('enum', [])
                        for child in value.values():
                            yield from enum_values(child)
                    elif isinstance(value, list):
                        for child in value:
                            yield from enum_values(child)
                ids = {f['id'] for f in packet['evidence']}
                self.assertFalse(set(enum_values(contract)) & ids)

    def test_independent_literal_claim_examples_remain_accepted(self):
        examples = {
            'timestamp': {'checks': {'C1': {
                'loss_claim': {'mechanism': 'timestamp_outcome_change', 'entry_ids': ['F1'],
                               'effect_ids': ['O2'], 'reference_scenario': 'Fixed call at a losing timestamp.',
                               'changed_scenario': 'Only the timestamp changes and the payout occurs.',
                               'loss': 'A feasible timestamp change selects the payout recipient.'},
                'risk_observation': 'The timestamp remainder controls the payout.',
                'risk_status': 'met', 'risk_evidence': ['O1'],
                'protection_observation': 'No supplied separate payout restriction is applicable.',
                'protection_status': 'not_applicable', 'protection_evidence': [],
                'verdict': 'supported', 'evidence': ['O1'],
                'reason': 'The stated timestamp change alters the payout.', 'missing': []}}},
            'reentry': {'checks': {'C1': {
                'reentry_claim': {'mechanism': 'ether_repeat_withdrawal',
                                 'loss_condition': 'payout_exceeds_committed_credit',
                                 'operation_ids': ['O5'], 'entry_ids': ['F2'],
                                 'protection_relation': 'blocks_same_mechanism'},
                'risk_observation': 'The call allows a recursive withdrawal attempt.',
                'risk_status': 'met', 'risk_evidence': ['O5'],
                'protection_observation': 'The applied lock blocks repeat withdrawal at the checked call.',
                'protection_status': 'blocks', 'protection_evidence': ['O5'],
                'verdict': 'refuted', 'evidence': ['O5'],
                'reason': 'The checked lock prevents the claimed repeat withdrawal.', 'missing': []}}},
        }
        for name, value in examples.items():
            with self.subTest(name=name):
                packet = self.packets[name]
                _, _, contract = self.rendered(packet)
                claim_name = 'reentry_claim' if name == 'reentry' else 'loss_claim'
                jsonschema.validate(value['checks']['C1'][claim_name],
                                    contract['candidate_fields']['C1']['properties'][claim_name])
                grounded.parse_checks(dumps(value), packet, LABELS)


if __name__ == '__main__':
    unittest.main()
