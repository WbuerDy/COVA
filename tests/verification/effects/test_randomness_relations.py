"""Randomness cards expose a bound dependency, never an exploit or verdict."""
import copy
import importlib
import json
import unittest
from unittest.mock import patch

from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from contract_evidence.verification.core.evidence_grounding import constraints
from tests.collection.test_candidate_discovery_randomness import compiler_record

LABELS = ['SWC-120', 'no_target']
DRAW = 'uint draw=uint(block.blockhash(block.number-1))%2;'
PAY = 'if(guess==draw){msg.sender.transfer(2 ether);}'


def packet(body=DRAW + PAY, *, extra='', legacy=False, category='SWC-120'):
    source = ('pragma solidity ^0.4.24;contract C{'
              'function f(uint guess)public payable{' + body + '}' + extra + '}')
    record = compiler_record(source, legacy=legacy,
                             reports=[(category, 'block.blockhash(block.number-1)')])
    return prepare_evidence(record, sorted(set(LABELS + [category])))['packet']


def committed_packet(*, expiry=False, quote='blockhash(entries[msg.sender].height)'):
    source = '''pragma solidity ^0.4.24;contract C{
    struct Entry{uint height;bytes32 chosen;}mapping(address=>Entry)entries;
    function commit(bytes32 chosen)public payable{
        entries[msg.sender].height=block.number+1;entries[msg.sender].chosen=chosen;
    }
    function settle()public{
        require(block.number>entries[msg.sender].height);
        ''' + ('require(block.number<=entries[msg.sender].height+256);' if expiry else '') + '''
        bytes32 answer=blockhash(entries[msg.sender].height);
        entries[msg.sender].height=0;
        if(entries[msg.sender].chosen==answer){msg.sender.transfer(2 ether);}
    }}'''
    record = compiler_record(source, reports=[('SWC-120', quote)])
    return prepare_evidence(record, LABELS)['packet']


def relations(test, value):
    try:
        module = importlib.import_module('contract_evidence.verification.effects.evidence_randomness')
    except ModuleNotFoundError:
        test.fail('Native randomness dependency extraction is missing')
    return module.randomness_relations(value, value['candidates'][0])


def assert_extractor_limits(test, row):
    properties = {'reachability', 'attacker_control', 'economic_effect', 'protection'}
    test.assertIn('extractor_scope', row)
    test.assertEqual(row['extractor_scope']['established'], 'typed_value_and_branch_dependency')
    test.assertEqual(set(row['extractor_scope']['not_assessed']), properties)
    test.assertEqual(row['model_assessment']['basis'], 'supplied_facts_and_category_trigger')
    tasks = row['model_assessment']['tasks']
    test.assertEqual({task['property'] for task in tasks}, properties)
    test.assertEqual(len(tasks), len(properties))
    for task in tasks:
        test.assertIsInstance(task['check'], str)
        test.assertTrue(task['check'])
        test.assertNotIn('status', task)
        test.assertNotIn('verdict', task)
    # Unassessed properties belong to the extractor scope, not source-fact claims.
    for key in properties | {'verdict', 'risk_status'}:
        test.assertNotIn(key, row)


class RandomnessRelationTests(unittest.TestCase):
    def test_native_hash_local_guard_and_payout_are_bound_without_a_verdict(self):
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                value = packet(legacy=legacy)
                before = copy.deepcopy(value)
                rows = relations(self, value)
                self.assertEqual(len(rows), 1)
                row = rows[0]
                facts = {f['id']: f for f in value['evidence']}
                self.assertEqual(row['scope'], 'conditional_dependency_only')
                self.assertEqual(row['branch'], 'true_branch')
                self.assertEqual(row['receiver'], {'kind': 'builtin', 'role': 'message_sender'})
                self.assertEqual(row['amount']['value'], 2 * 10**18)
                self.assertEqual(facts[row['source_operation_id']]['expression']['callee'],
                                 {'kind': 'builtin', 'role': 'blockhash'})
                self.assertEqual(facts[row['guard_id']]['condition']['operator'], '==')
                self.assertEqual(facts[row['payout_operation_id']]['operation'], 'external_call')
                self.assertNotIn('verdict', row)
                self.assertNotIn('risk_status', row)
                self.assertNotIn('profit', row)
                self.assertEqual(value, before)

    def test_observation_and_unrelated_hash_do_not_create_payout_dependency(self):
        for body in (DRAW + 'return;',
                     DRAW + 'if(guess==7){msg.sender.transfer(2 ether);}',
                     'uint ignored=uint(block.blockhash(block.number-1));uint draw=7;' + PAY):
            with self.subTest(body=body):
                self.assertEqual(relations(self, packet(body)), [])

    def test_overwrite_before_guard_kills_the_relation(self):
        for write in ('draw=7;', 'draw+=guess;', 'if(guess>0){draw=7;}'):
            self.assertEqual(relations(self, packet(DRAW + write + PAY)), [])

    def test_same_text_at_multiple_native_call_sites_is_not_identity(self):
        self.assertEqual(relations(self, packet(DRAW +
            'uint other=uint(block.blockhash(block.number-1))%2;' + PAY)), [])

    def test_constantized_draw_and_overwritten_guess_do_not_imply_caller_choice(self):
        for body in (DRAW.replace('%2', '%1') + PAY,
                     DRAW.replace('%2', '*0') + PAY,
                     DRAW + 'guess=7;' + PAY,
                     'guess=7;' + DRAW + PAY):
            with self.subTest(body=body):
                self.assertEqual(relations(self, packet(body)), [])

    def test_unknown_call_in_random_source_or_payout_amount_is_not_joined(self):
        extra = 'function opaque()internal returns(uint){return 3;}'
        for body in (DRAW.replace('block.number-1', 'opaque()') + PAY,
                     DRAW + PAY.replace('2 ether', 'opaque()')):
            source = ('pragma solidity ^0.4.24;contract C{function f(uint guess)public payable{' +
                      body + '}' + extra + '}')
            quote = 'block.blockhash(opaque())' if 'block.blockhash(opaque())' in source else 'block.blockhash(block.number-1)'
            record = compiler_record(source, reports=[('SWC-120', quote)])
            self.assertEqual(relations(self, prepare_evidence(record, LABELS)['packet']), [])

    def test_unrelated_function_payout_is_not_joined_to_the_source(self):
        value = packet(DRAW, extra='function other(uint guess,uint draw)public{' + PAY + '}')
        self.assertEqual(relations(self, value), [])

    def test_missing_inventory_unknown_expression_and_unbound_report_fail_closed(self):
        for mutation in ('inventory', 'unknown', 'report', 'source_mode', 'boundary'):
            value = packet()
            if mutation == 'inventory':
                value['candidates'][0]['operation_inventory'] = []
            elif mutation == 'unknown':
                next(f for f in value['evidence'] if f.get('operation') == 'write')['expression']['operands'][1] = {'kind': 'unknown_expression'}
            elif mutation == 'report':
                next(f for f in value['evidence'] if f['kind'] == 'report')['operation_ids'] = []
            elif mutation == 'source_mode':
                for f in value['evidence']:
                    if f.get('operation') == 'environment': f['indexing_mode'] = 'lexical_fallback'
            else:
                next(f for f in value['evidence'] if f['kind'] == 'call_relation')['binding_basis'] = 'lexical_candidate'
            with self.subTest(mutation=mutation):
                self.assertEqual(relations(self, value), [])

    def test_user_method_named_blockhash_is_not_a_native_randomness_source(self):
        source = '''pragma solidity ^0.4.24;
        contract H{function blockhash(uint height)public returns(bytes32){return bytes32(height);}}
        contract C{H block;function f(uint guess,uint height)public payable{
            uint draw=uint(block.blockhash(height))%2;
            if(guess==draw){msg.sender.transfer(2 ether);}
        }}'''
        record = compiler_record(source, reports=[('SWC-120', 'block.blockhash(height)')])
        value = prepare_evidence(record, LABELS)['packet']
        self.assertEqual(relations(self, value), [])

    def test_other_categories_never_receive_randomness_cards(self):
        self.assertEqual(relations(self, packet(category='SWC-101')), [])

    def test_equal_guard_does_not_claim_a_feasible_or_profitable_path(self):
        value = packet('require(guess>100);' + DRAW + PAY)
        rows = relations(self, value)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['scope'], 'conditional_dependency_only')
        assert_extractor_limits(self, rows[0])

    def test_stored_commitment_and_expiry_protection_keep_only_conditional_dependency(self):
        for expiry in (False, True):
            value = committed_packet(expiry=expiry)
            rows = relations(self, value)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['comparison_expression']['kind'], 'member')
            self.assertNotIn('guess_parameter_id', rows[0])
            self.assertEqual(rows[0]['source_binding'], 'reported_native_hash')
            self.assertEqual(rows[0]['scope'], 'conditional_dependency_only')
            assert_extractor_limits(self, rows[0])

    def test_report_at_unrelated_height_guard_does_not_become_the_hash_call(self):
        value = committed_packet(quote='block.number>entries[msg.sender].height')
        self.assertEqual(relations(self, value), [])

    def test_unlocated_reports_mixed_operations_and_duplicate_types_fail_closed(self):
        for mutation in ('unlocated_candidate', 'unlocated_report', 'mixed', 'duplicate_type', 'ambiguous_type'):
            value = packet()
            if mutation == 'unlocated_candidate':
                value['candidates'][0]['alignment'] = 'unlocated'
            elif mutation == 'unlocated_report':
                next(f for f in value['evidence'] if f['kind'] == 'report')['alignment'] = 'unlocated'
            elif mutation == 'mixed':
                payout = next(f['id'] for f in value['evidence'] if f.get('operation') == 'external_call')
                next(f for f in value['evidence'] if f['kind'] == 'report')['operation_ids'].append(payout)
            elif mutation == 'duplicate_type':
                value['symbol_types'].append(copy.deepcopy(value['symbol_types'][0]))
            else:
                value['symbol_types'][0].update(status='ambiguous', types=[{'type_family': 'unsigned_integer'}])
            with self.subTest(mutation=mutation):
                self.assertEqual(relations(self, value), [])


class RandomnessCardIntegrationTests(unittest.TestCase):
    def test_rendered_request_separates_extractor_scope_from_model_assessment(self):
        from contract_evidence.evidence.protocol import evidence_grounded as grounded
        for scenario, value in (
                ('caller_comparison', packet()),
                ('infeasible_guard', packet('require(guess>100);' + DRAW + PAY)),
                ('stored_comparison_with_expiry', committed_packet(expiry=True))):
            with self.subTest(scenario=scenario):
                before = copy.deepcopy(value)
                messages = grounded.render(value, LABELS, grounded.instruction(value))
                data = json.loads(messages[1]['content'])
                card = data['reasoning_cards'][0]
                rows = card['constraints']['randomness_relations']
                self.assertEqual(rows, relations(self, value))
                self.assertEqual(len(rows), 1)
                assert_extractor_limits(self, rows[0])
                evidence_ids = {fact['id'] for fact in value['evidence']}
                for key in ('function_id', 'source_operation_id', 'assignment_id',
                            'guard_id', 'payout_operation_id', 'payout_boundary_id'):
                    self.assertIn(rows[0][key], evidence_ids)
                self.assertEqual(value, before)

    def test_relation_presentation_leaves_evidence_schema_and_gaps_unchanged(self):
        from contract_evidence.evidence.protocol import evidence_grounded as grounded
        value = packet()
        candidate = value['candidates'][0]
        messages = grounded.render(value, LABELS, grounded.instruction(value))
        schema = grounded.response_format(value, LABELS)
        gaps = grounded.gap_options(value, candidate)
        rules = constraints(value, candidate)
        # The trace is informational: removing it must not change any protocol choice.
        with patch('contract_evidence.verification.effects.evidence_randomness.randomness_relations', return_value=[]):
            without = grounded.render(value, LABELS, grounded.instruction(value))
            self.assertEqual(grounded.response_format(value, LABELS), schema)
            self.assertEqual(grounded.gap_options(value, candidate), gaps)
            expected_rules = constraints(value, candidate)
        self.assertEqual(messages[0], without[0])
        data = json.loads(messages[1]['content'])
        del data['reasoning_cards'][0]['constraints']['randomness_relations']
        self.assertEqual(data, json.loads(without[1]['content']))
        del rules['randomness_relations']
        self.assertEqual(rules, expected_rules)
        self.assertTrue(any(g['kind'] == 'risk_relation' for g in gaps))

    def test_grounded_card_exposes_relation_without_forcing_risk_or_closing_gap(self):
        from contract_evidence.evidence.protocol.evidence_grounded import gap_options
        value = packet()
        rules = constraints(value, value['candidates'][0])
        self.assertEqual(len(rules.get('randomness_relations', [])), 1)
        self.assertEqual(rules['conditional_risk'], [])
        self.assertEqual(rules['counterevidence_ids'], [])
        self.assertTrue(any(g['kind'] == 'risk_relation' for g in gap_options(value, value['candidates'][0])))
