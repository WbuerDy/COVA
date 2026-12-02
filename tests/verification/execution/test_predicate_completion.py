"""Completed helper queries close only their exact protection-side target gap."""
from tests.support.paths import PROJECT_ROOT
import copy
import importlib.util
import json
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.source.source_index import _attrs, _node_kind
from tests.compiler.test_compiler_failure_paths import indexed, raw_nodes
from tests.support.smartbugs_fixtures import frozen_verifier_input


ROOT = PROJECT_ROOT
SOURCE = '''pragma solidity 0.4.26;
contract C {
 uint balance;
 modifier healthy() { require(balance > 0); _; }
 function wager(address a, uint amount) external healthy {
  require(collateral() >= amount);
  a.call(bytes4(keccak256("donate()")));
  balance += amount;
 }
 function collateral() public view returns(uint) {
  if (balance > 0) return balance;
  return 0;
 }
}
'''


class PredicateCompletionProducerTests(unittest.TestCase):
    def analyze(self, index):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.compiler.compiler_predicate_completion'),
                             'Completed predicate query certificate is absent')
        from contract_evidence.compiler.compiler_predicate_completion import analyze_predicate_completions
        before = copy.deepcopy(index)
        result = analyze_predicate_completions(index['source'], index)
        self.assertEqual(index, before)
        return result

    def test_real_c059_direct_query_is_exactly_bound(self):
        item = frozen_verifier_input('c059')
        rows = self.analyze(next(iter(align_candidates(item)['files'].values()))['index'])
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual([row[k] for k in ('operation_ast_id', 'entry_ast_id', 'query_ast_id',
                                         'helper_ast_id', 'predicate_ast_id')], [385, 429, 300, 867, 306])
        self.assertEqual(row['helper_return_ast_ids'], [862, 865])
        self.assertEqual([m['definition_ast_id'] for m in row['modifiers']], [213])

    def test_direct_once_predicate_query_and_distinct_typed_dispatch_are_supported(self):
        for source in (SOURCE, SOURCE + '\ncontract I { function transfer(address,uint) public; }'):
            self.assertEqual(len(self.analyze(indexed(source))), 1)
        source = SOURCE.replace(' function collateral',
            ' function other(address a) public { I(a).transfer(a, 1); }\n function collateral')
        source += '\ncontract I { function transfer(address,uint) public; }'
        self.assertEqual(len(self.analyze(indexed(source))), 1)

    def test_stored_later_repeated_and_effectful_queries_do_not_certify(self):
        changes = {
            'stored_return': ('require(collateral() >= amount);', 'uint x = collateral(); require(x >= amount);'),
            'state_return': ('require(collateral() >= amount);', 'balance = collateral(); require(balance >= amount);'),
            'later_query': ('balance += amount;', 'balance += amount; require(collateral() > 0);'),
            'after_failure': ('require(collateral() >= amount);\n  a.call(bytes4(keccak256("donate()")));', 'a.call(bytes4(keccak256("donate()")));\n  require(collateral() >= amount);'),
            'loop': ('require(collateral() >= amount);', 'for(uint i=0;i<2;i++) { require(collateral() >= amount); }'),
            'twice': ('require(collateral() >= amount);', 'require(collateral() >= collateral());'),
            'query_writes': ('if (balance > 0) return balance;', 'balance++; if (balance > 0) return balance;'),
            'suffix': ('_; }', '_; require(collateral() > 0); }'),
            'repeated_modifier': ('_; }', '_; _; }'),
            'recursive_entry': ('balance += amount;', 'balance += amount; this.wager(a, amount);'),
            'opaque_dispatch': (' function collateral', ' function other(address a,bytes data) public { a.call(data); }\n function collateral'),
            'own_opaque_dispatch': ('a.call(bytes4(keccak256("donate()")))', 'a.call(amount)'),
            'escaping_entry': ('external healthy', 'public healthy'),
        }
        for name, (old, new) in changes.items():
            with self.subTest(mode=name):
                source = SOURCE.replace(old, new)
                if name == 'escaping_entry':
                    source = source.replace(' function collateral', ' function other() public { function(address,uint) internal f = wager; }\n function collateral')
                self.assertEqual(self.analyze(indexed(source)), [])

    def test_incomplete_or_ambiguous_ast_does_not_certify(self):
        original = indexed(SOURCE)
        for mode in ('hash', 'drop_statement', 'drop_modifier', 'drop_return', 'invalid_target'):
            index = copy.deepcopy(original)
            nodes = raw_nodes(index)
            with self.subTest(mode=mode):
                wager = next(n for n in nodes if _node_kind(n) == 'FunctionDefinition' and _attrs(n).get('name') == 'wager')
                helper = next(n for n in nodes if _node_kind(n) == 'FunctionDefinition' and _attrs(n).get('name') == 'collateral')
                if mode == 'hash':
                    index['source_sha256'] = '0' * 64
                elif mode == 'drop_modifier':
                    if 'nodeType' in wager:
                        wager['modifiers'] = []
                    else:
                        wager['children'] = [n for n in wager['children'] if _node_kind(n) != 'ModifierInvocation']
                elif mode == 'invalid_target':
                    ref = next(n for n in nodes if _attrs(n).get('referencedDeclaration') == helper['id'])
                    _attrs(ref)['referencedDeclaration'] = -1
                else:
                    target = helper if mode == 'drop_return' else wager
                    body = target.get('body') or next(n for n in target['children'] if _node_kind(n) == 'Block')
                    body.get('statements', body.get('children')).pop()
                self.assertEqual(self.analyze(index), [])

    def test_selector_collision_and_hidden_dispatch_cannot_certify_completion(self):
        source = SOURCE.replace('uint balance;', 'uint balance; address a;').replace(
            'wager(address a, uint amount)', 'burn(uint256 amount)').replace(' function collateral',
            ' function other() public { I(address(this)).collate_propagate_storage(bytes16(0)); }\n function collateral')
        source += '\ncontract I { function collate_propagate_storage(bytes16 value) public; }'
        for mode in ('intact', 'omitted', 'scalar_member_type', 'scalar_member_reference'):
            with self.subTest(mode=mode):
                index = indexed(source)
                if mode == 'omitted':
                    other = next(n for n in raw_nodes(index) if _node_kind(n) == 'FunctionDefinition' and _attrs(n).get('name') == 'other')
                    body = other.get('body') or next(n for n in other['children'] if _node_kind(n) == 'Block')
                    body['statements' if 'nodeType' in body else 'children'] = []
                elif mode in ('scalar_member_type', 'scalar_member_reference'):
                    member = next(n for n in raw_nodes(index) if _node_kind(n) == 'MemberAccess'
                                  and _attrs(n).get('memberName', _attrs(n).get('member_name')) == 'collate_propagate_storage')
                    if 'nodeType' in member: member['typeDescriptions']['typeString'] = 'uint256'
                    else: _attrs(member)['type'] = 'uint256'
                    if mode == 'scalar_member_reference': _attrs(member)['referencedDeclaration'] = -1
                self.assertEqual(self.analyze(index), [])

    def test_crypto_helper_and_predicate_variants_remain_valid_without_completion(self):
        from tests.verification.execution.test_failure_entry_scope import compiled
        helper_body = 'if (balance > 0) return balance;\n  return 0;'
        for expression in ('uint(keccak256("a"))', 'uint(ecrecover(bytes32(0),0,bytes32(0),bytes32(0)))'):
            for site in ('helper_return', 'predicate_operand'):
                with self.subTest(expression=expression, site=site):
                    source = (SOURCE.replace(helper_body, 'return ' + expression + ';') if site == 'helper_return'
                              else SOURCE.replace('collateral() >= amount', 'collateral() >= ' + expression))
                    packet, _ = compiled(source.partition('\n')[2], ('a.call(bytes4(keccak256("donate()")))',))
                    self.assertFalse(any(f.get('predicate_completions') for f in packet['evidence']))


def projected_case():
    packet = json.loads((ROOT / 'work/failure-continuation-20261114/final-v2-audit/packets/c059.json').read_text())['retained_context']
    facts = {f['id']: f for f in packet['evidence']}
    inventories = lambda function: sorted(f['id'] for f in facts.values()
        if f.get('kind') == 'operation' and f.get('function_id') == function)
    facts['O47']['predicate_completions'] = [dict(backend='compiler_ast', scope='completed_entry_predicate',
        entry_function_id='F7', query_operation_id='O25', call_relation_id='D19', helper_function_id='F15',
        helper_symbol_id='V28', native_call_relation_id='D20',
        predicate_guard_id='G21', predicate_operation_id='O24', helper_return_ids=['G43', 'G44'],
        entry_operation_ids=inventories('F7'), helper_operation_ids=inventories('F15'),
        modifiers=[dict(guard_id='G17', function_id='F4', operation_ids=inventories('F4'))],
        entry_shape='flat_nonrepeating_body', query_shape='direct_predicate_only_return', helper_shape='pure_scalar_return')]
    return packet, next(c for c in packet['candidates'] if c['id'] == 'C14'), facts


class PredicateCompletionConsumerTests(unittest.TestCase):
    def module(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.verification.execution.evidence_predicate_completion'),
                             'Independent completed predicate consumer is absent')
        from contract_evidence.verification.execution import evidence_predicate_completion
        return evidence_predicate_completion

    def test_completed_query_closes_only_its_protection_target_gap(self):
        packet, candidate, facts = projected_case()
        consumer = self.module()
        consumer.validate_completions(facts['O47'], facts)
        rows = consumer.completed_predicate_relations(packet, candidate)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['closed_gaps'], [dict(kind='call_target', evidence_id='D19', affects='protection')])
        self.assertEqual((rows[0]['operation_id'], rows[0]['call_relation_id'], rows[0]['guard_id']), ('O47', 'D19', 'G21'))

    def test_every_original_c059_candidate_can_be_selected_without_more_permissions(self):
        from contract_evidence.evidence.model.evidence_groups import select_packet
        from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
        from tests.verification.execution.test_failure_scope_protocol import LABELS
        raw = frozen_verifier_input('c059')
        packet = prepare_evidence(raw, LABELS)['packet']
        original = copy.deepcopy(packet)
        self.assertTrue(any(f.get('predicate_completions') for f in packet['evidence']))
        for candidate in packet['candidates']:
            with self.subTest(candidate=candidate['id'], category=candidate['category']):
                selected = select_packet(packet, [candidate['id']])
                validate_packet(selected)
                self.assertEqual(selected['candidates'], [candidate])
        self.assertEqual(packet, original)

    def test_consumer_rejects_tampered_return_uses_and_incomplete_context(self):
        consumer = self.module()
        for mode in ('shape', 'wrong_query', 'query_parameter', 'query_symbol', 'helper_modifier', 'stored_return', 'predicate_assignment', 'return_list', 'helper_write', 'loop', 'helper_path', 'suffix', 'missing_inventory', 'missing_owned', 'missing_native', 'deferred', 'mixed_report'):
            packet, candidate, facts = projected_case()
            row = facts['O47']['predicate_completions'][0]
            with self.subTest(mode=mode):
                if mode == 'shape': row['query_shape'] = 'source_order_only'
                elif mode == 'wrong_query': row['query_operation_id'] = 'O26'
                elif mode in ('query_parameter', 'query_symbol'):
                    def change(value):
                        if isinstance(value, dict):
                            if value.get('kind') == 'symbol' and value.get('id') == 'V28':
                                value['role' if mode == 'query_parameter' else 'id'] = 'parameter' if mode == 'query_parameter' else 'V999'
                            for child in value.values(): change(child)
                        elif isinstance(value, list):
                            for child in value: change(child)
                    for identifier in ('O25', 'O24', 'G21'): change(facts[identifier])
                elif mode == 'helper_modifier': facts['F15']['modifier_count'] = 1
                elif mode == 'stored_return':
                    facts['O51']['expression'] = dict(kind='assignment', operator='=', operands=[dict(kind='symbol', id='V15', role='state'), facts['O25']['expression']])
                elif mode == 'predicate_assignment':
                    condition = dict(kind='assignment', operator='=', operands=[dict(kind='symbol', id='V15', role='state'), facts['O25']['expression']])
                    facts['G21']['condition'] = condition
                    facts['O24']['expression']['arguments'][0] = condition
                elif mode == 'return_list': row['helper_return_ids'].pop()
                elif mode == 'helper_write': facts['O128']['operation'] = 'state_write'
                elif mode == 'loop': facts['G9']['guard_kind'] = 'while'
                elif mode == 'helper_path': facts['G43']['control_path'] = []
                elif mode == 'suffix': facts['O11']['order'] = 11
                elif mode == 'missing_inventory':
                    candidate['operation_inventory'] = [r for r in candidate['operation_inventory'] if r['function_id'] != 'F7']
                elif mode == 'missing_owned': candidate['evidence_ids'].remove('G43')
                elif mode == 'missing_native': candidate['evidence_ids'].remove('D20')
                elif mode == 'deferred': candidate['deferred_evidence_ids'] = ['O150']
                elif mode == 'mixed_report':
                    facts['R2']['operation_ids'].append('O54')
                self.assertEqual(consumer.completed_predicate_relations(packet, candidate), [])

    def test_malformed_certificate_and_absent_expressions_raise_value_error(self):
        consumer = self.module()
        for mode in ('row_list', 'modifier_list', 'wrong_native_channel', 'missing_return_expression', 'missing_guard_expression', 'bad_return_ids'):
            packet, candidate, facts = projected_case()
            row = facts['O47']['predicate_completions'][0]
            with self.subTest(mode=mode):
                if mode == 'row_list': facts['O47']['predicate_completions'] = [None]
                elif mode == 'modifier_list': row['modifiers'] = [None]
                elif mode == 'wrong_native_channel': row['native_call_relation_id'] = 'D19'
                elif mode == 'missing_return_expression': facts['G43'].pop('expression')
                elif mode == 'missing_guard_expression': facts['G9'].pop('condition')
                elif mode == 'bad_return_ids': facts['D19']['alternatives'][0]['return_ids'] = [[]]
                with self.assertRaises(ValueError):
                    consumer.validate_completions(facts['O47'], facts)
