"""Behavior of the strict, source-free candidate evidence boundary."""
import copy
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import unittest


LABELS = {'SWC-101': 'Arithmetic', 'SWC-104': 'Unchecked return',
          'SWC-107': 'Reentrancy', 'no_target': 'No target'}
SOLIDIFI_LABELS = {
    'solidifi_overflow_underflow': 'Integer overflow and underflow',
    'solidifi_reentrancy': 'Reentrancy',
    'solidifi_tod': 'Transaction order dependence',
    'solidifi_timestamp_dependency': 'Timestamp dependency',
    'solidifi_unchecked_send': 'Unchecked send',
    'solidifi_unhandled_exceptions': 'Unhandled exceptions',
    'solidifi_tx_origin': 'Authorization using tx.origin',
    'no_target': 'No target',
}


def record(source, reports=(), **extra):
    result = {'source': source, 'filename': 'PRIVATE_FILE_CANARY.sol',
              'tool_runs': [{'id': 'PRIVATE_RUN_CANARY', 'tool': 'slither',
                             'status': 'ok', 'supports': None, 'scope': None}],
              'evidence': [dict(id='PRIVATE_REPORT_CANARY_' + str(i), source='slither',
                                tool_run_id='PRIVATE_RUN_CANARY', category=category,
                                snapshot_id=hashlib.sha256(source.encode()).hexdigest(),
                                quotes=[quote], description='PRIVATE_CLAIM_CANARY')
                           for i, (category, quote) in enumerate(reports)]}
    result.update(extra)
    # Hand-checked AST unit fixtures explicitly bind their source snapshot.
    # Unbound/mismatched exports are tested separately at the acquisition gate.
    ast = result.get('compiler_ast')
    if isinstance(ast, dict) and ('ast' in ast or 'AST' in ast) and 'provenance' not in ast:
        ast = copy.deepcopy(ast)
        snapshot = hashlib.sha256(source.encode()).hexdigest()
        ast['provenance'] = dict(snapshot_id=snapshot, input_source={'sha256': snapshot},
                                 execution={'returncode': 0, 'external_timeout': False})
        result['compiler_ast'] = ast
    return result


def binary_ast(source, expression, left_name, operator, right_name, *, legacy=False):
    """A hand-checked compiler-expression fixture; ranges refer to real input."""
    offset = source.index(expression)
    left = source.index(left_name, offset)
    right = source.index(right_name, left + len(left_name))
    if legacy:
        return {'ast': {'id': 10, 'name': 'BinaryOperation',
                        'src': f'{offset}:{len(expression)}:0',
                        'attributes': {'operator': operator, 'text': 'PRIVATE_AST_CANARY'},
                        'children': [
                            {'id': 11, 'name': 'Identifier', 'src': f'{left}:{len(left_name)}:0',
                             'attributes': {'value': left_name, 'referencedDeclaration': 101}},
                            {'id': 12, 'name': 'Identifier', 'src': f'{right}:{len(right_name)}:0',
                             'attributes': {'value': right_name, 'referencedDeclaration': 102}}]}}
    return {'ast': {'id': 10, 'nodeType': 'BinaryOperation', 'operator': operator,
                    'src': f'{offset}:{len(expression)}:0',
                    'documentation': 'PRIVATE_AST_CANARY',
                    'leftExpression': {'id': 11, 'nodeType': 'Identifier', 'name': left_name,
                                       'referencedDeclaration': 101, 'src': f'{left}:{len(left_name)}:0'},
                    'rightExpression': {'id': 12, 'nodeType': 'Identifier', 'name': right_name,
                                        'referencedDeclaration': 102, 'src': f'{right}:{len(right_name)}:0'}}}


class EvidencePacketTests(unittest.TestCase):
    def prepare(self, value):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.evidence.model.evidence_packet'),
                             'The strict evidence projection is not implemented')
        from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
        prepared = prepare_evidence(value, LABELS)
        validate_packet(prepared['packet'])
        return prepared

    def test_solidifi_original_categories_keep_distinct_candidates_and_report_bindings(self):
        from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
        categories = set(SOLIDIFI_LABELS) - {'no_target'}
        value = record('contract V { function pay(address to) public { to.call(""); } }',
                       [(category, 'to.call("")') for category in sorted(categories)],
                       truth='PRIVATE_TRUTH_CANARY', metadata='PRIVATE_METADATA_CANARY')
        packet = prepare_evidence(value, SOLIDIFI_LABELS)['packet']
        validate_packet(packet)
        self.assertEqual({c['category'] for c in packet['candidates']}, categories)
        self.assertEqual(len(packet['candidates']), 7)
        facts = {fact['id']: fact for fact in packet['evidence']}
        for candidate in packet['candidates']:
            reports = [facts[key] for key in candidate['evidence_ids']
                       if facts[key]['kind'] == 'report']
            self.assertEqual([report['category'] for report in reports], [candidate['category']])
        self.assertNotIn('PRIVATE_', json.dumps(packet))
        altered = copy.deepcopy(value)
        altered.update(truth='solidifi_tx_origin', truth_labels=['solidifi_tx_origin'])
        self.assertEqual(prepare_evidence(altered, SOLIDIFI_LABELS)['packet'], packet)

    def test_solidifi_allowlist_rejects_unregistered_categories_and_canary_text(self):
        from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
        value = record('contract V { function pay(address to) public { to.call(""); } }',
                       [('solidifi_unchecked_send', 'to.call("")')])
        packet = prepare_evidence(value, SOLIDIFI_LABELS)['packet']
        for category in ('solidifi_PRIVATE_CANARY', 'solidifi_reentrancy_extra',
                         'solidifi_reentrancy\n', 'SOLIDIFI_REENTRANCY',
                         'PRIVATE_CATEGORY_CANARY', 'unchecked_send'):
            with self.subTest(category=category):
                with self.assertRaises(ValueError):
                    prepare_evidence(value, {**SOLIDIFI_LABELS, category: 'Canary'})
                malformed = copy.deepcopy(packet)
                malformed['candidates'][0]['category'] = category
                with self.assertRaises(ValueError):
                    validate_packet(malformed)
        malformed = copy.deepcopy(packet)
        malformed['semantics'].append('PRIVATE_METADATA_CANARY')
        with self.assertRaises(ValueError):
            validate_packet(malformed)

    def test_solidifi_unknown_reports_stay_excluded_regardless_of_truth(self):
        from contract_evidence.evidence.model.evidence_packet import prepare_evidence
        value = record('contract V { function pay(address to) public { to.call(""); } }',
                       [('SWC-105', 'to.call("")'), ('unknown', 'to.call("")')],
                       truth='solidifi_unchecked_send',
                       truth_labels=['solidifi_unchecked_send'])
        packet = prepare_evidence(value, SOLIDIFI_LABELS)['packet']
        self.assertEqual(packet['candidates'], [])
        self.assertEqual(packet['coverage']['excluded_unmapped_reports'], 2)
        self.assertEqual(packet['coverage']['status'], 'insufficient_target_evidence')

    def test_fixed_swc_codebook_projects_native_hypotheses_without_truth(self):
        from contract_evidence.evidence.model.evidence_packet import prepare_evidence
        cases = [('SWC-101', 'solidifi_overflow_underflow'),
                 ('SWC-107', 'solidifi_reentrancy'), ('SWC-114', 'solidifi_tod'),
                 ('SWC-116', 'solidifi_timestamp_dependency'), ('SWC-115', 'solidifi_tx_origin')]
        for original, expected in cases:
            with self.subTest(original=original):
                value = record('contract V { function pay(address to) public { to.call(""); } }',
                               [(original, 'to.call("")')])
                before = copy.deepcopy(value)
                result = prepare_evidence(value, SOLIDIFI_LABELS)
                self.assertEqual([c['category'] for c in result['packet']['candidates']], [expected])
                self.assertEqual(value, before)
                self.assertEqual(result['audit']['taxonomy_mapping']['original_reports'], value['evidence'])
                link = result['audit']['taxonomy_mapping']['reports'][0]
                self.assertEqual(link['original_report_id'], value['evidence'][0]['id'])
                self.assertEqual(link['original_category'], original)
                self.assertEqual(link['category'], expected)
                value.update(truth='PRIVATE_TRUTH_CANARY', truth_labels=['solidifi_unchecked_send'])
                self.assertEqual(prepare_evidence(value, SOLIDIFI_LABELS)['packet'], result['packet'])
                self.assertNotIn('PRIVATE_', json.dumps(result['packet']))

    def test_swc104_projects_two_native_hypotheses_with_shared_facts_and_separate_reports(self):
        from contract_evidence.evidence.model.evidence_packet import prepare_evidence
        value = record('contract V { function pay(address to) public { to.call(""); } }',
                       [('SWC-104', 'to.call("")')], truth='solidifi_unchecked_send')
        value['tool_runs'][0]['supports'] = ['SWC-104']
        result = prepare_evidence(value, SOLIDIFI_LABELS)
        packet = result['packet']
        self.assertEqual([c['category'] for c in packet['candidates']],
                         ['solidifi_unchecked_send', 'solidifi_unhandled_exceptions'])
        facts = {f['id']: f for f in packet['evidence']}
        first, second = packet['candidates']
        first_reports = {key for key in first['evidence_ids'] if facts[key]['kind'] == 'report'}
        second_reports = {key for key in second['evidence_ids'] if facts[key]['kind'] == 'report'}
        self.assertEqual(len(first_reports), 1)
        self.assertEqual(len(second_reports), 1)
        self.assertTrue(first_reports.isdisjoint(second_reports))
        self.assertTrue(any(facts[key]['kind'] == 'operation'
                            for key in set(first['evidence_ids']) & set(second['evidence_ids'])))
        self.assertEqual([c['tool_observations'][0]['support'] for c in packet['candidates']],
                         ['supported', 'supported'])
        self.assertEqual(len(result['audit']['taxonomy_mapping']['reports']), 2)
        value['truth'] = 'solidifi_unhandled_exceptions'
        self.assertEqual(prepare_evidence(value, SOLIDIFI_LABELS)['packet'], packet)
        self.assertEqual(packet['coverage']['excluded_unmapped_reports'], 0)

    def test_native_mapping_preserves_report_ancestry_and_stable_identities(self):
        from contract_evidence.evidence.model.evidence_packet import prepare_evidence
        value = record('contract V { function pay(address to) public { to.call(""); } }',
                       [('SWC-104', 'to.call("")'), ('SWC-104', 'to.call("")')])
        value['evidence'][1]['parents'] = [value['evidence'][0]['id']]
        result = prepare_evidence(value, SOLIDIFI_LABELS)
        facts = [f for f in result['packet']['evidence'] if f['kind'] == 'report']
        self.assertEqual(len(facts), 4)
        parents = {fact['id']: fact for fact in facts}
        derived = [fact for fact in facts if fact['parent_report_ids']]
        self.assertEqual(len(derived), 2)
        for fact in derived:
            self.assertEqual(fact['provenance_status'], 'verified_parent_refs')
            self.assertEqual([parents[key]['category'] for key in fact['parent_report_ids']],
                             [fact['category']])
        repeated = prepare_evidence(value, SOLIDIFI_LABELS)
        self.assertEqual(repeated, result)
        self.assertEqual(result['audit']['taxonomy_mapping']['original_reports'], value['evidence'])

    def test_swc_packet_with_declared_address_type_has_stable_hash(self):
        from contract_evidence.common.schema import digest
        value = record('contract V { function pay(address to) public { to.call(""); } }',
                       [('SWC-107', 'to.call("")')])
        prepared = self.prepare(value)['packet']
        self.assertEqual(prepared['symbol_types'], [dict(id='V1', type_family='address', type_basis='lexical_declaration')])
        self.assertEqual(digest(prepared),
                         '729d0d2494677e26bf86f697c73168430c9025865b77df4b14d7251538589738')
        historical = copy.deepcopy(prepared)
        for candidate in historical['candidates']:
            candidate.pop('operation_inventory')
        self.assertEqual(digest(historical),
                         '13b5085e67a1dc27796325cb9a32f30be266c54f372ffdde77cdf456ed5bdce9')

    def test_arbitrary_source_and_metadata_are_confined_to_local_audit(self):
        source = '''contract PRIVATE_CONTRACT_CANARY {
 uint PRIVATE_STATE_CANARY;
 // PRIVATE_COMMENT_CANARY
 function PRIVATE_FUNCTION_CANARY(address to) public {
  require(PRIVATE_STATE_CANARY > 0, "PRIVATE_STRING_CANARY");
  to.call("");
 }
}'''
        value = record(source, [('SWC-107', 'to.call("")')],
                       truth=['PRIVATE_TRUTH_CANARY'], metadata='PRIVATE_METADATA_CANARY',
                       compiler_ast={'ignored': 'PRIVATE_AST_CANARY'})
        value['evidence'][0].update(detector='PRIVATE_DETECTOR_CANARY',
                                    function='PRIVATE_FUNCTION_CANARY')
        value['tool_runs'][0]['diagnostics'] = ['PRIVATE_TOOL_DIAGNOSTIC_CANARY']
        result = self.prepare(value)
        encoded = json.dumps(result['packet'])
        self.assertNotIn('PRIVATE_', encoded)
        self.assertNotIn('to.call', encoded)
        self.assertNotIn(source, encoded)
        self.assertIn('PRIVATE_CLAIM_CANARY', json.dumps(result['audit']))
        self.assertEqual(result['packet']['candidates'][0]['category'], 'SWC-107')
        self.assertTrue(result['packet']['candidates'][0]['evidence_ids'])

    def test_branch_check_and_late_check_do_not_become_protection(self):
        value = record('''contract V {
 function pay(address to, bool choice) public {
  if (choice) { require(to != address(0)); }
  to.call("");
  require(choice);
 }
}''', [('SWC-107', 'to.call("")')])
        packet = self.prepare(value)['packet']
        guards = [e for e in packet['evidence'] if e['kind'] == 'guard'
                  and e['guard_kind'] == 'require']
        relations = [r for g in guards for r in g['operation_relations']]
        self.assertTrue(any(r['source_order'] == 'before' and
                            r['scope_relation'] == 'different_branch_or_scope' for r in relations))
        self.assertTrue(any(r['source_order'] == 'after' for r in relations))
        self.assertTrue(all(g['applicability'] == 'not_proven' for g in guards))

    def test_library_checks_remain_bound_to_library_not_raw_subtraction(self):
        value = record('''library SafeMath {
 function add(uint a, uint b) internal pure returns (uint) {
  require(a + b >= a); return a + b;
 }
}
contract V {
 function calc(uint a, uint b) public returns (uint) {
  uint checked = SafeMath.add(a, b);
  return a - b;
 }
}''', [('SWC-101', 'a - b')])
        packet = self.prepare(value)['packet']
        subtraction = next(e for e in packet['evidence'] if e['kind'] == 'operation'
                           and '-' in json.dumps(e.get('expression')))
        guards = [e for e in packet['evidence'] if e['kind'] == 'guard']
        self.assertTrue(guards)
        self.assertTrue(all(g['function_id'] != subtraction['function_id'] for g in guards))
        self.assertFalse(any(r['operation_id'] == subtraction['id'] and
                             r['source_order'] == 'before' for g in guards
                             for r in g.get('operation_relations', [])))
        summaries = [e for e in packet['evidence'] if e['kind'] == 'library_summary']
        self.assertTrue(summaries)
        self.assertTrue(all(s['status'] == 'conditional_not_verified' for s in summaries))

    def test_unresolved_modifier_is_an_explicit_gap(self):
        packet = self.prepare(record('''contract V {
 function pay(address to) public PRIVATE_MODIFIER_CANARY { to.call(""); }
}''', [('SWC-107', 'to.call("")')]))['packet']
        self.assertIn('unresolved_modifier', [e.get('missing_kind') for e in packet['evidence']])
        self.assertNotIn('PRIVATE_', json.dumps(packet))

    def test_unknown_capability_silence_is_not_negative_evidence(self):
        value = record('contract V { function pay(address to) public { to.call(""); } }',
                       [('SWC-107', 'to.call("")')])
        value['tool_runs'].append({'id': 'silent', 'tool': 'mythril', 'status': 'ok',
                                   'supports': None, 'scope': {'files': [value['filename']]}})
        observations = self.prepare(value)['packet']['candidates'][0]['tool_observations']
        self.assertEqual([o['observation'] for o in observations], ['reported', 'unknown'])
        self.assertTrue(all(o['support'] == 'unknown' for o in observations))

    def test_empty_target_evidence_and_unknown_reports_do_not_invent_safety(self):
        value = record('contract V { function pay(address to) public { to.call(""); } }',
                       [('unknown', 'to.call("")')])
        packet = self.prepare(value)['packet']
        self.assertEqual(packet['candidates'], [])
        self.assertEqual(packet['evidence'], [])
        self.assertEqual(packet['coverage']['status'], 'insufficient_target_evidence')
        self.assertEqual(packet['coverage']['excluded_unmapped_reports'], 1)
        self.assertEqual(packet['tool_runs'][0]['unmapped_report_count'], 1)
        self.assertNotIn('no_target', json.dumps(packet))

    def test_distinct_reports_keep_distinct_candidate_bindings_and_shared_operation(self):
        value = record('contract V { function pay(address to) public { to.call(""); } }',
                       [('SWC-107', 'to.call("")'), ('SWC-104', 'to.call("")')])
        packet = self.prepare(value)['packet']
        first, second = packet['candidates']
        self.assertNotEqual(first['id'], second['id'])
        facts = {e['id']: e for e in packet['evidence']}
        report_sets = [{key for key in c['evidence_ids'] if facts[key]['kind'] == 'report'}
                       for c in packet['candidates']]
        self.assertTrue(report_sets[0].isdisjoint(report_sets[1]))
        operation_sets = [{key for key in c['evidence_ids'] if facts[key]['kind'] == 'operation'}
                          for c in packet['candidates']]
        self.assertTrue(operation_sets[0] & operation_sets[1])

    def test_state_write_after_external_call_retains_order_and_state_identity(self):
        packet = self.prepare(record('''contract V {
 mapping(address => uint) balances;
 function pay(address to, uint amount) public {
  require(balances[msg.sender] >= amount);
  to.call("");
  balances[msg.sender] -= amount;
 }
}''', [('SWC-107', 'to.call("")')]))['packet']
        facts = packet['evidence']
        call = next(e for e in facts if e['kind'] == 'operation' and e['operation'] == 'external_call')
        state = next(e for e in facts if e['kind'] == 'state_relation')
        self.assertTrue(state['readers'])
        self.assertTrue(state['writers'])
        self.assertTrue(any(use['function_id'] == call['function_id'] and
                            any(order > call['order'] for order in use['orders'])
                            for use in state['writers']))

    def test_unlocated_target_report_survives_without_manufactured_operation(self):
        packet = self.prepare(record('contract V {}', [('SWC-101', 'missing quote')]))['packet']
        self.assertEqual(len(packet['candidates']), 1)
        self.assertIn('unlocated_candidate', [e.get('missing_kind') for e in packet['evidence']])
        self.assertFalse(any(e['kind'] == 'operation' for e in packet['evidence']))

    def test_validator_rejects_raw_string_in_nested_typed_expression(self):
        result = self.prepare(record('contract V { function f(uint a) public { a -= 1; } }',
                                     [('SWC-101', 'a -= 1')]))
        packet = copy.deepcopy(result['packet'])
        operation = next(e for e in packet['evidence'] if e['kind'] == 'operation')
        operation['expression'] = {'kind': 'identifier', 'name': 'RAW_SOURCE_CANARY'}
        from contract_evidence.evidence.model.evidence_packet import validate_packet
        with self.assertRaises(ValueError):
            validate_packet(packet)

    def test_modern_and_legacy_ast_keep_typed_operator_without_identifier_text(self):
        source = '''contract V { function f(uint PRIVATE_LEFT_CANARY, uint PRIVATE_RIGHT_CANARY)
 public returns (uint) { return PRIVATE_LEFT_CANARY - PRIVATE_RIGHT_CANARY; } }'''
        expression = 'PRIVATE_LEFT_CANARY - PRIVATE_RIGHT_CANARY'
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                value = record(source, [('SWC-101', expression)], compiler_ast=binary_ast(
                    source, expression, 'PRIVATE_LEFT_CANARY', '-', 'PRIVATE_RIGHT_CANARY', legacy=legacy))
                packet = self.prepare(value)['packet']
                operation = next(e for e in packet['evidence'] if e['kind'] == 'operation'
                                 and e['operation'] == 'arithmetic')
                self.assertEqual(operation['expression']['kind'], 'binary')
                self.assertEqual(operation['expression']['operator'], '-')
                left, right = operation['expression']['operands']
                self.assertEqual(left['kind'], 'symbol')
                self.assertNotEqual(left['id'], right['id'])
                self.assertNotIn('PRIVATE_', json.dumps(packet))

    def test_lexical_expression_uncertainty_is_explicit_in_candidate_evidence(self):
        packet = self.prepare(record('contract V { function f(uint a) public { a += (a > 0 ? 1 : 2); } }',
                                     [('SWC-101', 'a += (a > 0 ? 1 : 2)')]))['packet']
        facts = {e['id']: e for e in packet['evidence']}
        self.assertTrue(any(facts[key].get('missing_kind') == 'expression_structure_unknown'
                            for key in packet['candidates'][0]['evidence_ids']))

    def test_scope_excluding_the_contract_is_not_reported_as_covered(self):
        value = record('contract V { function f(uint a) public { a -= 1; } }',
                       [('SWC-101', 'a -= 1')])
        value['tool_runs'][0]['scope'] = {'files': ['elsewhere.sol']}
        packet = self.prepare(value)['packet']
        self.assertEqual(packet['tool_runs'][0]['scope'], 'outside')

    def test_transitive_shared_state_does_not_import_unrelated_arithmetic(self):
        prefix = '''contract V {
 uint balance; uint unrelated;
 function pay(address to) public { require(balance > 0); to.call(""); balance -= 1; }
 function writer(uint amount) public { balance = amount; unrelated += 1; }
'''
        ordinary = prefix + '}'
        expanded = prefix + '''function unrelatedWork(uint a) public {
 unrelated += a;
''' + '\n'.join('a = a + ' + str(i + 1) + ';' for i in range(150)) + '\n}\n}'
        before = self.prepare(record(ordinary, [('SWC-107', 'to.call("")')]))['packet']
        after = self.prepare(record(expanded, [('SWC-107', 'to.call("")')]))['packet']
        self.assertEqual(len(after['evidence']), len(before['evidence']))
        self.assertLess(len(json.dumps(after)), len(json.dumps(before)) + 300)
        states = [e for e in after['evidence'] if e['kind'] == 'state_relation']
        self.assertEqual(len(states), 1)
        self.assertEqual(len(states[0]['writers']), 2)

    def test_lexical_call_return_binding_is_the_same_symbol_checked_afterward(self):
        value = record('''contract V {
 function pay(address payable to) public payable {
  (bool ok,) = to.call{value: msg.value}("");
  require(ok, "PRIVATE_MESSAGE_CANARY");
 }
}''', [('SWC-104', 'to.call{value: msg.value}("")')])
        packet = self.prepare(value)['packet']
        call = next(e for e in packet['evidence'] if e['kind'] == 'operation'
                    and e['operation'] == 'external_call')
        guard = next(e for e in packet['evidence'] if e['kind'] == 'guard')
        self.assertIn('result_binding', call)
        self.assertEqual(call['result_binding']['status'], 'assigned')
        self.assertEqual(guard['condition']['kind'], 'symbol')
        self.assertEqual(call['result_binding']['symbol_ids'][0], guard['condition']['id'])
        self.assertGreater(guard['order'], call['order'])
        self.assertNotIn('PRIVATE_', json.dumps(packet))

    def test_lexical_lock_check_and_writes_preserve_boolean_state_identity(self):
        packet = self.prepare(record('''contract V {
 bool entered;
 modifier protected() { require(!entered); entered = true; _; entered = false; }
 function pay(address to) public protected { to.call(""); }
}''', [('SWC-107', 'to.call("")')]))['packet']
        guard = next(e for e in packet['evidence'] if e['kind'] == 'guard' and e['guard_kind'] == 'require')
        self.assertEqual(guard['condition']['kind'], 'unary')
        self.assertEqual(guard['condition']['operator'], '!')
        state = guard['condition']['operand']['id']
        writes = [e for e in packet['evidence'] if e['kind'] == 'operation' and e['operation'] == 'state_write']
        self.assertEqual([e['expression']['operands'][1]['value'] for e in writes], [True, False])
        self.assertTrue(all(e['expression']['operands'][0]['id'] == state for e in writes))

    def test_guard_and_operation_share_actual_outer_block_identity(self):
        packet = self.prepare(record('''contract V {
 function pay(address to, bool choice) public {
  require(to != address(0));
  if (choice) { require(choice); }
  to.call("");
 }
}''', [('SWC-107', 'to.call("")')]))['packet']
        call = next(e for e in packet['evidence'] if e['kind'] == 'operation' and e['operation'] == 'external_call')
        guards = [e for e in packet['evidence'] if e['kind'] == 'guard' and e['guard_kind'] == 'require']
        self.assertEqual(guards[0]['block_ids'], call['block_ids'])
        self.assertTrue(set(guards[1]['block_ids']) > set(call['block_ids']))

    def test_modern_and_legacy_literals_preserve_exact_currency_and_time_units(self):
        cases = [('1', 'ether', 10 ** 18), ('2', 'days', 172800),
                 ('1.5', 'ether', 1500000000000000000), ('2e3', 'wei', 2000)]
        for value, unit, expected in cases:
            source = f'contract V {{ function f(uint a) public {{ a -= {value} {unit}; }} }}'
            expression = f'a -= {value} {unit}'
            offset = source.index(expression)
            literal_offset = source.index(value, offset + 4)
            for legacy in (False, True, 'legacy_without_token'):
                with self.subTest(value=value, unit=unit, legacy=legacy):
                    if legacy:
                        literal = {'id': 12, 'name': 'Literal', 'src': f'{literal_offset}:{len(value) + len(unit) + 1}:0',
                                   'attributes': {'value': value, 'token': None if legacy == 'legacy_without_token' else 'number',
                                                  'type': 'int_const ' + str(expected), 'subdenomination': unit}}
                        ast = {'ast': {'id': 10, 'name': 'Assignment', 'src': f'{offset}:{len(expression)}:0',
                                       'attributes': {'operator': '-='}, 'children': [
                                           {'id': 11, 'name': 'Identifier', 'src': f'{offset}:1:0',
                                            'attributes': {'value': 'a', 'referencedDeclaration': 101}}, literal]}}
                    else:
                        literal = {'id': 12, 'nodeType': 'Literal', 'src': f'{literal_offset}:{len(value) + len(unit) + 1}:0',
                                   'value': value, 'kind': 'number', 'subdenomination': unit}
                        ast = {'ast': {'id': 10, 'nodeType': 'Assignment', 'src': f'{offset}:{len(expression)}:0',
                                       'operator': '-=', 'leftHandSide': {'id': 11, 'nodeType': 'Identifier',
                                       'src': f'{offset}:1:0', 'name': 'a', 'referencedDeclaration': 101},
                                       'rightHandSide': literal}}
                    packet = self.prepare(record(source, [('SWC-101', expression)], compiler_ast=ast))['packet']
                    operation = next(e for e in packet['evidence'] if e['kind'] == 'operation'
                                     and e['expression'].get('kind') == 'assignment')
                    number = operation['expression']['operands'][1]
                    self.assertEqual(number, {'kind': 'literal', 'literal_kind': 'integer', 'value': expected})

    def test_equal_start_call_relations_are_stable_across_process_hash_seeds(self):
        source = 'contract V { address auction; function f() public payable { auction.bid.value(msg.value - 1)(1); } }'
        expression = 'auction.bid.value(msg.value - 1)(1)'
        start = source.index(expression)
        ast = {'ast': {'nodeType': 'FunctionCall', 'id': 1, 'src': f'{start}:{len(expression)}:0',
                       'expression': {'nodeType': 'Identifier', 'id': 2, 'name': 'auction',
                                      'src': f'{start}:7:0',
                                      'typeDescriptions': {'typeString': 'function (uint) external'}}}}
        value = record(source, [('SWC-101', 'msg.value - 1')], compiler_ast=ast)
        script = ('import json,sys; from contract_evidence.evidence.model.evidence_packet import prepare_evidence; '
                  'r=json.load(sys.stdin); print(json.dumps(prepare_evidence(r,{"SWC-101":"Arithmetic"})["packet"],sort_keys=True))')
        outputs = []
        for seed in (1, 2, 3, 4):
            child = subprocess.run([sys.executable, '-c', script], input=json.dumps(value),
                                   capture_output=True, text=True, check=True,
                                   env=dict(os.environ, PYTHONHASHSEED=str(seed)))
            outputs.append(child.stdout)
        self.assertEqual(len(set(outputs)), 1)

    def test_legacy_identifiers_without_references_use_verified_state_occurrences(self):
        source = '''contract V { uint total;
 function pay(address to) public { require(total > 0); to.call(""); total = 1; }
 function set() public { total = 2; }
}'''
        nodes = []
        for number, expression in enumerate(('total > 0', 'total = 1', 'total = 2')):
            start = source.index(expression)
            operator = '>' if number == 0 else '='
            nodes.append({'id': 10 + number * 3, 'name': 'BinaryOperation' if number == 0 else 'Assignment',
                          'src': f'{start}:{len(expression)}:0', 'attributes': {'operator': operator},
                          'children': [{'id': 11 + number * 3, 'name': 'Identifier', 'src': f'{start}:5:0',
                                        'attributes': {'value': 'total', 'type': 'uint256'}},
                                       {'id': 12 + number * 3, 'name': 'Literal', 'src': f'{start + 8}:1:0',
                                        'attributes': {'token': 'number', 'value': str(number)}}]})
        ast = {'ast': {'id': 99, 'name': 'SourceUnit', 'src': f'0:{len(source)}:0', 'children': nodes}}
        packet = self.prepare(record(source, [('SWC-107', 'to.call("")')], compiler_ast=ast))['packet']
        state = next(e for e in packet['evidence'] if e['kind'] == 'state_relation')['state_id']
        expressions = [e['expression'] for e in packet['evidence'] if e['kind'] == 'operation'
                       and e['operation'] == 'state_write']
        self.assertEqual(len(expressions), 2)
        self.assertTrue(all(e['operands'][0]['id'] == state for e in expressions))
        guard = next(e for e in packet['evidence'] if e['kind'] == 'guard')
        self.assertEqual(guard['condition']['operands'][0]['id'], state)

    def test_existing_return_variable_uses_same_compiler_symbol_as_assignment_and_guard(self):
        source = 'contract V { function pay(address to) public { bool ok; ok = to.call(""); require(ok); } }'
        assign = source.index('ok =')
        call = source.index('to.call')
        require = source.index('require(ok)')
        declaration = source.index('bool ok')
        for referenced in (False, True):
            with self.subTest(referenced=referenced):
                attrs = {'value': 'ok', 'type': 'bool'}
                if referenced:
                    attrs['referencedDeclaration'] = 10
                ast = {'ast': {'name': 'SourceUnit', 'id': 99, 'src': f'0:{len(source)}:0', 'children': [
                    {'name': 'VariableDeclaration', 'id': 10, 'src': f'{declaration}:7:0',
                     'attributes': {'name': 'ok', 'type': 'bool', 'stateVariable': False}},
                    {'name': 'Assignment', 'id': 20, 'src': f'{assign}:16:0', 'attributes': {'operator': '='},
                     'children': [{'name': 'Identifier', 'id': 21, 'src': f'{assign}:2:0', 'attributes': attrs},
                                  {'name': 'FunctionCall', 'id': 22, 'src': f'{call}:11:0', 'children': []}]},
                    {'name': 'FunctionCall', 'id': 30, 'src': f'{require}:11:0', 'children': [
                        {'name': 'Identifier', 'id': 31, 'src': f'{require}:7:0', 'attributes': {'value': 'require'}},
                        {'name': 'Identifier', 'id': 32, 'src': f'{require + 8}:2:0', 'attributes': attrs}]}]}}
                packet = self.prepare(record(source, [('SWC-104', 'to.call("")')], compiler_ast=ast))['packet']
                operation = next(e for e in packet['evidence'] if e['kind'] == 'operation'
                                 and e['operation'] == 'external_call')
                guard = next(e for e in packet['evidence'] if e['kind'] == 'guard')
                self.assertEqual(operation['result_binding']['symbol_ids'], [guard['condition']['id']])

    def test_lexical_shadowed_return_variable_is_not_the_outer_guard_symbol(self):
        source = '''contract V { function pay(address to) public {
 bool ok; { bool ok; ok = to.call(""); } require(ok);
} }'''
        packet = self.prepare(record(source, [('SWC-104', 'to.call("")')]))['packet']
        operation = next(e for e in packet['evidence'] if e['kind'] == 'operation' and e['operation'] == 'external_call')
        guard = next(e for e in packet['evidence'] if e['kind'] == 'guard')
        self.assertNotEqual(operation['result_binding']['symbol_ids'], [guard['condition']['id']])

    def test_compiler_version_requires_success_and_matching_source_snapshot(self):
        source = 'contract V { function f(uint a) public { a -= 1; } }'
        digest = hashlib.sha256(source.encode()).hexdigest()
        provenance = {'compiler': {'version': '0.4.24', 'path': 'PRIVATE_COMPILER_PATH_CANARY'},
                      'execution': {'returncode': 0, 'external_timeout': False},
                      'snapshot_id': digest, 'input_source': {'sha256': digest}}
        value = record(source, [('SWC-101', 'a -= 1')], compiler_ast={'provenance': provenance})
        packet = self.prepare(value)['packet']
        self.assertEqual(packet.get('compiler'), {'status': 'known', 'version': [0, 4, 24]})
        self.assertNotIn('PRIVATE_', json.dumps(packet))
        value['compiler_ast']['provenance']['snapshot_id'] = 'mismatched'
        self.assertEqual(self.prepare(value)['packet'].get('compiler'), {'status': 'unknown', 'version': None})

    def test_symbol_integer_width_and_unary_prefix_are_preserved(self):
        source = 'contract V { function f(uint8 n, address to) public { ++n; to.call(""); } }'
        start = source.index('++n')
        ast = {'ast': {'id': 10, 'nodeType': 'UnaryOperation', 'operator': '++', 'prefix': True,
                       'src': f'{start}:3:0', 'typeDescriptions': {'typeString': 'uint8'},
                       'subExpression': {'id': 11, 'nodeType': 'Identifier', 'name': 'n',
                                         'referencedDeclaration': 101, 'src': f'{start + 2}:1:0',
                                         'typeDescriptions': {'typeString': 'uint8'}}}}
        packet = self.prepare(record(source, [('SWC-107', 'to.call("")')], compiler_ast=ast))['packet']
        expression = next(e['expression'] for e in packet['evidence'] if e['kind'] == 'operation'
                          and e['expression'].get('kind') == 'unary')
        self.assertEqual(expression.get('postfix'), False)
        self.assertIn('symbol_types', packet)
        types = {item['id']: item for item in packet['symbol_types']}
        self.assertEqual(types[expression['operand']['id']]['type_family'], 'unsigned_integer')
        self.assertEqual(types[expression['operand']['id']]['bits'], 8)

    def test_repeated_typed_identifiers_resolve_to_one_shared_type_without_semantic_loss(self):
        source = 'contract V { function f(uint8 n) public { n = n + n; } }'
        start = source.index('n + n')
        ast = {'ast': {'id': 10, 'nodeType': 'BinaryOperation', 'operator': '+', 'src': f'{start}:5:0',
                       'typeDescriptions': {'typeString': 'uint8'},
                       'leftExpression': {'id': 11, 'nodeType': 'Identifier', 'name': 'n', 'referencedDeclaration': 101,
                                          'src': f'{start}:1:0', 'typeDescriptions': {'typeString': 'uint8'}},
                       'rightExpression': {'id': 12, 'nodeType': 'Identifier', 'name': 'n', 'referencedDeclaration': 101,
                                           'src': f'{start + 4}:1:0', 'typeDescriptions': {'typeString': 'uint8'}}}}
        packet = self.prepare(record(source, [('SWC-101', 'n + n')], compiler_ast=ast))['packet']
        self.assertIn('symbol_types', packet)
        expression = next(e['expression'] for e in packet['evidence'] if e['kind'] == 'operation'
                          and e['operation'] == 'arithmetic')
        self.assertEqual(expression['operator'], '+')
        self.assertEqual(expression['bits'], 8)
        left, right = expression['operands']
        self.assertEqual(left['id'], right['id'])
        self.assertNotIn('bits', left)
        self.assertNotIn('bits', right)
        rows = [item for item in packet['symbol_types'] if item['id'] == left['id']]
        self.assertEqual(rows, [{'id': left['id'], 'type_family': 'unsigned_integer', 'bits': 8,
                                'type_basis': 'compiler_ast'}])


if __name__ == '__main__':
    unittest.main()
