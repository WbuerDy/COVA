"""Complete private-helper failure continuations, checked against source ASTs."""
from tests.support.paths import PROJECT_ROOT
import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest
from tests.support.smartbugs_fixtures import frozen_verifier_input

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.source.source_index import _ast_walk, _attrs, _node_kind
from scripts.analysis.prepare_compiler_ast import prepare_record
from tests.evidence.model.test_evidence_packet import record


ROOT = PROJECT_ROOT
SOURCE = '''pragma solidity 0.4.26;
contract C {
 uint credit;
 event Paid(address to, uint amount);
 event Failed(address to, uint amount);
 modifier checked() { require(credit > 0); _; }
 function withdraw(uint amount) external checked {
  require(credit >= amount);
  if (helper(msg.sender, amount)) { credit -= amount; }
 }
 function helper(address to, uint amount) private returns(bool) {
  bool ok = to.send(amount);
  if (ok) { emit Paid(to, amount); } else { emit Failed(to, amount); }
  return ok;
 }
}
'''


def indexed(source=SOURCE):
    binary = ROOT / '.local-runtime/solcx/solc-v0.4.26'
    if not binary.is_file():
        raise unittest.SkipTest('Local solc 0.4.26 required')
    with tempfile.TemporaryDirectory() as tmp:
        item = prepare_record(record(source), binary.parent, Path(tmp) / 'ast', compiler=binary)
    if item['compiler_ast']['status'] != 'ok':
        raise AssertionError(item['compiler_ast'])
    return next(iter(align_candidates(item)['files'].values()))['index']


def raw_nodes(index):
    wrapper = index['compiler_ast']
    return [n for n, _ in _ast_walk(wrapper.get('ast', wrapper.get('AST')))]


class CompilerFailurePathsTests(unittest.TestCase):
    def analyze(self, index):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.compiler.compiler_failure_paths'),
                             'Bounded private-helper proof producer is absent')
        from contract_evidence.compiler.compiler_failure_paths import analyze_private_failure_paths
        before = copy.deepcopy(index)
        result = analyze_private_failure_paths(index['source'], index)
        self.assertEqual(index, before)
        return result

    def test_real_c059_has_three_exact_callers_and_all_modifier_continuations(self):
        item = frozen_verifier_input('c059')
        trace = self.analyze(next(iter(align_candidates(item)['files'].values()))['index'])
        self.assertEqual(len(trace), 1)
        proof = trace[0]
        self.assertEqual((proof['operation_ast_id'], proof['helper_ast_id'], proof['result_ast_id'],
                          proof['return_ast_id']), (979, 998, 975, 996))
        self.assertEqual(proof['event_ast_ids'], [985, 991])
        self.assertEqual(proof['caller_reference_count'], 3)
        self.assertEqual([c['call_ast_id'] for c in proof['callers']], [652, 741, 788])
        self.assertEqual([c['success_effect_ast_ids'] for c in proof['callers']], [[658], [744], [791]])
        self.assertEqual([[m['definition_ast_id'] for m in c['modifiers']] for c in proof['callers']],
                         [[], [183, 213], [195, 213]])

    def test_checked_private_helper_is_supported_with_positional_or_named_arguments(self):
        for source in (SOURCE, SOURCE.replace('helper(msg.sender, amount)',
                                             'helper({amount: amount, to: msg.sender})')):
            with self.subTest(named='helper({' in source):
                trace = self.analyze(indexed(source))
                self.assertEqual(len(trace), 1)
                self.assertEqual(trace[0]['caller_reference_count'], 1)

    def test_failure_effect_return_and_caller_counterexamples_do_not_certify(self):
        changes = {
            'fourth_ignores_return': (' function helper', ' function unsafe() external { helper(msg.sender, 1); }\n function helper'),
            'reversed_guard': ('if (helper(msg.sender, amount))', 'if (!helper(msg.sender, amount))'),
            'post_if_debit': ('credit -= amount; }', 'credit -= amount; } credit -= amount;'),
            'overwrite': ('  return ok;', '  ok = true; return ok;'),
            'return_negated': ('return ok;', 'return !ok;'),
            'failure_write': ('emit Failed(to, amount);', 'emit Failed(to, amount); credit = 0;'),
            'failure_call': ('emit Failed(to, amount);', 'emit Failed(to, amount); to.send(1);'),
            'event_argument_call': ('emit Failed(to, amount);', 'emit Failed(to, helper(to, amount) ? 1 : 0);'),
            'modifier_suffix': (' _; }', ' _; credit = 0; }'),
            'modifier_prefix_write': (' _; }', ' credit = 0; _; }'),
            'repeated_placeholder': (' _; }', ' _; _; }'),
            'conditional_placeholder': (' _; }', ' if (credit > 0) { _; } }'),
            'internal_helper': ('private returns(bool)', 'internal returns(bool)'),
            'escaping_function': (' function helper', ' function escape() external { function(address,uint) internal returns(bool) f = helper; }\n function helper'),
            'ordinary_function_event': ('event Failed(address to, uint amount);', 'function Failed(address to, uint amount) internal { credit = amount; }'),
        }
        for name, (old, new) in changes.items():
            with self.subTest(name=name):
                source = SOURCE.replace(old, new)
                if name == 'ordinary_function_event':
                    source = source.replace('emit Failed', 'Failed')
                self.assertEqual(self.analyze(indexed(source)), [])

    def test_partial_or_conflicting_ast_cannot_hide_a_caller_or_continuation(self):
        original = indexed()
        for mode in ('drop_caller', 'drop_guard', 'drop_modifier_invocation', 'drop_event_argument',
                     'duplicate_names', 'mixed_names', 'event_target_function', 'foreign_base', 'source_hash'):
            index = copy.deepcopy(original)
            nodes = raw_nodes(index)
            function = next(n for n in nodes if _node_kind(n) == 'FunctionDefinition' and _attrs(n).get('name') == 'withdraw')
            helper = next(n for n in nodes if _node_kind(n) == 'FunctionDefinition' and _attrs(n).get('name') == 'helper')
            contract = next(n for n in nodes if _node_kind(n) == 'ContractDefinition')
            call = next(n for n in nodes if _node_kind(n) == 'FunctionCall' and
                        _attrs(n.get('expression', (n.get('children') or [{}])[0])).get('referencedDeclaration') == helper['id'])
            with self.subTest(mode=mode):
                if mode == 'drop_caller':
                    contract.get('nodes', contract.get('children')).remove(function)
                elif mode == 'drop_guard':
                    body = function.get('body') or next(n for n in function.get('children', []) if _node_kind(n) == 'Block')
                    body.get('statements', body.get('children')).pop()
                elif mode == 'drop_modifier_invocation':
                    if 'nodeType' in function:
                        function['modifiers'] = []
                    else:
                        function['children'] = [n for n in function['children'] if _node_kind(n) != 'ModifierInvocation']
                elif mode == 'drop_event_argument':
                    event_call = next(n for n in nodes if _node_kind(n) == 'FunctionCall' and
                                     _attrs(n.get('expression', (n.get('children') or [{}])[0])).get('name',
                                      _attrs(n.get('expression', (n.get('children') or [{}])[0])).get('value')) == 'Failed')
                    event_call.get('arguments', event_call.get('children')).pop()
                elif mode in ('duplicate_names', 'mixed_names'):
                    _attrs(call)['names'] = ['to', 'to'] if mode == 'duplicate_names' else [None, 'amount']
                elif mode == 'event_target_function':
                    event = next(n for n in nodes if _node_kind(n) == 'EventDefinition' and _attrs(n).get('name') == 'Failed')
                    event['nodeType' if 'nodeType' in event else 'name'] = 'FunctionDefinition'
                elif mode == 'foreign_base':
                    _attrs(contract)['linearizedBaseContracts'].append(999999)
                else:
                    index['source_sha256'] = '0' * 64
                self.assertEqual(self.analyze(index), [])

    def test_omitted_call_inside_unrelated_body_is_found_by_source_reference_coverage(self):
        source = SOURCE.replace(' function helper',
            ' function unsafe() external { helper(msg.sender, 1); }\n function helper')
        index = indexed(source)
        unsafe = next(n for n in raw_nodes(index) if _node_kind(n) == 'FunctionDefinition'
                      and _attrs(n).get('name') == 'unsafe')
        body = unsafe.get('body') or next(n for n in unsafe['children'] if _node_kind(n) == 'Block')
        body['statements' if 'nodeType' in body else 'children'] = []
        self.assertEqual(self.analyze(index), [])

    def test_comment_and_string_occurrences_do_not_become_callers(self):
        source = SOURCE.replace('require(credit >= amount);',
                                'require(credit >= amount, "helper appears in a message"); // helper()')
        self.assertEqual(len(self.analyze(indexed(source))), 1)

    def test_missing_source_ast_or_provenance_is_not_a_complete_body(self):
        original = indexed()
        for mode in ('no_ast', 'no_provenance', 'different_source', 'invalid_root_span', 'duplicate_node_id'):
            index = copy.deepcopy(original)
            with self.subTest(mode=mode):
                if mode == 'no_ast':
                    index['compiler_ast'] = None
                elif mode == 'no_provenance':
                    index['compiler_ast'].pop('provenance')
                elif mode == 'different_source':
                    index['source'] += 'contract Other {}'
                elif mode == 'invalid_root_span':
                    wrapper = index['compiler_ast']
                    wrapper.get('ast', wrapper.get('AST'))['src'] = '0:1:0'
                else:
                    nodes = raw_nodes(index)
                    nodes[-1]['id'] = nodes[0]['id']
                self.assertEqual(self.analyze(index), [])

    def test_compiler_bound_custom_operator_is_not_assumed_pure(self):
        index = indexed()
        comparison = next(n for n in raw_nodes(index) if _node_kind(n) == 'BinaryOperation')
        # Modern compiler ASTs can bind overloaded operators to functions.
        # A symbolic arithmetic shape must not silently discard that effect.
        _attrs(comparison)['function'] = 999999
        self.assertEqual(self.analyze(index), [])

    def test_caller_return_cannot_hide_an_outer_debit_or_function_escape(self):
        public = SOURCE.replace('external checked', 'public checked')
        variants = {
            'internal_outer': public.replace(' function helper',
                ' function outer() public { withdraw(1); credit -= 1; }\n function helper'),
            'external_outer': SOURCE.replace(' function helper',
                ' function outer() public { this.withdraw(1); credit -= 1; }\n function helper'),
            'caller_escape': public.replace(' function helper',
                ' function escape() public { function(uint) internal f = withdraw; }\n function helper'),
        }
        for name, source in variants.items():
            with self.subTest(name=name):
                self.assertEqual(self.analyze(indexed(source)), [])
        # An ordinary externally invoked public entry is still supported.
        self.assertEqual(len(self.analyze(indexed(public))), 1)

    def test_missing_outer_call_ast_cannot_make_a_public_caller_closed(self):
        source = SOURCE.replace('external checked', 'public checked').replace(' function helper',
            ' function outer() public { withdraw(1); credit -= 1; }\n function helper')
        index = indexed(source)
        outer = next(n for n in raw_nodes(index) if _node_kind(n) == 'FunctionDefinition'
                     and _attrs(n).get('name') == 'outer')
        body = outer.get('body') or next(n for n in outer['children'] if _node_kind(n) == 'Block')
        body['statements' if 'nodeType' in body else 'children'] = []
        self.assertEqual(self.analyze(index), [])

    def test_encoded_dispatch_and_selector_collision_cannot_hide_outer_continuations(self):
        encoded = SOURCE.replace(' function helper',
            ' function outer(uint amount) public { require(address(this).call(bytes4(keccak256("withdraw(uint256)")), amount)); credit -= amount; }\n function helper')
        collision = SOURCE.replace('withdraw', 'burn').replace(' function helper',
            ' function outer() public { I(address(this)).collate_propagate_storage(bytes16(0)); credit -= 1; }\n function helper')
        collision += 'contract I { function collate_propagate_storage(bytes16 value) public; }'
        for name, source in (('encoded', encoded), ('collision', collision)):
            for omitted in (False, True):
                with self.subTest(name=name, omitted=omitted):
                    index = indexed(source)
                    if omitted:
                        outer = next(n for n in raw_nodes(index) if _node_kind(n) == 'FunctionDefinition'
                                     and _attrs(n).get('name') == 'outer')
                        body = outer.get('body') or next(n for n in outer['children'] if _node_kind(n) == 'Block')
                        body['statements' if 'nodeType' in body else 'children'] = []
                    self.assertEqual(self.analyze(index), [])

    def test_other_selectors_are_distinct_but_opaque_dispatch_and_assembly_are_unknown(self):
        safe_native = SOURCE.replace(' function helper',
            ' function other() public { address(this).call(bytes4(keccak256("unrelated()"))); }\n function helper')
        safe_typed = SOURCE.replace(' function helper',
            ' function other() public { I(address(this)).transfer(msg.sender, 1); }\n function helper')
        safe_typed += 'contract I { function transfer(address to,uint amount) public; }'
        for source in (safe_native, safe_typed):
            self.assertEqual(len(self.analyze(indexed(source))), 1)
        for extra in (
            'function other(bytes payload) public { address(this).call(payload); }',
            'function other(bytes payload) public { address(this).delegatecall(payload); }',
            'function other(bytes payload) public { address(this).callcode(payload); }',
            'function other() public { assembly { pop(0) } }',
            'function keccak256(string) internal returns(bytes32) { return bytes32(bytes4(0x2e1a7d4d)); } function other() public { address(this).call(bytes4(keccak256("unrelated()"))); }',
        ):
            with self.subTest(extra=extra):
                self.assertEqual(self.analyze(indexed(SOURCE.replace(' function helper', extra + '\n function helper'))), [])

    def test_closed_entry_allows_one_own_call_but_not_repeated_dispatch_or_assembly(self):
        from contract_evidence.compiler.compiler_failure_paths import analyze_closed_entries
        source = 'pragma solidity 0.4.26; contract C { function f(address a,bytes payload) public { a.call(payload); } }'
        index = indexed(source)
        entry = next(n['id'] for n in raw_nodes(index) if _node_kind(n) == 'FunctionDefinition')
        self.assertEqual(analyze_closed_entries(source, index), [entry])
        for extra in ('a.call(payload);', 'require(address(this).call(payload));', 'assembly { pop(0) }'):
            changed = source.replace('a.call(payload);', 'a.call(payload);' + extra)
            self.assertEqual(analyze_closed_entries(changed, indexed(changed)), [])

    def test_exact_keccak_selectors_include_real_collision(self):
        import contract_evidence.compiler.compiler_failure_paths as paths
        self.assertIsNotNone(getattr(paths, '_abi_selector', None))
        self.assertEqual(paths._abi_selector('transfer(address,uint256)'), bytes.fromhex('a9059cbb'))
        self.assertEqual(paths._abi_selector('burn(uint256)'), bytes.fromhex('42966c68'))
        self.assertEqual(paths._abi_selector('collate_propagate_storage(bytes16)'), bytes.fromhex('42966c68'))

    def test_external_function_parameter_dispatch_is_not_a_closed_entry(self):
        source = SOURCE.replace(' function helper',
            ' function outer(function(uint) external cb,uint amount) public { cb(amount); credit -= amount; }\n function helper')
        for omitted in (False, True):
            with self.subTest(omitted=omitted):
                index = indexed(source)
                if omitted:
                    def drop_types(value):
                        if isinstance(value, dict):
                            for key in list(value):
                                if isinstance(value[key], dict) and _node_kind(value[key]) == 'FunctionTypeName':
                                    value.pop(key)
                                else:
                                    drop_types(value[key])
                        elif isinstance(value, list):
                            value[:] = [child for child in value if not isinstance(child, dict) or _node_kind(child) != 'FunctionTypeName']
                            for child in value:
                                drop_types(child)
                    drop_types(index['compiler_ast'])
                self.assertEqual(self.analyze(index), [])

    def test_unnamed_empty_parameter_fallback_is_not_a_function_value(self):
        source = SOURCE.replace(' function helper', ' function() external payable {}\n function helper')
        self.assertEqual(len(self.analyze(indexed(source))), 1)


if __name__ == '__main__':
    unittest.main()
