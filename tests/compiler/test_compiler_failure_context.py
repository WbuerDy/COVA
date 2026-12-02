"""Source-bound inherited entry prefixes include every terminal upper caller."""
import copy
import importlib.util
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.source.source_index import _attrs, _node_kind
from tests.compiler.test_compiler_failure_paths import indexed, raw_nodes
from tests.support.smartbugs_fixtures import frozen_verifier_input


SOURCE = '''pragma solidity 0.4.26;
contract Owner {
 address owner;
 modifier owned { if (msg.sender == owner) _; }
}
contract Token is Owner {
 function withdraw(address token, uint amount, address to) public owned {
  token.call(bytes4(sha3("transfer(address,uint256)")), to, amount);
 }
}
contract Bank is Token {
 mapping(address => uint) credit;
 function pay(address to, address token, uint amount) public owned {
  if (credit[to] > 0) { credit[to] = 0; withdraw(token, amount, to); }
 }
 function other(address recipient) public { recipient.call.value(1)(); }
}
'''


class CompilerFailureContextTests(unittest.TestCase):
    def analyze(self, index):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.compiler.compiler_failure_context'),
                             'Inherited continuation compiler certificate is absent')
        from contract_evidence.compiler.compiler_failure_context import analyze_failure_contexts
        before = copy.deepcopy(index)
        result = analyze_failure_contexts(index['source'], index)
        self.assertEqual(before, index)
        return result

    def target(self, source=SOURCE):
        index = indexed(source)
        target = next(n['id'] for n in raw_nodes(index) if _node_kind(n) == 'FunctionDefinition'
                      and _attrs(n).get('name') == 'withdraw')
        return [row for row in self.analyze(index) if row['function_ast_id'] == target]

    def test_actual_c022_has_exact_upper_caller_and_both_inherited_modifiers(self):
        raw = frozen_verifier_input('c022')
        index = next(iter(align_candidates(raw)['files'].values()))['index']
        proof = next(row for row in self.analyze(index) if row['operation_ast_id'] == 70)
        self.assertEqual(proof['function_ast_id'], 73)
        self.assertEqual(proof['context_shape'], 'single_base_terminal_callers')
        self.assertEqual(proof['argument_operation_ast_ids'], [67, 66])
        self.assertEqual(proof['precondition_ast_ids'], [])
        self.assertEqual(proof['caller_reference_count'], 1)
        self.assertEqual(proof['callers'], [dict(reference_ast_id=142, call_ast_id=146,
            function_ast_id=151, target_function_ast_id=73, precondition_ast_ids=[149],
            prefix_effect_ast_ids=[140])])
        self.assertEqual(proof['modifiers'], [dict(function_ast_id=function,
            invocation_ast_id=invocation, definition_ast_id=42, placeholder_ast_id=39,
            precondition_ast_ids=[40]) for function, invocation in [(73, 58), (151, 129)]])
        self.assertEqual({r['function_ast_id']: r['operation_ast_ids'] for r in proof['scope_functions']},
                         {73: [70, 67, 66], 151: [140, 146], 42: []})

    def test_source_bound_inherited_context_supports_multiple_terminal_callers(self):
        for source in (SOURCE, SOURCE.replace(' function other',
            ' function payAgain(address a) public { pay(a,a,1); }\n function other')):
            with self.subTest(transitive='payAgain' in source):
                trace = self.target(source)
                self.assertEqual(len(trace), 1)
                self.assertEqual(trace[0]['caller_reference_count'], 2 if 'payAgain' in source else 1)

    def test_real_suffixes_repetition_cycles_and_effectful_predicates_retain_unknown_context(self):
        variants = {
            'target_suffix': ('to, amount);', 'to, amount); require(amount == 0);'),
            'caller_suffix': ('withdraw(token, amount, to);', 'withdraw(token, amount, to); require(amount == 0);'),
            'repeat_call': ('withdraw(token, amount, to);', 'withdraw(token, amount, to); withdraw(token, amount, to);'),
            'loop': ('if (credit[to] > 0)', 'while (credit[to] > 0)'),
            'modifier_suffix': ('owner) _;', 'owner) _; require(false);'),
            'repeat_placeholder': ('owner) _;', 'owner) { _; _; }'),
            'effectful_predicate': ('credit[to] > 0', 'to.send(1)'),
            'outer_suffix': (' function other', ' function outer(address a) public { pay(a,a,1); require(false); }\n function other'),
            'cycle': ('withdraw(token, amount, to);', 'pay(to, token, amount); withdraw(token, amount, to);'),
            'function_escape': (' function other', ' function escape() public { function(address,uint,address) internal f = withdraw; }\n function other'),
            'external_self_call': ('withdraw(token, amount, to);', 'this.withdraw(token, amount, to);'),
        }
        for label, (old, new) in variants.items():
            source = SOURCE.replace(old, new)
            with self.subTest(label=label):
                self.assertEqual(self.target(source), [])

    def test_selector_collision_opaque_dispatch_and_assembly_retain_unknown_context(self):
        for body in ('recipient.call(bytes4(sha3("withdraw(address,uint256,address)")),recipient,1,recipient);',
                     'recipient.call(bytes4(keccak256("pay(address,address,uint256)")),recipient,recipient,1);',
                     'recipient.call(msg.data);', 'recipient.delegatecall();',
                     'assembly { pop(0) }'):
            with self.subTest(body=body):
                self.assertEqual(self.target(SOURCE.replace('recipient.call.value(1)();', body)), [])

    def test_reported_call_cannot_reenter_its_own_function_or_upper_caller(self):
        original = 'token.call(bytes4(sha3("transfer(address,uint256)")), to, amount);'
        variants = {
            'opaque_calldata': 'token.call(amount);',
            'same_function': 'token.call(bytes4(sha3("withdraw(address,uint256,address)")), token, amount, to);',
            'upper_caller': 'token.call(bytes4(sha3("pay(address,address,uint256)")), to, token, amount);',
        }
        for mode, replacement in variants.items():
            with self.subTest(mode=mode):
                self.assertEqual(self.target(SOURCE.replace(original, replacement)), [])
        for replacement in ('token.call();', 'token.call("");', 'token.send(amount);'):
            with self.subTest(safe_empty_dispatch=replacement):
                self.assertEqual(len(self.target(SOURCE.replace(original, replacement))), 1)
            fallback = SOURCE.replace(original, replacement).replace(' function other',
                ' function() external payable { pay(msg.sender, msg.sender, 1); }\n function other')
            with self.subTest(reentering_fallback=replacement):
                self.assertEqual(self.target(fallback), [])

    def test_distinct_encoded_dispatch_is_allowed_but_real_keccak_collision_is_not(self):
        source = '''pragma solidity 0.4.26;
contract Token { function burn(uint amount) public { msg.sender.call(); } }
contract Bank is Token {
 function pay(uint amount) public { burn(amount); }
 function other(address recipient) public {
  recipient.call(bytes4(sha3("unrelated(uint256)")), 0);
 }
}'''
        trace = self.analyze(indexed(source))
        self.assertEqual(len(trace), 1)
        collision = source.replace('unrelated(uint256)', 'collate_propagate_storage(bytes16)')
        self.assertEqual(self.analyze(indexed(collision)), [])

    def test_direct_guard_prefix_and_builtin_arguments_have_complete_inventories(self):
        source = SOURCE.replace('token.call(bytes4', 'require(amount > 0); token.call(bytes4')
        trace = self.target(source)
        self.assertEqual(len(trace), 1)
        self.assertEqual(len(trace[0]['precondition_ast_ids']), 1)
        target = next(row for row in trace[0]['scope_functions']
                      if row['function_ast_id'] == trace[0]['function_ast_id'])
        self.assertEqual(len(target['operation_ast_ids']), 4)

    def test_dropped_dispatch_function_type_and_operation_inventory_are_not_certified(self):
        original = indexed(SOURCE)
        target = next(n for n in raw_nodes(original) if _node_kind(n) == 'FunctionDefinition'
                      and _attrs(n).get('name') == 'withdraw')
        declaration = next(d['id'] for d in original['declarations'] if d.get('ast_id') == target['id'])
        index = copy.deepcopy(original)
        index['anchors'] = [a for a in index['anchors'] if a.get('declaration_id') != declaration]
        self.assertEqual(self.analyze(index), [])
        source = SOURCE.replace(' function other',
            ' function callback(function(address,uint,address) external cb) public { cb(owner,1,owner); }\n function other')
        for omitted in (False, True):
            index = indexed(source)
            if omitted:
                def drop(value):
                    if isinstance(value, dict):
                        for key in list(value):
                            if isinstance(value[key], dict) and _node_kind(value[key]) == 'FunctionTypeName':
                                del value[key]
                            else:
                                drop(value[key])
                    elif isinstance(value, list):
                        value[:] = [v for v in value if not isinstance(v, dict) or _node_kind(v) != 'FunctionTypeName']
                        for child in value:
                            drop(child)
                drop(index['compiler_ast'])
            with self.subTest(omitted=omitted):
                self.assertEqual(self.analyze(index), [])

    def test_corrupt_native_member_type_cannot_hide_opaque_dispatch(self):
        source = SOURCE.replace('recipient.call.value(1)();', 'recipient.call(msg.data);')
        index = indexed(source)
        for node in raw_nodes(index):
            attrs = _attrs(node)
            if (_node_kind(node) == 'MemberAccess'
                    and attrs.get('memberName', attrs.get('member_name')) == 'call'):
                span = next(r for r in index['ast_nodes'] if r['id'] == node['id'])
                if source[span['start']:span['end']] == 'recipient.call':
                    if 'nodeType' in node:
                        node['typeDescriptions']['typeString'] = 'uint256'
                    else:
                        attrs['type'] = 'uint256'
        self.assertEqual(self.analyze(index), [])

    def test_unknown_base_overrides_and_conflicting_ast_do_not_certify(self):
        original = indexed(SOURCE)
        for mode in ('linearization', 'missing_base', 'drop_caller_body', 'drop_modifier_body',
                     'drop_modifier_invocation', 'bad_call_reference', 'drop_argument', 'hash', 'provenance'):
            index = copy.deepcopy(original)
            nodes = raw_nodes(index)
            target = next(n for n in nodes if _node_kind(n) == 'FunctionDefinition' and _attrs(n).get('name') == 'withdraw')
            caller = next(n for n in nodes if _node_kind(n) == 'FunctionDefinition' and _attrs(n).get('name') == 'pay')
            modifier = next(n for n in nodes if _node_kind(n) == 'ModifierDefinition')
            contract = next(n for n in nodes if _node_kind(n) == 'ContractDefinition' and _attrs(n).get('name') == 'Token')
            call = next(n for n in nodes if _node_kind(n) == 'FunctionCall' and
                        _attrs(n.get('expression', (n.get('children') or [{}])[0])).get('referencedDeclaration') == target['id'])
            if mode == 'linearization':
                _attrs(contract)['linearizedBaseContracts'] = [contract['id']]
            elif mode == 'missing_base':
                contract.get('nodes', contract.get('children'))[:] = [n for n in contract.get('nodes', contract.get('children')) if _node_kind(n) != 'InheritanceSpecifier']
                if 'baseContracts' in contract:
                    contract['baseContracts'] = []
            elif mode in ('drop_caller_body', 'drop_modifier_body'):
                function = caller if mode == 'drop_caller_body' else modifier
                body = function.get('body') or next(n for n in function.get('children', []) if _node_kind(n) == 'Block')
                body['statements' if 'nodeType' in body else 'children'] = []
            elif mode == 'drop_modifier_invocation':
                if 'nodeType' in caller:
                    caller['modifiers'] = []
                else:
                    caller['children'] = [n for n in caller['children'] if _node_kind(n) != 'ModifierInvocation']
            elif mode == 'bad_call_reference':
                _attrs(call.get('expression', call.get('children', [None])[0]))['referencedDeclaration'] = 999999
            elif mode == 'drop_argument':
                call.get('arguments', call.get('children')).pop()
            elif mode == 'hash':
                index['source_sha256'] = '0' * 64
            else:
                index['compiler_ast'].pop('provenance')
            with self.subTest(mode=mode):
                self.assertEqual(self.analyze(index), [])
        override = SOURCE.replace(' mapping(address',
            ' function withdraw(address token,uint amount,address to) public owned { token.call(); }\n mapping(address')
        self.assertEqual(self.target(override), [])


if __name__ == '__main__':
    unittest.main()
