"""Source-grounded shared-context behavior, using actual local Solidity snippets."""
import copy
import hashlib
import unittest

from contract_evidence.source.program import build_program_index


def aligned_sources(source, candidates, dependencies=None, filename='Vault.sol'):
    files = {}
    for path, text in {filename: source, **(dependencies or {})}.items():
        snapshot = hashlib.sha256(text.encode()).hexdigest()
        index = build_program_index(text, snapshot)
        files[path] = dict(source=text, snapshot_id=snapshot, index=index, integrated={})
    result = []
    for candidate_id, path, function in candidates:
        index = files[path]['index']
        declarations = {d['id']: d for d in index['declarations']}
        anchors = [a for a in index['anchors']
                   if any(d['name'] == function and d['start'] <= a['start'] and a['end'] <= d['end']
                          for d in declarations.values())
                   and a['kind'] == 'external_call']
        result.append(dict(id=candidate_id, file=path, category='SWC-107',
                           anchor_ids=[a['id'] for a in anchors], record_ids=[candidate_id + '-report'],
                           alignment='aligned' if len(anchors) == 1 else 'ambiguous',
                           trigger=None, state_variables=[]))
    return dict(files=files, candidates=result, risk_evidence=[], tool_runs=[],
                tool_matrix={}, diagnostics=[])


class ContextTests(unittest.TestCase):
    def build(self, aligned):
        from contract_evidence.source.context import build_shared_context
        return build_shared_context(aligned)

    def select(self, context, ids, extras=()):
        from contract_evidence.source.context import select_context
        return select_context(context, ids, extras)

    def test_complete_nested_modifiers_preserve_wrapper_order_and_postlude(self):
        source = '''contract Vault {
 address owner;
 bool locked;
 modifier outer() { require(msg.sender == owner); _; require(!locked); }
 modifier inner() { require(!locked); locked = true; _; locked = false; }
 function pay(address to) public outer inner {
  require(to != address(0));
  to.call("");
  locked = false;
 }
}'''
        aligned = aligned_sources(source, [('c', 'Vault.sol', 'pay')])
        context = self.build(aligned)
        selected = self.select(context, ['c'])
        declarations = {c.get('name'): c for c in selected['code'] if c['kind'] == 'declaration'}
        self.assertEqual(set(declarations), {'pay', 'outer', 'inner'})
        self.assertTrue(declarations['pay']['text'].endswith('locked = false;\n }'))
        applications = sorted((g for g in selected['guards'] if g['kind'] == 'modifier_application'),
                              key=lambda g: g['application_order'])
        self.assertEqual([g['name'] for g in applications], ['outer', 'inner'])
        for application in applications:
            alternative = application['alternatives'][0]
            self.assertEqual([s['phase'] for s in alternative['segments']],
                             ['before_placeholder', 'after_placeholder'])
            self.assertEqual(len(alternative['placeholder_offsets']), 1)
            self.assertEqual(application['applicability'], 'not_proven')
        after_ref = applications[0]['alternatives'][0]['segments'][-1]['source_ref']
        self.assertIn('require(!locked)', source[after_ref['start']:after_ref['end']])
        self.assertEqual(applications[0]['continuation_guard_id'], applications[1]['id'])
        self.assertEqual(applications[1]['continuation_code_id'], declarations['pay']['id'])

    def test_conditional_check_retains_scope_without_becoming_a_safety_fact(self):
        source = '''contract Vault {
 function pay(address to, bool choice) public {
  if (choice) { require(to != address(0)); }
  to.call("");
 }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        guard = next(g for g in selected['guards'] if g['kind'] == 'require')
        self.assertEqual(guard['applicability'], 'not_proven')
        self.assertTrue(guard['scope']['block_path'])
        relation = next(r for r in guard['candidate_relations'] if r['candidate_id'] == 'c')
        self.assertEqual(relation['source_order'], 'before')
        self.assertEqual(relation['scope_relation'], 'different_branch_or_scope')
        self.assertNotIn('safe', guard)

    def test_multifile_duplicate_bases_preserve_both_modifier_sources_and_gap(self):
        source = '''import "./A.sol";
import "./B.sol";
contract Vault is Base {
 function pay(address to) public protected { to.call(""); }
}
contract Unrelated { modifier protected() { _; } }'''
        dependencies = {
            'A.sol': 'contract Base { modifier protected() { require(msg.sender != address(0)); _; } }',
            'B.sol': 'contract Base { modifier protected() { require(false); _; } }',
        }
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')], dependencies)), ['c'])
        application = next(g for g in selected['guards'] if g['kind'] == 'modifier_application')
        self.assertEqual(application['resolution'], 'ambiguous')
        code = {c['id']: c for c in selected['code']}
        self.assertEqual({code[a['code_id']]['file'] for a in application['alternatives']}, {'A.sol', 'B.sol'})
        self.assertFalse(any(c.get('contract') == 'Unrelated' for c in selected['code'] if c['kind'] == 'declaration'))
        self.assertIn('ambiguous_modifier', {m['kind'] for m in selected['missing']})

    def test_import_alias_resolves_only_its_declared_dependency(self):
        source = '''import {Base as Parent} from "./A.sol";
contract Vault is Parent { function pay(address to) public protected { to.call(""); } }'''
        dependencies = {
            'A.sol': 'contract Base { modifier protected() { require(msg.sender != address(0)); _; } }',
            'Unused.sol': 'contract Base { modifier protected() { require(false); _; } }',
        }
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')], dependencies)), ['c'])
        modifier_files = {c['file'] for c in selected['code'] if c.get('name') == 'protected'}
        self.assertEqual(modifier_files, {'A.sol'})
        self.assertFalse(any(m['kind'] == 'ambiguous_modifier' for m in selected['missing']))

    def test_library_assumption_is_not_an_observed_check_and_raw_body_can_expand(self):
        source = '''import "./Math.sol";
contract Vault { function pay(address to, uint amount) public {
 uint n = Math.double(amount); to.call(abi.encode(n));
} }'''
        library = '''library Math {
 /// @custom:precondition caller ensures amount does not overflow
 function double(uint amount) internal pure returns (uint) { return amount * 2; }
}'''
        context = self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')], {'Math.sol': library}))
        selected = self.select(context, ['c'])
        summary = next(s for s in selected['summaries'] if s['name'] == 'double')
        self.assertTrue(summary['preconditions'])
        self.assertEqual(summary['checks'], [])
        self.assertTrue(all(p['status'] == 'assumption_not_verified' for p in summary['preconditions']))
        self.assertTrue(summary['conditional_effects'])
        self.assertTrue(summary['unknowns'])
        self.assertFalse(any(c.get('name') == 'double' for c in selected['code']))
        gap = next(m for m in selected['missing'] if m['kind'] == 'library_implementation')
        expanded = self.select(context, ['c'], gap['resolvable_code_ids'])
        full = next(c for c in expanded['code'] if c.get('name') == 'double')
        self.assertIn('return amount * 2;', full['text'])
        self.assertEqual(full['file'], 'Math.sol')
        self.assertEqual(full['snapshot_id'], hashlib.sha256(library.encode()).hexdigest())

    def test_library_executable_checks_stay_with_the_candidate(self):
        source = '''import "./Math.sol";
contract Vault { function pay(address to, uint amount) public {
 uint n = Math.checked(amount); to.call(abi.encode(n));
} }'''
        library = '''library Math {
 /// @custom:precondition caller ensures recipient authorization
 function checked(uint amount) internal pure returns (uint) {
  require(amount < 100); return amount * 2;
 }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')], {'Math.sol': library})), ['c'])
        summary = next(s for s in selected['summaries'] if s['name'] == 'checked')
        self.assertTrue(summary['checks'])
        self.assertTrue(summary['preconditions'])
        self.assertTrue(any(c.get('name') == 'checked' for c in selected['code']))
        check = summary['checks'][0]
        self.assertEqual(check['status'], 'observed_syntactic_check')
        self.assertEqual(check['source_refs'][0]['file'], 'Math.sol')

    def test_shared_state_retains_inherited_writer_but_not_unrelated_same_name(self):
        source = '''import "./Base.sol";
contract Vault is Base {
 function pay(address to) public { require(!locked); to.call(""); }
}
contract Other { bool locked; function reset() public { locked = false; } }'''
        base = '''contract Base {
 bool internal locked;
 function setLock(bool value) public { locked = value; }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')], {'Base.sol': base})), ['c'])
        names = {c.get('name') for c in selected['code'] if c['kind'] == 'declaration'}
        self.assertIn('setLock', names)
        self.assertNotIn('reset', names)
        relation = next(r for r in selected['state_relations'] if r['kind'] == 'state_dependency')
        self.assertEqual(relation['state']['file'], 'Base.sol')
        code = {c['id']: c for c in selected['code']}
        self.assertEqual({code[w['code_id']]['name'] for w in relation['writers']}, {'setLock'})
        self.assertIn('pay', {code[r['code_id']]['name'] for r in relation['readers']})
        self.assertEqual(relation['resolution'], 'conservative_lexical')

    def test_internal_risk_includes_caller_and_caller_modifier(self):
        source = '''contract Vault {
 modifier authorized() { require(msg.sender != address(0)); _; }
 function pay(address to) public authorized { _pay(to); }
 function _pay(address to) internal { to.call(""); }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', '_pay')])), ['c'])
        names = {c.get('name') for c in selected['code'] if c['kind'] == 'declaration'}
        self.assertEqual(names, {'pay', '_pay', 'authorized'})
        calls = [r for r in selected['state_relations'] if r['kind'] == 'call_dependency']
        self.assertTrue(any(r['target_code_ids'] for r in calls))

    def test_unresolved_import_modifier_and_unknown_helper_remain_missing(self):
        source = '''import "./Missing.sol";
contract Vault {
 function pay(address to) public unknownGuard { validate(); to.call(""); }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        kinds = {m['kind'] for m in selected['missing']}
        self.assertTrue({'unresolved_import', 'unresolved_modifier', 'unresolved_call'} <= kinds)
        self.assertTrue(all(m['candidate_id'] == 'c' for m in selected['missing']))
        self.assertTrue(all(not m.get('resolvable_code_ids') for m in selected['missing']))

    def test_low_level_address_call_is_an_unknown_boundary_not_missing_source(self):
        source = '''contract Vault {
 function pay(address to) public returns(bool) { to.call(""); return true; }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        self.assertFalse(selected['missing'])
        relation = next(r for r in selected['state_relations'] if r['kind'] == 'call_dependency')
        self.assertEqual(relation['resolution'], 'external_boundary')
        self.assertEqual(relation['external_boundary']['operation'], 'call')
        self.assertEqual(relation['external_boundary']['outcome'], 'unknown')
        self.assertEqual(relation['external_boundary']['failure_reporting'], 'success_flag')
        self.assertEqual(relation['assumptions'][0]['kind'], 'untrusted_callee')
        self.assertEqual(relation['assumptions'][0]['status'], 'conservative_analysis_assumption')
        self.assertEqual(relation['external_boundary']['callee_source_needed_for'],
                         ['callee_specific_checks', 'callee_specific_effects'])
        self.assertNotIn('verdict', relation)

    def test_external_boundary_preserves_actual_return_check_without_claiming_safety(self):
        source = '''contract Vault {
 function pay(address to) public { require(to.call("")); }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        self.assertFalse(selected['missing'])
        self.assertTrue(any(g['kind'] == 'require' and g['applicability'] == 'not_proven'
                            for g in selected['guards']))
        relation = next(r for r in selected['state_relations'] if r.get('external_boundary'))
        self.assertEqual(relation['external_boundary']['outcome'], 'unknown')

    def test_legacy_call_options_have_one_complete_boundary_and_keep_reentry_state_order(self):
        source = '''contract Vault {
 mapping(address => uint) balances;
 function pay(uint amount) public {
  if (msg.sender.call.gas(50000).value(amount)("")) { balances[msg.sender] -= amount; }
 }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        calls = [r for r in selected['state_relations'] if r['kind'] == 'call_dependency']
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]['resolution'], 'external_boundary')
        ref = calls[0]['source_refs'][0]
        self.assertEqual(source[ref['start']:ref['end']], 'msg.sender.call.gas(50000).value(amount)("")')
        self.assertEqual(calls[0]['external_boundary']['receiver_basis'], 'builtin_address')
        state = next(r for r in selected['state_relations'] if r['kind'] == 'state_dependency')
        self.assertTrue(state['writers'])
        code = next(c['text'] for c in selected['code'] if c.get('name') == 'pay')
        self.assertLess(code.index('msg.sender.call'), code.index('balances[msg.sender] -='))
        self.assertFalse(selected['missing'])

    def test_modern_call_options_inside_check_keep_the_call_and_argument_helper(self):
        source = '''contract Vault {
 function pay(address payable to) public { require(to.call{value: amount()}("")); }
 function amount() internal returns(uint) { require(msg.sender != address(0)); return 1; }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        calls = [r for r in selected['state_relations'] if r.get('external_boundary')]
        self.assertEqual(len(calls), 1)
        ref = calls[0]['source_refs'][0]
        self.assertEqual(source[ref['start']:ref['end']], 'to.call{value: amount()}("")')
        self.assertTrue(any(c.get('name') == 'amount' for c in selected['code']))
        self.assertEqual(sum(g['kind'] == 'require' for g in selected['guards']), 2)

    def test_user_defined_method_named_call_is_still_missing_dynamic_implementation(self):
        source = '''interface Receiver { function call() external; }
contract Vault {
 function pay(Receiver receiver, address to) public { receiver.call(); to.call(""); }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        calls = [r for r in selected['state_relations'] if r['kind'] == 'call_dependency']
        self.assertEqual(sum(r['resolution'] == 'external_boundary' for r in calls), 1)
        named = next(r for r in calls if r['name'] == 'receiver.call')
        self.assertEqual(named['resolution'], 'dynamic')
        gap = next(m for m in selected['missing'] if m['state_relation_id'] == named['id'])
        self.assertEqual(gap['kind'], 'dynamic_dispatch')
        self.assertEqual(gap['relevance'], 'callee_specific_behavior')

    def test_expired_inner_address_does_not_retype_contract_receiver(self):
        source = '''interface Receiver { function call(bytes calldata data) external returns(bool); }
contract Vault {
 function pay(Receiver to, address a) public {
  { address to = a; require(to != address(0)); }
  to.call("");
 }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        relation = next(r for r in selected['state_relations'] if r['name'] == 'to.call')
        self.assertEqual(relation['resolution'], 'dynamic')
        self.assertNotIn('external_boundary', relation)
        self.assertTrue(any(m.get('state_relation_id') == relation['id'] and m['kind'] == 'dynamic_dispatch'
                            for m in selected['missing']))

    def test_expired_inner_contract_receiver_does_not_hide_outer_address(self):
        source = '''interface Receiver { function call(bytes calldata data) external returns(bool); }
contract Vault {
 function pay(address to, Receiver other) public {
  { Receiver to = other; }
  to.call("");
 }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        relation = next(r for r in selected['state_relations'] if r['name'] == 'to.call')
        self.assertEqual(relation['resolution'], 'external_boundary')

    def test_nested_receiver_shadow_applies_only_inside_its_block(self):
        for outer_type, inner_type, expected in (
                ('Receiver', 'address', ('external_boundary', 'dynamic')),
                ('address', 'Receiver', ('dynamic', 'external_boundary'))):
            with self.subTest(outer_type=outer_type):
                source = '''interface Receiver { function call(bytes calldata data) external returns(bool); }
contract Vault {
 function pay(TYPE1 to, TYPE2 other) public {
  { TYPE2 to = other; to.call("inner"); }
  to.call("outer");
 }
}'''.replace('TYPE1', outer_type).replace('TYPE2', inner_type)
                selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
                calls = sorted((r for r in selected['state_relations'] if r.get('name') == 'to.call'),
                               key=lambda r: r['source_refs'][0]['start'])
                self.assertEqual(tuple(r['resolution'] for r in calls), expected)

    def test_for_initializer_receiver_does_not_escape_loop_scope(self):
        source = '''interface Receiver { function call(bytes calldata data) external returns(bool); }
contract Vault {
 function pay(Receiver to, address a) public {
  for (address to = a; to != address(0); ) { break; }
  to.call("");
 }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        relation = next(r for r in selected['state_relations'] if r.get('name') == 'to.call')
        self.assertEqual(relation['resolution'], 'dynamic')

    def test_function_type_parameter_name_does_not_bind_outer_receiver(self):
        source = '''interface Receiver { function call(bytes calldata data) external returns(bool); }
contract Vault {
 Receiver to;
 function pay(function(address to) external hook) public { to.call(""); }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        relation = next(r for r in selected['state_relations'] if r.get('name') == 'to.call')
        self.assertEqual(relation['resolution'], 'dynamic')

    def test_address_cast_is_a_boundary_but_unknown_receiver_type_is_not_assumed(self):
        source = '''contract Vault {
 function pay(address to) public { address(to).call(""); unknown.call(""); }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        calls = [r for r in selected['state_relations'] if r['kind'] == 'call_dependency']
        boundary = next(r for r in calls if r.get('external_boundary'))
        self.assertEqual(boundary['external_boundary']['receiver_basis'], 'explicit_address_cast')
        self.assertTrue(any(r['name'] == 'unknown.call' and r['resolution'] == 'dynamic' for r in calls))

    def test_send_transfer_and_delegatecall_keep_distinct_boundary_semantics(self):
        source = '''contract Vault {
 function pay(address payable to) public { to.send(1); to.transfer(1); to.delegatecall(""); }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        boundaries = {r['external_boundary']['operation']: r['external_boundary']
                      for r in selected['state_relations'] if r.get('external_boundary')}
        self.assertEqual(set(boundaries), {'send', 'transfer', 'delegatecall'})
        self.assertEqual(boundaries['send']['failure_reporting'], 'success_flag')
        self.assertEqual(boundaries['transfer']['failure_reporting'], 'revert_on_failure')
        self.assertEqual(boundaries['delegatecall']['execution_context'], 'caller_context')
        self.assertTrue(all(b['outcome'] == 'unknown' for b in boundaries.values()))

    def test_shared_code_is_unique_and_selected_missing_is_candidate_specific(self):
        source = '''contract Vault {
 modifier authorized() { require(msg.sender != address(0)); _; }
 function first(address to) public authorized { to.call(""); }
 function second(address to) public missingGuard { to.call(""); }
}'''
        aligned = aligned_sources(source, [('a', 'Vault.sol', 'first'), ('b', 'Vault.sol', 'second')])
        before = copy.deepcopy(aligned)
        context = self.build(aligned)
        self.assertEqual(before, aligned)
        selected = self.select(context, ['a', 'b', 'a'])
        ranges = [(c['file'], c['snapshot_id'], c['start'], c['end']) for c in selected['code']]
        self.assertEqual(len(ranges), len(set(ranges)))
        only_a = self.select(context, ['a'])
        self.assertFalse(any(m['candidate_id'] == 'b' for m in only_a['missing']))
        self.assertFalse(any(m['kind'] == 'unresolved_modifier' for m in only_a['missing']))
        self.assertNotIn('b', only_a['bindings'])
        for code in selected['code']:
            self.assertEqual(code['text'], source[code['start']:code['end']])
        self.assertEqual(context, self.build(aligned))

    def test_selection_rejects_foreign_ids_and_cannot_mutate_shared_catalog(self):
        source = 'contract Vault { function pay(address to) public { to.call(""); } function idle() public {} }'
        context = self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')]))
        idle = next(c for c in context['code'] if c.get('name') == 'idle')
        selected = self.select(context, ['c'], [idle['id']])
        self.assertTrue(any(c['id'] == idle['id'] for c in selected['code']))
        selected['code'][0]['text'] = 'tampered'
        self.assertNotEqual(context['code'][0]['text'], 'tampered')
        with self.assertRaises(ValueError):
            self.select(context, ['missing'])
        with self.assertRaises(ValueError):
            self.select(context, ['c'], ['foreign-code'])

    def test_risk_inside_modifier_retains_applying_function_and_outer_guard(self):
        source = '''contract Vault {
 modifier authorized() { require(msg.sender != address(0)); _; }
 modifier sends(address to) { to.call(""); _; }
 function pay(address to) public authorized sends(to) { }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'sends')])), ['c'])
        names = {c.get('name') for c in selected['code'] if c['kind'] == 'declaration'}
        self.assertEqual(names, {'pay', 'authorized', 'sends'})

    def test_modifier_argument_helpers_and_state_reads_are_retained(self):
        source = '''contract Vault {
 uint minimum;
 modifier amountIsValid(uint amount) { require(amount > 0); _; }
 function pay(address to) public amountIsValid(check(minimum)) { to.call(""); }
 function check(uint amount) internal returns(uint) { require(amount < 100); return amount; }
 function setMinimum(uint amount) public { minimum = amount; }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        names = {c.get('name') for c in selected['code'] if c['kind'] == 'declaration'}
        self.assertEqual(names, {'pay', 'amountIsValid', 'check', 'setMinimum'})

    def test_library_documentation_does_not_capture_another_function_assumption(self):
        source = '''import "./Lib.sol";
contract Vault { function pay(address to) public { Lib.second(); to.call(""); } }'''
        library = '''library Lib {
 /** @pre first caller must be the administrator */
 function first() internal pure returns(uint) { return 1; }
 /** @pre second caller must supply a verified context */
 function second() internal pure returns(uint) { return 2; }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')], {'Lib.sol': library})), ['c'])
        summary = next(s for s in selected['summaries'] if s['name'] == 'second')
        self.assertEqual(len(summary['preconditions']), 1)
        ref = summary['preconditions'][0]['source_refs'][0]
        self.assertIn('second caller', library[ref['start']:ref['end']])
        self.assertNotIn('first caller', library[ref['start']:ref['end']])

    def test_chained_receiver_call_does_not_resolve_to_same_named_local_guard(self):
        source = '''interface Token { function transfer(uint amount) external; }
contract Vault {
 function pay(address to) public { Token(to).transfer(1); to.call(""); }
 function transfer(uint amount) internal { require(false); }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        self.assertFalse(any(c.get('name') == 'transfer' for c in selected['code'] if c['kind'] == 'declaration'))
        self.assertTrue(any(m['kind'] == 'dynamic_dispatch' for m in selected['missing']))

    def test_events_and_custom_errors_are_not_unresolved_function_calls(self):
        source = '''contract Vault {
 event Sent(address recipient);
 error Denied();
 function pay(address to) public {
  if (to == address(0)) revert Denied();
  emit Sent(to); to.call("");
 }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        self.assertFalse(any(m['kind'] == 'unresolved_call' for m in selected['missing']))

    def test_function_pointer_shadow_is_missing_not_a_local_function_protection(self):
        source = '''contract Vault {
 function pay(function() external hook, address to) public { hook(); to.call(""); }
 function hook() internal { require(false); }
}'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        self.assertFalse(any(c.get('name') == 'hook' for c in selected['code'] if c['kind'] == 'declaration'))
        self.assertTrue(any(m['kind'] == 'dynamic_dispatch' for m in selected['missing']))

    def test_unbraced_else_check_keeps_branch_scope(self):
        source = '''contract Vault { function pay(address to, bool ok) public {
 if (ok) to = address(1); else require(to != address(0));
 to.call("");
} }'''
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')])), ['c'])
        guard = next(g for g in selected['guards'] if g['kind'] == 'require')
        self.assertEqual(guard['candidate_relations'][0]['scope_relation'], 'different_branch_or_scope')

    def test_candidate_declared_state_retains_known_mutators(self):
        source = '''contract Vault {
 bool locked;
 function pay(address to) public { to.call(""); }
 function setLock(bool value) public { locked = value; }
}'''
        aligned = aligned_sources(source, [('c', 'Vault.sol', 'pay')])
        aligned['candidates'][0]['state_variables'] = ['locked']
        selected = self.select(self.build(aligned), ['c'])
        self.assertTrue(any(c.get('name') == 'setLock' for c in selected['code']))
        self.assertTrue(any(r['kind'] == 'state_dependency' and r['state']['name'] == 'locked'
                            for r in selected['state_relations']))

    def test_selected_guard_relations_do_not_reference_unselected_candidates(self):
        source = '''contract Vault {
 modifier authorized() { require(msg.sender != address(0)); _; }
 function first(address to) public authorized { to.call(""); }
 function second(address to) public authorized { to.call(""); }
}'''
        aligned = aligned_sources(source, [('a', 'Vault.sol', 'first'), ('b', 'Vault.sol', 'second')])
        selected = self.select(self.build(aligned), ['a'])
        self.assertTrue(all(r['candidate_id'] == 'a' for g in selected['guards']
                            for r in g.get('candidate_relations', [])))

    def test_parameter_receiver_cannot_borrow_same_named_library_checks(self):
        source = '''import "./Lib.sol";
interface Receiver { function guarded() external; }
contract Vault {
 function pay(Receiver Lib, address to) public { Lib.guarded(); to.call(""); }
}'''
        library = 'library Lib { function guarded() internal { require(false); } }'
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')], {'Lib.sol': library})), ['c'])
        self.assertFalse(any(c.get('contract') == 'Lib' for c in selected['code'] if c['kind'] == 'declaration'))
        self.assertFalse(selected['summaries'])

    def test_identical_dependency_text_still_has_distinct_file_provenance(self):
        source = '''import "./A.sol";
import "./B.sol";
contract Vault is Base { function pay(address to) public protect { to.call(""); } }'''
        base = 'contract Base { modifier protect() { require(false); _; } }'
        selected = self.select(self.build(aligned_sources(source, [('c', 'Vault.sol', 'pay')],
                                                         {'A.sol': base, 'B.sol': base})), ['c'])
        modifiers = [c for c in selected['code'] if c.get('name') == 'protect']
        self.assertEqual(len(modifiers), 2)
        self.assertEqual(len({c['id'] for c in modifiers}), 2)
        self.assertEqual({c['file'] for c in modifiers}, {'A.sol', 'B.sol'})

    def test_explicit_grounded_fact_retains_its_whole_declaration_and_protections(self):
        from contract_evidence.collection.candidates import align_candidates
        source = '''contract Vault {
 modifier reviewed() { require(msg.sender != address(0)); _; }
 function pay(address to) public { to.call(""); }
 function metadata() public reviewed returns(uint) { return 314159; }
}'''
        quote = 'return 314159;'
        start = source.index(quote)
        aligned = align_candidates(dict(source=source, filename='Vault.sol', evidence=[dict(
            id='report', source='tool', category='SWC-107', function='pay', quotes=['to.call("")'],
            snapshot_id=hashlib.sha256(source.encode()).hexdigest(),
            facts=[dict(start=start, end=start + len(quote), quote=quote)])]))
        candidate_id = aligned['candidates'][0]['id']
        selected = self.select(self.build(aligned), [candidate_id])
        names = {c.get('name') for c in selected['code'] if c['kind'] == 'declaration'}
        self.assertEqual(names, {'pay', 'metadata', 'reviewed'})
        self.assertTrue(any('return 314159;' in c['text'] for c in selected['code']))
        self.assertTrue(any(g['kind'] == 'modifier_application' and g['name'] == 'reviewed'
                            for g in selected['guards']))

    def test_evidence_pointer_missing_file_is_recorded_and_does_not_locate_risk(self):
        source = 'contract Vault { function metadata() public pure returns(uint) { return 314159; } }'
        aligned = aligned_sources(source, [('c', 'Vault.sol', 'absent')])
        aligned['risk_evidence'] = [dict(id='c-report', source_pointers=[dict(
            file='Missing.sol', snapshot_id='absent', start=0, end=1, quote='x')])]
        selected = self.select(self.build(aligned), ['c'])
        self.assertTrue({'unlocated_candidate', 'unresolved_source_file'} <= {m['kind'] for m in selected['missing']})

    def test_evidence_pointer_snapshot_mismatch_does_not_select_extra_declaration(self):
        source = '''contract Vault {
 function pay(address to) public { to.call(""); }
 function metadata() public pure returns(uint) { return 314159; }
}'''
        aligned = aligned_sources(source, [('c', 'Vault.sol', 'pay')])
        start = source.index('return 314159;')
        aligned['risk_evidence'] = [dict(id='c-report', source_pointers=[dict(
            file='Vault.sol', snapshot_id='wrong', start=start, end=start + 14, quote='return 314159;')])]
        selected = self.select(self.build(aligned), ['c'])
        self.assertFalse(any(c.get('name') == 'metadata' for c in selected['code']))
        self.assertIn('unverified_source_pointer', {m['kind'] for m in selected['missing']})


if __name__ == '__main__':
    unittest.main()
