"""Paired protection facts; no analyzer verdict or model inference is invented."""
from tests.support.paths import PROJECT_ROOT
import copy
from pathlib import Path
import tempfile
import unittest

from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from contract_evidence.common.schema import source_digest


LABELS = {'SWC-104': 'Unchecked return', 'SWC-107': 'Reentrancy', 'no_target': 'None'}


def record(source, quotes=('a.call("")',), category='SWC-107', **extra):
    return dict(source=source, filename='Main.sol', evidence=[dict(
        id='r' + str(i), source='slither', category=category, quotes=[quote],
        snapshot_id=source_digest(source)) for i, quote in enumerate(quotes)], **extra)


class GuardScopeTests(unittest.TestCase):
    def compiled(self, value):
        from scripts.analysis.prepare_compiler_ast import prepare_record
        compiler = PROJECT_ROOT / '.local-runtime/solcx/solc-v0.4.26'
        self.assertTrue(compiler.is_file())
        with tempfile.TemporaryDirectory() as temporary:
            prepared = prepare_record(value, compiler.parent, Path(temporary) / 'compile', compiler=compiler)
        self.assertEqual(prepared['compiler_ast']['status'], 'ok')
        return prepared

    def prepare(self, source, quotes=('a.call("")',), category='SWC-107', **extra):
        value = record(source, quotes, category, **extra)
        before = copy.deepcopy(value)
        result = prepare_evidence(value, LABELS)
        validate_packet(result['packet'])
        self.assertEqual(value, before)
        return result

    def operation(self, result, text):
        audit = result['audit']
        for key, (path, anchor_id) in audit['id_maps']['O'].items():
            source = audit['aligned']['files'][path]
            anchor = next(a for a in source['index']['anchors'] if a['id'] == anchor_id)
            if source['source'][anchor['start']:anchor['end']] == text:
                return next(f for f in result['packet']['evidence'] if f['id'] == key)
        self.fail('Operation not retained: ' + text)

    def guard(self, result, text):
        audit = result['audit']
        for key, original in audit['id_maps']['G'].items():
            local = next(g for g in audit['context']['guards'] if g['id'] == original)
            ref = local['source_refs'][0]
            source = audit['aligned']['files'][ref['file']]['source']
            if source[ref['start']:ref['end']] == text:
                return next(f for f in result['packet']['evidence'] if f['id'] == key)
        self.fail('Guard not retained: ' + text)

    def test_true_and_false_operations_reference_the_actual_condition(self):
        source = '''contract C { function f(address a,address b,bool x) public {
 if (x) { a.call(""); } else { b.call(""); }
} }'''
        result = self.prepare(source, ('a.call("")', 'b.call("")'))
        guard = self.guard(result, 'if (x)')
        self.assertEqual(self.operation(result, 'a.call("")').get('control_path'),
                         [{'guard_id': guard['id'], 'branch': 'true_branch'}])
        self.assertEqual(self.operation(result, 'b.call("")').get('control_path'),
                         [{'guard_id': guard['id'], 'branch': 'false_branch'}])
        self.assertEqual(guard['applicability'], 'not_proven')

    def test_dangling_else_binds_to_inner_if_without_braces(self):
        source = '''contract C { function f(address a,address b,bool x,bool y) public {
 if (x) if (y) a.call(""); else b.call("");
} }'''
        result = self.prepare(source, ('a.call("")', 'b.call("")'))
        outer, inner = self.guard(result, 'if (x)'), self.guard(result, 'if (y)')
        self.assertEqual(self.operation(result, 'b.call("")').get('control_path'), [
            {'guard_id': outer['id'], 'branch': 'true_branch'},
            {'guard_id': inner['id'], 'branch': 'false_branch'}])
        self.assertEqual(inner.get('control_path'), [{'guard_id': outer['id'], 'branch': 'true_branch'}])

    def test_opposite_branch_check_is_explicitly_distinct(self):
        source = '''contract C { function f(address a,bool x) public {
 if (x) { require(x); } else { a.call(""); }
} }'''
        result = self.prepare(source)
        guard, check = self.guard(result, 'if (x)'), self.guard(result, 'require(x)')
        self.assertEqual(check.get('control_path'), [{'guard_id': guard['id'], 'branch': 'true_branch'}])
        self.assertEqual(self.operation(result, 'a.call("")').get('control_path'),
                         [{'guard_id': guard['id'], 'branch': 'false_branch'}])
        self.assertEqual(check['operation_relations'][0]['scope_relation'], 'different_branch_or_scope')

    def test_do_body_does_not_assert_while_condition_true(self):
        source = '''contract C { function f(address a,bool x) public {
 do { a.call(""); } while (x);
} }'''
        result = self.prepare(source)
        condition = self.guard(result, 'while (x)')
        self.assertEqual(self.operation(result, 'a.call("")').get('control_path'),
                         [{'guard_id': condition['id'], 'branch': 'do_body'}])

    def test_for_and_while_bodies_keep_nested_control_paths(self):
        source = '''contract C { function f(address a,bool x) public {
 for (uint i=0;i<2;i++) while (x) a.call("");
} }'''
        result = self.prepare(source)
        outer, inner = self.guard(result, 'for (uint i=0;i<2;i++)'), self.guard(result, 'while (x)')
        self.assertEqual(self.operation(result, 'a.call("")').get('control_path'), [
            {'guard_id': outer['id'], 'branch': 'loop_body'},
            {'guard_id': inner['id'], 'branch': 'loop_body'}])

    def test_unknown_control_structure_remains_an_explicit_gap(self):
        source = '''contract C { function f(address a) public {
 assembly { let x := 1 }
 a.call("");
} }'''
        result = self.prepare(source)
        self.assertIn('unresolved_control_flow', [f.get('missing_kind') for f in result['packet']['evidence']])

    def test_control_reference_must_exist_and_match_condition_kind(self):
        source = '''contract C { function f(address a,bool x) public {
 if (x) { a.call(""); }
} }'''
        result = self.prepare(source)
        operation = self.operation(result, 'a.call("")')
        for changes in ({'guard_id': 'G9999'}, {'branch': 'do_body'}):
            packet = copy.deepcopy(result['packet'])
            fact = next(f for f in packet['evidence'] if f['id'] == operation['id'])
            fact['control_path'][0].update(changes)
            with self.assertRaises(ValueError):
                validate_packet(packet)

    def test_modifier_actual_argument_binds_to_the_formal_used_by_guard(self):
        source = '''contract C {
 address owner;
 modifier only(address who) { require(msg.sender == who); _; }
 function f(address a) public only(owner) { a.call(""); }
}'''
        result = self.prepare(source)
        application = self.guard(result, 'only(owner)')
        check = self.guard(result, 'require(msg.sender == who)')
        alternative = application['alternatives'][0]
        self.assertEqual(alternative.get('binding_status'), 'bound_syntax')
        binding = alternative['argument_bindings'][0]
        formal = check['condition']['operands'][1]
        self.assertEqual(binding['parameter']['id'], formal['id'])
        self.assertEqual(binding['argument']['role'], 'state')
        self.assertNotEqual(binding['argument']['id'], formal['id'])
        self.assertEqual(application['applicability'], 'not_proven')

    def test_compiler_resolves_inherited_modifier_instead_of_lexical_vote(self):
        source = '''pragma solidity ^0.4.19;
contract A { modifier m() { require(false); _; } }
contract B { modifier m() { require(true); _; } }
contract C is A,B { function f(address a) public m { a.call(""); } }
'''
        value = record(source)
        lexical = prepare_evidence(value, LABELS)
        self.assertEqual(self.guard(lexical, 'm')['resolution'], 'ambiguous')
        result = prepare_evidence(self.compiled(value), LABELS)
        application = self.guard(result, 'm')
        self.assertEqual(application['resolution'], 'resolved')
        self.assertEqual(len(application['alternatives']), 1)
        target = application['alternatives'][0]['target_function_id']
        checks = [f for f in result['packet']['evidence'] if f['kind'] == 'guard'
                  and f.get('function_id') == target and f['guard_kind'] == 'require']
        self.assertEqual([c['condition'].get('value') for c in checks], [True])

    def test_compiler_modifier_binding_crosses_only_its_compilation_unit(self):
        source = '''pragma solidity ^0.4.19; import "./A.sol";
contract C is A { function f(address a) public m(a) { a.call(""); } }
'''
        dependency = '''pragma solidity ^0.4.19;
contract A { modifier m(address who) { require(who != address(0)); _; } }'''
        value = self.compiled(record(source, dependencies={'A.sol': dependency}))
        result = prepare_evidence(value, LABELS)
        application = self.guard(result, 'm(a)')
        self.assertEqual(application['resolution'], 'resolved')
        binding = application['alternatives'][0]['argument_bindings'][0]
        check = self.guard(result, 'require(who != address(0))')
        self.assertEqual(binding['parameter']['id'], check['condition']['operands'][0]['id'])
        self.assertNotEqual(binding['parameter']['id'], binding['argument']['id'])

    def test_conditional_modifier_placeholders_retain_separate_branch_paths(self):
        source = '''contract C {
 modifier maybe(bool x) { if (x) { _; } else { _; } }
 function f(address a) public maybe(true) { a.call(""); }
}'''
        result = self.prepare(source)
        application, condition = self.guard(result, 'maybe(true)'), self.guard(result, 'if (x)')
        alternative = application['alternatives'][0]
        self.assertEqual(alternative['placeholder_count'], 2)
        self.assertEqual([p['control_path'] for p in alternative.get('placeholders', [])], [
            [{'guard_id': condition['id'], 'branch': 'true_branch'}],
            [{'guard_id': condition['id'], 'branch': 'false_branch'}]])
        self.assertEqual(alternative['argument_bindings'][0]['argument'],
                         {'kind': 'literal', 'literal_kind': 'boolean', 'value': True})

    def test_unnamed_qualified_formal_is_not_given_a_guessed_symbol(self):
        source = '''contract D { enum E { A } }
contract C {
 modifier m(D.E) { _; }
 function f(address a) public m(D.E.A) { a.call(""); }
}'''
        alternative = self.guard(self.prepare(source), 'm(D.E.A)')['alternatives'][0]
        self.assertEqual(alternative['binding_status'], 'unknown')
        self.assertEqual(alternative['argument_bindings'][0]['parameter']['kind'], 'unknown_expression')

    def test_return_flag_relation_preserves_reassignment_and_condition_polarity(self):
        template = '''contract C { function f(address a) public {
 bool ok = a.call("");
 BODY
} }'''
        for body, overwritten, negated in [('require(ok);', False, False),
                                           ('ok = true; require(ok);', True, False),
                                           ('require(!ok);', False, True)]:
            with self.subTest(body=body):
                result = self.prepare(template.replace('BODY', body), category='SWC-104')
                call = self.operation(result, 'a.call("")')
                check = self.guard(result, 'require(!ok)' if negated else 'require(ok)')
                relation = next(r for r in check['operation_relations'] if r['operation_id'] == call['id'])
                self.assertEqual(relation.get('result_symbol_ids'), call['result_binding']['symbol_ids'])
                self.assertEqual(relation.get('value_relation'), 'symbol_identity_only')
                self.assertEqual(bool(relation.get('intervening_write_ids')), overwritten)
                self.assertEqual(check['condition'].get('operator') == '!', negated)
                self.assertEqual(check['applicability'], 'not_proven')
                if overwritten:
                    write = self.operation(result, 'ok = true')
                    self.assertEqual(relation['intervening_write_ids'], [write['id']])

    def test_check_of_another_return_flag_does_not_bind_to_this_call(self):
        source = '''contract C { function f(address a,address b) public {
 bool first = a.call("");
 bool second = b.call("");
 require(second);
} }'''
        result = self.prepare(source, ('a.call("")', 'b.call("")'), category='SWC-104')
        first, second = self.operation(result, 'a.call("")'), self.operation(result, 'b.call("")')
        check = self.guard(result, 'require(second)')
        relations = {r['operation_id']: r for r in check['operation_relations']}
        self.assertEqual(relations[second['id']].get('result_symbol_ids'), second['result_binding']['symbol_ids'])
        self.assertFalse(relations[first['id']].get('result_symbol_ids'))

    def test_conditional_rewrite_is_preserved_without_claiming_it_executes(self):
        source = '''contract C { function f(address a,bool x) public {
 bool ok = a.call("");
 if (x) ok = false;
 require(ok);
} }'''
        result = self.prepare(source, category='SWC-104')
        check, branch = self.guard(result, 'require(ok)'), self.guard(result, 'if (x)')
        write = self.operation(result, 'ok = false')
        relation = check['operation_relations'][0]
        self.assertEqual(relation.get('intervening_write_ids'), [write['id']])
        self.assertEqual(relation['value_relation'], 'symbol_identity_only')
        self.assertEqual(write['control_path'], [{'guard_id': branch['id'], 'branch': 'true_branch'}])

    def test_lock_guard_write_and_cleanup_keep_matching_or_distinct_state_symbols(self):
        template = '''contract C {
 bool locked;
 bool other;
 modifier lock() { require(!locked); TARGET = true; _; TARGET = false; }
 function f(address a) public lock { a.call(""); }
}'''
        for target in ('locked', 'other'):
            result = self.prepare(template.replace('TARGET', target))
            condition = self.guard(result, 'require(!locked)')['condition']['operand']
            writes = [f for f in result['packet']['evidence'] if f['kind'] == 'operation'
                      and f['operation'] == 'state_write']
            self.assertEqual(len(writes), 2)
            self.assertEqual(writes[0]['expression']['operands'][0]['id'], writes[1]['expression']['operands'][0]['id'])
            self.assertEqual(condition['id'] == writes[0]['expression']['operands'][0]['id'], target == 'locked')
        unbound = self.prepare(template.replace('TARGET', 'locked').replace('public lock', 'public'))
        self.assertFalse(any(f.get('guard_kind') == 'modifier_application' for f in unbound['packet']['evidence']))

    def test_early_return_before_check_remains_visible_with_its_branch(self):
        source = '''contract C { function f(address a,bool x) public {
 bool ok = a.call("");
 if (x) return;
 require(ok);
} }'''
        result = self.prepare(source, category='SWC-104')
        branch = self.guard(result, 'if (x)')
        transfers = [f for f in result['packet']['evidence'] if f['kind'] == 'control_transfer']
        self.assertEqual(len(transfers), 1)
        self.assertEqual(transfers[0]['effect'], 'function_return')
        self.assertEqual(transfers[0]['control_path'], [{'guard_id': branch['id'], 'branch': 'true_branch'}])
        self.assertLess(self.operation(result, 'a.call("")')['order'], transfers[0]['order'])
        self.assertLess(transfers[0]['order'], self.guard(result, 'require(ok)')['order'])

    def test_loop_transfers_and_throw_are_distinct_from_function_return(self):
        source = '''contract C { function f(address a,bool x) public {
 while (x) { a.call(""); if (x) break; continue; }
 if (x) throw;
} }'''
        result = self.prepare(source)
        transfers = [f for f in result['packet']['evidence'] if f['kind'] == 'control_transfer']
        self.assertEqual({f['effect'] for f in transfers}, {'loop_break', 'loop_continue', 'transaction_revert'})
        loop = self.guard(result, 'while (x)')
        for f in transfers:
            if f['effect'].startswith('loop_'):
                self.assertIn({'guard_id': loop['id'], 'branch': 'loop_body'}, f['control_path'])

    def test_intervening_write_reference_must_resolve_to_the_matching_local_write(self):
        source = '''contract C { function f(address a) public {
 bool ok = a.call(""); ok = true; require(ok);
} }'''
        result = self.prepare(source, category='SWC-104')
        check = self.guard(result, 'require(ok)')
        for changes in ({'intervening_write_ids': ['O9999']}, {'result_symbol_ids': ['V9999']}):
            packet = copy.deepcopy(result['packet'])
            guard = next(f for f in packet['evidence'] if f['id'] == check['id'])
            guard['operation_relations'][0].update(changes)
            with self.assertRaises(ValueError):
                validate_packet(packet)

    def test_native_ast_and_lexical_return_reassignment_are_both_preserved(self):
        source = '''pragma solidity ^0.4.19;
contract C { function f(address a,bool x) public {
 bool ok = a.call("");
 if (x) ok = false;
 require(ok);
} }'''
        value = record(source, category='SWC-104')
        for material in (value, self.compiled(value)):
            result = prepare_evidence(material, LABELS)
            validate_packet(result['packet'])
            call = self.operation(result, 'a.call("")')
            check = self.guard(result, 'require(ok)')
            relation = next(r for r in check['operation_relations'] if r['operation_id'] == call['id'])
            self.assertEqual(relation['result_symbol_ids'], call['result_binding']['symbol_ids'])
            self.assertEqual(relation['intervening_write_ids'], [self.operation(result, 'ok = false')['id']])

    def test_nested_modifier_continuation_and_parameter_bindings_remain_separate(self):
        source = '''contract C {
 modifier outer(bool x) { require(x); _; }
 modifier inner(bool y) { require(y); _; }
 function f(address a,bool approved) public outer(approved) inner(false) { a.call(""); }
}'''
        result = self.prepare(source)
        outer, inner = self.guard(result, 'outer(approved)'), self.guard(result, 'inner(false)')
        self.assertEqual(outer['continuation_guard_id'], inner['id'])
        self.assertEqual(inner['continuation_function_id'], self.operation(result, 'a.call("")')['function_id'])
        self.assertEqual(outer['alternatives'][0]['argument_bindings'][0]['argument']['kind'], 'symbol')
        self.assertIs(inner['alternatives'][0]['argument_bindings'][0]['argument']['value'], False)

    def test_modifier_string_arguments_preserve_whole_expression_and_arity(self):
        source = '''pragma solidity ^0.4.19;
contract C {
 modifier m(bool gate) { require(gate); _; }
 modifier n(bytes32 text,bool gate) { require(gate); _; }
 function f(address a,bytes32 pass) public m(pass == "allowed") n("a,b",true) { a.call(""); }
}'''
        value = record(source)
        for mode, material in [('lexical', value), ('ast', self.compiled(value))]:
            with self.subTest(mode=mode):
                result = prepare_evidence(material, LABELS)
                validate_packet(result['packet'])
                application = self.guard(result, 'm(pass == "allowed")')
                argument = application['alternatives'][0]['argument_bindings'][0]['argument']
                self.assertEqual(argument.get('operator'), '==')
                self.assertEqual(argument['operands'][1]['kind'], 'literal')
                application = self.guard(result, 'n("a,b",true)')
                self.assertEqual(len(application['arguments']), 2)
                self.assertEqual(len(application['alternatives'][0]['argument_bindings']), 2)

    def test_nested_assignment_is_a_potential_intervening_write(self):
        source = '''pragma solidity ^0.4.19;
contract C {
 function noop(bool x) internal {}
 function f(address a) public {
 bool ok = a.call(""); noop(ok = true); require(ok);
} }'''
        value = record(source, category='SWC-104')
        for mode, material in [('lexical', value), ('ast', self.compiled(value))]:
            with self.subTest(mode=mode):
                result = prepare_evidence(material, LABELS)
                validate_packet(result['packet'])
                relation = self.guard(result, 'require(ok)')['operation_relations'][0]
                writes = [f for f in result['packet']['evidence']
                          if f['id'] in relation.get('intervening_write_ids', [])]
                self.assertTrue(writes)
                self.assertTrue(all(f['operation'] in {'write', 'state_write'} for f in writes))

    def test_unbraced_for_body_write_is_separate_from_loop_header(self):
        source = '''pragma solidity ^0.4.19;
contract C { function f(address a) public {
 bool ok = a.call("");
 for (uint i=0;i<1;i++) ok = true;
 require(ok);
} }'''
        value = record(source, category='SWC-104')
        for mode, material in [('lexical', value), ('ast', self.compiled(value))]:
            with self.subTest(mode=mode):
                result = prepare_evidence(material, LABELS)
                validate_packet(result['packet'])
                write = self.operation(result, 'ok = true')
                branch = self.guard(result, 'for (uint i=0;i<1;i++)')
                self.assertEqual(write['control_path'], [{'guard_id': branch['id'], 'branch': 'loop_body'}])
                relation = self.guard(result, 'require(ok)')['operation_relations'][0]
                self.assertEqual(relation['intervening_write_ids'], [write['id']])
                self.assertEqual(self.operation(result, 'i++')['control_path'], [])

    def test_unknown_statement_end_cannot_expand_ancestor_branch_ranges(self):
        from contract_evidence.source.control_scope import control_scopes
        source = 'if(x) ' * 102 + 'f(); g();'
        parsed = control_scopes(source, 0, len(source))
        self.assertTrue(parsed['gaps'])
        unconditional = source.index('g();')
        self.assertFalse(any(s['body_start'] <= unconditional < s['body_end'] for s in parsed['scopes']))

    def test_unbraced_else_and_do_writes_keep_their_body_paths(self):
        template = '''pragma solidity ^0.4.19;
contract C { function f(address a,bool x) public {
 bool ok = a.call(""); BODY require(ok);
} }'''
        for body, control, branch in [('if(x) ok=false; else ok=true;', 'if(x)', 'false_branch'),
                                      ('do ok=true; while(x);', 'while(x)', 'do_body')]:
            value = record(template.replace('BODY', body), category='SWC-104')
            for mode, material in [('lexical', value), ('ast', self.compiled(value))]:
                with self.subTest(body=body, mode=mode):
                    result = prepare_evidence(material, LABELS)
                    validate_packet(result['packet'])
                    write = self.operation(result, 'ok=true')
                    guard = self.guard(result, control)
                    self.assertEqual(write['control_path'], [{'guard_id': guard['id'], 'branch': branch}])
                    relation = self.guard(result, 'require(ok)')['operation_relations'][0]
                    expected = [write['id']] if branch == 'do_body' else [self.operation(result, 'ok=false')['id'], write['id']]
                    self.assertEqual(relation['intervening_write_ids'], expected)


if __name__ == '__main__':
    unittest.main()
