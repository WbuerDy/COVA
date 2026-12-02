"""Conditional summaries and storage dependencies at the strict model boundary."""
from tests.support.paths import PROJECT_ROOT
import copy
from pathlib import Path
import tempfile
import unittest

from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from contract_evidence.common.schema import source_digest
from scripts.analysis.prepare_compiler_ast import prepare_record

LABELS = {'benchmark_other': 'Fixture candidate', 'SWC-101': 'Arithmetic', 'SWC-107': 'Reentrancy', 'no_target': 'None'}


def record(source, quote, **extra):
    return dict(source=source, filename='Main.sol', evidence=[dict(id='r1', source='fixture',
        category='benchmark_other', quotes=[quote], snapshot_id=source_digest(source))], **extra)


class LibraryStateTests(unittest.TestCase):
    def compiled(self, value, version='0.4.26'):
        compiler = PROJECT_ROOT / ('.local-runtime/solcx/solc-v' + version)
        self.assertTrue(compiler.is_file())
        with tempfile.TemporaryDirectory() as temp:
            result = prepare_record(value, compiler.parent, Path(temp) / 'out', compiler=compiler)
        self.assertEqual(result['compiler_ast']['status'], 'ok')
        return result

    def prepare(self, value):
        before = copy.deepcopy(value)
        result = prepare_evidence(value, LABELS)
        validate_packet(result['packet'])
        self.assertEqual(value, before)
        return result

    def facts(self, result, kind):
        return [f for f in result['packet']['evidence'] if f['kind'] == kind]

    def local_fact(self, result, group, collection, text):
        for key, old in result['audit']['id_maps'][group].items():
            item = next(i for i in result['audit']['context'][collection] if i['id'] == old)
            ref = item['source_refs'][0]
            source = result['audit']['aligned']['files'][ref['file']]['source']
            if source[ref['start']:ref['end']] == text:
                return next(f for f in result['packet']['evidence'] if f['id'] == key)
        self.fail('Fact not retained: ' + text)

    def test_library_call_maps_actuals_to_guard_formals(self):
        source = '''pragma solidity ^0.4.19;
library Math { function sub(uint x,uint y) internal returns(uint) { require(x>=y); return x-y; } }
contract C { function f(uint a,uint b) public returns(uint) { return Math.sub(a,b); } }'''
        value = record(source, 'Math.sub(a,b)')
        for material in (value, self.compiled(value)):
            result = self.prepare(material)
            call = self.local_fact(result, 'D', 'state_relations', 'Math.sub(a,b)')
            summary = self.facts(result, 'library_summary')[0]
            self.assertEqual(len(call.get('alternatives', [])), 1)
            alternative = call['alternatives'][0]
            self.assertEqual(alternative['summary_id'], summary['id'])
            self.assertEqual(alternative['binding_status'], 'bound_syntax')
            guard = self.local_fact(result, 'G', 'guards', 'require(x>=y)')
            self.assertEqual([b['parameter']['id'] for b in alternative['argument_bindings']],
                             [o['id'] for o in guard['condition']['operands']])
            self.assertNotEqual(alternative['argument_bindings'][0]['argument']['id'],
                                alternative['argument_bindings'][0]['parameter']['id'])

    def test_compiler_resolves_library_overload_and_keeps_lexical_ambiguity(self):
        source = '''pragma solidity ^0.4.19;
library Lib {
 function f(uint x) internal returns(uint) { require(x>0); return x; }
 function f(bool x) internal returns(uint) { require(false); return 0; }
}
contract C { function g(uint a) public returns(uint) { return Lib.f(a); } }'''
        value = record(source, 'Lib.f(a)')
        lexical = self.prepare(value)
        self.assertEqual(self.local_fact(lexical, 'D', 'state_relations', 'Lib.f(a)')['resolution'], 'ambiguous')
        result = self.prepare(self.compiled(value))
        call = self.local_fact(result, 'D', 'state_relations', 'Lib.f(a)')
        self.assertEqual(call['resolution'], 'resolved')
        self.assertEqual(len(call['target_function_ids']), 1)
        self.assertEqual(len(self.facts(result, 'library_summary')), 1)
        self.assertFalse(any(g.get('condition', {}).get('value') is False for g in self.facts(result, 'guard')))

    def test_using_call_binds_receiver_and_cross_file_formals(self):
        source = '''pragma solidity ^0.4.19; import "./Lib.sol";
contract C { using Lib for uint; function f(uint a,uint b) public returns(uint) { return a.sub(b); } }'''
        lib = '''pragma solidity ^0.4.19;
library Lib { function sub(uint x,uint y) internal returns(uint) { require(x>=y); return x-y; } }'''
        result = self.prepare(self.compiled(record(source, 'a.sub(b)', dependencies={'Lib.sol': lib})))
        call = self.local_fact(result, 'D', 'state_relations', 'a.sub(b)')
        self.assertEqual(call['resolution'], 'resolved')
        alternative = call['alternatives'][0]
        self.assertEqual(alternative['binding_status'], 'bound_syntax')
        self.assertEqual(len(alternative['argument_bindings']), 2)
        self.assertNotEqual(alternative['argument_bindings'][0]['argument']['id'],
                            alternative['argument_bindings'][1]['argument']['id'])

    def test_documented_precondition_is_unknown_assumption_not_executable_check(self):
        source = '''library Lib {
 /// @custom:precondition x >= y
 function sub(uint x,uint y) internal returns(uint) { return x-y; }
}
contract C { function f(uint a,uint b) public returns(uint) { return Lib.sub(a,b); } }'''
        result = self.prepare(record(source, 'Lib.sub(a,b)'))
        summary = self.facts(result, 'library_summary')[0]
        self.assertEqual(summary['check_ids'], [])
        self.assertEqual(summary.get('preconditions'), [dict(kind='documented_assumption',
                         status='assumption_not_verified', expression={'kind': 'unknown_expression'})])
        self.assertIn('untranslated_precondition', [f['missing_kind'] for f in self.facts(result, 'missing_fact')])

    def test_conditional_library_returns_keep_guard_paths(self):
        source = '''library Lib { function sub(uint x,uint y,bool take) internal returns(uint) {
 if(take) { require(x>=y); return x-y; } return 0;
} }
contract C { function f(uint a,uint b,bool take) public returns(uint) { return Lib.sub(a,b,take); } }'''
        result = self.prepare(record(source, 'Lib.sub(a,b,take)'))
        summary = self.facts(result, 'library_summary')[0]
        branch = self.local_fact(result, 'G', 'guards', 'if(take)')
        effects = [e for e in summary['conditional_effects'] if e['effect'] == 'return']
        self.assertEqual(len(effects), 2)
        self.assertEqual(effects[0].get('control_path'), [{'guard_id': branch['id'], 'branch': 'true_branch'}])
        self.assertEqual(effects[1].get('control_path'), [])
        self.assertEqual(summary['status'], 'conditional_not_verified')

    def test_nested_library_calls_keep_transitive_summary_checks(self):
        source = '''library Deep { function sub(uint x,uint y) internal returns(uint) { require(x>=y); return x-y; } }
library B { function sub(uint x,uint y) internal returns(uint) { return Deep.sub(x,y); } }
library A { function sub(uint x,uint y) internal returns(uint) { return B.sub(x,y); } }
contract C { function f(uint a,uint b) public returns(uint) { return A.sub(a,b); } }'''
        result = self.prepare(record(source, 'A.sub(a,b)'))
        self.assertEqual(len(self.facts(result, 'library_summary')), 3)
        self.local_fact(result, 'G', 'guards', 'require(x>=y)')

    def test_uncalled_library_and_missing_library_do_not_invent_protection(self):
        source = '''library Lib { function sub(uint x,uint y) internal returns(uint) { require(x>=y); return x-y; } }
contract C { function f(uint a,uint b) public returns(uint) { return a-b; } }'''
        result = self.prepare(record(source, 'a-b'))
        self.assertEqual(self.facts(result, 'library_summary'), [])
        missing = self.prepare(record('contract C { function f(uint a) public { Missing.f(a); } }', 'Missing.f(a)'))
        self.assertEqual(self.facts(missing, 'library_summary'), [])
        self.assertTrue(self.facts(missing, 'missing_fact'))

    def function_names(self, result, uses):
        lookup = {c['id']: c['name'] for c in result['audit']['context']['code'] if c['kind'] == 'declaration'}
        return {lookup[result['audit']['id_maps']['F'][u['function_id']]] for u in uses}

    def test_block_shadow_does_not_hide_real_state_outside_its_scope(self):
        source = '''pragma solidity ^0.8.0; contract C {
 uint funds;
 function f(address a) public { funds=1; { uint funds=2; funds++; } a.call(""); funds=3; }
 function change() public { funds=5; }
}'''
        value = record(source, 'a.call("")')
        for material in (value, self.compiled(value, '0.8.28')):
            result = self.prepare(material)
            states = self.facts(result, 'state_relation')
            self.assertEqual(len(states), 1)
            state = states[0]
            self.assertEqual(self.function_names(result, state['writers']), {'f', 'change'})
            uses = next(u for u in state['writers'] if self.function_names(result, [u]) == {'f'})
            self.assertEqual(len(uses['orders']), 2)

    def test_array_push_and_pop_are_possible_writes_not_only_reads(self):
        source = '''pragma solidity ^0.8.0; contract C {
 uint[] items;
 function f(address a) public { require(items.length>0); a.call(""); }
 function append(uint x) public { items.push(x); }
 function remove() public { items.pop(); }
 function count() public view returns(uint) { return items.length; }
}'''
        value = record(source, 'a.call("")')
        for material in (value, self.compiled(value, '0.8.28')):
            result = self.prepare(material)
            state = self.facts(result, 'state_relation')[0]
            self.assertEqual(self.function_names(result, state['writers']), {'append', 'remove'})
            self.assertIn('count', self.function_names(result, state['readers']))

    def test_unrelated_same_name_state_does_not_join_dependency(self):
        source = '''contract A { uint funds; function unrelated() public {funds=7;} }
contract C { uint funds; function f(address a) public {require(funds>0); a.call("");}
 function change() public {funds=1;} }'''
        result = self.prepare(record(source, 'a.call("")'))
        self.assertEqual(len(self.facts(result, 'state_relation')), 1)
        self.assertEqual(self.function_names(result, self.facts(result, 'state_relation')[0]['writers']), {'change'})

    def test_library_local_assignment_connects_return_and_guard_symbols(self):
        source = '''library Lib { function add(uint x,uint y) internal returns(uint) {
 uint z=x+y; require(z>=x); return z;
} }
contract C {function f(uint a,uint b) public returns(uint) {return Lib.add(a,b);} }'''
        result = self.prepare(record(source, 'Lib.add(a,b)'))
        summary = self.facts(result, 'library_summary')[0]
        writes = [e for e in summary['conditional_effects'] if e['effect'] == 'write']
        self.assertEqual(len(writes), 1)
        returned = next(e for e in summary['conditional_effects'] if e['effect'] == 'return')
        self.assertEqual(writes[0]['expression']['operands'][0]['id'], returned['expression']['id'])

    def test_library_storage_parameter_keeps_possible_writer_and_effect_binding(self):
        source = '''pragma solidity ^0.4.19;
library Lib { struct S {uint x;} function bump(S storage s) internal {s.x=1;} }
contract C {Lib.S data;
 function f(address a) public {require(data.x>0); a.call("");}
 function change() public {Lib.bump(data);}
}'''
        value = record(source, 'a.call("")')
        for material in (value, self.compiled(value)):
            result = self.prepare(material)
            state = self.facts(result, 'state_relation')[0]
            self.assertIn('change', self.function_names(result, state['writers']))
            call = self.local_fact(result, 'D', 'state_relations', 'Lib.bump(data)')
            self.assertEqual(call['alternatives'][0]['argument_bindings'][0]['argument']['id'], state['state_id'])
            summary = self.facts(result, 'library_summary')[0]
            writes = [e for e in summary['conditional_effects'] if e['effect'] in {'write', 'state_write'}]
            self.assertEqual(len(writes), 1)
            self.assertEqual(writes[0]['expression']['operands'][0]['base']['id'],
                             call['alternatives'][0]['argument_bindings'][0]['parameter']['id'])

    def test_summary_and_call_references_must_match_their_target(self):
        source = '''library Lib {function f(uint x) internal returns(uint) {require(x>0);return x;}}
contract C {function g(uint x) public returns(uint) {return Lib.f(x);} }'''
        result = self.prepare(record(source, 'Lib.f(x)'))
        for kind, field in [('library_summary', 'check_ids'), ('call_relation', 'target_function_ids')]:
            packet = copy.deepcopy(result['packet'])
            fact = next(f for f in packet['evidence'] if f['kind'] == kind)
            fact[field] = ['G9999' if kind == 'library_summary' else 'F9999']
            with self.assertRaises(ValueError):
                validate_packet(packet)

    def test_using_named_arguments_and_expression_receivers_bind_with_ast(self):
        template = '''pragma solidity ^0.8.0;
library L {function sub(uint x,uint y) internal pure returns(uint){require(x>=y);return x-y;}}
contract C {using L for uint;function f(uint a,uint b) public pure returns(uint){return CALL;}}'''
        for expression in ('a.sub({y:b})', '(a+1).sub(b)'):
            with self.subTest(expression=expression):
                result = self.prepare(self.compiled(record(template.replace('CALL', expression), expression), '0.8.28'))
                call = self.local_fact(result, 'D', 'state_relations', expression)
                self.assertEqual(call['resolution'], 'resolved')
                binding = call['alternatives'][0]
                self.assertEqual(binding['binding_status'], 'bound_syntax')
                self.assertEqual(len(binding['argument_bindings']), 2)
                if expression.startswith('('):
                    receiver = binding['argument_bindings'][0]['argument']
                    if receiver['kind'] == 'tuple':
                        self.assertEqual(len(receiver['operands']), 1)
                        receiver = receiver['operands'][0]
                    self.assertEqual(receiver['operator'], '+')

    def test_neighbor_writer_forwarding_library_keeps_deep_effects(self):
        source = '''pragma solidity ^0.8.0;
library Deep {struct S{uint x;}function bump(S storage s) internal {s.x=1;}}
library L {function bump(Deep.S storage s) internal {Deep.bump(s);}}
contract C {Deep.S data;function f(address a) public {require(data.x>0);a.call("");}
function change() public {L.bump(data);}}'''
        value = record(source, 'a.call("")')
        for material in (value, self.compiled(value, '0.8.28')):
            result = self.prepare(material)
            self.assertEqual(len(self.facts(result, 'library_summary')), 2)
            self.local_fact(result, 'D', 'state_relations', 'Deep.bump(s)')
            self.assertTrue(any(e['effect'] in {'write', 'state_write'}
                                for s in self.facts(result, 'library_summary') for e in s['conditional_effects']))

    def test_ast_struct_array_and_bytes_mutators_keep_state_writer(self):
        template = '''pragma solidity ^0.8.0; contract C { DECL
function f(address a) public {require(DATA.length>0);a.call("");}
function append() public {DATA.push(0x01);} }'''
        for declaration, data in [('struct S{uint[] items;} S data;', 'data.items'), ('bytes data;', 'data')]:
            source = template.replace('DECL', declaration).replace('DATA', data)
            result = self.prepare(self.compiled(record(source, 'a.call("")'), '0.8.28'))
            state = self.facts(result, 'state_relation')[0]
            self.assertEqual(self.function_names(result, state['writers']), {'append'})
            self.assertEqual(state['writers'][0]['accesses'][0]['access_basis'], 'array_mutator')

    def test_library_array_mutator_keeps_effect_and_formal_receiver(self):
        source = '''pragma solidity ^0.8.0;
library L {function push(uint[] storage items,uint x) internal {items.push(x);}}
contract C {uint[] data;function f(address a)public{require(data.length>0);a.call("");}
function append(uint x)public{L.push(data,x);}}'''
        value = record(source, 'a.call("")')
        for material in (value, self.compiled(value, '0.8.28')):
            result = self.prepare(material)
            summary = self.facts(result, 'library_summary')[0]
            effects = summary['conditional_effects']
            self.assertEqual(len(effects), 1)
            self.assertEqual(effects[0]['effect'], 'write')
            self.assertEqual(effects[0]['expression']['callee'].get('role'), 'array_push')
            call = self.local_fact(result, 'D', 'state_relations', 'L.push(data,x)')
            self.assertEqual(effects[0]['expression']['callee']['base']['id'],
                             call['alternatives'][0]['argument_bindings'][0]['parameter']['id'])

    def test_storage_argument_index_is_read_only_not_the_passed_storage_object(self):
        source = '''pragma solidity ^0.8.0;
library L {struct S{uint x;}function bump(S storage s) internal {s.x=1;}}
contract C {mapping(uint=>L.S) data;uint index;
function f(address a) public {require(index>0);a.call("");}
function change() public {L.bump(data[index]);}}'''
        value = record(source, 'a.call("")')
        for material in (value, self.compiled(value, '0.8.28')):
            result = self.prepare(material)
            states = self.facts(result, 'state_relation')
            self.assertEqual(len(states), 1)
            self.assertEqual(states[0]['writers'], [])
            self.assertIn('change', self.function_names(result, states[0]['readers']))

    def test_parameterless_legacy_modifier_does_not_take_body_call_as_parameters(self):
        source = '''pragma solidity ^0.4.19; contract C {
modifier m {require(true);_;}
function f(address a) public m {a.call("");}}'''
        value = record(source, 'a.call("")')
        for material in (value, self.compiled(value)):
            result = self.prepare(material)
            guard = next(g for g in self.facts(result, 'guard') if g['guard_kind'] == 'modifier_application')
            self.assertEqual(guard['alternatives'][0]['binding_status'], 'bound_syntax')
            self.assertEqual(guard['alternatives'][0]['argument_bindings'], [])


if __name__ == '__main__':
    unittest.main()
