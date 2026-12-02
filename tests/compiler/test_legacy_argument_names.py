"""Compiler-backed positional sentinels must not discard or invent bindings."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
import subprocess
import unittest

from contract_evidence.collection.candidates import align_candidates
from contract_evidence.source.context import build_shared_context
from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from contract_evidence.source.source_index import _ast_walk, _attrs, _node_kind
from tests.evidence.model.test_evidence_packet import record
from tests.support.smartbugs_fixtures import frozen_verifier_input, legacy_c103_source_fixture

ROOT = PROJECT_ROOT
LABELS = ['benchmark_other', 'SWC-101', 'SWC-104', 'SWC-107', 'SWC-112', 'SWC-114', 'no_target']


def nodes(value):
    return {node['id']: node for node, _ in _ast_walk(value['compiler_ast']['ast']) if 'id' in node}


def compile_legacy(expression):
    source = ('pragma solidity 0.4.24; contract C {'
              'function helper(uint first,uint second) private returns(bool){return first>second;}'
              'function f() public returns(bool){return ' + expression + ';}}')
    output = subprocess.run([str(ROOT / '.local-runtime/solcx/solc-v0.4.24'), '--combined-json', 'ast', '-'],
                            input=source, text=True, capture_output=True, check=True, timeout=20)
    ast = json.loads(output.stdout)['sources']['<stdin>']['AST']
    return record(source, [('benchmark_other', expression)], compiler_ast={'ast': ast})


def helper_call(value):
    return next(node for node in nodes(value).values() if _node_kind(node) == 'FunctionCall'
                and _attrs(node['children'][0]).get('value') == 'helper')


def call_relation(value):
    context = build_shared_context(align_candidates(value))
    return next(relation for relation in context['state_relations'] if relation.get('name') == 'helper')


def call_facts(value, name):
    result = prepare_evidence(value, LABELS)
    relations = {relation['id']: relation for relation in result['audit']['context']['state_relations']
                 if relation.get('name') == name}
    facts = {fact['id']: fact for fact in result['packet']['evidence']}
    return [(relations[native], facts[identifier]) for identifier, native in result['audit']['id_maps']['D'].items()
            if native in relations]


class LegacyArgumentNamesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.positional = compile_legacy('helper(7,9)')
        cls.named = compile_legacy('helper({second:9,first:7})')

    def test_actual_three_c059_callers_bind_two_positional_arguments(self):
        value = frozen_verifier_input('c059')
        raw = nodes(value)
        expected = {652: ['msg.sender', 'amount'], 741: ['withdrawAddress', 'withdrawAmount'],
                    788: ['autoPlayBot', 'withdrawAmount']}
        calls = call_facts(value, 'sendFunds')
        self.assertEqual(len(calls), 3)
        for identifier, argument_texts in expected.items():
            with self.subTest(ast_id=identifier):
                self.assertEqual(_attrs(raw[identifier])['names'], [None])
                start = int(raw[identifier]['src'].split(':')[0])
                relation, fact = next(pair for pair in calls if pair[0]['source_refs'][0]['start'] == start)
                binding = relation['argument_alternatives'][0]
                self.assertEqual([parameter['ast_id'] for parameter in binding['parameters']], [967, 969])
                self.assertEqual(fact['alternatives'][0]['binding_status'], 'bound_syntax')
                self.assertEqual([value['source'][arg['start']:arg['end']] for arg in binding['arguments']],
                                 argument_texts)
                self.assertEqual(len(fact['alternatives'][0]['argument_bindings']), 2)

    def test_actual_legacy_sentinel_preserves_compiler_positional_order(self):
        self.assertEqual(_attrs(helper_call(self.positional))['names'], [None])
        binding = call_facts(self.positional, 'helper')[0][1]['alternatives'][0]
        self.assertEqual(binding['binding_status'], 'bound_syntax')
        self.assertEqual([item['argument']['value'] for item in binding['argument_bindings']], [7, 9])

    def test_actual_named_arguments_reorder_to_the_compiler_formals(self):
        self.assertEqual(_attrs(helper_call(self.named))['names'], ['second', 'first'])
        binding = call_facts(self.named, 'helper')[0][1]['alternatives'][0]
        self.assertEqual(binding['binding_status'], 'bound_syntax')
        self.assertEqual([item['argument']['value'] for item in binding['argument_bindings']], [7, 9])

    def test_malformed_names_never_infer_partial_bindings(self):
        for names in ([None, None], [None, 'second'], ['first', None], ['first', 'first'],
                      ['first', 'second', 'second'], ['first'], ['first', 'foreign'],
                      None, '', {}, [['first'], 'second']):
            with self.subTest(names=names):
                changed = copy.deepcopy(self.positional)
                _attrs(helper_call(changed))['names'] = names
                binding = call_relation(changed)['argument_alternatives'][0]
                self.assertEqual(binding['arguments'], [])

    def test_legacy_sentinel_rejects_wrong_arity_and_missing_child_provenance(self):
        for mutation in ('missing_argument', 'extra_argument', 'unlocated_argument', 'outside_call_argument',
                         'duplicate_argument_id', 'missing_parameter'):
            with self.subTest(mutation=mutation):
                changed = copy.deepcopy(self.positional)
                call = helper_call(changed)
                if mutation == 'missing_argument':
                    call['children'].pop()
                elif mutation == 'extra_argument':
                    extra = copy.deepcopy(call['children'][-1])
                    extra['id'] = 99999
                    call['children'].append(extra)
                elif mutation == 'unlocated_argument':
                    call['children'][-1]['src'] = '-1:-1:-1'
                elif mutation == 'outside_call_argument':
                    function = nodes(changed)[_attrs(call['children'][0])['referencedDeclaration']]
                    call['children'][-1]['src'] = function['children'][0]['children'][0]['src']
                elif mutation == 'duplicate_argument_id':
                    call['children'][-1]['id'] = call['children'][1]['id']
                else:
                    function = nodes(changed)[_attrs(call['children'][0])['referencedDeclaration']]
                    function['children'][0]['children'].pop()
                self.assertEqual(call_relation(changed)['argument_alternatives'][0]['arguments'], [])

    def test_legacy_sentinel_needs_exact_compiler_call_and_target(self):
        for mutation in ('unresolved_target', 'mismatched_call_start', 'missing_call_kind'):
            with self.subTest(mutation=mutation):
                changed = copy.deepcopy(self.positional)
                call = helper_call(changed)
                if mutation == 'unresolved_target':
                    _attrs(call['children'][0])['referencedDeclaration'] = -1
                elif mutation == 'mismatched_call_start':
                    start, length, file_id = map(int, call['src'].split(':'))
                    call['src'] = f'{start - 1}:{length + 1}:{file_id}'
                else:
                    call['name'] = 'UnknownExpression'
                relation = call_relation(changed)
                if mutation == 'missing_call_kind':
                    self.assertEqual(relation['binding_basis'], 'lexical_declaration')
                    self.assertEqual(relation['resolution'], 'lexical_candidate')
                else:
                    self.assertEqual(relation['argument_alternatives'][0]['arguments'], [])

    def test_null_name_sentinel_is_not_normalized_in_modern_ast(self):
        changed = copy.deepcopy(self.positional)
        call = helper_call(changed)
        call.update(nodeType='FunctionCall', expression=call['children'][0], arguments=call['children'][1:],
                    names=[None])
        call.pop('children')
        self.assertEqual(call_relation(changed)['argument_alternatives'][0]['arguments'], [])

    def test_actual_c103_missing_reference_preserves_only_lexical_argument_binding(self):
        value = legacy_c103_source_fixture()
        relation, fact = call_facts(value, 'payOut')[0]
        self.assertEqual((relation['binding_basis'], relation['resolution']),
                         ('lexical_declaration', 'lexical_candidate'))
        binding = relation['argument_alternatives'][0]
        self.assertEqual([parameter['name'] for parameter in binding['parameters']], ['rand'])
        self.assertEqual([value['source'][arg['start']:arg['end']] for arg in binding['arguments']],
                         ['randomNumber'])
        self.assertEqual(fact['binding_basis'], 'lexical_declaration')
        self.assertEqual(fact['alternatives'][0]['binding_status'], 'bound_syntax')

    def test_missing_legacy_reference_keeps_exact_positional_and_named_syntax_lexical(self):
        for value in (self.positional, self.named):
            with self.subTest(named=value is self.named):
                changed = copy.deepcopy(value)
                _attrs(helper_call(changed)['children'][0]).pop('referencedDeclaration')
                relation, fact = call_facts(changed, 'helper')[0]
                self.assertEqual((relation['binding_basis'], relation['resolution']),
                                 ('lexical_declaration', 'lexical_candidate'))
                self.assertEqual(fact['alternatives'][0]['binding_status'], 'bound_syntax')
                self.assertEqual([b['argument']['value'] for b in fact['alternatives'][0]['argument_bindings']],
                                 [7, 9])

    def test_partial_legacy_fallback_does_not_repair_contradictory_call_metadata(self):
        for mutation in ('explicit_null', 'explicit_negative', 'explicit_missing_target',
                         'wrong_callee_name', 'wrong_call_start', 'missing_argument',
                         'duplicate_argument_id', 'duplicate_argument_span', 'mixed_names',
                         'duplicate_names'):
            with self.subTest(mutation=mutation):
                changed = copy.deepcopy(self.positional)
                call = helper_call(changed)
                callee = _attrs(call['children'][0])
                callee.pop('referencedDeclaration')
                if mutation.startswith('explicit_'):
                    callee['referencedDeclaration'] = {
                        'explicit_null': None, 'explicit_negative': -1,
                        'explicit_missing_target': 999999}[mutation]
                elif mutation == 'wrong_callee_name':
                    callee['value'] = 'other'
                elif mutation == 'wrong_call_start':
                    start, length, file_id = map(int, call['src'].split(':'))
                    call['src'] = f'{start - 1}:{length + 1}:{file_id}'
                elif mutation == 'missing_argument':
                    call['children'].pop()
                elif mutation == 'duplicate_argument_id':
                    call['children'][-1]['id'] = call['children'][1]['id']
                elif mutation == 'duplicate_argument_span':
                    call['children'][-1]['src'] = call['children'][1]['src']
                else:
                    _attrs(call)['names'] = [None, 'second'] if mutation == 'mixed_names' else ['first', 'first']
                self.assertEqual(call_relation(changed)['argument_alternatives'][0]['arguments'], [])

    def test_partial_caller_reference_never_grants_private_failure_proof(self):
        value = frozen_verifier_input('c059')
        raw = nodes(value)
        for ast_id in (652, 741, 788):
            _attrs(raw[ast_id]['children'][0]).pop('referencedDeclaration')
        result = prepare_evidence(value, LABELS)
        relations = call_facts(value, 'sendFunds')
        self.assertEqual(len(relations), 3)
        self.assertTrue(all(fact['binding_basis'] == 'lexical_declaration'
                            and fact['resolution'] == 'lexical_candidate'
                            and fact['alternatives'][0]['binding_status'] == 'bound_syntax'
                            for _, fact in relations))
        self.assertFalse(any('failure_path' in fact for fact in result['packet']['evidence']))


if __name__ == '__main__':
    unittest.main()
