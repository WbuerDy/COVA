"""Configuring a call must not manufacture an executed success-flag boundary."""
import hashlib
import unittest

from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from contract_evidence.source.source_index import build_program_index, _ast_walk, _node_kind, _attrs
from tests.collection.test_candidate_discovery_randomness import compiler_record
from tests.evidence.model.test_evidence_packet import record


def source(body, helpers=''):
    return ('pragma solidity ^0.4.24;contract C{uint count;'
            'function f(address a,uint n)public{' + body + '}' + helpers + '}')


def prepared(text, quote, mode='legacy'):
    item = (record(text, [('SWC-104', quote)]) if mode == 'none' else
            compiler_record(text, legacy=mode != 'modern', reports=[('SWC-104', quote)]))
    if mode == 'partial':
        item['compiler_ast']['ast'] = next(n for n, _ in _ast_walk(item['compiler_ast']['ast'])
            if _node_kind(n) == 'FunctionDefinition' and _attrs(n).get('name') == 'f')
    index = build_program_index(text, hashlib.sha256(text.encode()).hexdigest(), item.get('compiler_ast'))
    result = prepare_evidence(item, ['SWC-104', 'no_target'])
    return index, result


def boundaries(result):
    return [r for r in result['audit']['context']['state_relations'] if r.get('external_boundary')]


class CallConfigurationIdentityTests(unittest.TestCase):
    def test_configuration_never_becomes_external_call_anchor_or_success_flag(self):
        for mode in ('legacy', 'modern', 'none', 'partial'):
            for expression in ('a.call.value(n)', 'a.call.gas(n)',
                               'a.call.value(n).gas(n)', 'a.call.gas(n).value(n)'):
                with self.subTest(mode=mode, expression=expression):
                    index, result = prepared(source(expression + ';'), expression, mode)
                    self.assertFalse([a for a in index['anchors'] if a['kind'] == 'external_call'])
                    self.assertEqual(boundaries(result), [])

    def test_actual_invocations_keep_exact_spans_for_both_option_orders(self):
        for mode in ('legacy', 'modern', 'none', 'partial'):
            for expression in ('a.call.value(n)()', 'a.call.gas(n)("")',
                               'a.call.value(n).gas(n)("")', 'a.call.gas(n).value(n)("")'):
                with self.subTest(mode=mode, expression=expression):
                    text = source(expression + ';')
                    index, result = prepared(text, expression, mode)
                    self.assertEqual([text[a['start']:a['end']] for a in index['anchors']
                                      if a['kind'] == 'external_call'], [expression])
                    actual = boundaries(result)
                    self.assertEqual(len(actual), 1)
                    ref = actual[0]['source_refs'][0]
                    self.assertEqual(text[ref['start']:ref['end']], expression)
                    self.assertEqual(actual[0]['external_boundary']['failure_reporting'], 'success_flag')

    def test_configuration_keeps_effectful_argument_helper(self):
        helpers = 'function amount()internal returns(uint){count+=1;return count;}'
        for mode in ('legacy', 'modern', 'none', 'partial'):
            with self.subTest(mode=mode):
                index, result = prepared(source('a.call.value(amount());', helpers), 'a.call.value(amount())', mode)
                self.assertEqual(boundaries(result), [])
                self.assertFalse([a for a in index['anchors'] if a['kind'] == 'external_call'])
                relations = result['audit']['context']['state_relations']
                helper = [r for r in relations if r.get('name') == 'amount']
                self.assertEqual(len(helper), 1)
                self.assertTrue(helper[0]['target_code_ids'])

    def test_inner_actual_call_survives_an_outer_configuration(self):
        text = source('a.call.gas(a.send(n) ? 1 : 2);')
        for mode in ('legacy', 'modern', 'none', 'partial'):
            with self.subTest(mode=mode):
                index, result = prepared(text, 'a.call.gas(a.send(n) ? 1 : 2)', mode)
                self.assertEqual([text[a['start']:a['end']] for a in index['anchors']
                                  if a['kind'] == 'external_call'], ['a.send(n)'])
                self.assertEqual([r['external_boundary']['operation'] for r in boundaries(result)], ['send'])

    def test_user_member_named_value_is_not_erased_as_native_configuration(self):
        text = ('pragma solidity ^0.4.24;contract Receiver{function value(uint n)public returns(bool){return n>0;}}'
                'contract Holder{Receiver public call;function f(uint n)public{call.value(n);}}')
        for mode in ('legacy', 'modern', 'none', 'partial'):
            with self.subTest(mode=mode):
                index, result = prepared(text, 'call.value(n)', mode)
                relations = result['audit']['context']['state_relations']
                calls = [r for r in relations if r.get('name') == 'call.value']
                self.assertEqual(len(calls), 1)
                self.assertNotIn('external_boundary', calls[0])
                self.assertIn(calls[0]['resolution'], ('dynamic', 'resolved', 'lexical_candidate'))

    def test_compiler_bound_user_method_through_call_field_keeps_its_ast_operation(self):
        text = ('pragma solidity ^0.4.24;contract Receiver{function value(uint n)public returns(bool){return n>0;}}'
                'contract C{struct Box{Receiver call;}Box box;function f(uint n)public{box.call.value(n);}}')
        for mode in ('legacy', 'modern'):
            with self.subTest(mode=mode):
                index, result = prepared(text, 'box.call.value(n)', mode)
                calls = [a for a in index['anchors'] if a['kind'] == 'external_call']
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0]['indexing_mode'], 'ast')
                self.assertEqual(boundaries(result), [])
                relation = next(r for r in result['audit']['context']['state_relations']
                                if r.get('name') == 'box.call.value')
                self.assertTrue(relation['target_code_ids'])

    def test_configuration_ast_cannot_hide_a_later_real_call(self):
        text = source('a.call.value(n);a.call.value(n)();')
        index, result = prepared(text, 'a.call.value(n)()', 'legacy')
        self.assertEqual([text[a['start']:a['end']] for a in index['anchors']
                          if a['kind'] == 'external_call'], ['a.call.value(n)()'])
        self.assertEqual(len(boundaries(result)), 1)

    def test_parenthesized_callees_keep_the_full_actual_invocation_span(self):
        for mode in ('legacy', 'modern', 'none', 'partial'):
            for expression in ('(a.call)("")', '(a.call.value(n))("")',
                               '((a.call.value(n)))("")', '(a.call).value(n)("")',
                               '((a.call.value(n)).gas(n))("")'):
                with self.subTest(mode=mode, expression=expression):
                    text = source(expression + ';')
                    index, result = prepared(text, expression, mode)
                    self.assertEqual([text[a['start']:a['end']] for a in index['anchors']
                                      if a['kind'] == 'external_call'], [expression])
                    actual = boundaries(result)
                    self.assertEqual(len(actual), 1)
                    ref = actual[0]['source_refs'][0]
                    self.assertEqual(text[ref['start']:ref['end']], expression)

    def test_parentheses_without_invocation_do_not_execute_configuration(self):
        for mode in ('legacy', 'modern', 'none', 'partial'):
            for expression in ('(a.call)', '(a.call.value(n))', '((a.call.value(n)).gas(n))'):
                with self.subTest(mode=mode, expression=expression):
                    index, result = prepared(source(expression + ';'), expression, mode)
                    self.assertFalse([a for a in index['anchors'] if a['kind'] == 'external_call'])
                    self.assertEqual(boundaries(result), [])

    def test_parenthesized_invocation_preserves_its_effectful_argument_helper(self):
        helpers = 'function amount()internal returns(uint){count+=1;return count;}'
        expression = '(a.call.value(amount()))("")'
        for mode in ('legacy', 'modern', 'none', 'partial'):
            with self.subTest(mode=mode):
                text = source(expression + ';', helpers)
                index, result = prepared(text, expression, mode)
                self.assertEqual([text[a['start']:a['end']] for a in index['anchors']
                                  if a['kind'] == 'external_call'], [expression])
                self.assertEqual(len(boundaries(result)), 1)
                helper = [r for r in result['audit']['context']['state_relations'] if r.get('name') == 'amount']
                self.assertEqual(len(helper), 1)
                self.assertTrue(helper[0]['target_code_ids'])

    def test_grouped_receiver_callee_setter_and_result_distinguish_final_invocation(self):
        for mode in ('legacy', 'modern', 'none', 'partial'):
            for base in ('a.call', '(a.call)', '(a).call', '((a)).call'):
                configurations = (base + '.value(n)', '(' + base + '.value)(n)',
                    '((' + base + '.gas))(n)', '(' + base + '.value(n))',
                    '((' + base + '.value)(n).gas)(n)', '((' + base + '.gas)(n).value)(n)')
                for configured in configurations:
                    for invoked in (False, True):
                        expression = configured + ('("")' if invoked else '')
                        with self.subTest(mode=mode, expression=expression, invoked=invoked):
                            text = source(expression + ';')
                            index, result = prepared(text, expression, mode)
                            self.assertEqual([text[a['start']:a['end']] for a in index['anchors']
                                              if a['kind'] == 'external_call'], [expression] if invoked else [])
                            actual = boundaries(result)
                            self.assertEqual(len(actual), 1 if invoked else 0)
                            if actual:
                                ref = actual[0]['source_refs'][0]
                                self.assertEqual(text[ref['start']:ref['end']], expression)

    def test_grouped_setter_keeps_effectful_helper_for_configuration_and_invocation(self):
        helpers = 'function amount()internal returns(uint){count+=1;return count;}'
        for mode in ('legacy', 'modern', 'none', 'partial'):
            for invoked in (False, True):
                expression = '(a.call.value)(amount())' + ('("")' if invoked else '')
                with self.subTest(mode=mode, invoked=invoked):
                    text = source(expression + ';', helpers)
                    index, result = prepared(text, expression, mode)
                    self.assertEqual([text[a['start']:a['end']] for a in index['anchors']
                                      if a['kind'] == 'external_call'], [expression] if invoked else [])
                    self.assertEqual(len(boundaries(result)), 1 if invoked else 0)
                    helper = [r for r in result['audit']['context']['state_relations'] if r.get('name') == 'amount']
                    self.assertEqual(len(helper), 1)
                    self.assertTrue(helper[0]['target_code_ids'])

    def test_grouped_user_method_keeps_its_compiler_target_without_native_boundary(self):
        text = ('pragma solidity ^0.4.24;contract Receiver{function value(uint n)public returns(bool){return n>0;}}'
                'contract C{struct Box{Receiver call;}Box box;function f(uint n)public{(box.call.value)(n);}}')
        for mode in ('legacy', 'modern', 'partial'):
            with self.subTest(mode=mode):
                index, result = prepared(text, '(box.call.value)(n)', mode)
                self.assertEqual(boundaries(result), [])
                calls = [a for a in index['anchors'] if a['kind'] == 'external_call']
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0]['indexing_mode'], 'ast')
                relations = [r for r in result['audit']['context']['state_relations'] if r.get('name') == 'box.call.value']
                self.assertEqual(len(relations), 1)
                if mode != 'partial':
                    self.assertTrue(relations[0]['target_code_ids'])


if __name__ == '__main__':
    unittest.main()
