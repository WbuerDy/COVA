"""Exact compiler assignments must retain authority through lexical anchors."""
import copy
import json
import unittest

import jsonschema
import xgrammar as xgr

from tests.verification.execution.test_operation_protection_bindings import compiled, LABELS
from tests.evidence.model.test_evidence_packet import record
from tests.evidence.protocol.test_evidence_grounded import answer
from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from contract_evidence.verification.core.evidence_grounding import bindings, validate_assessment
from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.evidence.runtime.evidence_inference import output_constraint


class CompoundProvenanceTests(unittest.TestCase):
    def fixture(self, operator='+=', same_branch=False, compiler=True):
        call = 'target.delegatecall("x")'
        check = 'require(msg.sender==address(9));'
        body = ('if(choose){' + check + call + ';}' if same_branch else
                'if(choose){' + check + '}else{' + call + ';}')
        source = ('contract C{function f(address target,bool choose,uint n)public{n'
                  + operator + '1;' + body + '}}')
        return (compiled(source, 'SWC-112', call) if compiler else
                prepare_evidence(record('pragma solidity 0.4.26;' + source, [('SWC-112', call)]), LABELS)['packet'])

    def assert_claim(self, packet, allowed):
        guard = next(f['id'] for f in packet['evidence'] if f.get('guard_kind') == 'require')
        value = answer(packet, protection='blocks', verdict='refuted')
        value['checks']['C1']['protection_evidence'] = [guard]
        schema = grounded.response_format(packet, LABELS)
        self.assertEqual(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value), allowed)
        grammar = output_constraint(schema, 'compact_grammar')['structured_outputs']['grammar']
        matcher = xgr.GrammarMatcher(xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(grammar))
        self.assertEqual(matcher.accept_string(json.dumps(value, separators=(',', ':'))), allowed)
        if allowed:
            grounded.parse_checks(json.dumps(value), packet, LABELS)
        else:
            with self.assertRaisesRegex(ValueError, 'grounded_protection_path'):
                validate_assessment(packet, packet['candidates'][0], value['checks']['C1'])
            with self.assertRaises(ValueError):
                grounded.parse_checks(json.dumps(value), packet, LABELS)

    def test_compound_parameter_update_does_not_hide_incompatible_guard(self):
        # Removing exact compiler provenance lets an opposite-branch guard
        # incorrectly refute the delegatecall, despite a complete local body.
        for operator in ('+=', '-=', '*=', '/=', '%='):
            with self.subTest(operator=operator):
                packet = self.fixture(operator)
                self.assert_claim(packet, False)

    def test_same_branch_protection_remains_admissible_with_compound_update(self):
        self.assert_claim(self.fixture(same_branch=True), True)

    def test_missing_compiler_ast_does_not_grant_path_authority(self):
        packet = self.fixture(compiler=False)
        self.assertFalse(bindings(packet, packet['candidates'][0])['protection_path_exclusions'])
        self.assertTrue(any(f.get('operation') == 'arithmetic' and f.get('indexing_mode') == 'lexical_fallback'
                            for f in packet['evidence']))

    def test_enclosing_lexical_range_is_not_an_exact_assignment_certificate(self):
        packet = compiled('contract C{function f(uint n,address a)public{for(n+=1;n<5;n++){a.call("");}}}',
                          'SWC-104', 'a.call("")')
        # A compiler assignment inside a larger lexical fragment does not
        # certify that fragment or establish a complete acyclic invocation.
        self.assertFalse(bindings(packet, packet['candidates'][0])['protection_path_exclusions'])
        self.assertTrue(any(f.get('operation') == 'arithmetic' and f.get('indexing_mode') == 'lexical_fallback'
                            for f in packet['evidence']))

    def test_state_read_is_not_relabelled_as_immutable_input(self):
        packet = compiled('contract C{uint count;function f(address a,bool choose)public{count+=1;'
                          'if(choose){require(msg.sender==address(9));}else{a.delegatecall("");}}}',
                          'SWC-112', 'a.delegatecall("")')
        self.assertFalse(bindings(packet, packet['candidates'][0])['protection_path_exclusions'])
        self.assert_claim(packet, True)

    def test_conflicting_compiler_assignments_cannot_grant_arithmetic_authority(self):
        source = 'pragma solidity 0.4.26;contract C{function f(uint n)public{n += 1;}}'
        start = source.index('n += 1')
        first = dict(id=10, nodeType='Assignment', operator='+=', src=f'{start}:6:0',
                     leftHandSide=dict(id=11, nodeType='Identifier', name='n', referencedDeclaration=101, src=f'{start}:1:0'),
                     rightHandSide=dict(id=12, nodeType='Literal', kind='number', value='1', src=f'{start+5}:1:0'))
        for operator in ('+=', '-='):
            second = copy.deepcopy(first)
            second.update(id=20, operator=operator)
            second['leftHandSide']['id'] = 21
            second['rightHandSide']['id'] = 22
            ast = dict(ast=dict(nodeType='SourceUnit', id=1, src=f'0:{len(source)}:0', nodes=[first, second]))
            packet = prepare_evidence(record(source, [('SWC-101', 'n += 1')], compiler_ast=ast), LABELS)['packet']
            operation = next(f for f in packet['evidence'] if f.get('operation') == 'arithmetic')
            self.assertEqual(operation['indexing_mode'], 'lexical_fallback')


if __name__ == '__main__':
    unittest.main()
