"""A candidate-wide refutation must retain each operation's witness relation."""
import copy
import json
import unittest

import jsonschema
import xgrammar as xgr

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import bindings, constraints, validate_assessment
from contract_evidence.evidence.runtime.evidence_inference import output_constraint
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.verification.execution.test_operation_protection_bindings import compiled, LABELS


class RelationalJudgmentTests(unittest.TestCase):
    def packet(self, *, protected=False, quotes=None):
        return compiled(
            'contract C{uint n;function f(uint x,uint y,bool flag)public{'
            'if(flag){require(x>=y);n=x-y;}else{'
            + ('require(y>=x);' if protected else '') + 'n=y-x;}}}',
            'SWC-101', ['x-y', 'y-x'] if quotes is None else quotes)

    def value(self, packet, witnesses, *, risk_operations=None):
        value = answer(packet, protection='blocks', verdict='refuted')
        review = value['checks'][packet['candidates'][0]['id']]
        if risk_operations:
            review['risk_evidence'] = risk_operations
            review['evidence'] = risk_operations
        review['protection_evidence'] = witnesses
        return value

    def acceptance(self, packet, value):
        schema = grounded.response_format(packet, LABELS)
        schema_accepts = jsonschema.Draft202012Validator(
            schema['json_schema']['schema']).is_valid(value)
        grammar = output_constraint(schema, 'compact_grammar')['structured_outputs']['grammar']
        matcher = xgr.GrammarMatcher(xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(grammar))
        grammar_accepts = matcher.accept_string(json.dumps(value, separators=(',', ':')))
        try:
            validate_assessment(packet, packet['candidates'][0],
                                value['checks'][packet['candidates'][0]['id']])
            direct_accepts = True
        except ValueError:
            direct_accepts = False
        try:
            grounded.parse_checks(json.dumps(value), packet, LABELS)
            parser_accepts = True
        except ValueError:
            parser_accepts = False
        return schema_accepts, grammar_accepts, direct_accepts, parser_accepts

    def test_added_report_operation_cannot_rescue_opposite_branch_guard(self):
        for quotes in (['y-x'], ['x-y', 'y-x']):
            packet = self.packet(quotes=quotes)
            guard = next(f['id'] for f in packet['evidence'] if f.get('guard_kind') == 'require')
            operations = bindings(packet, packet['candidates'][0])['reported_operations']
            # Omitting the unsafe operation from risk_evidence cannot turn a
            # candidate-wide refutation into a local protection claim either.
            for risk_operations in ([operations[-1]], [operations[0]], operations):
                with self.subTest(quotes=quotes, risk_operations=risk_operations):
                    value = self.value(packet, [guard], risk_operations=risk_operations)
                    self.assertEqual(self.acceptance(packet, value), (False,) * 4)

    def test_each_separate_protection_can_cover_its_own_operation(self):
        packet = self.packet(protected=True)
        guards = [f['id'] for f in packet['evidence'] if f.get('guard_kind') == 'require']
        for witnesses, accepted in ((guards, True), (guards[::-1], True),
                                    ([guards[0], guards[0]], False),
                                    ([guards[0], guards[1], guards[0]], True)):
            with self.subTest(witnesses=witnesses):
                self.assertEqual(self.acceptance(packet, self.value(packet, witnesses)), (accepted,) * 4)

    def test_three_branches_require_coverage_for_the_third_operation(self):
        packet = compiled('contract C{uint n;function f(uint x,uint y,uint z,bool a,bool b)public{'
                          'if(a){require(x>=1);n=x-1;}else if(b){require(y>=2);n=y-2;}'
                          'else{require(z>=3);n=z-3;}}}', 'SWC-101', ['x-1', 'y-2', 'z-3'])
        guards = [f['id'] for f in packet['evidence'] if f.get('guard_kind') == 'require']
        self.assertEqual(len(guards), 3)
        for witnesses, accepted in ((guards[:2], False), (guards, True), (guards[::-1], True)):
            with self.subTest(witnesses=witnesses):
                self.assertEqual(self.acceptance(packet, self.value(packet, witnesses)), (accepted,) * 4)

    def test_one_shared_protection_can_cover_both_operations(self):
        packet = compiled('contract C{uint n;function f(uint x,uint y,bool flag)public{'
                          'require(x==y);if(flag){n=x-y;}else{n=y-x;}}}',
                          'SWC-101', ['x-y', 'y-x'])
        guard = next(f['id'] for f in packet['evidence'] if f.get('guard_kind') == 'require')
        self.assertEqual(self.acceptance(packet, self.value(packet, [guard])), (True,) * 4)

    def test_many_separate_protections_have_a_complete_bounded_representation(self):
        for count in (4, 6):
            with self.subTest(operations=count):
                branches = ''.join(
                    ('if' if index == 0 else 'else if') + f'(which=={index})'
                    + '{require(x>=' + str(index+1) + ');n=x-' + str(index+1) + ';}'
                    for index in range(count))
                packet = compiled('contract C{uint n;function f(uint x,uint which)public{'
                                  + branches + '}}', 'SWC-101',
                                  [f'x-{index+1}' for index in range(count)])
                guards = {fact['id'] for fact in packet['evidence']
                          if fact.get('guard_kind') == 'require'}
                data = json.loads(grounded.render(packet, LABELS, grounded.instruction(packet))[1]['content'])
                slots = data['response_contract'].get('protection_witness_slots', {}).get('C1')
                self.assertIsNotNone(slots)
                witnesses = [next(key for key in slot if key in guards) for slot in slots]
                self.assertEqual(set(witnesses), guards)
                self.assertEqual(self.acceptance(packet, self.value(packet, witnesses)), (True,) * 4)
                bad = self.value(packet, [witnesses[0]] * len(witnesses))
                self.assertEqual(self.acceptance(packet, bad), (False,) * 4)
                # The ordered long representation must not enumerate n! lists.
                schema = grounded.response_format(packet, LABELS)
                self.assertLess(len(json.dumps(schema)), 200_000)
                self.assertGreaterEqual(grounded.output_reserve(packet),
                                        864 + 16 * max(len(f['id']) for f in packet['evidence'])
                                        + (len(slots)-3) * 10)

    def test_incomplete_paths_preserve_unknown_without_synthesizing_a_proof(self):
        packet = self.packet()
        for fact in packet['evidence']:
            if fact['kind'] == 'function':
                fact.pop('modifier_count', None)
        candidate = packet['candidates'][0]
        self.assertFalse(bindings(packet, candidate)['protection_path_exclusions'])
        self.assertFalse(constraints(packet, candidate)['blocking_proofs'])
        report = next(f['id'] for f in packet['evidence'] if f['kind'] == 'report')
        value = answer(packet, risk='unknown', verdict='insufficient',
                       missing=[dict(kind='risk_relation', evidence_id=report, affects='risk')])
        self.assertEqual(self.acceptance(packet, value), (True,) * 4)

    def test_nonblocking_citation_does_not_require_global_protection_coverage(self):
        packet = self.packet()
        guard = next(f['id'] for f in packet['evidence'] if f.get('guard_kind') == 'require')
        value = answer(packet, protection='does_not_block')
        value['checks'][packet['candidates'][0]['id']]['protection_evidence'] = [guard]
        # The unsafe operation now has a replayed execution witness. Preserve
        # this test's nonblocking-citation check while citing that actual site.
        value['checks'][packet['candidates'][0]['id']]['risk_evidence'] = ['O5']
        value['checks'][packet['candidates'][0]['id']]['evidence'] = ['O5']
        self.assertEqual(self.acceptance(packet, value), (True,) * 4)

    def test_model_receives_operation_scopes_without_packet_mutation(self):
        packet = self.packet()
        before = copy.deepcopy(packet)
        candidate = packet['candidates'][0]
        facts = packet['evidence']
        guard = next(f['id'] for f in facts if f.get('guard_kind') == 'require')
        operations = [f for f in facts if f.get('operation') == 'arithmetic']
        data = json.loads(grounded.render(packet, LABELS, grounded.instruction(packet))[1]['content'])
        scopes = data['reasoning_cards'][0]['operation_bindings'].get('operation_protection_scopes', {})
        for operation in operations:
            with self.subTest(operation=operation['id']):
                self.assertIn(operation['id'], scopes)
                if operation['control_path'][-1]['branch'] == 'false_branch':
                    self.assertNotIn(guard, scopes[operation['id']])
                else:
                    self.assertIn(guard, scopes[operation['id']])
        self.assertEqual(packet, before)


if __name__ == '__main__':
    unittest.main()
