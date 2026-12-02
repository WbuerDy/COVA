"""A configured function value cannot establish a false-return call trigger."""
import copy
import json
import unittest

from contract_evidence.verification.core.evidence_grounding import constraints
from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from tests.evidence.protocol.test_evidence_reasoning import ignored, LABELS
from tests.evidence.model.test_evidence_packet import record


class SuccessFlagInvocationTests(unittest.TestCase):
    def packet(self):
        packet = prepare_evidence(ignored(), LABELS)['packet']
        operation = next(f for f in packet['evidence'] if f.get('operation') == 'external_call')
        return packet, operation

    def triggers(self, packet):
        return [t for t in constraints(packet, packet['candidates'][0])['conditional_risk']
                if t['rule'] == 'reported_success_flag']

    def test_existing_boundary_cannot_turn_configuration_into_execution(self):
        for roles in [('call_value',), ('call_gas',), ('call_value', 'call_gas'),
                      ('call_gas', 'call_value')]:
            with self.subTest(roles=roles):
                packet, op = self.packet()
                callee = op['expression']['callee']
                for role in roles:
                    callee = dict(kind='call', callee=dict(kind='member', role=role, base=callee),
                                  arguments=[dict(kind='literal', value=1)])
                op['expression'] = callee
                self.assertEqual(self.triggers(packet), [])

    def test_actual_invocation_after_configuring_options_keeps_trigger(self):
        for roles in [(), ('call_value',), ('call_gas',), ('call_value', 'call_gas'),
                      ('call_gas', 'call_value')]:
            with self.subTest(roles=roles):
                packet, op = self.packet()
                callee = op['expression']['callee']
                for role in roles:
                    callee = dict(kind='call', callee=dict(kind='member', role=role, base=callee),
                                  arguments=[dict(kind='literal', value=1)])
                op['expression']['callee'] = callee
                self.assertTrue(self.triggers(packet))

    def test_modern_options_need_outer_invocation(self):
        packet, op = self.packet()
        options = dict(kind='call_options', callee=copy.deepcopy(op['expression']['callee']),
                       options=[dict(role='call_value', operand=dict(kind='literal', value=1))])
        op['expression']['callee'] = options
        self.assertTrue(self.triggers(packet))
        op['expression'] = options
        self.assertEqual(self.triggers(packet), [])

    def test_missing_or_mismatched_expression_cannot_borrow_success_channel(self):
        for expression in [{}, dict(kind='unknown_expression'), dict(kind='lexical_features'),
                dict(kind='call', callee=dict(kind='member', role='transfer'), arguments=[]),
                dict(kind='call', callee=dict(kind='symbol', id='V1'), arguments=[])]:
            with self.subTest(expression=expression):
                packet, op = self.packet()
                op['expression'] = expression
                self.assertEqual(self.triggers(packet), [])

    def test_parenthesized_invocation_keeps_trigger_but_tuple_configuration_does_not(self):
        packet, op = self.packet()
        member = copy.deepcopy(op['expression']['callee'])
        configuration = dict(kind='call', callee=dict(kind='member', role='call_value',
            base=dict(kind='tuple', operands=[member])), arguments=[dict(kind='literal', value=1)])
        op['expression']['callee'] = dict(kind='tuple', operands=[configuration])
        self.assertTrue(self.triggers(packet))
        configuration['callee'] = dict(kind='tuple', operands=[configuration['callee']])
        self.assertTrue(self.triggers(packet))
        op['expression'] = dict(kind='tuple', operands=[configuration])
        self.assertFalse(self.triggers(packet))

    def test_unlocated_call_report_cannot_use_surrounding_state_writes_as_risk(self):
        from contract_evidence.evidence.protocol import evidence_grounded as grounded
        from contract_evidence.verification.core.evidence_grounding import validate_assessment
        from tests.evidence.protocol.test_evidence_grounded import answer
        source = 'contract C {uint paid;function f(address a) public {a.call.value(1);paid+=1;}}'
        p = grounded.prepare_evidence(record(source, [('SWC-104', 'a.call.value(1)')]), LABELS)['packet']
        c = p['candidates'][0]
        self.assertEqual(c['alignment'], 'unlocated')
        schema = grounded.response_format(p, LABELS)['json_schema']['schema']['properties']['checks']['properties'][c['id']]
        self.assertEqual({v for branch in schema['anyOf'] for v in branch['properties']['verdict']['enum']}, {'insufficient'})
        with self.assertRaisesRegex(ValueError, 'grounded_call_location_required'):
            validate_assessment(p, c, answer(p)['checks'][c['id']])
        report = next(f['id'] for f in p['evidence'] if f['kind'] == 'report')
        value = answer(p, risk='unknown', verdict='insufficient',
                       missing=[dict(kind='source_location', evidence_id=report, affects='risk')])
        value['checks'][c['id']].update(risk_evidence=[], evidence=[])
        checks, prediction = grounded.parse_checks(json.dumps(value), p, LABELS)
        self.assertEqual(checks[0]['verdict'], 'insufficient')
        self.assertIsNone(prediction)
