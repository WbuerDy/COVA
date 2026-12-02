"""The parser and native response grammar enforce the same protection boundary."""
import copy
import json
import unittest
import jsonschema
from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import constraints, bindings
from tests.evidence.model.test_evidence_packet import LABELS
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.verification.execution.test_result_guard_precision import packet


class PrecisionConstraintTests(unittest.TestCase):
    def test_unproved_rejecting_result_guard_requires_protection_gap(self):
        p = packet('bool success=a.call("");require(success);')
        candidate = p['candidates'][0]
        rules = constraints(p,candidate)
        guard = rules['unresolved_result_guard_ids'][0]
        value = answer(p,protection='does_not_block')
        value['checks']['C1']['protection_evidence'] = [guard]
        schema = grounded.response_format(p,LABELS)['json_schema']['schema']
        with self.assertRaises(ValueError):
            grounded.parse_checks(json.dumps(value),p,LABELS)
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(value,schema)
        value['checks']['C1'].update(protection_status='unknown',verdict='insufficient',
            missing=[dict(kind='control_flow',evidence_id=guard,affects='protection')])
        jsonschema.validate(value,schema)
        self.assertEqual(grounded.parse_checks(json.dumps(value),p,LABELS)[0][0]['verdict'],'insufficient')

    def test_compiler_proved_guard_refutes_and_overwrite_remains_supported(self):
        p=packet('ready=a.call("");require(ready);',True)
        rules=constraints(p,p['candidates'][0])
        self.assertTrue(rules['blocking_proofs'])
        self.assertFalse(rules.get('unresolved_result_guard_ids'))
        schema=grounded.response_format(p,LABELS)['json_schema']['schema']
        choices=schema['properties']['checks']['properties']['C1']['anyOf']
        self.assertEqual({x['properties']['verdict']['enum'][0] for x in choices},{'refuted'})
        value=answer(p,protection='blocks',verdict='refuted')
        value['checks']['C1']['protection_evidence']=[rules['protection_obligations'][0]['guard_id']]
        jsonschema.validate(value,schema)
        self.assertEqual(grounded.parse_checks(json.dumps(value),p,LABELS)[0][0]['verdict'],'refuted')
        p=packet('bool success=a.call("");success=true;require(success);')
        rules=constraints(p,p['candidates'][0])
        self.assertFalse(rules['blocking_proofs'])
        self.assertFalse(rules.get('unresolved_result_guard_ids'))
        value=answer(p,protection='does_not_block')
        value['checks']['C1']['protection_evidence']=[rules['protection_obligations'][0]['guard_id']]
        jsonschema.validate(value,grounded.response_format(p,LABELS)['json_schema']['schema'])
        self.assertEqual(grounded.parse_checks(json.dumps(value),p,LABELS)[0][0]['verdict'],'supported')

    def test_mixed_report_supports_unchecked_call_but_not_unresolved_checked_call(self):
        p=packet('ready=a.call("");require(ready);a.call("");',True)
        rules=constraints(p,p['candidates'][0])
        evaluated=rules['result_guard_evaluations'][0]['operation_id']
        unchecked=next(k for k in bindings(p,p['candidates'][0])['reported_operations'] if k!=evaluated)
        value=answer(p,protection='does_not_block')
        review=value['checks']['C1']
        review.update(risk_evidence=[unchecked],evidence=[unchecked],
                      protection_evidence=[rules['protection_obligations'][0]['guard_id']])
        schema=grounded.response_format(p,LABELS)['json_schema']['schema']
        jsonschema.validate(value,schema)
        self.assertEqual(grounded.parse_checks(json.dumps(value),p,LABELS)[0][0]['verdict'],'supported')
        # A repeated textual quote is ambiguous, so production grants no exact
        # location certificate. Separately exercise an explicitly bound typed
        # aggregate report: each of its two operation IDs is the intended call.
        p=copy.deepcopy(p)
        for fact in p['evidence']:
            if fact['kind']=='report':fact['direct_operation_ids']=list(fact['operation_ids'])
        schema=grounded.response_format(p,LABELS)['json_schema']['schema']
        jsonschema.validate(value,schema)
        self.assertEqual(grounded.parse_checks(json.dumps(value),p,LABELS)[0][0]['verdict'],'supported')
        review.update(risk_evidence=[evaluated],evidence=[evaluated])
        with self.assertRaises(jsonschema.ValidationError):jsonschema.validate(value,schema)
        with self.assertRaises(ValueError):grounded.parse_checks(json.dumps(value),p,LABELS)


if __name__=='__main__':unittest.main()
