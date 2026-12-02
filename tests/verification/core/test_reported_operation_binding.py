"""A valid source fact outside the reported operation cannot establish its risk."""
import json
import unittest
import jsonschema
import xgrammar as xgr
from contract_evidence.evidence.protocol import evidence_grounded as g
from contract_evidence.verification.core.evidence_grounding import bindings, validate_assessment
from contract_evidence.evidence.runtime.evidence_inference import output_constraint
from tests.evidence.model.test_evidence_packet import record
from tests.evidence.protocol.test_evidence_grounded import answer

LABELS=['SWC-105','no_target']


def packet():
    source='contract C{uint amount;function set() public{amount=1;}function f(address a) public{a.transfer(amount);}}'
    return g.prepare_evidence(record(source,[('SWC-105','a.transfer(amount)')]),LABELS)['packet']


class ReportedOperationBindingTests(unittest.TestCase):
    def check(self,value,want):
        p=packet();schema=g.response_format(p,LABELS)
        self.assertEqual(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value),want)
        wire=output_constraint(schema,'compact_grammar')['structured_outputs']['grammar']
        compiled=xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(wire)
        self.assertEqual(xgr.GrammarMatcher(compiled).accept_string(json.dumps(value,separators=(',',':'))),want)
        if want:g.parse_checks(json.dumps(value),p,LABELS)
        else:
            with self.assertRaises(ValueError):g.parse_checks(json.dumps(value),p,LABELS)

    def test_met_risk_must_cite_its_reported_operation(self):
        p=packet();value=answer(p)
        state=next(f['id'] for f in p['evidence'] if f['kind']=='state_relation')
        value['checks']['C1']['risk_evidence']=[state]
        self.check(value,False)
        with self.assertRaises(ValueError):validate_assessment(p,p['candidates'][0],value['checks']['C1'])

    def test_supported_witness_must_include_reported_operation(self):
        p=packet();value=answer(p)
        value['checks']['C1']['evidence']=[next(f['id'] for f in p['evidence'] if f['kind']=='state_relation')]
        self.check(value,False)

    def test_related_state_and_reported_operation_can_be_cited_in_either_order(self):
        p=packet();root=bindings(p,p['candidates'][0])['reported_operations'][0]
        state=next(f['id'] for f in p['evidence'] if f['kind']=='state_relation')
        for refs in ([root],[root,state],[state,root]):
            value=answer(p);value['checks']['C1'].update(risk_evidence=refs,evidence=refs)
            self.check(value,True)

    def test_operation_binding_keeps_existing_semantic_first_witness_requirement(self):
        p=packet();value=answer(p);root=bindings(p,p['candidates'][0])['reported_operations'][0]
        function=next(f['id'] for f in p['evidence'] if f['kind']=='function')
        value['checks']['C1']['evidence']=[function,root]
        self.check(value,False)

    def test_target_specific_control_expectation_accepts_other_category_refutation(self):
        from scripts.analysis.validate_evidence_controls import assess_control
        row=dict(id='control',status='ok',prediction=dict(label='SWC-107'),calls=1,usage={},reason='completed',
                 evidence_packet=dict(candidates=[dict(id='C1',category='SWC-107'),dict(id='C2',category='SWC-105')]),
                 checks=[dict(candidate_id='C1',verdict='supported'),dict(candidate_id='C2',verdict='refuted')])
        expected=dict(status='ok',label='SWC-107',target_verdict='supported')
        self.assertTrue(assess_control(row,expected)['matched'])
        row['checks']=row['checks'][1:]
        self.assertFalse(assess_control(row,expected)['matched'])


if __name__=='__main__':unittest.main()
