"""Staged candidate review must distinguish decisive gaps from irrelevant unknowns."""
import copy
import importlib.util
import json
import unittest
from contract_evidence.evidence.model.evidence_packet import prepare_evidence
from contract_evidence.evidence.runtime.evidence_inference import output_constraint
from tests.evidence.model.test_evidence_packet import record, LABELS
from scripts.analysis.validate_evidence_controls import controls, LABELS as CONTROL_LABELS


def ignored():
    return record('contract C {function f(address a) public {a.call("");}}', [('SWC-104','a.call("")')],truth='PRIVATE_TRUTH_CANARY')


def response(packet,*,risk='met',protection='not_applicable',verdict='supported',missing=None):
    c=packet['candidates'][0];facts=[f for f in packet['evidence'] if f['id'] in c['evidence_ids']]
    ops=sorted({oid for f in facts if f['kind']=='report' for oid in f['operation_ids']})
    guards=sorted(f['id'] for f in facts if f['kind']=='guard')
    writes=sorted(f['id'] for f in facts if f.get('operation')=='state_write')
    semantic=next(f['id'] for f in facts if f['kind'] in ('operation','call_relation','state_relation','library_summary'))
    return dict(checks={c['id']:dict(reviewed_operations=ops,reviewed_guards=guards,reviewed_state_writes=writes,
        risk_observation='Candidate trigger at '+semantic,risk_status=risk,risk_evidence=[semantic],
        protection_observation='Review scoped checks under the trigger',protection_status=protection,
        protection_evidence=[guards[0]] if protection=='blocks' and guards else [],
        verdict=verdict,evidence=[semantic],reason='Bound candidate review',missing=missing or [])})


class StagedReasoningTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.evidence.protocol.evidence_reasoning'), 'Staged reasoner is missing')
        from contract_evidence.evidence.protocol import evidence_reasoning
        self.v6=evidence_reasoning

    def test_complete_discarded_call_has_no_irrelevant_callee_or_structure_gap(self):
        p=prepare_evidence(ignored(),LABELS)['packet'];c=p['candidates'][0]
        self.assertEqual(self.v6.gap_options(p,c),[])
        bad=response(p,risk='unknown',protection='not_applicable',verdict='insufficient',
            missing=[dict(kind='call_target',evidence_id='D1',affects='risk')])
        with self.assertRaises(ValueError):self.v6.parse_checks(json.dumps(bad),p,LABELS)
        checks,pred=self.v6.parse_checks(json.dumps(response(p)),p,LABELS)
        self.assertEqual(checks[0]['verdict'],'supported');self.assertEqual(pred['label'],'SWC-104')

    def test_reading_cards_keep_source_truth_and_names_local(self):
        p=prepare_evidence(ignored(),LABELS)['packet'];before=copy.deepcopy(p)
        messages=self.v6.render(p,LABELS,self.v6.instruction(p),execution_order=True)
        value=json.loads(messages[1]['content'])
        self.assertIn('reasoning_cards',value);self.assertIn('fact_reading',value)
        self.assertIn('discarded',messages[1]['content'])
        self.assertNotIn('PRIVATE_',json.dumps(messages));self.assertNotIn('a.call',json.dumps(messages))
        self.assertNotIn('function f',json.dumps(messages));self.assertEqual(p,before)

    def test_supplied_post_call_state_write_cannot_be_omitted(self):
        s='contract C {mapping(address=>uint) credit;function f() public {msg.sender.call.value(credit[msg.sender])("");credit[msg.sender]=0;}}'
        p=prepare_evidence(record(s,[('SWC-107','msg.sender.call.value(credit[msg.sender])("")')]),LABELS)['packet']
        value=response(p);self.assertTrue(value['checks']['C1']['reviewed_state_writes'])
        value['checks']['C1']['reviewed_state_writes']=[]
        with self.assertRaises(ValueError):self.v6.parse_checks(json.dumps(value),p,LABELS)
        text=self.v6.render(p,LABELS,self.v6.instruction(p),execution_order=True)[1]['content']
        self.assertIn('after',text);self.assertIn('source order',text)

    def test_unknown_authorization_and_helper_remain_real_gaps(self):
        p=prepare_evidence(controls()[0][4],CONTROL_LABELS)['packet']
        guard=next(f for f in p['evidence'] if f.get('guard_kind')=='modifier_application')
        options=self.v6.gap_options(p,p['candidates'][0])
        self.assertIn(dict(kind='modifier_binding',evidence_id=guard['id']),options)
        value=response(p,protection='unknown',verdict='insufficient',missing=[dict(kind='modifier_binding',evidence_id=guard['id'],affects='protection')])
        checks,pred=self.v6.parse_checks(json.dumps(value),p,CONTROL_LABELS)
        self.assertIsNone(pred);self.assertEqual(checks[0]['missing'],[dict(kind='modifier_binding',evidence_id=guard['id'])])
        s='contract C {function f(address a) public {bool ok=a.call("");require(valid(ok));}}'
        p=prepare_evidence(record(s,[('SWC-104','a.call("")')]),LABELS)['packet']
        dep=next(f for f in p['evidence'] if f.get('condition_dependency_ids'))['condition_dependency_ids'][0]
        self.assertIn(dict(kind='call_target',evidence_id=dep),self.v6.gap_options(p,p['candidates'][0]))

    def test_risk_protection_verdict_and_gap_dependency_must_agree(self):
        p=prepare_evidence(controls()[0][0],CONTROL_LABELS)['packet']
        value=response(p,protection='blocks',verdict='refuted')
        self.assertEqual(self.v6.parse_checks(json.dumps(value),p,CONTROL_LABELS)[1]['label'],'no_target')
        for change in [dict(verdict='supported'),dict(protection_evidence=[]),dict(risk_evidence=['R1'])]:
            bad=copy.deepcopy(value);bad['checks']['C1'].update(change)
            with self.assertRaises(ValueError):self.v6.parse_checks(json.dumps(bad),p,CONTROL_LABELS)

    def test_native_compact_grammar_rejects_unknown_when_no_decisive_gap_exists(self):
        import xgrammar as xgr
        p=prepare_evidence(ignored(),LABELS)['packet']
        wire=output_constraint(self.v6.response_format(p,LABELS),'compact_grammar')
        g=xgr.Grammar.from_ebnf(wire['structured_outputs']['grammar'])
        compiled=xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(g)
        valid=response(p);encoded=lambda x:json.dumps(x,separators=(',',':'))
        self.assertTrue(xgr.GrammarMatcher(compiled).accept_string(encoded(valid)))
        valid['checks']['C1']['risk_status']='unknown'
        self.assertFalse(xgr.GrammarMatcher(compiled).accept_string(encoded(valid)))

    def test_assessments_require_bounded_observations_before_statuses(self):
        p=prepare_evidence(ignored(),LABELS)['packet']
        branch=self.v6.response_format(p,LABELS)['json_schema']['schema']['properties']['checks']['properties']['C1']['anyOf'][0]
        fields=list(branch['properties'])
        self.assertIn('risk_observation',fields)
        self.assertIn('protection_observation',fields)
        self.assertLess(fields.index('risk_observation'),fields.index('risk_status'))
        self.assertLess(fields.index('protection_observation'),fields.index('protection_status'))
        value=response(p);value['checks']['C1']['protection_observation']='x'*49
        with self.assertRaises(ValueError):self.v6.parse_checks(json.dumps(value),p,LABELS)

    def test_unknown_compiler_behavior_is_a_real_gap_not_missing_syntax(self):
        s='contract C {function f(uint x,uint y) public returns(uint){return x-y;}}'
        p=prepare_evidence(record(s,[('SWC-101','x-y')]),LABELS)['packet']
        oid=next(f['id'] for f in p['evidence'] if f.get('operation')=='arithmetic')
        gap=dict(kind='compiler_semantics',evidence_id=oid)
        self.assertIn(gap,self.v6.gap_options(p,p['candidates'][0]))
        value=response(p,protection='unknown',verdict='insufficient',missing=[dict(gap,affects='protection')])
        checks,pred=self.v6.parse_checks(json.dumps(value),p,LABELS)
        self.assertIsNone(pred);self.assertEqual(checks[0]['missing'],[gap])
        from contract_evidence.evidence.runtime.evidence_supplement import validate_requests
        with self.assertRaises(ValueError):validate_requests([gap],p,p['candidates'][0],'insufficient')

    def test_claimed_ineffective_protection_requires_own_witness(self):
        p=prepare_evidence(controls()[0][0],CONTROL_LABELS)['packet']
        value=response(p,protection='does_not_block')
        self.assertEqual(value['checks']['C1']['protection_evidence'],[])
        with self.assertRaises(ValueError):self.v6.parse_checks(json.dumps(value),p,CONTROL_LABELS)
        import xgrammar as xgr
        wire=output_constraint(self.v6.response_format(p,CONTROL_LABELS),'compact_grammar')
        compiled=xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(xgr.Grammar.from_ebnf(wire['structured_outputs']['grammar']))
        self.assertFalse(xgr.GrammarMatcher(compiled).accept_string(json.dumps(value,separators=(',',':'))))

    def test_array_element_width_unknown_is_not_hidden_by_complete_syntax(self):
        source='contract C {function f(uint8[] memory a,uint i) public returns(uint8){require(a[i]<=255);return a[i]+1;}}'
        packets=[prepare_evidence(record(s,[('SWC-101','a[i]+1')]),LABELS)['packet']
                 for s in (source,source.replace('uint8','uint16'))]
        self.assertEqual(packets[0],packets[1])  # Current extractor cannot distinguish these types.
        p=packets[0];oid=next(f['id'] for f in p['evidence'] if f.get('operation')=='arithmetic')
        gap=dict(kind='type_semantics',evidence_id=oid)
        self.assertIn(gap,self.v6.gap_options(p,p['candidates'][0]))
        value=response(p,risk='unknown',protection='not_applicable',verdict='insufficient',missing=[dict(gap,affects='risk')])
        self.assertIsNone(self.v6.parse_checks(json.dumps(value),p,LABELS)[1])
        import xgrammar as xgr
        wire=output_constraint(self.v6.response_format(p,LABELS),'compact_grammar')
        compiled=xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(xgr.Grammar.from_ebnf(wire['structured_outputs']['grammar']))
        self.assertTrue(xgr.GrammarMatcher(compiled).accept_string(json.dumps(value,separators=(',',':'))))


if __name__=='__main__':unittest.main()
