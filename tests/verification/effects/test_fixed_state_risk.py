"""Fixed operand risk is distinct from path reachability and protection."""
import copy
import json
import unittest

import jsonschema
import xgrammar as xgr

from tests.verification.execution.test_operation_protection_bindings import compiled, LABELS
from tests.evidence.protocol.test_evidence_grounded import answer
from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import constraints, validate_assessment
from contract_evidence.evidence.runtime.evidence_inference import output_constraint


class FixedStateRiskTests(unittest.TestCase):
    def packet(self, declaration='uint total;', extra='', body='require(total<=1);total-1;',
               quote='total-1', params=''):
        return compiled('contract C{'+declaration+extra+'function f('+params+')public{'+body+'}}',
                        'SWC-101', quote)

    def rules(self, p):return constraints(p,p['candidates'][0])

    def transports(self,p,value,want):
        schema=grounded.response_format(p,LABELS)
        self.assertEqual(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value),want)
        grammar=output_constraint(schema,'compact_grammar')['structured_outputs']['grammar']
        compiler=xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(grammar)
        self.assertEqual(xgr.GrammarMatcher(compiler).accept_string(json.dumps(value,separators=(',',':'))),want)
        if want:
            validate_assessment(p,p['candidates'][0],value['checks']['C1'])
            grounded.parse_checks(json.dumps(value),p,LABELS)
        else:
            with self.assertRaises(ValueError):validate_assessment(p,p['candidates'][0],value['checks']['C1'])
            with self.assertRaises(ValueError):grounded.parse_checks(json.dumps(value),p,LABELS)

    def test_exact_fixed_values_evaluate_wrap_and_in_range(self):
        for declaration,extra,expr,bits,values,result,wrapped in [
            ('uint total;','','total-1',256,[0,1],-1,2**256-1),
            ('uint8 total=255;','','total+1',8,[255,1],256,0),
            ('uint total=1;','','total-1',256,[1,1],0,0),
            ('uint total=1;','constructor()public{total=0;}','total-1',256,[0,1],-1,2**256-1),
            ('uint8 total=255;uint8 other=1;','','total+other',8,[255,1],256,0)]:
            with self.subTest(declaration=declaration,extra=extra):
                p=self.packet(declaration,extra,expr+';',expr)
                rows=self.rules(p).get('fixed_state_arithmetic_evaluations',[])
                self.assertEqual(len(rows),1)
                row=rows[0]
                self.assertEqual((row['operand_values'],row['bits'],row['mathematical_result'],row['wrapped_result']),
                                 (values,bits,result,wrapped))
                self.assertEqual(row['out_of_range'],result!=wrapped)
                self.assertEqual(row['evidence_ids'][-1],row['operation_id'])

    def test_fixed_risk_gap_is_rejected_in_all_transports(self):
        p=self.packet();rules=self.rules(p)
        state=next(f['id'] for f in p['evidence'] if f['kind']=='state_relation')
        bad=answer(p,risk='unknown',verdict='insufficient',
            missing=[dict(kind='state_binding',evidence_id=state,affects='risk')])
        self.transports(p,bad,False)
        self.assertIn(state,rules.get('resolved_risk_state_ids',[]))
        self.assertNotIn(state,rules.get('state_guard_risk_state_ids',[]))
        self.assertNotIn(dict(kind='state_binding',evidence_id=state),
                         grounded.assessment_gap_options(p,p['candidates'][0],'risk'))
        guard=next(f['id'] for f in p['evidence'] if f.get('guard_kind')=='require')
        good=answer(p,protection='does_not_block')
        good['checks']['C1']['protection_evidence']=[guard]
        self.transports(p,good,True)

    def test_independent_and_later_blockers_and_protection_gaps_remain(self):
        for body in ('require(other==0);require(total<=1);total-1;',
                     'require(total<=1);total-1;require(other==0);'):
            p=self.packet('uint total;uint other=1;',body=body)
            self.assertTrue(self.rules(p).get('resolved_risk_state_ids'))
            guard=next(f['id'] for f in p['evidence'] if f.get('guard_kind')=='require'
                       and f['condition'].get('operator')=='==')
            good=answer(p,protection='blocks',verdict='refuted')
            good['checks']['C1']['protection_evidence']=[guard]
            self.transports(p,good,True)
            state=self.rules(p)['resolved_risk_state_ids'][0]
            unresolved=answer(p,protection='unknown',verdict='insufficient',
                missing=[dict(kind='state_binding',evidence_id=state,affects='protection')])
            self.transports(p,unresolved,True)

    def test_unknown_lifecycle_and_dynamic_operands_keep_risk_gap(self):
        for extra,body,params in [('function set(uint x)public{total=x;}','require(total<=1);total-1;',''),
                                  ('constructor(bool unused)public{}','require(total<=1);total-1;',''),
                                  ('','require(total<=amount);total-amount;','uint amount')]:
            quote='total-amount' if params else 'total-1'
            p=self.packet(extra=extra,body=body,quote=quote,params=params)
            self.assertFalse(self.rules(p).get('fixed_state_arithmetic_evaluations'))
            state=next(f['id'] for f in p['evidence'] if f['kind']=='state_relation')
            value=answer(p,risk='unknown',verdict='insufficient',
                missing=[dict(kind='state_binding',evidence_id=state,affects='risk')])
            self.transports(p,value,True)

    def test_incomplete_or_unsupported_metadata_never_closes_risk(self):
        original=self.packet()
        self.assertTrue(self.rules(original).get('resolved_risk_state_ids'))
        for change in ('lifecycle','deferred','compiler','bits','literal','direct'):
            p=copy.deepcopy(original);c=p['candidates'][0]
            op=next(f for f in p['evidence'] if f.get('operation')=='arithmetic')
            if change=='lifecycle':
                for f in p['evidence']:f.pop('state_lifecycle',None)
            if change=='deferred':c['deferred_evidence_ids']=['unprovided']
            if change=='compiler':p['compiler']['version']=[0,8,0]
            if change=='bits':op['expression']['bits']=True
            if change=='literal':op['expression']['operands'][1]['value']=True
            if change=='direct':
                for f in p['evidence']:
                    if f['kind']=='report':f['direct_operation_ids']=[]
            self.assertFalse(self.rules(p).get('resolved_risk_state_ids'),change)
            self.assertFalse(self.rules(p).get('fixed_state_arithmetic_evaluations'),change)

    def test_fixed_wrap_cannot_be_replaced_by_generic_risk_gap(self):
        p=self.packet('uint8 total=255;',body='total+1;',quote='total+1')
        report=next(f['id'] for f in p['evidence'] if f['kind']=='report')
        value=answer(p,risk='unknown',verdict='insufficient',
                     missing=[dict(kind='risk_relation',evidence_id=report,affects='risk')])
        self.transports(p,value,False)
        self.transports(p,answer(p),True)

    def test_counterexamples_respect_fixed_operands_and_preserve_failing_guards(self):
        for value,condition in [(0,'total==1'),(1,'total==0')]:
            p=self.packet('uint total='+str(value)+';',body='require('+condition+');total-2;',quote='total-2')
            rules=self.rules(p)
            self.assertFalse(rules.get('state_guard_counterexamples'))
            guard=next(f['id'] for f in p['evidence'] if f.get('guard_kind')=='require')
            good=answer(p,protection='blocks',verdict='refuted')
            good['checks']['C1']['protection_evidence']=[guard]
            self.transports(p,good,True)

    def test_fixed_counterexample_and_implication_use_actual_value(self):
        p=self.packet(body='require(total==0);total-2;',quote='total-2')
        rows=self.rules(p).get('state_guard_counterexamples',[])
        self.assertTrue(rows)
        for row in rows:
            self.assertTrue(row['input_witness']['risk_implies_continuation'])
            self.assertEqual([a['value'] for a in row['input_witness']['assignments']], [0])
        self.assertTrue(self.rules(p).get('resolved_protection_state_ids'))


if __name__=='__main__':unittest.main()
