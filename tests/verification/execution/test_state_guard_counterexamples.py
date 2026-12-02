"""A same-read guard counterexample is conditional, not an exploit certificate."""
import copy
import json
import unittest
from unittest.mock import patch
import jsonschema
import xgrammar as xgr

from tests.verification.execution.test_operation_protection_bindings import compiled,LABELS
from tests.evidence.protocol.test_evidence_grounded import answer
from contract_evidence.verification.core.evidence_grounding import constraints,validate_assessment
from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.evidence.runtime.evidence_inference import output_constraint


class StateGuardCounterexampleTests(unittest.TestCase):
    def packet(self,body='require(total<=amount);total-=amount;',quote='total-=amount',
               declarations='uint total;',params='uint amount'):
        return compiled('contract C{'+declarations+'function f('+params+')public{'+body+'}}','SWC-101',quote)

    def rules(self,p):return constraints(p,p['candidates'][0])
    def rows(self,p):return self.rules(p).get('state_guard_counterexamples',[])

    def test_reversed_guards_have_actual_unsigned_counterexamples_without_names(self):
        for bits,name,condition in ((8,'total','total<=amount'),(128,'stored','amount>=stored'),
                                    (256,'credit','!(credit>amount)')):
            with self.subTest(bits=bits):
                p=self.packet('require('+condition+');'+name+'-=amount;',name+'-=amount',
                              'uint'+str(bits)+' '+name+';','uint'+str(bits)+' amount')
                rows=self.rows(p);self.assertTrue(rows)
                values={a['expression']['id']:a['value'] for a in rows[0]['input_witness']['assignments']
                        if a['expression']['kind']=='symbol'}
                op=next(f for f in p['evidence'] if f['id']==rows[0]['operation_id'])
                left,right=[values[n['id']] for n in op['expression']['operands']]
                self.assertLess(left,right);self.assertLessEqual(left,right)
                self.assertGreater((left-right)%(2**bits),left)
                self.assertFalse(self.rules(p)['blocking_proofs'])

    def test_protected_and_joint_path_protected_guards_have_no_false_counterexample(self):
        for body in ('require(total>=amount);total-=amount;',
                     'require(total<=amount);require(total==amount);total-=amount;',
                     'if(!flag){require(total>=amount||flag);total-=amount;}'):
            self.assertFalse(self.rows(self.packet(body,params='uint amount,bool flag')),body)

    def test_prior_or_sibling_writes_and_calls_do_not_manufacture_state_witnesses(self):
        for body in ('total=1;require(total<=amount);total-=amount;',
                     'require(total<=amount);amount=0;total-=amount;',
                     'require(total<=amount);if(total-amount>(total=0)){}',
                     'require(total<=amount);target.call("");total-=amount;'):
            quote='total-amount' if 'if(' in body else 'total-=amount'
            self.assertFalse(self.rows(self.packet(body,quote,params='uint amount,address target')),body)

    def test_mapping_same_slot_has_witness_but_distinct_symbolic_keys_stay_unknown(self):
        p=self.packet('require(credit[msg.sender]<=amount);credit[msg.sender]-=amount;',
                      'credit[msg.sender]-=amount','mapping(address=>uint)credit;')
        self.assertTrue(self.rows(p))
        p=self.packet('require(other==msg.sender && credit[other]>=amount);credit[msg.sender]-=amount;',
                      'credit[msg.sender]-=amount','mapping(address=>uint)credit;','uint amount,address other')
        self.assertFalse(self.rows(p))

    def test_later_independent_guard_remains_usable_and_its_state_gap_stays_open(self):
        p=self.packet('require(total<=amount);total-=amount;require(other==0);',declarations='uint total;uint other;')
        self.assertTrue(self.rows(p))
        later=next(f['id'] for f in p['evidence'] if f.get('guard_kind')=='require' and f['condition'].get('operator')=='==')
        good=answer(p,protection='blocks',verdict='refuted');good['checks']['C1']['protection_evidence']=[later]
        grounded.parse_checks(json.dumps(good),p,LABELS)
        self.assertFalse(self.rules(p).get('resolved_protection_state_ids'))
        state=next(f['id'] for f in p['evidence'] if f['kind']=='state_relation')
        unknown=answer(p,protection='unknown',verdict='insufficient')
        unknown['checks']['C1']['missing']=[dict(kind='state_binding',evidence_id=state,affects='protection')]
        grounded.parse_checks(json.dumps(unknown),p,LABELS)

    def test_partial_counterexample_does_not_close_state_protection_or_force_verdict(self):
        p=self.packet('require(total>=amount||flag);total-=amount;',params='uint amount,bool flag')
        self.assertTrue(self.rows(p));self.assertFalse(self.rules(p).get('resolved_protection_state_ids'))
        state=next(f['id'] for f in p['evidence'] if f['kind']=='state_relation')
        unknown=answer(p,protection='unknown',verdict='insufficient')
        unknown['checks']['C1']['missing']=[dict(kind='state_binding',evidence_id=state,affects='protection')]
        grounded.parse_checks(json.dumps(unknown),p,LABELS)

    def test_unreachable_state_witness_can_remain_risk_unknown_in_all_transports(self):
        # The unused constructor argument keeps this lifecycle outside the
        # deliberately narrow constant certificate. The conditional SMT value0
        # is still not an execution witness and cannot force support.
        p=self.packet('require(total<=1);total-1;','total-1',
                      'uint total=1;constructor(bool unused)public{}','')
        self.assertTrue(self.rows(p))
        state=next(f['id'] for f in p['evidence'] if f['kind']=='state_relation')
        value=answer(p,protection='not_applicable',verdict='insufficient')
        review=value['checks']['C1'];review['risk_status']='unknown'
        review['missing']=[dict(kind='state_binding',evidence_id=state,affects='risk')]
        schema=grounded.response_format(p,LABELS)
        self.assertTrue(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value))
        grammar=output_constraint(schema,'compact_grammar')['structured_outputs']['grammar']
        compiler=xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(grammar)
        self.assertTrue(xgr.GrammarMatcher(compiler).accept_string(json.dumps(value,separators=(',',':'))))
        validate_assessment(p,p['candidates'][0],review)
        grounded.parse_checks(json.dumps(value),p,LABELS)

    def test_independent_or_compound_state_policy_is_not_disproved_by_joint_sat(self):
        for condition in ('other==0','total<=amount && other==0'):
            p=self.packet('require('+condition+');require(total<=amount);total-=amount;',
                          declarations='uint total;uint other=1;')
            guard=next(f['id'] for f in p['evidence'] if f.get('guard_kind')=='require')
            self.assertNotIn(guard,{r['guard_id'] for r in self.rows(p)})
            good=answer(p,protection='blocks',verdict='refuted');good['checks']['C1']['protection_evidence']=[guard]
            grounded.parse_checks(json.dumps(good),p,LABELS)
            self.assertFalse(self.rules(p).get('resolved_protection_state_ids'))

    def test_only_protection_gap_is_closed_after_complete_risk_implies_guard_proof(self):
        p=self.packet();state=next(f['id'] for f in p['evidence'] if f['kind']=='state_relation')
        self.assertIn(state,self.rules(p).get('resolved_protection_state_ids',[]))
        option=dict(kind='state_binding',evidence_id=state)
        self.assertIn(option,grounded.gap_options(p,p['candidates'][0]))
        self.assertIn(option,grounded.assessment_gap_options(p,p['candidates'][0],'risk'))
        self.assertNotIn(option,grounded.assessment_gap_options(p,p['candidates'][0],'protection'))

    def test_schema_grammar_and_parser_agree_on_wrong_guard_and_repeated_gap(self):
        p=self.packet();guard=next(f['id'] for f in p['evidence'] if f.get('guard_kind')=='require')
        state=next(f['id'] for f in p['evidence'] if f['kind']=='state_relation')
        bad=answer(p,protection='blocks',verdict='refuted');bad['checks']['C1']['protection_evidence']=[guard,state]
        missing=answer(p,protection='unknown',verdict='insufficient')
        missing['checks']['C1']['missing']=[dict(kind='state_binding',evidence_id=state,affects='protection')]
        good=answer(p,protection='does_not_block',verdict='supported');good['checks']['C1']['protection_evidence']=[guard]
        schema=grounded.response_format(p,LABELS)
        grammar=output_constraint(schema,'compact_grammar')['structured_outputs']['grammar']
        compiler=xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(grammar)
        for value,want in ((bad,False),(missing,False),(good,True)):
            self.assertEqual(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value),want)
            self.assertEqual(xgr.GrammarMatcher(compiler).accept_string(json.dumps(value,separators=(',',':'))),want)
            if want:grounded.parse_checks(json.dumps(value),p,LABELS)
            else:
                with self.assertRaises(ValueError):validate_assessment(p,p['candidates'][0],value['checks']['C1'])
                with self.assertRaises(ValueError):grounded.parse_checks(json.dumps(value),p,LABELS)

    def test_missing_authority_or_deferred_context_does_not_close_gaps(self):
        original=self.packet();self.assertTrue(self.rows(original))
        for change in ('inventory','compiler','branch','deferred'):
            p=copy.deepcopy(original)
            if change=='inventory':p['candidates'][0]['operation_inventory']=[]
            if change=='compiler':p['compiler']['status']='unknown'
            if change=='branch':
                for f in p['evidence']:
                    if f['kind']=='function':f.pop('branch_count',None)
            if change=='deferred':p['candidates'][0]['deferred_evidence_ids']=['unprovided']
            self.assertFalse(self.rules(p).get('resolved_protection_state_ids'),change)

    def test_missing_guard_fact_cannot_hide_a_visible_required_comparison(self):
        from contract_evidence.evidence.model.evidence_packet import validate_packet
        p=self.packet('require(total==amount);require(total<=amount);total-=amount;')
        omitted=next(f['id'] for f in p['evidence'] if f.get('guard_kind')=='require'
                     and f['condition']['operator']=='==')
        p['evidence']=[f for f in p['evidence'] if f['id']!=omitted]
        p['candidates'][0]['evidence_ids'].remove(omitted)
        # The complete call operation remains in the inventory and packet.
        validate_packet(p)
        self.assertFalse(self.rows(p))

    def test_unknown_solver_is_not_a_counterexample_or_a_closed_gap(self):
        import z3
        from contract_evidence.verification.core.evidence_semantics import _state_guard_query
        _state_guard_query.cache_clear()
        try:
            with patch.object(z3.Solver,'check',return_value=z3.unknown):
                p=self.packet();self.assertFalse(self.rows(p))
                self.assertFalse(self.rules(p).get('resolved_protection_state_ids'))
        finally:_state_guard_query.cache_clear()

    def test_published_witness_does_not_mutate_solver_cache(self):
        p=self.packet();original=copy.deepcopy(self.rows(p));self.assertTrue(original)
        rows=self.rows(p);rows[0]['input_witness']['assignments'][0]['value']='changed'
        self.assertEqual(self.rows(p),original)


if __name__=='__main__':unittest.main()
