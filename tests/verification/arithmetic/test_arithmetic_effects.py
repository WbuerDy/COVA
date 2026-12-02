"""Feasible addition inputs must produce a retained, operation-specific difference."""
import copy
import json
import unittest
from unittest.mock import patch

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import bindings, constraints, validate_assessment
from tests.verification.arithmetic.test_arithmetic_ranges import compiled_record, packet, LABELS
from tests.evidence.protocol.test_evidence_grounded import answer


def compiled(body, quote, params='uint8 x,uint8 d', declarations='uint n;'):
    return packet(compiled_record(body, [quote], params=params, declarations=declarations))


class ArithmeticEffectWitnessTests(unittest.TestCase):
    def witnesses(self, p):
        return constraints(p,p['candidates'][0]).get('arithmetic_execution_witnesses', [])

    def test_direct_addition_has_successful_input_and_persistent_wrap(self):
        p=compiled('n=x%d+2;', 'x%d+2'); rows=self.witnesses(p)
        self.assertEqual(len(rows),1)
        row=rows[0]; values=row['input_witness']['parameters']; x,d=values['V2'],values['V3']
        self.assertTrue(0<=x<256 and 0<d<256)
        self.assertGreaterEqual(x%d+2,256)
        self.assertEqual(row['effect_value'],(x%d+2)%256)
        self.assertEqual(row['effect_reference_value'],x%d+2)
        self.assertNotEqual(row['effect_value'],row['effect_reference_value'])
        self.assertFalse(grounded.gap_options(p,p['candidates'][0]))

    def test_exact_inner_addition_changes_the_downstream_modulo_result(self):
        p=compiled('n=(x+1)%17+1;', 'x+1'); rows=self.witnesses(p)
        self.assertEqual(len(rows),1)
        row=rows[0]
        self.assertEqual(row['input_witness']['parameters']['V2'],255)
        self.assertEqual(row['operation_value'],0)
        self.assertEqual(row['mathematical_operation_value'],256)
        self.assertEqual(row['effect_value'],1)
        self.assertEqual(row['effect_reference_value'],2)
        self.assertTrue(row['expression_path'])
        self.assertEqual(row['operation_id'],bindings(p,p['candidates'][0])['reported_operations'][0])

    def test_erased_difference_and_safe_addition_do_not_close_risk(self):
        for body,quote in [('n=(x+1)%16+1;','x+1'),('n=x%d+1;','x%d+1'),
                           ('n=x%16+1;','x%16+1'),('n=(x+1)%17+1;','(x+1)%17+1')]:
            with self.subTest(body=body):self.assertFalse(self.witnesses(compiled(body,quote)))

    def test_success_checks_zero_division_and_unreachable_path_veto_witness(self):
        for body,quote in [('require(x<255);n=x+1;','x+1'),('n=x+1;require(x<255);','x+1'),
                           ('require(d==0);n=x%d+2;','x%d+2'),('if(flag){require(!flag);n=x+1;}','x+1')]:
            with self.subTest(body=body):
                self.assertFalse(self.witnesses(compiled(body,quote,params='uint8 x,uint8 d,bool flag')))

    def test_opposite_branch_check_does_not_block_a_feasible_write(self):
        p=compiled('if(flag){require(x<255);}n=x+1;','x+1',params='uint8 x,uint8 d,bool flag')
        rows=self.witnesses(p);self.assertEqual(len(rows),1)
        flag_id=next(t['id'] for t in p['symbol_types'] if t['type_family']=='boolean')
        self.assertIs(rows[0]['input_witness']['parameters'][flag_id],False)
        self.assertEqual(rows[0]['input_witness']['parameters']['V2'],255)

    def test_unsigned_widths_and_renaming(self):
        for bits in (8,32,128,256):
            with self.subTest(bits=bits):
                p=compiled('n=amount+1;','amount+1',params=f'uint{bits} amount')
                rows=self.witnesses(p);self.assertEqual(len(rows),1)
                self.assertEqual(rows[0]['input_witness']['parameters']['V2'],2**bits-1)
                self.assertEqual(rows[0]['effect_value'],0)
                self.assertEqual(rows[0]['effect_reference_value'],2**bits)

    def test_multiple_writes_aliases_mutation_loops_and_state_reads_stay_unknown(self):
        for body,quote in [('n=x+1;n=0;','x+1'),('n=x+1;n=x+1;','x+1'),
                           ('x=0;n=x+1;','x+1'),('uint8 z=x;n=z+1;','z+1'),
                           ('while(x<255){x++;}n=x+1;','x+1'),('n=n+1;','n+1'),
                           ('n=(x+1)+(x+1);','x+1')]:
            with self.subTest(body=body):self.assertFalse(self.witnesses(compiled(body,quote)))

    def test_missing_site_inventory_types_and_compiler_never_gain_authority(self):
        original=compiled('n=x+1;','x+1')
        for mutation in ('compiler','inventory','deferred','direct','type','missing_site'):
            with self.subTest(mutation=mutation):
                p=copy.deepcopy(original);c=p['candidates'][0]
                if mutation=='compiler':p['compiler']={'status':'unknown'}
                if mutation=='inventory':c['operation_inventory']=[]
                if mutation=='deferred':c['deferred_evidence_ids']=['unsupplied']
                if mutation=='direct':
                    for f in p['evidence']:
                        if f['kind']=='report':f['direct_operation_ids']=[]
                if mutation=='type':
                    for t in p['symbol_types']:t['type_basis']='unknown'
                if mutation=='missing_site':
                    r=next(f for f in p['evidence'] if f['kind']=='report')
                    r['operation_ids'].append('O999');r['direct_operation_ids'].append('O999')
                self.assertFalse(self.witnesses(p))

    def test_witness_controls_schema_parser_and_exact_risk_citation(self):
        p=compiled('n=(x+1)%17+1;','x+1');c=p['candidates'][0]
        valid=answer(p)
        parsed,_=grounded.parse_checks(json.dumps(valid),p,LABELS)
        self.assertEqual(parsed[0]['verdict'],'supported')
        invalid=answer(p,risk='unknown',verdict='insufficient',missing=[dict(kind='risk_relation',evidence_id='R1',affects='risk')])
        with self.assertRaises(ValueError):grounded.parse_checks(json.dumps(invalid),p,LABELS)
        wrong=valid['checks'][c['id']];wrong['risk_evidence']=['O2'];wrong['evidence']=['O2']
        with self.assertRaises(ValueError):validate_assessment(p,c,wrong)

    def test_solver_unknown_and_invalid_assignments_never_become_certificates(self):
        import z3
        from contract_evidence.verification.arithmetic import evidence_arithmetic_effects as effects
        p=compiled('require(d>0);n=x%d+2;','x%d+2');c=p['candidates'][0]
        effects._solve.cache_clear()
        with patch.object(z3.Solver,'check',return_value=z3.unknown):
            self.assertFalse(effects.addition_effect_witnesses(p,c))
        effects._solve.cache_clear()
        for values in (None,{}, {'V2':254}, {'V2':254,'V3':0},
                       {'V2':False,'V3':255}, {'V2':256,'V3':255},
                       {'V2':0,'V3':255}, {'V2':254,'V3':255.0}):
            with self.subTest(values=values),patch.object(effects,'_solve',return_value=values):
                self.assertFalse(effects.addition_effect_witnesses(p,c))
        self.assertEqual(len(effects.addition_effect_witnesses(p,c)),1)

    def test_cached_inputs_are_not_owned_by_published_witnesses(self):
        p=compiled('n=(x+1)%17+1;','x+1')
        rows=self.witnesses(p)
        rows[0]['input_witness']['parameters']['V2']=0
        rows[0]['expression_path'].clear()
        rows[0]['evidence_ids'].clear()
        next_row=self.witnesses(p)[0]
        self.assertEqual(next_row['input_witness']['parameters']['V2'],255)
        self.assertTrue(next_row['expression_path'])
        self.assertTrue(next_row['evidence_ids'])

    def test_helper_and_external_calls_are_outside_the_supported_entry(self):
        declarations='uint n;function h(uint8 a)internal pure returns(uint8){return a;}'
        for body in ('n=h(x)+1;','h(x);n=x+1;','this.f(x,d);n=x+1;'):
            quote='h(x)+1' if body=='n=h(x)+1;' else 'x+1'
            with self.subTest(body=body):
                self.assertFalse(self.witnesses(compiled(body,quote,declarations=declarations)))

    def test_short_circuit_skips_undefined_arithmetic_in_complete_conditions(self):
        for condition in ('flag || x%d==0','!( !flag && x%d==0 )'):
            with self.subTest(condition=condition):
                p=compiled('require(flag);require(d==0);require('+condition+');n=x+1;',
                           'x+1',params='uint8 x,uint8 d,bool flag')
                rows=self.witnesses(p);self.assertEqual(len(rows),1)
                values=rows[0]['input_witness']['parameters']
                flag=next(t['id'] for t in p['symbol_types'] if t['type_family']=='boolean')
                self.assertIs(values[flag],True)
                self.assertEqual(sorted(v for v in values.values() if type(v) is int),[0,255])
                self.assertEqual((rows[0]['effect_value'],rows[0]['effect_reference_value']),(0,256))

    def test_short_circuit_does_not_hide_a_separate_executed_operation(self):
        for body in ('require(flag);require(d==0);require(flag||x%d==0);x%d;n=x+1;',
                     'require(!flag);require(d==0);require(flag||x%d==0);n=x+1;'):
            with self.subTest(body=body):
                self.assertFalse(self.witnesses(compiled(body,'x+1',params='uint8 x,uint8 d,bool flag')))


if __name__=='__main__':unittest.main()
