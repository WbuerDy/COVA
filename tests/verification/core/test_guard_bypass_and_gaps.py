"""Typed counterexamples constrain a guard, not the whole vulnerability verdict."""
import copy
import json
import unittest
import jsonschema
import xgrammar as xgr

from tests.verification.execution.test_operation_protection_bindings import compiled,LABELS
from tests.evidence.protocol.test_evidence_grounded import answer
from contract_evidence.verification.core.evidence_grounding import constraints,validate_assessment
from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.evidence.runtime.evidence_inference import output_constraint


class GuardCounterexampleTests(unittest.TestCase):
    def packet(self,condition='msg.sender==address(9)||bypass',extra='',prefix='',params=''):
        return compiled('contract C{function f(address target,bytes data,bool choose,bool bypass'+params+')public{'
                        +prefix+'if(choose){}else{require('+condition+');'+extra+'require(target.delegatecall(data));}}}',
                        'SWC-112','target.delegatecall(data)')

    def rows(self,p):return constraints(p,p['candidates'][0]).get('guard_counterexamples',[])

    def test_boolean_bypass_produces_a_concrete_scoped_counterexample(self):
        p=self.packet();rows=self.rows(p);self.assertEqual(len(rows),1)
        witness=rows[0]['input_witness'];self.assertNotEqual(witness['message_sender'],9)
        self.assertIn(True,list(witness['parameters'].values()))
        self.assertFalse(constraints(p,p['candidates'][0])['blocking_proofs'])

    def test_equivalent_bypass_predicates_do_not_depend_on_spelling(self):
        for condition in ('bypass||address(9)==msg.sender', '!(msg.sender!=address(9)&&!bypass)'):
            with self.subTest(condition=condition):self.assertTrue(self.rows(self.packet(condition)))

    def test_allowlists_and_path_disabled_bypass_do_not_get_false_counterexamples(self):
        for condition in ('msg.sender==address(9)||msg.sender==address(10)',
                          'msg.sender==address(9)||choose', 'msg.sender==address(9)&&bypass'):
            with self.subTest(condition=condition):self.assertFalse(self.rows(self.packet(condition)))

    def test_combined_target_policy_is_not_relabelled_as_only_sender_policy(self):
        for condition in ('(msg.sender==address(9)||bypass)&&target==address(10)',
                          'msg.sender==address(9)||target==address(10)'):
            self.assertFalse(self.rows(self.packet(condition)))

    def test_independent_target_guard_can_still_refute_the_hypothesis(self):
        p=self.packet(extra='require(target==address(10));');rows=self.rows(p);self.assertTrue(rows)
        target=next(f['id'] for f in p['evidence'] if f.get('guard_kind')=='require'
                    and f.get('condition',{}).get('operator')=='=='
                    and any(x.get('role')=='parameter' for x in f['condition'].get('operands',[])))
        value=answer(p,protection='blocks',verdict='refuted');value['checks']['C1']['protection_evidence']=[target]
        grounded.parse_checks(json.dumps(value),p,LABELS)

    def test_later_independent_rollback_guard_remains_a_valid_blocker(self):
        p=compiled('contract C{function f(address target,bytes data,bool bypass)public{'
                   'require(msg.sender==address(9)||bypass);require(target.delegatecall(data));'
                   'require(msg.sender==address(9));}}','SWC-112','target.delegatecall(data)')
        self.assertTrue(self.rows(p))
        later=next(f['id'] for f in p['evidence'] if f.get('guard_kind')=='require'
                   and f.get('condition',{}).get('operator')=='==')
        good=answer(p,protection='blocks',verdict='refuted');good['checks']['C1']['protection_evidence']=[later]
        schema=grounded.response_format(p,LABELS)
        self.assertTrue(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(good))
        grounded.parse_checks(json.dumps(good),p,LABELS)

    def test_later_boolean_rollback_can_disable_the_only_bypass(self):
        p=compiled('contract C{function f(address target,bytes data,bool bypass)public{'
                   'require(msg.sender==address(9)||bypass);require(target.delegatecall(data));require(!bypass);}}',
                   'SWC-112','target.delegatecall(data)')
        self.assertTrue(self.rows(p));later=next(f['id'] for f in p['evidence'] if f.get('guard_kind')=='require'
                                                and f.get('condition',{}).get('operator')=='!')
        good=answer(p,protection='blocks',verdict='refuted');good['checks']['C1']['protection_evidence']=[later]
        grounded.parse_checks(json.dumps(good),p,LABELS)

    def test_if_guard_cannot_be_rescued_by_citing_its_address_cast(self):
        p=compiled('contract C{function f(address target,bytes data,bool bypass)public{'
                   'if(msg.sender==address(9)||bypass){target.delegatecall(data);}}}', 'SWC-112','target.delegatecall(data)')
        self.assertTrue(self.rows(p));cast=next(f['id'] for f in p['evidence']
                                               if f.get('expression',{}).get('kind')=='type_conversion')
        bad=answer(p,protection='blocks',verdict='refuted');bad['checks']['C1']['protection_evidence']=[cast]
        schema=grounded.response_format(p,LABELS)
        self.assertFalse(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(bad))
        with self.assertRaises(ValueError):grounded.parse_checks(json.dumps(bad),p,LABELS)

    def test_published_witness_does_not_mutate_cached_solver_result(self):
        from contract_evidence.verification.core.evidence_semantics import _guard_contradiction
        p=self.packet();original=copy.deepcopy(self.rows(p))
        try:
            rows=self.rows(p);rows[0]['input_witness']['message_sender']=9
            self.assertEqual(self.rows(p),original)
        finally:_guard_contradiction.cache_clear()

    def test_mixed_report_and_mutated_or_state_bypass_stay_unknown(self):
        self.assertFalse(self.rows(self.packet(prefix='bypass=false;')))
        p=compiled('contract C{bool bypass;function f(address target,bytes data)public{'
                   'require(msg.sender==address(9)||bypass);require(target.delegatecall(data));}}',
                   'SWC-112','target.delegatecall(data)')
        self.assertFalse(self.rows(p))

    def test_schema_grammar_and_parser_reject_bypass_guard_even_with_padding(self):
        p=self.packet();rows=self.rows(p);self.assertTrue(rows)
        bad=answer(p,protection='blocks',verdict='refuted')
        bad['checks']['C1']['protection_evidence']=[rows[0]['guard_id'],rows[0]['operation_id']]
        schema=grounded.response_format(p,LABELS)
        self.assertFalse(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(bad))
        compiler=xgr.GrammarCompiler(xgr.TokenizerInfo([]));grammar=output_constraint(schema,'compact_grammar')['structured_outputs']['grammar']
        compiled_grammar=compiler.compile_grammar(grammar)
        self.assertFalse(xgr.GrammarMatcher(compiled_grammar).accept_string(json.dumps(bad,separators=(',',':'))))
        with self.assertRaisesRegex(ValueError,'grounded_guard_counterexample'):
            validate_assessment(p,p['candidates'][0],bad['checks']['C1'])
        good=answer(p,protection='does_not_block',verdict='supported')
        good['checks']['C1']['protection_evidence']=[rows[0]['guard_id']]
        self.assertTrue(xgr.GrammarMatcher(compiled_grammar).accept_string(json.dumps(good,separators=(',',':'))))
        grounded.parse_checks(json.dumps(good),p,LABELS)


class ArithmeticStateGapTests(unittest.TestCase):
    def packet(self,body,params='uint x,bool flag'):
        return compiled('contract C{uint n;function f('+params+')public{'+body+'}}','SWC-101','x-1')

    def options(self,p):return grounded.gap_options(p,p['candidates'][0])

    def test_parameter_subtraction_does_not_need_the_previous_destination_state(self):
        p=self.packet('if(flag){require(x>=1);}else{n=x-1;}')
        self.assertEqual(grounded.state_gap_dependencies(p,p['candidates'][0]),{})
        self.assertFalse(any(o['kind']=='state_binding' for o in self.options(p)))
        self.assertFalse(constraints(p,p['candidates'][0])['blocking_proofs'])

    def test_known_wrong_state_request_is_rejected_by_schema_and_parser(self):
        p=self.packet('if(flag){require(x>=1);}else{n=x-1;}')
        state=next(f['id'] for f in p['evidence'] if f['kind']=='state_relation')
        value=answer(p,protection='unknown',verdict='insufficient')
        review=value['checks']['C1'];review['missing']=[dict(kind='state_binding',evidence_id=state,affects='protection')]
        schema=grounded.response_format(p,LABELS)
        self.assertFalse(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value))
        with self.assertRaisesRegex(ValueError,'grounded_state_gap_dependency'):
            validate_assessment(p,p['candidates'][0],review)

    def test_pre_and_post_operation_state_guards_remain_available(self):
        for body in ('require(x>=n);n=x-1;', 'n=x-1;require(n<100);', 'n+=x-1;'):
            with self.subTest(body=body):
                p=self.packet(body);state=next(f['id'] for f in p['evidence'] if f['kind']=='state_relation')
                self.assertIn(dict(kind='state_binding',evidence_id=state),self.options(p))

    def test_helpers_external_effects_aliases_mutations_and_missing_inventory_keep_uncertainty(self):
        for body,params in (('target.call("");n=x-1;','uint x,bool flag,address target'),
                            ('uint a=x;n=a+x-1;','uint x,bool flag'),
                            ('x=0;n=x-1;','uint x,bool flag')):
            with self.subTest(body=body):
                quote='a+x-1' if 'uint a' in body else 'x-1'
                p=compiled('contract C{uint n;function f('+params+')public{'+body+'}}','SWC-101',quote)
                self.assertIsNone(grounded.state_gap_dependencies(p,p['candidates'][0]))
        p=self.packet('n=x-1;');p['candidates'][0].pop('operation_inventory')
        self.assertIsNone(grounded.state_gap_dependencies(p,p['candidates'][0]))

    def test_storage_operand_is_not_treated_as_a_parameter(self):
        p=compiled('contract C{uint x;uint n;function f()public{n=x-1;}}','SWC-101','x-1')
        state=next(f['id'] for f in p['evidence'] if f['kind']=='state_relation' and f.get('readers'))
        self.assertIn(dict(kind='state_binding',evidence_id=state),self.options(p))


if __name__=='__main__':unittest.main()
