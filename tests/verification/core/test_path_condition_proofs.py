"""Compiled path conditions must contradict the actual, typed local trigger."""
import copy
import json
import unittest

from contract_evidence.verification.core.evidence_grounding import constraints
from contract_evidence.evidence.protocol.evidence_grounded import parse_checks, response_format
from contract_evidence.evidence.runtime.evidence_inference import output_constraint
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.verification.execution.test_operation_protection_bindings import compiled, LABELS
import jsonschema
import xgrammar as xgr


class PathConditionProofTests(unittest.TestCase):
    def packet(self, body, category='SWC-101', quote='x-y', params='uint x,uint y,bool flag'):
        return compiled('contract C{uint n;function f(' + params + ')public{' + body + '}}', category, quote)

    def proofs(self, packet):
        return constraints(packet, packet['candidates'][0])['blocking_proofs']

    def test_arithmetic_same_path_and_equivalent_predicates_block_underflow(self):
        for condition in ('x>=y', 'y<=x', '!(x<y)', 'x==y || x>y'):
            for body in ('if(flag){require(x>=y);}else{require(' + condition + ');n=x-y;}',
                         'if(' + condition + '){n=x-y;}'):
                with self.subTest(body=body):
                    self.assertTrue(self.proofs(self.packet(body)))

    def test_authority_in_nested_branch_and_equivalent_predicate(self):
        for condition in ('msg.sender==address(9)', 'address(9)==msg.sender', '!(msg.sender!=address(9))'):
            body='if(flag){require(msg.sender==address(9));}else{require(' + condition + ');require(target.delegatecall(data));}'
            with self.subTest(condition=condition):
                self.assertTrue(self.proofs(self.packet(body, 'SWC-112', 'target.delegatecall(data)',
                                                        'address target,bytes data,bool flag')))

    def test_renaming_and_unsigned_width_do_not_change_semantics(self):
        for name, width in (('amount', 8), ('quantity', 128), ('inputValue', 256)):
            body='if(flag){require(' + name + '>0);n=' + name + '-1;}'
            p=self.packet(body, quote=name+'-1', params='uint'+str(width)+' '+name+',bool flag')
            self.assertTrue(self.proofs(p))

    def test_weakened_or_wrong_path_guards_never_prove_safety(self):
        for body in ('if(flag){require(x>=y);}n=x-y;',
                     'if(flag){require(x>=y);}else{n=x-y;}',
                     'require(x>=y || flag);n=x-y;',
                     'require(x<=y);n=x-y;',
                     'require(x>=y);x=0;n=x-y;'):
            with self.subTest(body=body):self.assertFalse(self.proofs(self.packet(body)))

    def test_later_check_is_rollback_protection_not_a_precondition_proof(self):
        from contract_evidence.verification.core.evidence_semantics import guarded_entry_proofs
        packet = self.packet('n=x-y;require(x>=y);')
        self.assertFalse(guarded_entry_proofs(packet, packet['candidates'][0]))
        self.assertEqual({p['rule'] for p in self.proofs(packet)},
                         {'successful_entry_checks_exclude_unsigned_wrap'})

    def test_authority_bypass_or_mutable_comparison_stays_unproved(self):
        for condition in ('msg.sender==address(9)||bypass', 'msg.sender==target', 'msg.sender!=address(9)'):
            p=self.packet('if(flag){require('+condition+');}else{require('+condition+');target.delegatecall(data);}',
                          'SWC-112', 'target.delegatecall(data)', 'address target,bytes data,bool flag,bool bypass')
            self.assertFalse(self.proofs(p))

    def test_a_path_can_disable_a_boolean_bypass(self):
        p=self.packet('if(flag){}else{require(msg.sender==address(9)||flag);target.delegatecall(data);}',
                      'SWC-112','target.delegatecall(data)','address target,bytes data,bool flag')
        self.assertTrue(self.proofs(p))

    def test_false_branch_uses_the_negated_predicate(self):
        p=self.packet('if(msg.sender!=address(9)){}else{target.delegatecall(data);}',
                      'SWC-112','target.delegatecall(data)','address target,bytes data')
        self.assertTrue(self.proofs(p))

    def test_unknown_solver_and_changed_formula_do_not_reuse_a_positive_proof(self):
        from unittest.mock import patch
        import z3
        from contract_evidence.verification.core.evidence_semantics import _guard_contradiction
        safe=self.packet('if(flag){require(x>=y);n=x-y;}')
        unsafe=self.packet('if(flag){require(x<=y);n=x-y;}')
        _guard_contradiction.cache_clear()
        try:
            with patch.object(z3.Solver,'check',return_value=z3.unknown):
                self.assertFalse(self.proofs(safe))
            _guard_contradiction.cache_clear()
            self.assertTrue(self.proofs(safe))
            self.assertFalse(self.proofs(unsafe))
        finally:_guard_contradiction.cache_clear()

    def test_loop_alias_or_modifier_inputs_do_not_gain_proof(self):
        sources=[
            'contract C{uint n;function f(uint x,uint y)public{while(x>0){require(x>=y);n=x-y;}}}',
            'contract C{uint n;function f(uint x,uint y)public{uint z=x;require(z>=y);n=x-y;}}',
            'contract C{uint n;modifier m(){_;}function f(uint x,uint y)public m{require(x>=y);n=x-y;}}',
        ]
        for source in sources:
            with self.subTest(source=source):self.assertFalse(self.proofs(compiled(source,'SWC-101','x-y')))

    def test_protected_state_read_uses_separate_same_version_proof(self):
        p=compiled('contract C{uint x;uint n;function f(uint y)public{require(x>=y);n=x-y;}}',
                   'SWC-101','x-y')
        self.assertEqual({proof['rule'] for proof in self.proofs(p)},
                         {'same_version_guard_blocks_unsigned_wrap'})

    def test_hidden_expression_control_or_unordered_tuple_is_not_dominance(self):
        for middle in ('flag ? require(x>=y) : require(true)', 'require(x>=y)'):
            with self.subTest(middle=middle):
                p=self.packet('(target.call(""),'+middle+');n=x-y;',
                              params='uint x,uint y,bool flag,address target')
                self.assertFalse(self.proofs(p))
        p=self.packet('(target.call(""),flag ? require(msg.sender==address(9)) : require(true));target.delegatecall(data);',
                      'SWC-112','target.delegatecall(data)','address target,bytes data,bool flag')
        self.assertFalse(self.proofs(p))

    def test_missing_whole_body_metadata_or_guard_is_not_a_proof(self):
        p=self.packet('if(flag){require(x>=y);n=x-y;}')
        self.assertTrue(self.proofs(p))
        for field in ('body_shape', 'branch_count', 'modifier_count'):
            q=copy.deepcopy(p)
            for fact in q['evidence']:
                if fact['kind']=='function':fact.pop(field,None)
            self.assertFalse(self.proofs(q),field)
        q=copy.deepcopy(p);guard=next(f['id'] for f in q['evidence'] if f.get('guard_kind')=='if')
        q['evidence']=[f for f in q['evidence'] if f['id']!=guard]
        q['candidates'][0]['evidence_ids'].remove(guard)
        self.assertFalse(self.proofs(q))

    def test_multi_operation_report_requires_every_operation_to_be_proved(self):
        p=compiled('contract C{uint n;function f(uint x,uint y,bool flag)public{'
                   'if(flag){require(x>=y);n=x-y;}else{n=y-x;}}}', 'SWC-101', ['x-y','y-x'])
        self.assertFalse(self.proofs(p))

    def test_identical_wrapper_at_another_site_cannot_join_a_proof(self):
        p=self.packet('if(flag){require(msg.sender==address(9));require(target.delegatecall(data));}'
                      'else{require(target.delegatecall(data));}', 'SWC-112','target.delegatecall(data)',
                      'address target,bytes data,bool flag')
        calls=[f for f in p['evidence'] if f.get('operation')=='external_call']
        wrappers=[f for f in p['evidence'] if f.get('operation')=='call'
                  and f.get('expression',{}).get('arguments',[])[:1]==[calls[0]['expression']]]
        self.assertEqual(len(calls),2);self.assertEqual(len(wrappers),2)
        report=next(f for f in p['evidence'] if f['kind']=='report')
        report['operation_ids']=[calls[0]['id'],wrappers[0]['id']]
        # Preserve compiler metadata before evaluating the deliberately mixed report.
        function=next(f for f in p['evidence'] if f['kind']=='function')
        function.update(body_shape='acyclic_body',branch_count=1,modifier_count=0)
        self.assertTrue(self.proofs(p))
        report['operation_ids'].append(wrappers[1]['id'])
        self.assertFalse(self.proofs(p))

    def test_schema_grammar_and_parser_reject_the_known_semantic_contradiction(self):
        p=self.packet('if(flag){require(x>=y);n=x-y;}')
        self.assertTrue(self.proofs(p))
        wrong=answer(p, protection='does_not_block', verdict='supported')
        guard=self.proofs(p)[0]['evidence_ids'][-1]
        wrong['checks'][p['candidates'][0]['id']]['protection_evidence']=[guard]
        schema=response_format(p,LABELS)
        self.assertFalse(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(wrong))
        grammar=output_constraint(schema,'compact_grammar')['structured_outputs']['grammar']
        compiler=xgr.GrammarCompiler(xgr.TokenizerInfo([]))
        self.assertFalse(xgr.GrammarMatcher(compiler.compile_grammar(grammar)).accept_string(json.dumps(wrong)))
        with self.assertRaises(ValueError):parse_checks(json.dumps(wrong),p,LABELS)


if __name__=='__main__':unittest.main()
