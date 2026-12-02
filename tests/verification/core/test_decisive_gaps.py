"""Known context and evaluated equalities must not remain decisive unknowns."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import tempfile
import unittest
import jsonschema
import xgrammar as xgr

from contract_evidence.evidence.protocol import evidence_grounded as g
from contract_evidence.verification.core.evidence_causality import causal_constraints
from contract_evidence.evidence.model.evidence_groups import select_packet
from contract_evidence.evidence.runtime.evidence_inference import output_constraint
from tests.evidence.protocol.test_evidence_grounded import answer
import tests.verification.core.test_evidence_causality as fixture
import tests.evidence.runtime.test_selective_supplements as runtime_fixture


class DecisiveGapTests(unittest.TestCase):
    def credit_packet(self, body, extra=''):
        return self.compiled_reports('contract C {mapping(address=>uint) credit;'+extra+
            'function withdraw(uint amount) public {'+body+'}}',
            [('SWC-105','msg.sender.transfer(')])

    def test_payout_cannot_itself_prove_caller_entitlement(self):
        p=self.credit_packet('msg.sender.transfer(credit[msg.sender]);')
        op=next(f for f in p['evidence'] if f.get('operation')=='external_call')
        value=answer(p,protection='blocks',verdict='refuted')
        value['checks']['C1']['protection_evidence']=[op['id']]*3
        self.accepted(p,value,False)
        value['checks']['C1'].update(protection_status='does_not_block',verdict='supported')
        self.accepted(p,value,True)

    def test_single_expression_repeat_credit_has_bound_conditional_question(self):
        p=self.credit_packet('msg.sender.transfer(credit[msg.sender]);')
        rules=g.constraints(p,p['candidates'][0])
        trigger=next((t for t in rules.get('credit_relations',[]) if t['rule']=='repeat_unchanged_sender_credit'),None)
        self.assertIsNotNone(trigger)
        self.assertIn('fund',trigger['condition'])
        self.assertIn('risk_relation',{o['kind'] for o in g.gap_options(p,p['candidates'][0])})

    def test_unfunded_credit_and_recurring_allowance_keep_entitlement_unknown(self):
        # Mapping shape alone does not establish deposit entitlement or reachability.
        # In the first contract this mapping is never written and is always zero.
        for extra in ['', 'function grant(address who,uint value) internal {credit[who]=value;}']:
            p=self.credit_packet('msg.sender.transfer(credit[msg.sender]);',extra)
            risk=next((o for o in g.gap_options(p,p['candidates'][0]) if o['kind']=='risk_relation'),None)
            self.assertIsNotNone(risk)
            value=answer(p,risk='unknown',verdict='insufficient',missing=[dict(risk,affects='risk')])
            self.accepted(p,value,True)

    def test_repeat_credit_does_not_claim_complete_body_with_debit_or_hidden_effect(self):
        bodies=['msg.sender.transfer(credit[msg.sender]);credit[msg.sender]=0;',
                'credit[msg.sender]=0;msg.sender.transfer(credit[msg.sender]);',
                'if(amount>0){msg.sender.transfer(credit[msg.sender]);}',
                'msg.sender.transfer(credit[msg.sender]);revert();']
        for body in bodies:
            p=self.credit_packet(body)
            with self.subTest(body=body):
                self.assertNotIn('repeat_unchanged_sender_credit',
                    [t['rule'] for t in g.constraints(p,p['candidates'][0]).get('credit_relations',[])])
        for key in ['body_shape','modifier_count']:
            p=self.credit_packet('msg.sender.transfer(credit[msg.sender]);')
            next(f for f in p['evidence'] if f['kind']=='function').pop(key,None)
            self.assertNotIn('repeat_unchanged_sender_credit',
                [t['rule'] for t in g.constraints(p,p['candidates'][0]).get('credit_relations',[])])

    def test_reversed_credit_guard_gets_conditional_excess_payout_question(self):
        for comparator,want in [('>=',True),('<=',False)]:
            p=self.credit_packet('require(amount'+comparator+'credit[msg.sender]);'
                'msg.sender.transfer(amount);credit[msg.sender]-=amount;')
            with self.subTest(comparator=comparator):
                self.assertEqual('payout_exceeds_sender_credit' in
                    [t['rule'] for t in g.constraints(p,p['candidates'][0]).get('credit_relations',[])],want)
                if not want:
                    guard=next(f for f in p['evidence'] if f.get('guard_kind')=='require')
                    value=answer(p,protection='blocks',verdict='refuted')
                    value['checks']['C1']['protection_evidence']=[guard['id']]
                    self.accepted(p,value,True)

    def test_exact_call_result_guard_must_be_assessed_and_cited(self):
        p=self.compiled_reports('contract C {uint paid;function f(address to) public {'
            'if(to.call("")){paid+=1;}}}', [('SWC-104','to.call("")')])
        guard=next(f for f in p['evidence'] if f.get('guard_kind')=='if')
        rules=g.constraints(p,p['candidates'][0])
        self.assertIn(guard['id'],[o['guard_id'] for o in rules.get('protection_obligations',[])
                                  if o['rule']=='reported_result_guard'])
        value=answer(p,protection='not_applicable',verdict='supported')
        self.accepted(p,value,False)
        value['checks']['C1'].update(protection_status='blocks',protection_evidence=[guard['id']],verdict='refuted')
        self.accepted(p,value,True)

    def test_another_identical_call_guard_does_not_check_reported_call(self):
        p=self.compiled_reports('contract C {uint paid;function f(address to) public {'
            'to.call("");if(to.call("")){paid+=1;}}}', [('SWC-104','to.call("");')])
        rules=g.constraints(p,p['candidates'][0])
        self.assertNotIn('reported_result_guard',[o['rule'] for o in rules.get('protection_obligations',[])])

    def compiled_reports(self,source,reports):
        from scripts.analysis.prepare_compiler_ast import prepare_record
        from tests.evidence.model.test_evidence_packet import record
        root=PROJECT_ROOT
        with tempfile.TemporaryDirectory() as tmp:
            item=prepare_record(record('pragma solidity 0.4.26;'+source,reports),
                root/'.local-runtime/solcx',Path(tmp)/'compile',
                compiler=root/'.local-runtime/solcx/solc-v0.4.26')
        self.assertEqual(item['compiler_ast']['status'],'ok')
        return g.prepare_evidence(item,fixture.LABELS)['packet']

    def authority_packet(self):
        return self.compiled_reports('contract C{address owner;'
            'modifier onlyOwner(){require(msg.sender==owner);_;}'
            'function set() public{owner=msg.sender;}'
            'function withdraw() public onlyOwner{owner.transfer(1);}}', [('SWC-105','owner.transfer(1)')])

    def accepted(self,p,value,want):
        schema=g.response_format(p,fixture.LABELS)
        self.assertEqual(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value),want)
        grammar=output_constraint(schema,'compact_grammar')['structured_outputs']['grammar']
        compiled=xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(grammar)
        self.assertEqual(xgr.GrammarMatcher(compiled).accept_string(json.dumps(value,separators=(',',':'))),want)
        if want:g.parse_checks(json.dumps(value),p,fixture.LABELS)
        else:
            with self.assertRaises(ValueError):g.parse_checks(json.dumps(value),p,fixture.LABELS)

    def test_deferred_context_preserves_targeted_gap_requests(self):
        item=runtime_fixture.item();p=g.prepare_evidence(item,runtime_fixture.LABELS)['packet']
        c=next(c for c in p['candidates'] if c.get('deferred_evidence_ids'))
        options=g.gap_options(p,c)
        self.assertTrue(options)
        self.assertTrue(any(o['kind']=='candidate_context' for o in options))
        self.assertTrue(any(o['kind']=='call_target' for o in options))
        report=next(o['evidence_id'] for o in options if o['kind']=='candidate_context')
        original=g.prepare_evidence(item,runtime_fixture.LABELS)
        addition=g.supplement_evidence(item,runtime_fixture.LABELS,p,original['audit']['id_maps'],[
            dict(candidate_id=c['id'],kind='candidate_context',evidence_id=report)])
        after=next(x for x in addition['packet']['candidates'] if x['id']==c['id'])
        self.assertEqual(after['deferred_evidence_ids'],[])
        self.assertTrue(any(o['kind']=='call_target' for o in g.gap_options(addition['packet'],after)))

    def test_simple_setter_equality_is_evaluated_without_concrete_address(self):
        p=self.authority_packet();c=p['candidates'][0];rules=causal_constraints(p,c)
        evaluations=rules.get('conditional_evaluations',[])
        self.assertEqual(len(evaluations),1)
        self.assertIs(evaluations[0]['condition_value'],True)
        self.assertEqual(evaluations[0]['guard_id'],'G1')
        self.assertTrue(evaluations[0]['preconditions'])
        for kind,eid in [('state_binding','D1'),('call_target','D2')]:
            value=answer(p,protection='unknown',verdict='insufficient',missing=[dict(
                kind=kind,evidence_id=eid,affects='protection')])
            self.accepted(p,value,False)
        self.assertEqual(set(rules['nonblocking_ids']),{'G1','G2','O1','O2','O3'})

    def test_satisfied_comparison_is_not_a_blocker_and_bypass_is_legal(self):
        p=self.authority_packet()
        value=answer(p,protection='blocks',verdict='refuted')
        value['checks']['C1']['protection_evidence']=['G1','G2','O1']
        self.accepted(p,value,False)
        value['checks']['C1'].update(protection_status='does_not_block',verdict='supported')
        self.accepted(p,value,True)

    def test_applied_satisfied_guard_is_not_reported_as_absent(self):
        p=self.authority_packet()
        value=answer(p,protection='not_applicable',verdict='supported')
        self.accepted(p,value,False)
        value['checks']['C1'].update(protection_status='does_not_block',protection_evidence=['G1','G2','O2'])
        self.accepted(p,value,True)

    def test_real_compiler_exact_public_sequence_is_eligible(self):
        p=fixture.CausalReasoningTests().compiled(
            'contract C{address owner;function set() public{owner=msg.sender;}'
            'function withdraw() public{require(msg.sender==owner);owner.transfer(1);}}',
            'SWC-105','owner.transfer(1)')
        self.assertTrue(causal_constraints(p,p['candidates'][0]).get('conditional_evaluations'))

    def test_real_compiler_guarded_private_conditional_reverting_and_changed_sequences_are_not_settled(self):
        variants=[
            ('constructor() public{owner=msg.sender;}','public','require(msg.sender==owner);',''),
            ('function set() private{owner=msg.sender;}','public','require(msg.sender==owner);',''),
            ('function set() public{require(msg.sender==admin);owner=msg.sender;}','public','require(msg.sender==owner);',''),
            ('function set() public{owner=msg.sender;}','private','require(msg.sender==owner);',''),
            ('function set() public{owner=msg.sender;}','public','require(msg.sender==owner);require(msg.sender==admin);',''),
            ('function set(bool yes) public{if(yes){owner=msg.sender;}}','public','require(msg.sender==owner);',''),
            ('function set() public{owner=msg.sender;revert();}','public','require(msg.sender==owner);',''),
            ('function set() public{owner=msg.sender;}','public','require(msg.sender==owner);owner=admin;',''),
            ('function set() public{owner=msg.sender;helper();}','public','require(msg.sender==owner);','function helper() internal {}'),
            ('function set() public{owner=msg.sender;}','public','if(msg.sender==owner){}',''),
        ]
        for setter,visibility,checks,extra in variants:
            p=fixture.CausalReasoningTests().compiled('contract C{address owner;address admin;'+setter+
                'function withdraw() '+visibility+'{'+checks+'owner.transfer(1);}'+extra+'}',
                'SWC-105','owner.transfer(1)')
            with self.subTest(setter=setter,visibility=visibility,checks=checks):
                self.assertFalse(causal_constraints(p,p['candidates'][0]).get('conditional_evaluations'))

    def test_incomplete_types_or_facts_do_not_close_authority_gaps(self):
        for mutation in ('type','deferred','lexical','omitted','unknown_coverage','body_shape'):
            p=self.authority_packet()
            if mutation=='type':p['symbol_types']=[]
            if mutation=='deferred':p['candidates'][0]['deferred_evidence_ids']=['O999']
            if mutation=='lexical':next(f for f in p['evidence'] if f['id']=='O2')['indexing_mode']='lexical_fallback'
            if mutation=='omitted':p['coverage']['omitted_context_operation_count']=1
            if mutation=='unknown_coverage':p['coverage'].pop('omitted_context_operation_count')
            if mutation=='body_shape':next(f for f in p['evidence'] if f['id']=='F2').pop('body_shape',None)
            self.assertFalse(causal_constraints(p,p['candidates'][0]).get('conditional_evaluations'))

    def test_other_candidate_cannot_hide_reverting_setter_effect(self):
        p=self.compiled_reports('contract C{address owner;'
            'function set() public{owner=msg.sender;this.helper();}'
            'function helper() public{revert();}'
            'function withdraw() public{require(msg.sender==owner);owner.transfer(1);}}',
            [('SWC-105','owner.transfer(1)'),('SWC-104','this.helper()')])
        c=next(c for c in p['candidates'] if c['category']=='SWC-105')
        self.assertEqual(p['coverage']['omitted_context_operation_count'],0)
        for view in (p,select_packet(p,[c['id']])):
            with self.subTest(isolated=len(view['candidates'])==1):
                rules=causal_constraints(view,next(x for x in view['candidates'] if x['id']==c['id']))
                self.assertFalse(rules.get('conditional_evaluations'))
                self.assertFalse(rules.get('closed_gaps'))
                self.assertFalse(rules.get('nonblocking_ids'))

    def test_contract_named_transfer_is_not_native_address_payout(self):
        p=fixture.CausalReasoningTests().compiled(
            'contract Token{function transfer(uint x) public{}}'
            'contract C{Token owner;function set() public{owner=Token(msg.sender);}'
            'function withdraw() public{require(msg.sender==address(owner));owner.transfer(1);}}',
            'SWC-105','owner.transfer(1)')
        self.assertFalse(causal_constraints(p,p['candidates'][0]).get('conditional_evaluations'))

    def test_native_payout_recipient_body_cannot_be_an_authorization_gap(self):
        # Regression: an unrestricted withdrawal stopped at call_target even
        # though the compiler had established the native Ether transfer.
        for operation in ('transfer', 'send'):
            with self.subTest(operation=operation):
                p=self.compiled_reports('contract C{function f() public{'
                    'msg.sender.'+operation+'(address(this).balance);}}',
                    [('SWC-105','msg.sender.'+operation+'(address(this).balance)')])
                value=answer(p,risk='unknown',verdict='insufficient',missing=[
                    dict(kind='call_target',evidence_id='D1',affects='risk')])
                self.accepted(p,value,False)
                # Closing an irrelevant gap never forces a vulnerability.
                value['checks']['C1']['missing']=[dict(kind='risk_relation',evidence_id='R1',affects='risk')]
                self.accepted(p,value,True)

    def test_token_transfer_body_remains_an_authorization_gap(self):
        p=self.compiled_reports('contract Token{function transfer(uint x) public{}}'
            'contract C{Token token;function f() public{token.transfer(1);}}',
            [('SWC-105','token.transfer(1)')])
        self.assertIn(dict(kind='call_target',evidence_id='D2'),g.gap_options(p,p['candidates'][0]))

    def test_other_external_authorization_call_remains_a_gap(self):
        p=self.compiled_reports('contract Gate{function allowed(address a) public returns(bool){return true;}}'
            'contract C{Gate gate;function f() public{require(gate.allowed(msg.sender));msg.sender.transfer(1);}}',
            [('SWC-105','msg.sender.transfer(1)')])
        facts={f['id']:f for f in p['evidence']}
        remaining=[facts[o['evidence_id']] for o in g.gap_options(p,p['candidates'][0]) if o['kind']=='call_target']
        self.assertEqual(len(remaining),1)
        self.assertNotEqual(remaining[0].get('external_boundary',{}).get('operation'),'transfer')

    def test_unconfirmed_native_binding_does_not_close_callee_gap(self):
        original=self.compiled_reports('contract C{function f() public{msg.sender.transfer(1);}}',
            [('SWC-105','msg.sender.transfer(1)')])
        for mutation in ('binding','boundary','category'):
            p=copy.deepcopy(original)
            channel=next(f for f in p['evidence'] if f['kind']=='call_relation')
            if mutation=='binding':channel['binding_basis']='lexical_candidate'
            if mutation=='boundary':channel['resolution']='unresolved'
            if mutation=='category':p['candidates'][0]['category']='SWC-107'
            with self.subTest(mutation=mutation):
                self.assertIn(dict(kind='call_target',evidence_id=channel['id']),g.gap_options(p,p['candidates'][0]))

    def test_unrelated_candidates_receive_no_unused_function_certificates(self):
        # Structural metadata is an input to this narrow comparison rule, not
        # extra prose/features for every verifier or the main-label selector.
        for source,category,quote in [
            ('contract C{function f(address a) public{a.call();}}','SWC-104','a.call()'),
            ('contract C{address owner;function withdraw() public{'
             'require(msg.sender==owner);owner.transfer(1);}}','SWC-105','owner.transfer(1)'),
        ]:
            p=self.compiled_reports(source,[(category,quote)])
            self.assertFalse(causal_constraints(p,p['candidates'][0]).get('conditional_evaluations'))
            for f in p['evidence']:
                self.assertNotIn('body_shape',f)
                self.assertNotIn('modifier_count',f)


if __name__=='__main__':unittest.main()
