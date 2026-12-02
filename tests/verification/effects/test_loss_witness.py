"""A clock read or a state update is not itself a security-loss witness."""
import copy
import json
import unittest
import jsonschema
import xgrammar as xgr

from contract_evidence.evidence.protocol import evidence_grounded as g
from contract_evidence.evidence.runtime.evidence_inference import output_constraint
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.compiler.test_storage_identity import compiled,LABELS


def clock_packet(body):
    item,_=compiled('contract C{uint recorded;'+body+'}',[('SWC-116','now')])
    return item,g.prepare_evidence(item,LABELS)['packet']


class LossWitnessTests(unittest.TestCase):
    def test_clock_early_exit_and_require_control_later_payout(self):
        from contract_evidence.verification.effects.evidence_loss import policy
        for guard in ('if(now<100)throw;', 'if(now<100)revert();',
                      'if(now<100)return;', 'require(now>=100);',
                      'if(now<100){if(recorded>0)return;}'):
            _,p=clock_packet('function f() public {'+guard+'msg.sender.transfer(1);}')
            effects=policy(p,p['candidates'][0])['effect_ids']
            call=next(f['id'] for f in p['evidence'] if f.get('operation')=='external_call')
            self.assertIn(call,effects,guard)

    def test_clock_exit_does_not_control_preceding_other_function_or_sibling_payout(self):
        from contract_evidence.verification.effects.evidence_loss import clock_effects
        bodies=(
            'function f() public {msg.sender.transfer(1);if(now<100)return;}',
            'function f() public {if(now<100)recorded=1;msg.sender.transfer(1);}',
            'function f() public {if(recorded>0){if(now<100)return;}else{msg.sender.transfer(1);}}',
            'function f() public {if(now<100)return;}function other() public{msg.sender.transfer(1);}',
        )
        for body in bodies:
            _,p=clock_packet(body)
            effects=clock_effects(p['evidence'])
            self.assertFalse(set(effects)&{f['id'] for f in p['evidence'] if f.get('operation')=='external_call'},body)

    def test_clock_payout_retains_current_contract_balance_identity(self):
        _,p=clock_packet('function play() public payable{if(now%15==0){msg.sender.transfer(this.balance);}}')
        call=next(f for f in p['evidence'] if f.get('operation')=='external_call')
        self.assertEqual(call['expression']['arguments'][0],
            dict(kind='member',base=dict(kind='builtin',role='current_contract'),role='balance'))

    def accepted(self,p,value,want):
        value=copy.deepcopy(value)
        for key,review in value['checks'].items():
            if 'loss_claim' in review:
                claim=review.pop('loss_claim');value['checks'][key]={'loss_claim':claim,**review}
        fmt=g.response_format(p,LABELS)
        self.assertEqual(jsonschema.Draft202012Validator(fmt['json_schema']['schema']).is_valid(value),want)
        grammar=output_constraint(fmt,'compact_grammar')['structured_outputs']['grammar']
        compiled_grammar=xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(grammar)
        self.assertEqual(xgr.GrammarMatcher(compiled_grammar).accept_string(json.dumps(value,separators=(',',':'))),want)
        if want:g.parse_checks(json.dumps(value),p,LABELS)
        else:
            with self.assertRaises(ValueError):g.parse_checks(json.dumps(value),p,LABELS)

    def claim(self,p):
        from contract_evidence.verification.effects.evidence_loss import policy
        c=p['candidates'][0];pol=policy(p,c)
        result=dict(mechanism='timestamp_outcome_change',entry_ids=pol['entry_ids'][:1],
            effect_ids=pol['effect_ids'][:1],reference_scenario='Same paid entry at a losing timestamp.',
            changed_scenario='Only timestamp changes; caller wins the payout.',loss='Producer-controlled time determines who receives the pot.')
        return result

    def test_generic_timestamp_presence_response_cannot_be_supported(self):
        _,p=clock_packet('function f() public {recorded=now;}')
        self.accepted(p,answer(p),False)

    def test_group_instruction_contains_only_its_retained_hypotheses(self):
        from contract_evidence.evidence.model.evidence_groups import select_packet
        item,_=compiled('contract C{uint recorded;function f(address a) public{a.call();recorded=now;}}',
                        [('SWC-104','a.call()'),('SWC-116','now')])
        packet=g.prepare_evidence(item,LABELS)['packet']
        subset=select_packet(packet,[c['id'] for c in packet['candidates'] if c['category']=='SWC-104'])
        messages=g.render(subset,LABELS,g.instruction(packet))
        self.assertEqual(messages[0]['content'],g.instruction(subset))
        self.assertNotIn('loss_claim',messages[0]['content'])

    def test_same_function_unrelated_payment_is_not_a_clock_effect(self):
        from contract_evidence.verification.effects.evidence_loss import policy
        for body in ('function f() public {recorded=now;}',
                     'function f() public {recorded=now;msg.sender.transfer(1);}'): 
            _,p=clock_packet(body)
            self.assertEqual(policy(p,p['candidates'][0])['effect_ids'],[])
            value=answer(p);value['checks']['C1']['loss_claim']=self.claim(p)
            self.accepted(p,value,False)

    def test_timestamp_payout_counterfactual_remains_representable(self):
        _,p=clock_packet('function play() public payable {if(now%15==0){msg.sender.transfer(this.balance);}}')
        value=answer(p);value['checks']['C1']['loss_claim']=self.claim(p)
        self.assertTrue(value['checks']['C1']['loss_claim']['effect_ids'])
        self.accepted(p,value,True)
        wrong=copy.deepcopy(value);wrong['checks']['C1']['loss_claim']['effect_ids']=['R1']
        self.accepted(p,wrong,False)

    def test_selection_retains_bound_loss_effect_and_entry(self):
        _,p=clock_packet('function play() public payable {if(now%15==0){msg.sender.transfer(this.balance);}}')
        value=answer(p);claim=self.claim(p);value['checks']['C1']={'loss_claim':claim,**value['checks']['C1']}
        checks,_=g.parse_checks(json.dumps(value),p,LABELS)
        data=g.selection_data(p,checks,LABELS);ids={f['id'] for f in data['evidence']}
        self.assertTrue(set(claim['effect_ids']+claim['entry_ids'])<=ids)

    def test_public_deadline_decision_is_not_discarded_as_pure_logging(self):
        from contract_evidence.verification.effects.evidence_loss import policy
        _,p=clock_packet('function done() public view returns(bool){return now>=1546300800;}')
        self.assertTrue(policy(p,p['candidates'][0])['effect_ids'])

    def test_branch_form_deadline_retains_control_dependent_outcome(self):
        from contract_evidence.verification.effects.evidence_loss import policy
        _,p=clock_packet('function done() public view returns(bool){if(now>=1546300800)return true;return false;}')
        self.assertTrue(policy(p,p['candidates'][0])['effect_ids'])

    def test_loss_entry_must_reach_the_claimed_clock_effect(self):
        _,p=clock_packet('function play() public{if(now%15==0){recorded=1;msg.sender.transfer(this.balance);}}'
                        'function unrelated() public{recorded=2;}')
        value=answer(p);claim=self.claim(p);facts={f['id']:f for f in p['evidence']}
        effect_function=facts[claim['effect_ids'][0]]['function_id']
        unrelated=next(f['id'] for f in p['evidence'] if f['kind']=='function' and f['id']!=effect_function)
        claim['entry_ids']=[unrelated];value['checks']['C1']['loss_claim']=claim
        self.accepted(p,value,False)

    def test_rejected_ordering_claim_protocol_cannot_enter_runtime(self):
        item,_=compiled('contract C{uint reward;function set() public payable{reward=msg.value;}'
            'function read() public view returns(uint){return reward;}}',[('SWC-114','reward=msg.value')])
        p=g.prepare_evidence(item,LABELS)['packet'];value=answer(p)
        value['checks']['C1']['loss_claim']=dict(mechanism='transaction_order_loss')
        self.accepted(p,value,False)

    def test_unresolved_loss_retains_unknown_and_source_derived_supplement(self):
        item,p=clock_packet('function f() public {recorded=now;}')
        value=answer(p,risk='unknown',protection='not_applicable',verdict='insufficient',
            missing=[dict(kind='loss_mechanism',evidence_id='R1',affects='risk')])
        value['checks']['C1']['loss_claim']=dict(mechanism='unestablished')
        self.accepted(p,value,True)
        prepared=g.prepare_evidence(item,LABELS)
        result=g.supplement_evidence(item,LABELS,p,prepared['audit']['id_maps'],[
            dict(candidate_id='C1',kind='loss_mechanism',evidence_id='R1')])
        self.assertEqual(result['packet'],p)
        self.assertEqual(result['outcomes'][0]['status'],'unavailable')

    def test_order_reward_keeps_established_verification_protocol(self):
        item,_=compiled('contract C{uint reward;function set() public payable{reward=msg.value;}'
            'function claim(uint n) public{require(n<10);msg.sender.transfer(reward);}}',
            [('SWC-114','msg.sender.transfer(reward)')])
        p=g.prepare_evidence(item,LABELS)['packet'];value=answer(p)
        self.accepted(p,value,True)
        self.assertNotIn('loss_claim',g.instruction(p))
        self.assertFalse(any(o['kind']=='loss_mechanism' for o in g.gap_options(p,p['candidates'][0])))


if __name__=='__main__':unittest.main()
