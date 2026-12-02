"""Caller restrictions must be assessed at the actual reported Ether payout."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import unittest
import tempfile

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.core.evidence_grounding import constraints, validate_assessment
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.evidence.model.test_evidence_packet import record
from scripts.analysis.prepare_compiler_ast import prepare_record

ROOT = PROJECT_ROOT
LABELS = {'SWC-105':'Unauthorized withdrawal','no_target':'No retained target'}


def packet(body, *, quote='recipient.transfer(amount)', extra=''):
    source = ('pragma solidity 0.4.26; contract C {address owner; mapping(address=>uint) credit; '
              'function f(address recipient,uint amount) public payable {'+body+'}'+extra+'}')
    item = record(source, [('SWC-105', quote)])
    with tempfile.TemporaryDirectory() as directory:
        item = prepare_record(item, ROOT/'.local-runtime/solcx', Path(directory)/'ast')
    if item['compiler_ast']['status'] != 'ok':
        raise AssertionError(item['compiler_ast'])
    return grounded.prepare_evidence(item, LABELS)['packet']


class PayoutPrecisionTests(unittest.TestCase):
    def test_caller_guard_cannot_be_ignored_or_replaced_with_call_failure_check(self):
        p = packet('require(msg.sender==owner);require(recipient.call.value(amount)(""));',
                   quote='recipient.call.value(amount)("")')
        c = p['candidates'][0]
        value = answer(p)
        with self.assertRaises(ValueError):
            grounded.parse_checks(json.dumps(value), p, LABELS)
        guards = [f for f in p['evidence'] if f['kind']=='guard']
        caller = next(f for f in guards if f.get('condition', {}).get('operator')=='==')
        failure = next(f for f in guards if f.get('condition', {}).get('kind')=='call')
        value = answer(p, protection='does_not_block')
        value['checks']['C1']['protection_evidence'] = [failure['id']]
        with self.assertRaises(ValueError):
            validate_assessment(p, c, value['checks']['C1'])
        value['checks']['C1']['protection_evidence'] = [caller['id']]
        # Obligation requires assessment, not an automatic authorization proof.
        validate_assessment(p, c, value['checks']['C1'])

    def test_enclosing_caller_branch_is_bound_but_foreign_and_optional_checks_are_not(self):
        p = packet('if(msg.sender==recipient){recipient.transfer(amount);}',
                   extra='function other() public {require(msg.sender==owner);}')
        rules = constraints(p,p['candidates'][0])
        obligations = [o for o in rules.get('protection_obligations',[]) if o['rule']=='payout_authority_guard']
        self.assertEqual(len(obligations),1)
        guard = next(f for f in p['evidence'] if f['id']==obligations[0]['guard_id'])
        self.assertEqual(guard['function_id'], rules['payout_context'][0]['function_id'])
        optional = packet('if(amount>0){require(msg.sender==owner);}recipient.transfer(amount);')
        self.assertFalse([o for o in constraints(optional,optional['candidates'][0]).get('protection_obligations',[])
                          if o['rule']=='payout_authority_guard'])

    def test_refund_binding_is_visible_without_claiming_entitlement_or_safety(self):
        p = packet('msg.sender.transfer(msg.value);',quote='msg.sender.transfer(msg.value)')
        before=copy.deepcopy(p)
        rows=constraints(p,p['candidates'][0]).get('payout_context',[])
        self.assertEqual(len(rows),1)
        self.assertTrue(rows[0]['current_call_value_refund'])
        self.assertFalse(constraints(p,p['candidates'][0])['blocking_proofs'])
        self.assertEqual(p,before)
        changed=packet('recipient.transfer(msg.value);',quote='recipient.transfer(msg.value)')
        self.assertFalse(constraints(changed,changed['candidates'][0])['payout_context'][0]['current_call_value_refund'])

    def test_unguarded_payout_and_false_branch_remain_representable(self):
        p=packet('recipient.transfer(amount);')
        self.assertEqual(grounded.parse_checks(json.dumps(answer(p)),p,LABELS)[0][0]['verdict'],'supported')
        p=packet('if(msg.sender==owner){}else{recipient.transfer(amount);}')
        obligations=[o for o in constraints(p,p['candidates'][0]).get('protection_obligations',[])
                     if o['rule']=='payout_authority_guard']
        self.assertEqual(len(obligations),1)
        value=answer(p,protection='does_not_block')
        value['checks']['C1']['protection_evidence']=[obligations[0]['guard_id']]
        self.assertEqual(grounded.parse_checks(json.dumps(value),p,LABELS)[0][0]['verdict'],'supported')

    def test_call_to_sender_in_a_boolean_comparison_is_not_a_caller_permission_check(self):
        p=packet('require(msg.sender.call("")==true);recipient.transfer(amount);')
        self.assertFalse([o for o in constraints(p,p['candidates'][0]).get('protection_obligations',[])
                          if o['rule']=='payout_authority_guard'])


if __name__=='__main__': unittest.main()
