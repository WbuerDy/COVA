"""A protection needs the same stored value and input version as its arithmetic."""
import copy
import json
import unittest
import jsonschema
import xgrammar as xgr

from tests.verification.execution.test_operation_protection_bindings import compiled, LABELS
from tests.evidence.protocol.test_evidence_grounded import answer
from contract_evidence.verification.core.evidence_grounding import constraints
from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.evidence.runtime.evidence_inference import output_constraint


class StateGuardVersionTests(unittest.TestCase):
    def packet(self, body, quote, declarations='uint total;', params='uint amount'):
        return compiled('contract C{'+declarations+'function f('+params+')public{'+body+'}}', 'SWC-101', quote)

    def proofs(self, packet):
        return [p for p in constraints(packet, packet['candidates'][0])['blocking_proofs']
                if p['rule']=='same_version_guard_blocks_unsigned_wrap']

    def test_same_scalar_versions_prove_checked_addition_and_subtraction(self):
        for body,quote in [('require(total+amount>=total);total+=amount;', 'total+=amount'),
                           ('require(total>=amount);total-=amount;', 'total-=amount')]:
            with self.subTest(body=body):self.assertTrue(self.proofs(self.packet(body,quote)))

    def test_arithmetic_inside_assert_is_reverted_when_it_wraps(self):
        packet=self.packet('assert(total+amount>total);total+=amount;', 'total+amount')
        self.assertTrue(self.proofs(packet))
        proof=self.proofs(packet)[0]
        self.assertTrue(proof['state_read_ids'])

    def test_mapping_slot_and_key_identity_bind_guard_operands(self):
        source='require(credit[msg.sender]>=amount);credit[msg.sender]-=amount;'
        packet=self.packet(source,'credit[msg.sender]-=amount','mapping(address=>uint) credit;')
        self.assertTrue(self.proofs(packet))
        mismatch=self.packet('require(credit[other]>=amount);credit[msg.sender]-=amount;',
            'credit[msg.sender]-=amount','mapping(address=>uint) credit;','uint amount,address other')
        self.assertFalse(self.proofs(mismatch))

    def test_state_or_operand_write_between_guard_and_operation_invalidates_version(self):
        for write in ('total=0;', 'total-=1;', 'amount+=1;'):
            self.assertFalse(self.proofs(self.packet('require(total>=amount);'+write+'total-=amount;', 'total-=amount')))
        packet=self.packet('require(credit[msg.sender]>=amount);credit[other]=0;credit[msg.sender]-=amount;',
            'credit[msg.sender]-=amount','mapping(address=>uint) credit;','uint amount,address other')
        self.assertFalse(self.proofs(packet))

    def test_entry_state_before_guard_is_not_assumed_to_be_deployment_value(self):
        packet=self.packet('total=0;require(total>=amount);total-=amount;','total-=amount')
        self.assertTrue(self.proofs(packet))
        self.assertFalse(self.proofs(self.packet('total-=amount;','total-=amount')))

    def test_opposite_branch_and_reversed_guard_do_not_prove_safety(self):
        for body in ('if(choose){require(total>=amount);}else{total-=amount;}',
                     'require(total<=amount);total-=amount;'):
            self.assertFalse(self.proofs(self.packet(body,'total-=amount',params='uint amount,bool choose')))

    def test_wrapping_guard_and_nested_operand_are_not_hidden_by_outer_result(self):
        # uint8 total=255,amount=1 wraps to0; (0-1)>=255 still passes.
        packet=self.packet('require(total+amount-1>=total);total+=amount;','total+=amount',
                           declarations='uint8 total;',params='uint8 amount')
        self.assertFalse(self.proofs(packet))
        packet=self.packet('require(total+(amount+1)>=total);total+=amount+1;','total+=amount+1')
        self.assertFalse(self.proofs(packet))

    def test_true_and_false_path_polarities_are_respected(self):
        for body in ('if(total>=amount){total-=amount;}', 'if(total<amount){}else{total-=amount;}'):
            self.assertTrue(self.proofs(self.packet(body,'total-=amount')))

    def test_call_or_alias_does_not_establish_equal_state_versions(self):
        packet=self.packet('require(total>=amount);target.call("");total-=amount;',
                           'total-=amount',params='uint amount,address target')
        self.assertFalse(self.proofs(packet))
        packet=self.packet('uint old=total;require(old>=amount);total-=amount;','total-=amount')
        self.assertFalse(self.proofs(packet))

    def test_candidate_with_one_unprotected_operation_is_not_forced_safe(self):
        packet=self.packet('require(total>=amount);total-=amount;other-=amount;',
                           ['total-=amount','other-=amount'],'uint total;uint other;')
        self.assertFalse(self.proofs(packet))

    def test_source_order_is_not_sibling_expression_execution_order(self):
        # A later source position cannot exclude callback/writes occurring
        # before the arithmetic in the same expression.
        for sibling in ('target.call("")', '(total=0)==0'):
            packet=self.packet('require(total>=amount);(total-amount==0)==('+sibling+');',
                               'total-amount',params='uint amount,address target')
            self.assertFalse(self.proofs(packet),sibling)

    def test_sibling_storage_key_or_parameter_write_invalidates_guard(self):
        for sibling in ('total=0', 'total--', 'amount=total+1'):
            packet=self.packet('require(total>=amount);if(total-amount>('+sibling+')){marker=true;}',
                               'total-amount',declarations='uint total;bool marker;')
            self.assertFalse(self.proofs(packet),sibling)
        packet=self.packet('require(credit[msg.sender]>=amount);'
            'if(credit[msg.sender]-amount>(credit[other]=0)){marker=true;}',
            'credit[msg.sender]-amount','mapping(address=>uint)credit;bool marker;',
            'uint amount,address other')
        self.assertFalse(self.proofs(packet))

    def test_later_external_call_does_not_supply_statement_order_authority(self):
        packet=self.packet('require(total>=amount);total-=amount;target.call("");',
                           'total-=amount',params='uint amount,address target')
        self.assertFalse(self.proofs(packet))

    def test_missing_inventory_branch_or_compiler_authority_stays_unknown(self):
        original=self.packet('require(total>=amount);total-=amount;','total-=amount')
        self.assertTrue(self.proofs(original))
        for change in ('inventory','branch','compiler','modifier'):
            packet=copy.deepcopy(original)
            if change=='inventory':packet['candidates'][0]['operation_inventory']=[]
            if change=='compiler':packet['compiler']['status']='unknown'
            for fact in packet['evidence']:
                if fact.get('kind')=='function':
                    if change=='branch':fact.pop('branch_count',None)
                    if change=='modifier':fact['modifier_count']=1
            self.assertFalse(self.proofs(packet),change)

    def test_known_blocking_guard_is_enforced_by_schema_grammar_and_parser(self):
        packet=self.packet('assert(total+amount>total);total+=amount;', 'total+amount')
        proof=self.proofs(packet)
        self.assertTrue(proof)
        good=answer(packet,protection='blocks',verdict='refuted')
        good['checks']['C1']['protection_evidence']=[proof[0]['evidence_ids'][-1]]
        bad=answer(packet,protection='does_not_block',verdict='supported')
        schema=grounded.response_format(packet,LABELS)
        grammar=output_constraint(schema,'compact_grammar')['structured_outputs']['grammar']
        compiled_grammar=xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(grammar)
        for obj,accepted in ((good,True),(bad,False)):
            self.assertEqual(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(obj),accepted)
            self.assertEqual(xgr.GrammarMatcher(compiled_grammar).accept_string(json.dumps(obj,separators=(',',':'))),accepted)
            if accepted:grounded.parse_checks(json.dumps(obj),packet,LABELS)
            else:
                with self.assertRaises(ValueError):grounded.parse_checks(json.dumps(obj),packet,LABELS)


if __name__=='__main__':unittest.main()
