"""Source-derived counterevidence, field flow and decisive state dependencies."""
import json
import unittest

import jsonschema
import xgrammar as xgr
from contract_evidence.evidence.runtime.evidence_inference import output_constraint

from contract_evidence.evidence.protocol import evidence_grounded as g
from contract_evidence.verification.core.evidence_grounding import validate_assessment
from contract_evidence.verification.effects.evidence_loss import clock_effects, policy
from tests.evidence.protocol.test_evidence_grounded import answer, initialized_arithmetic
from tests.compiler.test_storage_identity import compiled

LABELS=['SWC-101','SWC-104','SWC-105','SWC-107','SWC-116','no_target']


def packet(source, category, quote):
    item, _ = compiled(source, [(category, quote)])
    return g.prepare_evidence(item, LABELS)['packet']


class ContraryEvidenceTests(unittest.TestCase):
    def accepts(self, p, value, expected):
        fmt=g.response_format(p,LABELS)
        schema=fmt['json_schema']['schema']
        self.assertEqual(jsonschema.Draft202012Validator(schema).is_valid(value),expected)
        grammar=output_constraint(fmt,'compact_grammar')['structured_outputs']['grammar']
        machine=xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(grammar)
        self.assertEqual(xgr.GrammarMatcher(machine).accept_string(json.dumps(value,separators=(',',':'))),expected)
        c=p['candidates'][0]
        if expected:
            validate_assessment(p,c,value['checks'][c['id']])
            g.parse_checks(json.dumps(value),p,LABELS)
        else:
            with self.assertRaises(ValueError):validate_assessment(p,c,value['checks'][c['id']])
            with self.assertRaises(ValueError):g.parse_checks(json.dumps(value),p,LABELS)

    def test_unrelated_withdraw_guard_cannot_refute_refund_by_citing_refund_operation(self):
        p=packet('contract C{address owner;function withdraw() public{require(msg.sender==owner);owner.transfer(1);}'
                 'function refund() public{msg.sender.transfer(this.balance);}}','SWC-105','msg.sender.transfer(this.balance)')
        self.accepts(p,answer(p,risk='not_met',verdict='refuted'),False)

    def test_reversed_credit_bound_cannot_refute_overwithdrawal(self):
        p=packet('contract C{mapping(address=>uint) credit;function withdraw(uint amount) public{'
                 'require(amount>=credit[msg.sender]);msg.sender.transfer(amount);}}','SWC-105','msg.sender.transfer(amount)')
        self.accepts(p,answer(p,risk='not_met',verdict='refuted'),False)
        value=answer(p,protection='blocks',verdict='refuted')
        value['checks']['C1']['protection_evidence']=[next(f['id'] for f in p['evidence'] if f['kind']=='guard')]
        self.accepts(p,value,False)
        value['checks']['C1']['protection_evidence'].extend(
            f['id'] for f in p['evidence'] if f.get('operation')=='external_call')
        self.accepts(p,value,False)

    def test_correct_credit_upper_bound_and_applied_owner_modifier_remain_assessable(self):
        for source in (
            'contract C{mapping(address=>uint) credit;function withdraw(uint amount) public{'
            'require(amount<=credit[msg.sender]);msg.sender.transfer(amount);}}',
            'contract C{address owner;modifier onlyOwner(){require(msg.sender==owner);_;}'
            'function withdraw(uint amount) public onlyOwner{msg.sender.transfer(amount);}}',
        ):
            p=packet(source,'SWC-105','msg.sender.transfer(amount)')
            value=answer(p,protection='blocks',verdict='refuted')
            value['checks']['C1']['protection_evidence']=[next(f['id'] for f in p['evidence']
                if f['kind']=='guard' and f.get('guard_kind')=='require')]
            self.accepts(p,value,True)

    def test_proven_safe_arithmetic_and_zero_value_exit_keep_negative_branch(self):
        p=g.prepare_evidence(initialized_arithmetic(),LABELS)['packet']
        self.accepts(p,answer(p,risk='not_met',verdict='refuted'),True)
        p=packet('contract C{function f() public{msg.sender.transfer(0);}}','SWC-105','msg.sender.transfer(0)')
        self.accepts(p,answer(p,risk='not_met',verdict='refuted'),True)

    def test_unmodeled_arithmetic_relation_keeps_unknown_without_inventing_risk(self):
        p=packet('contract C{function f(uint a) public pure returns(uint){return a/2;}}',
                 'SWC-101','a/2')
        report=next(f['id'] for f in p['evidence'] if f['kind']=='report')
        value=answer(p,risk='unknown',verdict='insufficient',missing=[
            dict(kind='risk_relation',evidence_id=report,affects='risk')])
        self.accepts(p,value,True)


class ClockFieldOrderTests(unittest.TestCase):
    def effects(self,source):
        p=packet(source,'SWC-116','now')
        payments={f['id'] for f in p['evidence'] if f.get('operation')=='external_call'}
        return p,payments,set(clock_effects(p['evidence'])) & payments

    def test_aggregate_timestamp_does_not_taint_independent_address_field(self):
        p,payments,effects=self.effects('contract C{struct R{uint time;address payee;}R r;'
            'function f(address a) public{r=R(now,a);r.payee.transfer(1);}}')
        self.assertTrue(payments)
        self.assertEqual(effects,set())
        self.assertFalse(policy(p,p['candidates'][0])['witness_available'])

    def test_later_clock_write_does_not_retroactively_change_payment(self):
        _,payments,effects=self.effects('contract C{uint recorded;function f() public{'
            'msg.sender.transfer(recorded);recorded=now;}}')
        self.assertTrue(payments)
        self.assertEqual(effects,set())

    def test_overwritten_clock_value_does_not_change_payment(self):
        _,_,effects=self.effects('contract C{uint recorded;function f() public{'
            'recorded=now;recorded=1;msg.sender.transfer(recorded);}}')
        self.assertEqual(effects,set())

    def test_explicit_timestamp_field_later_amount_and_early_exit_remain_dependencies(self):
        for source in (
            'contract C{struct R{uint time;address payee;}R r;function f() public{'
            'r.time=now;msg.sender.transfer(r.time);}}',
            'contract C{uint recorded;function f() public{recorded=now;msg.sender.transfer(recorded);}}',
            'contract C{uint recorded;function f() public{recorded=now;pay();}'
            'function pay() internal{msg.sender.transfer(recorded);}}',
            'contract C{uint recorded;function set() internal{recorded=now;}'
            'function f() public{set();msg.sender.transfer(recorded);}}',
            'contract C{function f() public{if(now<60)return;msg.sender.transfer(1);}}',
        ):
            with self.subTest(source=source):
                _,payments,effects=self.effects(source)
                self.assertTrue(payments)
                self.assertEqual(effects,payments)


class StateGapDependencyTests(unittest.TestCase):
    def gaps(self,source):
        p=packet(source,'SWC-104','a.call()')
        return p,[o['evidence_id'] for o in g.gap_options(p,p['candidates'][0]) if o['kind']=='state_binding']

    def test_entry_authority_does_not_decide_already_executed_discarded_failure(self):
        p,gaps=self.gaps('contract C{address owner;uint donated;function f(address a) public{'
            'require(msg.sender==owner);donated+=1;a.call();}}')
        self.assertEqual(gaps,[])

    def test_only_state_reaching_postcall_predicate_is_a_gap(self):
        p,gaps=self.gaps('contract C{uint deadline;uint donated;function f(address a) public{'
            'donated+=1;a.call();require(block.number<=deadline);}}')
        condition=next(f['condition'] for f in p['evidence'] if f.get('guard_kind')=='require')
        state=condition['operands'][1]['id']
        expected=next(f['id'] for f in p['evidence'] if f['kind']=='state_relation' and f['state_id']==state)
        self.assertEqual(gaps,[expected])

    def test_helper_predicate_and_post_modifier_abort_keep_state_dependency(self):
        sources=[
            'contract C{bool enabled;function check() internal view{require(enabled);}'
            'function f(address a) public{a.call();check();}}',
            'contract C{bool enabled;function ready() internal view returns(bool){return enabled;}'
            'function f(address a) public{a.call();require(ready());}}',
            'contract C{bool enabled;modifier checked(){_;require(enabled);}'
            'function f(address a) public checked{a.call();}}',
        ]
        for source in sources:
            with self.subTest(source=source):
                p,gaps=self.gaps(source)
                self.assertTrue(gaps)
