"""Regressions for authority state transitions and callback timing, not labels."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import unittest
import tempfile

import jsonschema
import xgrammar as xgr

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.evidence.model.evidence_groups import select_packet
from contract_evidence.evidence.runtime.evidence_inference import output_constraint

CASES = json.loads((PROJECT_ROOT / 'tests/fixtures/causal_reasoning_replay.json').read_text())
LABELS = ['SWC-105', 'SWC-107', 'SWC-104', 'SWC-114', 'no_target']


def packet(name, cid):
    return select_packet(copy.deepcopy(CASES[name]['packet']), [cid])


def facts(p):
    return {f['id']: f for f in p['evidence']}


class CausalReasoningTests(unittest.TestCase):
    def causal(self, p):
        from contract_evidence.verification.core.evidence_causality import causal_constraints
        return causal_constraints(p, p['candidates'][0])

    def accepted(self, p, review, want):
        value = {'checks': {p['candidates'][0]['id']: review}}
        schema = grounded.response_format(p, LABELS)
        self.assertEqual(jsonschema.Draft202012Validator(schema['json_schema']['schema']).is_valid(value), want)
        grammar = output_constraint(schema, 'compact_grammar')['structured_outputs']['grammar']
        compiled = xgr.GrammarCompiler(xgr.TokenizerInfo([])).compile_grammar(grammar)
        self.assertEqual(xgr.GrammarMatcher(compiled).accept_string(json.dumps(value, separators=(',', ':'))), want)
        if want:
            grounded.parse_checks(json.dumps(value), p, LABELS)
        else:
            with self.assertRaises(ValueError): grounded.parse_checks(json.dumps(value), p, LABELS)

    def test_authority_trace_connects_setter_guard_and_receiver_same_symbol(self):
        result = self.causal(packet('c087', 'C1'))
        trace = result['traces'][0]
        self.assertEqual(trace['rule'], 'sender_controls_authority_after_setter')
        self.assertEqual(trace['state_id'], 'V1')
        self.assertEqual(trace['setter_id'], 'F2')
        self.assertEqual(trace['write_id'], 'O2')
        self.assertEqual(trace['guard_id'], 'G1')
        self.assertEqual(trace['operation_id'], 'O3')
        self.assertEqual(trace['guard_binding'], dict(guard_function_id='F1', entry_function_id='F3',
                                                     application_ids=['G2']))
        self.assertEqual(trace['payout_receiver'], dict(kind='state_symbol', symbol_id='V1'))
        self.assertEqual(trace['setter_guard_ids'], [])
        # A symbolic relation is not a certificate of callable exploit state.
        self.assertTrue(trace['preconditions'])
        self.assertEqual(result['nonblocking_ids'], [])

    def test_constructor_different_slot_lexical_and_incomplete_inputs_do_not_establish_takeover(self):
        for change in ('constructor', 'different_slot', 'lexical', 'incomplete', 'private'):
            p = packet('c087', 'C1'); fs = facts(p)
            if change == 'constructor': fs['F2']['function_kind'] = 'constructor'
            if change == 'different_slot': fs['O2']['expression']['operands'][0]['id'] = 'V9'
            if change == 'lexical': fs['O2']['indexing_mode'] = 'lexical'
            if change == 'private': fs['F2']['visibility'] = 'private'
            if change == 'incomplete': p['candidates'][0]['deferred_evidence_ids'] = ['O99']
            with self.subTest(change=change): self.assertEqual(self.causal(p)['traces'], [])

    def test_guarded_setter_retains_its_access_condition(self):
        p = packet('c087', 'C1')
        guard = copy.deepcopy(facts(p)['G1']); guard.update(id='G9', function_id='F2')
        p['evidence'].append(guard); p['candidates'][0]['evidence_ids'].append('G9')
        self.assertEqual(self.causal(p)['traces'][0]['setter_guard_ids'], ['G9'])

    def test_return_flag_and_late_balance_write_are_distinct_callback_facts(self):
        result = self.causal(packet('c125', 'C2')); trace = result['traces'][0]
        self.assertEqual(trace['rule'], 'cached_credit_callback_before_clear')
        self.assertEqual((trace['credit_state_id'], trace['amount_symbol_id'], trace['return_symbol_ids']),
                         ('V1', 'V2', ['V3']))
        self.assertEqual((trace['read_id'], trace['operation_id'], trace['clear_id']), ('O1', 'O3', 'O5'))
        self.assertEqual(set(result['nonblocking_ids']), {'G1', 'O1', 'O2', 'O3', 'O4', 'O5'})

    def test_actual_false_reentry_refutation_is_excluded_before_generation(self):
        p = packet('c125', 'C2')
        self.accepted(p, copy.deepcopy(CASES['c125']['assessments']['C2']), False)

    def test_late_write_alone_cannot_be_blocking_witness_but_unknown_is_still_allowed(self):
        p = packet('c125', 'C2'); review = copy.deepcopy(CASES['c125']['assessments']['C2'])
        review['protection_evidence'] = ['O5']
        self.accepted(p, review, False)
        review.update(protection_status='unknown', verdict='insufficient',
                      missing=[dict(kind='state_binding', evidence_id='D1', affects='protection')])
        self.accepted(p, review, True)
        review.update(protection_status='does_not_block', verdict='supported', missing=[],evidence=['O3','D1'])
        self.accepted(p, review, True)

    def test_real_pre_call_protection_remains_legal(self):
        p = packet('c125', 'C2'); guard = copy.deepcopy(facts(p)['G1'])
        guard.update(id='G9', order=-1, operation_relations=[], condition=dict(kind='symbol', id='V9'))
        p['evidence'].append(guard); p['candidates'][0]['evidence_ids'].append('G9')
        review = copy.deepcopy(CASES['c125']['assessments']['C2']); review['protection_evidence'] = ['G9']
        self.accepted(p, review, True)

    def test_earlier_clear_branch_other_credit_and_intervening_write_do_not_match(self):
        for change in ('before', 'branch', 'different_credit', 'intervening', 'lexical'):
            p = packet('c125', 'C2'); fs = facts(p)
            if change == 'before': fs['O5']['order'] = 2
            if change == 'branch': fs['O5']['control_path'] = [dict(guard_id='G1', branch='true_branch')]
            if change == 'different_credit': fs['O5']['expression']['operands'][0]['base']['id'] = 'V9'
            if change == 'lexical': fs['O1']['indexing_mode'] = 'lexical'
            if change == 'intervening':
                write = copy.deepcopy(fs['O1']); write.update(id='O9', order=2)
                p['evidence'].append(write); p['candidates'][0]['evidence_ids'].append('O9')
            with self.subTest(change=change):
                self.assertFalse(any(t['rule'] == 'cached_credit_callback_before_clear' for t in self.causal(p)['traces']))

    def test_failure_check_is_still_valid_for_104_and_other_categories_unchanged(self):
        p = packet('c125', 'C5')
        self.assertEqual(self.causal(p), dict(traces=[], nonblocking_ids=[]))
        self.accepted(p, copy.deepcopy(CASES['c125']['assessments']['C5']), True)
        self.assertEqual(self.causal(packet('c087', 'C2')), dict(traces=[], nonblocking_ids=[]))

    def compiled(self, body, category, quote):
        from scripts.analysis.prepare_compiler_ast import prepare_record
        from tests.evidence.model.test_evidence_packet import record
        root = PROJECT_ROOT
        item = record('pragma solidity 0.4.26;' + body, [(category, quote)])
        with tempfile.TemporaryDirectory() as tmp:
            item = prepare_record(item, root / '.local-runtime/solcx', Path(tmp) / 'compile',
                                  compiler=root / '.local-runtime/solcx/solc-v0.4.26')
        self.assertEqual(item['compiler_ast']['status'], 'ok')
        return grounded.prepare_evidence(item, LABELS)['packet']

    def test_real_compiler_preserves_public_guarded_and_constructor_setter_distinction(self):
        for setter, want, guarded in [
            ('function set() public {owner=msg.sender;}', True, False),
            ('constructor() public {owner=msg.sender;}', False, False),
            ('function C() public {owner=msg.sender;}', False, False),
            ('function set() public onlyOwner {owner=msg.sender;}', True, True)]:
            p = self.compiled('contract C{address owner;modifier onlyOwner(){require(msg.sender==owner);_;}'
                + setter + 'function withdraw() public onlyOwner{owner.transfer(1);}}', 'SWC-105', 'owner.transfer(1)')
            traces = self.causal(p)['traces']
            self.assertEqual(bool(traces), want)
            if want: self.assertEqual(bool(traces[0]['setter_guard_ids']), guarded)

    def test_real_compiler_pre_call_clear_does_not_receive_late_clear_trace(self):
        for before in (False, True):
            clear = 'credit[msg.sender]=0;'; call = 'msg.sender.call.value(amount)("")'
            p = self.compiled('contract C{mapping(address=>uint) credit;function f() public {'
                'uint amount=credit[msg.sender];' + (clear if before else '') + 'bool ok=' + call + ';require(ok);'
                + ('' if before else clear) + '}}', 'SWC-107', call)
            matched = any(t['rule'] == 'cached_credit_callback_before_clear' for t in self.causal(p)['traces'])
            self.assertEqual(matched, not before)

    def test_argument_side_clearing_and_helper_effects_keep_protection_available(self):
        for argument, helper in [
            ('credit[msg.sender]=0', ''),
            ('clear()', 'function clear() internal returns(uint){credit[msg.sender]=0;return 0;}')]:
            call = 'msg.sender.call.value(amount)(' + argument + ')'
            p = self.compiled('contract C{mapping(address=>uint) credit;function f() public {'
                'uint amount=credit[msg.sender];bool ok=' + call + ';require(ok);credit[msg.sender]=0;}'
                + helper + '}', 'SWC-107', call)
            causal = self.causal(p)
            self.assertFalse(any(t['rule'] == 'cached_credit_callback_before_clear' for t in causal['traces']))
            writes = [f['id'] for f in p['evidence'] if f.get('operation') == 'state_write']
            self.assertTrue(writes)
            self.assertTrue(set(writes) - set(causal['nonblocking_ids']))
            # A blocking claim citing the actual clearing remains expressible
            # through all three output-validation boundaries.
            from tests.evidence.protocol.test_evidence_grounded import answer
            review = next(iter(answer(p, protection='blocks', verdict='refuted')['checks'].values()))
            review['protection_evidence'] = writes[:1]
            self.accepted(p, review, True)

    def test_authority_overwrites_and_helper_effects_suppress_sender_payout_claim(self):
        for setter, withdrawal, extra in [
            ('owner=msg.sender;owner=treasury;', 'require(msg.sender==owner);owner.transfer(1);', ''),
            ('owner=msg.sender;', 'require(msg.sender==owner);owner=treasury;owner.transfer(1);', ''),
            ('owner=msg.sender;', 'require(msg.sender==owner);reset();owner.transfer(1);',
             'function reset() internal{owner=treasury;}'),
            ('owner=msg.sender;', 'require(msg.sender==owner);owner.transfer(reset());',
             'function reset() internal returns(uint){owner=treasury;return 1;}')]:
            p = self.compiled('contract C{address owner;address treasury;function set() public{' + setter
                + '}function withdraw() public{' + withdrawal + '}' + extra + '}', 'SWC-105',
                'owner.transfer(reset())' if 'transfer(reset' in withdrawal else 'owner.transfer(1)')
            self.assertEqual(self.causal(p)['traces'], [])
        p = self.compiled('contract C{address owner;address treasury;modifier redirect(){owner=treasury;_;}'
            'function set() public{owner=msg.sender;}function withdraw() public redirect{'
            'require(msg.sender==owner);owner.transfer(1);}}', 'SWC-105', 'owner.transfer(1)')
        self.assertEqual(self.causal(p)['traces'], [])

    def test_distinct_setter_authorization_remains_a_legal_blocking_witness(self):
        p = self.compiled('contract C{address owner;address admin;modifier onlyAdmin(){require(msg.sender==admin);_;}'
            'function set() public onlyAdmin{owner=msg.sender;}function withdraw() public{'
            'require(msg.sender==owner);owner.transfer(1);}}', 'SWC-105', 'owner.transfer(1)')
        traces = self.causal(p)['traces']; self.assertEqual(len(traces), 1)
        guards = traces[0]['setter_guard_ids']; self.assertTrue(guards)
        from contract_evidence.verification.core.evidence_grounding import bindings
        self.assertTrue(set(guards) <= set(bindings(p, p['candidates'][0])['protection_scope']))
        from tests.evidence.protocol.test_evidence_grounded import answer
        review = next(iter(answer(p, protection='blocks', verdict='refuted')['checks'].values()))
        review['protection_evidence'] = guards
        self.accepted(p, review, True)

    def test_selection_keeps_authority_chain_and_every_referenced_fact(self):
        p = copy.deepcopy(CASES['c087']['packet']); checks = []
        from tests.evidence.protocol.test_evidence_grounded import answer,unknown_loss
        for c in p['candidates']:
            subset = select_packet(p, [c['id']])
            value=answer(subset)
            if c['category']=='SWC-116':value=unknown_loss(subset)
            if c['category']=='SWC-105':
                value['checks'][c['id']].update(protection_status='does_not_block',protection_evidence=['G1'],
                    protection_observation='The sender becomes V1 through O2, satisfying applied G1.')
            parsed, _ = grounded.parse_checks(json.dumps(value), subset, LABELS)
            checks += parsed
        data = grounded.selection_data(p, checks, LABELS)
        trace = data['causal_relations']['C1'][0]
        self.assertEqual(trace['guard_binding']['application_ids'], ['G2'])
        self.assertNotIn('C2', data['causal_relations'])
        supplied = {f['id'] for f in data['evidence']}
        self.assertTrue({'F1', 'F2', 'F3', 'G1', 'G2', 'O2', 'O3'} <= supplied)

    def test_selection_keeps_conditional_callback_chain_without_promoting_unknown(self):
        from tests.evidence.protocol.test_evidence_grounded import answer
        from contract_evidence.evidence.model.evidence_groups import references
        p=select_packet(CASES['c125']['packet'],['C2','C3']);checks=[]
        for c in p['candidates']:
            q=select_packet(p,[c['id']])
            value=answer(q) if c['id']=='C2' else answer(q,protection='unknown',verdict='insufficient',missing=[
                dict(kind='state_binding',evidence_id='D1',affects='protection')])
            parsed,_=grounded.parse_checks(json.dumps(value),q,LABELS);checks.extend(parsed)
        data=grounded.selection_data(p,checks,LABELS)
        traces=data.get('causal_relations',{}).get('C2',[])
        self.assertEqual({t['rule'] for t in traces},
                         {'cached_credit_callback_before_clear','return_check_follows_callback'})
        self.assertNotIn('C3',data['causal_relations'])
        original={f['id']:f for f in p['evidence']}; selected={f['id']:f for f in data['evidence']}
        for key in references(traces)&set(original):self.assertEqual(selected[key],original[key])
        self.assertEqual(data['group_checks']['C3']['assessment']['verdict'],'insufficient')


if __name__ == '__main__': unittest.main()
