"""A returned false Boolean protects only the complete verified caller set."""
from tests.support.paths import PROJECT_ROOT
import copy
import json
from pathlib import Path
import tempfile
import unittest

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.evidence.model.evidence_packet import prepare_evidence, validate_packet
from contract_evidence.verification.core.evidence_grounding import constraints
from scripts.analysis.prepare_compiler_ast import prepare_record
from tests.evidence.model.test_evidence_packet import record, LABELS
from tests.evidence.protocol.test_evidence_grounded import answer
from tests.support.smartbugs_fixtures import frozen_verifier_input

ROOT = PROJECT_ROOT
SOURCE = '''pragma solidity 0.4.26;
contract C {
 uint paid; address owner;
 event Paid(address to,uint amount); event Failed(address to,uint amount);
 modifier allowed(){require(msg.sender==owner);_;}
 function f(address a,uint n) public allowed {require(n>0);if(pay(a,n)){paid-=n;}}
 function g(address a,uint n) public {if(pay(a,n)){paid-=n;}}
 function pay(address a,uint n) private returns(bool){
  bool success=a.send(n);
  if(success){emit Paid(a,n);}else{emit Failed(a,n);}
  return success;
 }
}'''


class FailurePathProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as tmp:
            cls.item = prepare_record(record(SOURCE, [('SWC-104', 'a.send(n)')]),
                ROOT/'.local-runtime/solcx', Path(tmp)/'ast')
        assert cls.item['compiler_ast']['status'] == 'ok'

    def packet(self):
        return prepare_evidence(self.item, LABELS)['packet']

    def proof(self, p):
        return [r for r in constraints(p, p['candidates'][0])['blocking_proofs']
                if r['rule'] == 'private_failure_return_skips_effects']

    def test_returned_false_is_checked_by_every_caller_before_any_debit(self):
        p = self.packet()
        self.assertTrue(self.proof(p))
        proof = self.proof(p)[0]
        check = answer(p, protection='blocks', verdict='refuted')
        check['checks']['C1']['protection_evidence'] = [proof['evidence_ids'][-1]]
        checks, prediction = grounded.parse_checks(json.dumps(check), p, LABELS)
        self.assertEqual(checks[0]['verdict'], 'refuted')
        self.assertEqual(prediction['label'], 'no_target')
        with self.assertRaises(ValueError):
            grounded.parse_checks(json.dumps(answer(p)), p, LABELS)

    def test_relation_replay_rejects_corrupted_return_guard_event_and_modifier(self):
        original = self.packet()
        self.assertTrue(self.proof(original))
        for change in ['returned_symbol', 'guard_polarity', 'caller_binding', 'success_path',
                       'event_identity', 'modifier_suffix', 'missing_caller', 'inventory']:
            with self.subTest(change=change):
                p = copy.deepcopy(original);facts = {f['id']:f for f in p['evidence']}
                op = next(f for f in facts.values() if 'failure_path' in f);t = op['failure_path']
                caller = t['callers'][0]
                if change == 'returned_symbol':facts[t['return_id']]['expression'] = dict(kind='literal', value=True)
                elif change == 'guard_polarity':
                    guard = facts[caller['guard_id']];guard['condition'] = dict(kind='unary',operator='!',operand=guard['condition'])
                elif change == 'caller_binding':facts[caller['call_relation_id']]['alternatives'][0]['binding_status'] = 'unknown'
                elif change == 'success_path':facts[caller['success_effect_ids'][0]]['control_path'] = []
                elif change == 'event_identity':facts[t['event_operation_ids'][0]].pop('event_binding')
                elif change == 'modifier_suffix':
                    modifier = next(m for c in t['callers'] for m in c['modifiers'])
                    alt = facts[modifier['guard_id']]['alternatives'][0]
                    next(s for s in alt['segments'] if s['phase']=='after_placeholder')['operation_ids'] = modifier['operation_ids']
                elif change == 'missing_caller':
                    p['candidates'][0]['evidence_ids'].remove(caller['call_relation_id'])
                else:p['candidates'][0]['operation_inventory'] = []
                self.assertFalse(self.proof(p))

    def test_trace_fields_are_typed_and_no_source_or_native_ids_leak(self):
        p = self.packet();self.assertTrue(self.proof(p));validate_packet(p)
        t = next(f['failure_path'] for f in p['evidence'] if 'failure_path' in f)
        self.assertNotIn('ast_id', json.dumps(t))
        self.assertNotIn('success', json.dumps(t['result_symbol_id']))
        t['caller_reference_count'] += 1
        with self.assertRaises(ValueError):validate_packet(p)

    def test_deferred_facts_keep_group_dependencies_without_granting_proof(self):
        from contract_evidence.evidence.model.evidence_groups import select_packet
        p = self.packet()
        candidate = p['candidates'][0]
        trace = next(f['failure_path'] for f in p['evidence'] if 'failure_path' in f)
        event = trace['event_operation_ids'][0]
        candidate['evidence_ids'].remove(event)
        candidate['deferred_evidence_ids'] = [event]
        validate_packet(p)
        selected = select_packet(p, [candidate['id']])
        self.assertIn(event, {f['id'] for f in selected['evidence']})
        self.assertNotIn(event, selected['candidates'][0]['evidence_ids'])
        self.assertFalse(self.proof(selected))

    def test_deferred_second_report_cannot_borrow_proved_site(self):
        p = self.packet();candidate = p['candidates'][0]
        second = copy.deepcopy(next(f for f in p['evidence'] if f['kind'] == 'report'))
        second.update(id='R999', operation_ids=[], direct_operation_ids=[])
        p['evidence'].append(second);candidate['deferred_evidence_ids'] = ['R999']
        validate_packet(p)
        self.assertFalse(self.proof(p))
        self.assertTrue(any(g['kind']=='candidate_context' for g in grounded.gap_options(p, candidate)))

    def test_frozen_c059_private_helper_with_legacy_message_requires(self):
        raw = frozen_verifier_input('c059')
        frozen = json.loads((ROOT/'work/error95-evidence-20261114/final-v3-audit/packets/c059.json').read_text())
        p = prepare_evidence(raw, LABELS, identity_maps=frozen['current_id_maps'])['packet']
        candidate = next(c for c in p['candidates'] if c['id'] == 'C4')
        proofs = constraints(p, candidate)['blocking_proofs']
        self.assertEqual([r['rule'] for r in proofs], ['private_failure_return_skips_effects'])
        self.assertEqual(proofs[0]['operation_id'], 'O140')
        self.assertEqual(grounded.gap_options(p, candidate), [])
