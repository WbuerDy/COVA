"""Random seeds retained in scalar storage have auditable later consumers."""
import unittest

from contract_evidence.evidence.protocol import evidence_grounded as grounded
from contract_evidence.verification.effects.evidence_random_outcome import policy
from tests.collection.test_candidate_discovery_randomness import compiler_record

LABELS = {'SWC-120': 'Weak randomness', 'no_target': 'None'}


def item(*, after='', before='', different=False):
    source = ('pragma solidity ^0.4.24;contract C{uint answer;uint other;'
              'constructor()public{answer=uint(blockhash(block.number-1));' + after + '}'
              'function guess(uint n)public{' + before + 'if(n==' + ('other' if different else 'answer') +
              '){msg.sender.transfer(1);}}}')
    return compiler_record(source, reports=[('SWC-120', 'blockhash(block.number-1)')])


class PersistentRandomnessTests(unittest.TestCase):
    def cases(self, record):
        prepared = grounded.prepare_evidence(record, LABELS)
        data = prepared['packet']
        report = next(f['id'] for f in data['evidence'] if f['kind'] == 'report')
        result = grounded.supplement_evidence(record, LABELS, data, prepared['audit']['id_maps'],
            [dict(candidate_id=data['candidates'][0]['id'], evidence_id=report, kind='risk_relation')])
        data = result['packet']
        return data, policy(data, data['candidates'][0])['cases']

    def test_constructor_seed_is_bound_to_later_guard_and_native_payout(self):
        data, cases = self.cases(item())
        bridges = [c for c in cases if c['outcome_kind'] == 'persistent_random_decision']
        self.assertTrue(bridges, 'Persistent seed must not appear discarded at the constructor boundary')
        facts = {f['id']: f for f in data['evidence']}
        for case in bridges:
            self.assertNotEqual(facts[case['source_id']]['function_id'], facts[case['outcome_id']]['function_id'])
            self.assertTrue(any(facts[e]['kind'] == 'state_relation' for e in case['dependency_ids']))
            self.assertTrue(any(facts[e]['kind'] == 'guard' for e in case['dependency_ids']))
            self.assertLessEqual(len(case['dependency_ids']), 12)

    def test_seed_overwritten_in_constructor_or_consumer_does_not_bridge(self):
        for record in (item(after='answer=0;'), item(before='answer=0;'), item(different=True)):
            _, cases = self.cases(record)
            self.assertFalse(any(c['outcome_kind'] == 'persistent_random_decision' for c in cases))

    def test_opaque_call_before_consumer_or_after_seed_keeps_bridge_unresolved(self):
        opaque = 'address(0x1234).delegatecall("");'
        for record in (item(after=opaque), item(before=opaque)):
            _, cases = self.cases(record)
            self.assertFalse(any(c['outcome_kind'] == 'persistent_random_decision' for c in cases))

    def test_applied_constructor_or_consumer_modifiers_do_not_bypass_noninterference(self):
        for constructor_mod, consumer_mod, body in (
                ('touch', '', '_;address(0x1234).delegatecall("");'),
                ('', 'touch', 'address(0x1234).delegatecall("");_;')):
            source = ('pragma solidity ^0.4.24;contract C{uint answer;modifier touch(){' + body + '}'
                      'constructor()public ' + constructor_mod + '{answer=uint(blockhash(block.number-1));}'
                      'function guess(uint n)public ' + consumer_mod + '{if(n==answer){msg.sender.transfer(1);}}}')
            record = compiler_record(source, reports=[('SWC-120', 'blockhash(block.number-1)')])
            _, cases = self.cases(record)
            self.assertFalse(any(c['outcome_kind'] == 'persistent_random_decision' for c in cases))

    def test_unbound_or_lexical_state_reader_cannot_create_bridge(self):
        data, _ = self.cases(item())
        for f in data['evidence']:
            if f['kind'] == 'state_relation':
                for reader in f.get('readers', []):
                    for access in reader.get('accesses', []):
                        access['binding_basis'] = 'lexical'
        self.assertFalse(any(c['outcome_kind'] == 'persistent_random_decision'
                             for c in policy(data, data['candidates'][0])['cases']))

    def test_risk_relation_expands_real_consumer_context_then_stops_without_new_facts(self):
        record = item(); prepared = grounded.prepare_evidence(record, LABELS)
        data = prepared['packet']; candidate = data['candidates'][0]
        self.assertFalse(any(f.get('operation') == 'external_call' for f in data['evidence']))
        report = next(f['id'] for f in data['evidence'] if f['kind'] == 'report')
        request = dict(candidate_id=candidate['id'], evidence_id=report, kind='risk_relation')
        result = grounded.supplement_evidence(record, LABELS, data, prepared['audit']['id_maps'], [request])
        self.assertEqual(result['outcomes'][0]['status'], 'added')
        self.assertTrue(result['outcomes'][0]['added_evidence_ids'])
        self.assertFalse(result['packet']['candidates'][0]['deferred_evidence_ids'])
        again = grounded.supplement_evidence(record, LABELS, result['packet'], result['identity'], [request])
        self.assertEqual(again['packet'], result['packet'])
        self.assertIn(again['outcomes'][0]['status'], ('unavailable', 'no_new_facts'))
