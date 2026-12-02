from tests.support.paths import PROJECT_ROOT
import copy
import importlib.util
import json
import unittest

from contract_evidence.evidence.model.evidence_packet import validate_packet
from contract_evidence.evidence.model.evidence_groups import select_packet

CASES = json.loads((PROJECT_ROOT / 'tests/fixtures/grounding_packets.json').read_text())


class EvidenceFocusTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('contract_evidence.evidence.model.evidence_focus'))
        from contract_evidence.evidence.model.evidence_focus import focus_packet, reveal_context
        self.focus, self.reveal = focus_packet, reveal_context

    def test_callback_and_balance_update_survive_while_other_bodies_are_deferred(self):
        packet = CASES['c001']['packet']; before = copy.deepcopy(packet)
        small = self.focus(packet)
        old = {f['id']: f for f in packet['evidence']}
        visible = {f['id']: f for f in small['evidence']}
        self.assertTrue({'O6', 'O8', 'G1', 'G2'} <= visible.keys())
        self.assertLess(len(visible), len(old))
        self.assertEqual(visible, {k: old[k] for k in visible})
        self.assertEqual(packet, before)
        c = small['candidates'][0]
        self.assertTrue(c['deferred_evidence_ids'])
        self.assertEqual(set(c['evidence_ids']) | set(c['deferred_evidence_ids']),
                         set(packet['candidates'][0]['evidence_ids']))
        self.assertFalse(set(c['evidence_ids']) & set(c['deferred_evidence_ids']))
        validate_packet(small)

    def test_reported_operations_and_candidate_identity_are_never_dropped(self):
        for value in CASES.values():
            packet = value['packet']; small = self.focus(packet)
            self.assertEqual([(c['id'], c['category']) for c in small['candidates']],
                             [(c['id'], c['category']) for c in packet['candidates']])
            for c in small['candidates']:
                reports = [f for f in small['evidence'] if f['kind'] == 'report' and f['id'] in c['evidence_ids']]
                for report in reports:
                    self.assertTrue(set(report['operation_ids']) <= set(c['evidence_ids']))
            validate_packet(select_packet(small, [c['id'] for c in small['candidates']]))

    def test_expansion_is_append_only_and_restores_only_requested_candidate_permissions(self):
        packet = CASES['c025']['packet']; small = self.focus(packet)
        candidate = next(c for c in small['candidates'] if c['deferred_evidence_ids'])
        target = candidate['id']; expanded, added = self.reveal(small, packet, target)
        self.assertTrue(added)
        self.assertEqual(next(c for c in expanded['candidates'] if c['id'] == target)['deferred_evidence_ids'], [])
        old_facts = {f['id']: f for f in small['evidence']}; new_facts = {f['id']: f for f in expanded['evidence']}
        self.assertEqual(old_facts, {k: new_facts[k] for k in old_facts})
        for before, after in zip(small['candidates'], expanded['candidates']):
            if before['id'] != target: self.assertEqual(before, after)
        validate_packet(expanded)
        self.assertEqual(self.reveal(expanded, packet, target)[1], [])

    def test_internal_entry_retains_caller_context(self):
        packet = copy.deepcopy(CASES['c001']['packet'])
        next(f for f in packet['evidence'] if f['id'] == 'F4')['visibility'] = 'internal'
        small = self.focus(packet)
        self.assertEqual(small['candidates'][0]['deferred_evidence_ids'], [])
        self.assertEqual(set(small['candidates'][0]['evidence_ids']), set(packet['candidates'][0]['evidence_ids']))

    def test_deferral_cannot_hide_unrestricted_text_or_overlap_permissions(self):
        small = self.focus(CASES['c001']['packet'])
        for bad in (['contract PRIVATE {}'], [small['candidates'][0]['evidence_ids'][0]]):
            value = copy.deepcopy(small); value['candidates'][0]['deferred_evidence_ids'] = bad
            with self.assertRaises(ValueError): validate_packet(value)

    def test_library_summary_is_a_valid_deferred_fact_namespace(self):
        p = copy.deepcopy(CASES['c001']['packet'])
        p['evidence'].append(dict(id='S1',kind='library_summary',function_id='F5',check_ids=[]))
        p['candidates'][0]['evidence_ids'].append('S1')
        validate_packet(p)
        small = self.focus(p)
        self.assertIn('S1',small['candidates'][0]['deferred_evidence_ids'])
        validate_packet(self.reveal(small,p,'C1')[0])


if __name__ == '__main__': unittest.main()
